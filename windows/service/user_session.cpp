#include "user_session.h"

#include <wtsapi32.h>
#include <userenv.h>

#include <algorithm>
#include <vector>

namespace wrs {
namespace {

std::string ErrorText(DWORD code) {
    return "错误 " + std::to_string(code);
}

// 服务进程（LocalSystem）需要这些特权才能替用户建进程；缺一个就说明环境异常。
bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = LookupPrivilegeValueW(nullptr, name, &luid) != FALSE;
    if (ok) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

bool IsElevated(HANDLE token) {
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    return GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
           elevation.TokenIsElevated;
}

bool IsAdministrator(HANDLE token) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID admins = nullptr;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins))
        return false;
    BOOL member = FALSE;
    bool ok = CheckTokenMembership(token, admins, &member) != FALSE && member != FALSE;
    FreeSid(admins);
    return ok;
}

HANDLE DuplicatePrimary(HANDLE token) {
    HANDLE copy = nullptr;
    if (DuplicateTokenEx(token, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation, TokenPrimary, &copy))
        return copy;
    if (DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &copy))
        return copy;
    return nullptr;
}

struct SessionCandidate {
    DWORD id = 0;
    int priority = 0;   // 0 = 已激活, 1 = 已断开（仍保有桌面）
};

// 交互会话候选：跳过会话 0（服务）和没有用户的会话；已激活的优先。
std::vector<SessionCandidate> InteractiveSessions() {
    std::vector<SessionCandidate> result;
    PWTS_SESSION_INFOW list = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count)) return result;
    for (DWORD i = 0; i < count; ++i) {
        const WTS_SESSION_INFOW& item = list[i];
        if (item.SessionId == 0) continue;
        int priority = -1;
        if (item.State == WTSActive) priority = 0;
        else if (item.State == WTSDisconnected) priority = 1;
        if (priority < 0) continue;
        LPWSTR name = nullptr;
        DWORD bytes = 0;
        bool hasUser = WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, item.SessionId,
                                                   WTSUserName, &name, &bytes) != FALSE &&
                       name && name[0] != L'\0';
        if (name) WTSFreeMemory(name);
        if (!hasUser) continue;
        SessionCandidate candidate;
        candidate.id = item.SessionId;
        candidate.priority = priority;
        result.push_back(candidate);
    }
    WTSFreeMemory(list);
    std::sort(result.begin(), result.end(), [](const SessionCandidate& a, const SessionCandidate& b) {
        if (a.priority != b.priority) return a.priority < b.priority;
        return a.id < b.id;   // 控制台会话通常是 1，优先于新增的 RDP 会话
    });
    return result;
}

std::wstring SessionUser(DWORD sessionId) {
    std::wstring name, domain;
    LPWSTR text = nullptr;
    DWORD bytes = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSUserName, &text, &bytes) &&
        text && text[0]) {
        name = text;
        WTSFreeMemory(text);
        text = nullptr;
        bytes = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSDomainName,
                                        &text, &bytes) && text && text[0]) {
            domain = text;
            WTSFreeMemory(text);
        }
    } else if (text) {
        WTSFreeMemory(text);
    }
    return domain.empty() ? name : domain + L"\\" + name;
}

// 前台运行（`WRSHostService.exe console`）时的兜底：进程本身就在交互会话里、
// 并且已经是提权管理员，就直接用当前令牌。服务模式下会话为 0，直接跳过。
HookSessionStatus OwnInteractiveSession(HookSession& session, std::string& reason) {
    reason.clear();
    DWORD sessionId = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sessionId) || sessionId == 0)
        return HookSessionStatus::TokenFailed;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) {
        reason = "无法读取当前进程令牌（" + ErrorText(GetLastError()) + "）";
        return HookSessionStatus::TokenFailed;
    }
    HANDLE elevated = nullptr;
    if (IsElevated(token) && IsAdministrator(token)) elevated = DuplicatePrimary(token);
    CloseHandle(token);
    if (!elevated) {
        reason = "当前进程没有管理员权限";
        return HookSessionStatus::NotAdmin;
    }
    session.token = elevated;
    session.sessionId = sessionId;
    session.user = SessionUser(sessionId);
    return HookSessionStatus::Ok;
}

} // namespace

const char* HookSessionCode(HookSessionStatus status) {
    switch (status) {
    case HookSessionStatus::Ok:          return "ok";
    case HookSessionStatus::NoUser:      return "no_session";
    case HookSessionStatus::NotAdmin:    return "not_admin";
    case HookSessionStatus::TokenFailed: return "token_failed";
    }
    return "unknown";
}

HookSessionStatus AcquireHookSession(HookSession& session, std::string& reason) {
    if (session.token) { CloseHandle(session.token); session.token = nullptr; }
    session.sessionId = 0;
    session.user.clear();
    reason.clear();

    auto candidates = InteractiveSessions();
    bool noUser = candidates.empty();

    // LocalSystem 默认带这些特权；显式打开一次，避免被策略收紧后静默失败。
    EnablePrivilege(SE_TCB_NAME);
    EnablePrivilege(SE_ASSIGNPRIMARYTOKEN_NAME);
    EnablePrivilege(SE_INCREASE_QUOTA_NAME);

    bool sawNonAdmin = false;
    std::string lastError;
    for (const SessionCandidate& candidate : candidates) {
        HANDLE userToken = nullptr;
        if (!WTSQueryUserToken(candidate.id, &userToken)) {
            lastError = "无法获取会话 " + std::to_string(candidate.id) + " 的用户令牌（" +
                        ErrorText(GetLastError()) + "）";
            continue;
        }

        TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
        DWORD size = 0;
        GetTokenInformation(userToken, TokenElevationType, &type, sizeof(type), &size);

        HANDLE elevated = nullptr;
        if (type == TokenElevationTypeLimited) {
            // 管理员账户 + UAC 过滤：链接令牌就是“完整管理员令牌”，不需要弹同意框。
            TOKEN_LINKED_TOKEN linked{};
            if (GetTokenInformation(userToken, TokenLinkedToken, &linked, sizeof(linked), &size) &&
                linked.LinkedToken) {
                elevated = DuplicatePrimary(linked.LinkedToken);
                CloseHandle(linked.LinkedToken);
            } else {
                lastError = "无法从受限令牌获取管理员完整令牌（" + ErrorText(GetLastError()) + "）";
            }
        } else if (IsElevated(userToken) && IsAdministrator(userToken)) {
            // UAC 关闭或已是完整令牌：直接用。
            elevated = DuplicatePrimary(userToken);
        } else {
            sawNonAdmin = true;
        }
        CloseHandle(userToken);

        if (!elevated) continue;
        if (!IsElevated(elevated)) {
            lastError = "拿到的令牌不是提权令牌，已放弃";
            CloseHandle(elevated);
            continue;
        }
        session.token = elevated;
        session.sessionId = candidate.id;
        session.user = SessionUser(candidate.id);
        return HookSessionStatus::Ok;
    }

    if (sawNonAdmin) {
        reason = "登录用户不是管理员，无法在不弹 UAC 的前提下提权运行 Hook";
        return HookSessionStatus::NotAdmin;
    }
    // 前台调试兜底：以交互管理员身份直接运行 WRSHostService.exe 时（不是 SYSTEM），
    // 拿不到 WTSQueryUserToken 所需的 SeTcbPrivilege，就沿用当前进程自己的令牌。
    // 服务模式下当前会话是 0，这里会直接跳过，不影响正常行为。
    std::string ownReason;
    if (OwnInteractiveSession(session, ownReason) == HookSessionStatus::Ok)
        return HookSessionStatus::Ok;
    if (noUser) {
        reason = "当前没有已登录的桌面用户（Windows 未登录或会话已注销）";
        return HookSessionStatus::NoUser;
    }
    reason = lastError.empty() ? ownReason : lastError;
    if (!lastError.empty() && !ownReason.empty()) reason += "；且" + ownReason;
    if (reason.empty()) reason = "无法获取登录用户的提权令牌";
    return HookSessionStatus::TokenFailed;
}

bool LaunchOnUserDesktop(const HookSession& session, const std::wstring& exe,
                         std::wstring& commandLine, const std::wstring& workDir,
                         HANDLE logFile, PROCESS_INFORMATION& process, std::string& reason) {
    if (!session.token) {
        reason = "没有可用的登录用户令牌";
        return false;
    }
    void* environment = nullptr;
    if (!CreateEnvironmentBlock(&environment, session.token, FALSE)) {
        reason = "无法创建登录用户的环境变量块（" + ErrorText(GetLastError()) + "）";
        return false;
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);   // STARTUPINFOEX 必须传整体大小
    startup.StartupInfo.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");

    bool redirect = logFile != nullptr && logFile != INVALID_HANDLE_VALUE;
    LPPROC_THREAD_ATTRIBUTE_LIST attributes = nullptr;
    bool attributesInitialized = false;
    SIZE_T listSize = 0;
    if (redirect) {
        HANDLE inherited[1] = {logFile};
        InitializeProcThreadAttributeList(nullptr, 1, 0, &listSize);
        attributes = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
            HeapAlloc(GetProcessHeap(), 0, listSize));
        bool ready = false;
        if (attributes) {
            attributesInitialized =
                InitializeProcThreadAttributeList(attributes, 1, 0, &listSize) != FALSE;
            if (attributesInitialized) {
                ready = UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                                  inherited, sizeof(inherited), nullptr, nullptr) != FALSE;
            }
        }
        if (!ready) {
            // 拿不到句柄白名单就放弃重定向：宁可没有日志，也不把服务进程的其它句柄漏给脚本。
            if (attributesInitialized) DeleteProcThreadAttributeList(attributes);
            if (attributes) HeapFree(GetProcessHeap(), 0, attributes);
            attributes = nullptr;
            attributesInitialized = false;
            redirect = false;
        }
    }
    DWORD flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    if (redirect) {
        startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = logFile;
        startup.StartupInfo.hStdOutput = logFile;
        startup.StartupInfo.hStdError = logFile;
        startup.lpAttributeList = attributes;
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    BOOL started = CreateProcessAsUserW(session.token, exe.c_str(), commandLine.data(),
                                        nullptr, nullptr, redirect ? TRUE : FALSE,
                                        flags, environment, workDir.c_str(),
                                        &startup.StartupInfo, &process);
    DWORD error = GetLastError();

    if (attributesInitialized) {
        DeleteProcThreadAttributeList(attributes);
        HeapFree(GetProcessHeap(), 0, attributes);
    }
    DestroyEnvironmentBlock(environment);
    if (!started) {
        reason = "在登录用户桌面启动进程失败（" + ErrorText(error) + "）";
        return false;
    }
    return true;
}

} // namespace wrs
