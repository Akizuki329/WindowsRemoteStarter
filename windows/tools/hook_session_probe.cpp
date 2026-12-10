// 诊断工具：打印交互会话枚举结果，并尝试获取“Hook 运行令牌”。
//
// 以管理员身份在普通桌面运行：能枚举会话，但拿不到 WTSQueryUserToken（需要 SYSTEM 的
// SeTcbPrivilege），所以预期返回 not_admin / token_failed —— 这正好验证了拒绝路径。
// 以 SYSTEM 运行（例如 psexec -s）时才会走真正的服务路径。
#include "user_session.h"

#include <windows.h>
#include <wtsapi32.h>

#include <cstdio>
#include <string>

static std::string Narrow(const std::wstring& text) {
    if (text.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), out.data(), size, nullptr, nullptr);
    return out;
}

int main() {
    PWTS_SESSION_INFOW list = nullptr;
    DWORD count = 0;
    printf("== WTS sessions ==\n");
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count)) {
        for (DWORD i = 0; i < count; ++i) {
            const WTS_SESSION_INFOW& item = list[i];
            LPWSTR user = nullptr;
            DWORD bytes = 0;
            if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, item.SessionId,
                                            WTSUserName, &user, &bytes) && user) {
                printf("  session %-3lu state=%-14d user=%s\n", item.SessionId, (int)item.State,
                       Narrow(user).c_str());
                WTSFreeMemory(user);
            } else {
                printf("  session %-3lu state=%-14d user=?\n", item.SessionId, (int)item.State);
            }
        }
        WTSFreeMemory(list);
    } else {
        printf("  WTSEnumerateSessions failed: %lu\n", GetLastError());
    }

    printf("== AcquireHookSession ==\n");
    wrs::HookSession session;
    std::string reason;
    auto status = wrs::AcquireHookSession(session, reason);
    printf("  status = %s (%d)\n", wrs::HookSessionCode(status), (int)status);
    printf("  reason = %s\n", reason.c_str());
    printf("  session= %lu user=%s token=%p\n", session.sessionId,
           Narrow(session.user).c_str(), session.token);
    return status == wrs::HookSessionStatus::Ok ? 0 : 1;
}
