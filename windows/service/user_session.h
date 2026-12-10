// WRS — 在“已登录用户”的桌面上以提权令牌启动进程。
//
// 为什么要这样：Hook 是由服务（LocalSystem、会话 0）拉起的 PowerShell。
// 会话 0 没有交互桌面，脚本里任何“触发 UAC / 需要界面”的动作都会卡在
// 一个没人能点的同意框上。这里改为：
//   1. 找到已登录的交互会话（WTSActive 优先，其次 WTSDisconnected）；
//   2. 用 WTSQueryUserToken 拿到该用户令牌，若是 UAC 过滤后的受限令牌，
//      再取 TokenLinkedToken 得到“完整管理员令牌”；
//   3. CreateProcessAsUser + winsta0\default，把 PowerShell 直接以管理员身份
//      启动在用户的桌面上 —— 进程天生就是提权的，所以脚本里再调用
//      `Start-Process -Verb RunAs` 也不会弹 UAC，界面也能被用户看到。
// 不需要修改任何全局配置（UAC、注册表、组策略都不动）。
#pragma once

#include <windows.h>

#include <string>

namespace wrs {

// 一次 Hook 运行的目标：登录会话 + 该用户的提权主令牌。
struct HookSession {
    DWORD sessionId = 0;
    std::wstring user;          // DOMAIN\User，仅用于日志与界面
    HANDLE token = nullptr;     // 提权后的主令牌（调用方负责 CloseHandle）

    HookSession() = default;
    ~HookSession() { if (token) CloseHandle(token); }
    HookSession(const HookSession&) = delete;
    HookSession& operator=(const HookSession&) = delete;
};

// 无法运行 Hook 的原因分类；reason 另附中文说明。
enum class HookSessionStatus {
    Ok,
    NoUser,        // 没有已登录的桌面用户
    NotAdmin,      // 登录用户不是管理员，无法提权
    TokenFailed,   // WTSQueryUserToken / TokenLinkedToken 失败
};

const char* HookSessionCode(HookSessionStatus status);   // "no_session" / "not_admin" / ...

// 选一个交互会话并取出提权主令牌。失败时填写 reason（中文）。
HookSessionStatus AcquireHookSession(HookSession& session, std::string& reason);

// 在 session 的用户桌面上启动进程；只把 logFile 传给子进程（句柄白名单），
// 不继承服务进程里的其它句柄。logFile 传 nullptr 表示不重定向输出。
bool LaunchOnUserDesktop(const HookSession& session, const std::wstring& exe,
                         std::wstring& commandLine, const std::wstring& workDir,
                         HANDLE logFile, PROCESS_INFORMATION& process, std::string& reason);

} // namespace wrs
