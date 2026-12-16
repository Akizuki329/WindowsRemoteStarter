// WRS — Windows service entry point (ServiceMain / CtrlHandler / SCM dispatch).
#include "wrs_service.h"
#include "pipe_server.h"
#include "wrs_util.h"
#include "wrs_protocol.h"
#include "wrs_version.h"
#include "wrs_config.h"
#include "wrs_hook.h"
#include "wrs_http.h"
#include <cstdio>

#include <windows.h>

namespace {

SERVICE_STATUS_HANDLE g_StatusHandle = nullptr;
SERVICE_STATUS g_Status{};
HANDLE g_StopEvent = nullptr;

// 提前建好托管目录并校验，避免普通用户抢先创建。
void PrepareHookStore() {
    std::wstring why;
    if (!wrs::EnsureHookStore(why, true))
        wrs::Log(wrs::LogLevel::Warn, "Hook 托管目录不可用：%s", wrs::WideToUtf8(why).c_str());
}

void ReportStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkpoint = 1;
    g_Status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_Status.dwCurrentState = state;
    g_Status.dwWin32ExitCode = exitCode;
    g_Status.dwServiceSpecificExitCode = 0;
    g_Status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? checkpoint++ : 0;
    g_Status.dwWaitHint = waitHint;
    g_Status.dwControlsAccepted =
        (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    SetServiceStatus(g_StatusHandle, &g_Status);
}

DWORD WINAPI CtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_StopEvent) SetEvent(g_StopEvent);
        return NO_ERROR;
    default:
        return NO_ERROR;
    }
}

VOID WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_StatusHandle = RegisterServiceCtrlHandlerExW(wrs::kServiceName, CtrlHandler, nullptr);
    if (!g_StatusHandle) return;

    g_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

    wrs::SetLogFile(wrs::GetServiceLogPath());
    wrs::Log(wrs::LogLevel::Info, "WRSHostService %s 启动", wrs::version::Full().c_str());
    PrepareHookStore();

    ReportStatus(SERVICE_RUNNING);
    HANDLE trials = CreateThread(nullptr, 0, wrs::HookTrialServer, g_StopEvent, 0, nullptr);
    wrs::RunServiceWorker(g_StopEvent);
    SetEvent(g_StopEvent);
    if (trials) {
        WaitForSingleObject(trials, INFINITE);
        CloseHandle(trials);
    }

    ReportStatus(SERVICE_STOPPED);
    CloseHandle(g_StopEvent);
    g_StopEvent = nullptr;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    // Update-WRS.ps1 uses the same NAS transport and TLS checks as the GUI.
    if (argc == 3 && wcscmp(argv[1], L"--download-update") == 0) {
        wrs::Config cfg;
        std::string build, error;
        if (!cfg.Load()) return 1;
        if (!wrs::http::NasVersion(cfg.nas_url, build, error) ||
            !wrs::http::DownloadUpdate(cfg.nas_url, build, argv[2], error)) {
            fprintf(stderr, "%s\n", error.c_str());
            return 1;
        }
        puts(build.c_str());
        return 0;
    }
    // Optional debug switch: "WRSHostService.exe console" runs in the foreground.
    if (argc > 1 && wcscmp(argv[1], L"console") == 0) {
        wrs::SetLogFile(wrs::GetServiceLogPath());
        wrs::Log(wrs::LogLevel::Info, "WRSHostService %s (console) 启动", wrs::version::Full().c_str());
        PrepareHookStore();
        g_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        wrs::RunServiceWorker(g_StopEvent);
        return 0;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(wrs::kServiceName), ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        // Not launched by SCM — fall back to foreground (handy for debugging).
        wrs::SetLogFile(wrs::GetServiceLogPath());
        PrepareHookStore();
        g_StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        wrs::RunServiceWorker(g_StopEvent);
    }
    return 0;
}
