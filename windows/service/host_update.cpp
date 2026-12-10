#include "host_update.h"
#include "wrs_protocol.h"
#include "wrs_json.h"
#include "wrs_version.h"
#include "wrs_util.h"

#include <windows.h>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace wrs {

std::string HostUpdate(bool start) {
    // Same protected directory used to register WRSProvider.dll.
    const std::filesystem::path dir = kInstallDir;
    const auto script = dir / L"Update-WRS.ps1";
    static std::mutex mutex;
    static HANDLE worker = nullptr;
    std::lock_guard<std::mutex> guard(mutex);
    std::string state = "idle", message;
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (worker && WaitForSingleObject(worker, 0) != WAIT_TIMEOUT) {
        CloseHandle(worker);
        worker = nullptr;
    }
    // The child keeps this file locked across the service restart.
    auto lockPath = dir / L"update.lock";
    HANDLE probe = CreateFileW(lockPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool busy = probe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
    if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
    if (_wcsicmp(self, (dir / L"WRSHostService.exe").c_str())) {
        state = "disabled";
        message = "当前服务路径：" + WideToUtf8(self) +
                  "。请从新版管理工具点击「注册服务」以迁移安装。";
    } else if (GetFileAttributesW(script.c_str()) == INVALID_FILE_ATTRIBUTES) {
        state = "disabled";
        message = "服务路径正确，但无法找到 Update-WRS.ps1。请从新版管理工具点击「注册服务」以恢复内置脚本。";
    } else if (worker || busy) {
        state = "running";
    } else if (start) {
        auto status = dir / L"update-result.txt";
        std::ofstream pending(status, std::ios::binary);
        pending << "更新进程未完成，请检查脚本签名、PowerShell 策略和服务日志";
        pending.close();
        if (!pending) {
            state = "failed";
            message = "无法写入更新状态";
        } else {
            wchar_t sys[MAX_PATH]{};
            GetSystemDirectoryW(sys, MAX_PATH);
            auto ps = std::filesystem::path(sys) / LR"(WindowsPowerShell\v1.0\powershell.exe)";
            auto cmd = L"\"" + ps.wstring() + L"\" -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File \"" +
                       script.wstring() + L"\"";
            STARTUPINFOW si{sizeof(si)};
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(ps.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                               nullptr, dir.c_str(), &si, &pi)) {
                CloseHandle(pi.hThread);
                worker = pi.hProcess;
                state = "running";
            } else {
                state = "failed";
                message = "无法启动更新进程";
            }
        }
    } else {
        std::ifstream result(dir / L"update-result.txt", std::ios::binary);
        if (std::getline(result, message)) {
            state = message == "updated" || message == "current" ? message : "failed";
            if (state != "failed") message.clear();
        }
    }
    auto result = json::Value::MakeObject();
    result.set("state", json::Value::StrVal(state));
    result.set("message", json::Value::StrVal(message));
    result.set("version", json::Value::StrVal(version::Full()));
    return result.Dump();
}
}
