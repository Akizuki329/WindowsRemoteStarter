#include "manager.h"
#include "wrs_util.h"
#include "wrs_protocol.h"

#include <windows.h>
#include <objbase.h>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <array>
#include <vector>
#include <stdexcept>
#include <cwchar>

namespace wrs::manager {
namespace fs = std::filesystem;
namespace {

bool SameContents(const fs::path& first, const fs::path& second) {
    std::ifstream a(first, std::ios::binary), b(second, std::ios::binary);
    if (!a || !b) return false;
    std::array<char, 16384> x, y;
    do {
        a.read(x.data(), x.size());
        b.read(y.data(), y.size());
        if (a.gcount() != b.gcount() || !std::equal(x.begin(), x.begin()+a.gcount(), y.begin()))
            return false;
    } while (a && b);
    return a.eof() && b.eof();
}

void ExtractWorker(const fs::path& path) {
    HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(256), RT_RCDATA);
    HGLOBAL loaded = resource ? LoadResource(nullptr, resource) : nullptr;
    auto bytes = loaded ? static_cast<const char*>(LockResource(loaded)) : nullptr;
    DWORD size = resource ? SizeofResource(nullptr, resource) : 0;
    if (!bytes || !size) throw std::runtime_error("管理工具缺少内置更新脚本");
    std::ofstream file(path, std::ios::binary);
    file.write(bytes, size);
    file.close();
    if (!file) throw std::runtime_error("写入内置更新脚本失败");
}

} // namespace

bool InstallAndRegister(std::string& err) {
    const fs::path dir = kInstallDir;
    wchar_t self[32768]{};
    DWORD n = GetModuleFileNameW(nullptr, self, 32768);
    if (!n || n >= 32768) { err = "无法读取管理工具路径"; return false; }
    const auto source = fs::path(self).parent_path();
    GUID guid{};
    wchar_t id[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, id, 40)) {
        err = "无法创建安装事务"; return false;
    }
    const auto stage = dir / (std::wstring(L".install-") + id);
    HANDLE lock = INVALID_HANDLE_VALUE;
    std::vector<fs::path> changed, installed;
    bool restart = false, keepBackup = false, ok = false;
    try {
        fs::create_directories(dir);
        lock = CreateFileW((dir / L"update.lock").c_str(), GENERIC_READ | GENERIC_WRITE,
                           0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (lock == INVALID_HANDLE_VALUE) throw std::runtime_error("安装目录被占用或不可写，请稍后重试");
        fs::create_directory(stage);
        fs::create_directory(stage / L"previous");
        for (const auto name : {L"WRSHostManager.exe", L"WRSHostService.exe", L"WRSProvider.dll",
                                L"libcrypto-3-x64.dll", L"libssl-3-x64.dll", L"wrs-codesign.cer",
                                L"Update-WRS.ps1", L"WRS-release.psd1"}) {
            const auto dest = dir / name;
            const auto candidate = stage / name;
            if (wcscmp(name, L"Update-WRS.ps1") == 0) {
                ExtractWorker(candidate);
            } else {
                // The release packager generates the manifest after a normal CMake build.
                if (wcscmp(name, L"WRS-release.psd1") == 0 && !fs::exists(source / name)) continue;
                if (!fs::is_regular_file(source / name))
                    throw std::runtime_error("发布包缺少 " + WideToUtf8(name));
                if (fs::exists(dest) && fs::equivalent(source / name, dest)) continue;
                fs::copy_file(source / name, candidate);
            }
            if (!SameContents(candidate, dest)) changed.emplace_back(name);
        }
        installed.reserve(changed.size());
        const auto state = ServiceState();
        if (state == "unknown") throw std::runtime_error("无法确认旧服务状态，已取消安装");
        if (state == "running" || state == "starting") {
            if (!StopWrsService(err)) throw std::runtime_error(err);
            restart = true;
        }
        if ((restart || state == "stopping") && !WaitForServiceStopped(30000))
            throw std::runtime_error("等待服务停止超时");
        for (const auto& name : changed) {
            const auto dest = dir / name;
            const auto staged = stage / name;
            const auto backup = stage / L"previous" / name;
            bool replaced = fs::exists(dest)
                ? ReplaceFileW(dest.c_str(), staged.c_str(), backup.c_str(), 0, nullptr, nullptr)
                : MoveFileW(staged.c_str(), dest.c_str());
            if (!replaced) throw std::runtime_error("安装 " + WideToUtf8(name.native()) +
                " 失败（错误 " + std::to_string(GetLastError()) + "）");
            installed.push_back(name);
        }
        if (!TrustCodeSigningCert(err) || !RegisterCredentialProvider(err) || !RegisterService(err)) throw std::runtime_error(err);
        ok = true;
    } catch (const std::exception& e) {
        err = e.what();
        for (auto it = installed.rbegin(); it != installed.rend(); ++it) {
            const auto dest = dir / *it;
            const auto old = stage / L"previous" / *it;
            if (GetFileAttributesW(old.c_str()) != INVALID_FILE_ATTRIBUTES) {
                if (!MoveFileExW(old.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING)) keepBackup = true;
            } else if (!DeleteFileW(dest.c_str())) keepBackup = true;
        }
        if (keepBackup) err += "；备份保存在 " + WideToUtf8(stage.native());
    }
    if (restart) {
        std::string detail;
        if (!StartWrsService(detail)) {
            if (ok) err.clear();
            err += " 服务重新启动失败：" + detail;
            ok = false;
        }
    }
    std::error_code ignored;
    if (!keepBackup) fs::remove_all(stage, ignored);
    if (lock != INVALID_HANDLE_VALUE) CloseHandle(lock);
    return ok;
}
}
