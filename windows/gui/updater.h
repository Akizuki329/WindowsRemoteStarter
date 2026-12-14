// WRS — GUI 更新：与 NAS 版本比对（NAS 为准），从 NAS 下载 Windows 包，
// 并以独立的更新进程完成文件替换后重新拉起管理工具。
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wrs::updater {

struct NasCheck {
    bool        ok = false;          // NAS answered
    std::string error;
    std::string localVersion;        // e.g. "V1.4-ab12cd3"
    std::string nasVersion;          // e.g. "V1.5-20f3c58"
    bool        sameVersion = false; // Full versions match, including the commit suffix
};
NasCheck CheckNas(const std::string& nasUrl);

// %TEMP%\WRSUpdate (created): downloaded package, updater copy, extraction staging.
std::wstring WorkDirectory();

// Directory containing the running WRSHostManager.exe (no trailing backslash).
std::wstring InstallDirectory();

// Copy this executable (plus OpenSSL DLLs) into the work directory and start it
// elevated in --update mode. The updater waits for the current process to exit,
// extracts zipPath, replaces the files in installDir and relaunches
// WRSHostManager.exe --restore <stateToken> (see RunUpdaterMode).
bool LaunchUpdater(const std::wstring& zipPath, const std::wstring& installDir,
                   const std::wstring& stateToken, std::string& err);

// Entry point of "--update <zip> <installDir> <parentPid> <stateToken>".
// Returns the process exit code. Always tries to relaunch the manager so the
// recorded service state is restored even when replacement fails.
int RunUpdaterMode(const std::vector<std::wstring>& args);

// Best-effort cleanup of leftovers from a previous update (*.old next to the
// manager, the work directory). Called at normal manager start.
void CleanupLeftovers();

} // namespace wrs::updater
