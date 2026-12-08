#include "updater.h"

#include "wrs_http.h"
#include "wrs_json.h"
#include "wrs_protocol.h"
#include "wrs_util.h"
#include "wrs_version.h"

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <system_error>

namespace fs = std::filesystem;

namespace wrs::updater {

namespace {

constexpr wchar_t kManagerExe[] = L"WRSHostManager.exe";
constexpr wchar_t kUpdaterExe[] = L"WRSUpdater.exe";   // temp copy of the manager
constexpr const wchar_t* kRuntimeDlls[] = { L"libcrypto-3-x64.dll", L"libssl-3-x64.dll" };

bool EndsWith(const std::string& s, const char* suffix) {
    std::string suf(suffix);
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

// Rank release assets: the Windows package is a zip (docs/windows-build-deploy.md §3);
// installers come next; checksums and notes are never downloaded.
int AssetScore(std::string name) {
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* skip : {".sha256", ".sha1", ".md5", ".txt", ".md", ".sig", ".asc", ".json"})
        if (EndsWith(name, skip)) return 0;
    if (EndsWith(name, ".zip")) return 3;
    if (EndsWith(name, ".exe") || EndsWith(name, ".msi") || EndsWith(name, ".7z")) return 2;
    return 1;
}

std::string Str(const json::Value& v, const char* key) {
    const json::Value* p = v.find(key);
    return p && p->isString() ? p->asString() : std::string();
}

std::wstring SelfPath() {
    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    return self;
}

std::wstring Quote(const std::wstring& s) { return L"\"" + s + L"\""; }

// Run a command line without a window and wait for it.
bool RunAndWait(std::wstring cmdline, DWORD timeoutMs, DWORD& exitCode, std::string& err) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        err = "启动进程失败 (错误 " + std::to_string(GetLastError()) + ")";
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
    exitCode = 1;
    if (wait == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &exitCode);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (wait != WAIT_OBJECT_0) { err = "进程超时"; return false; }
    return true;
}

// Extract a zip: bsdtar (Windows 10 1803+) first, PowerShell Expand-Archive as fallback.
bool ExtractZip(const std::wstring& zip, const std::wstring& dest, std::string& err) {
    wchar_t sys[MAX_PATH] = {};
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring tar = std::wstring(sys) + L"\\tar.exe";
    DWORD code = 1;
    std::string e1, e2;
    if (GetFileAttributesW(tar.c_str()) != INVALID_FILE_ATTRIBUTES &&
        RunAndWait(Quote(tar) + L" -xf " + Quote(zip) + L" -C " + Quote(dest), 120000, code, e1) && code == 0)
        return true;
    std::wstring ps = std::wstring(sys) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    std::wstring cmd = Quote(ps) + L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
                       L"\"Expand-Archive -LiteralPath '" + zip + L"' -DestinationPath '" + dest + L"' -Force\"";
    if (RunAndWait(cmd, 120000, code, e2) && code == 0) return true;
    err = "解压失败 (tar: " + (e1.empty() ? "退出码 " + std::to_string(code) : e1) +
          "; powershell: " + (e2.empty() ? "退出码 " + std::to_string(code) : e2) + ")";
    return false;
}

// The zip may wrap the files in a top-level folder: locate WRSHostManager.exe.
std::wstring FindPackageRoot(const std::wstring& staging) {
    std::error_code ec;
    for (fs::recursive_directory_iterator it(staging, ec), end; it != end && !ec; it.increment(ec)) {
        if (it->is_regular_file(ec) && _wcsicmp(it->path().filename().c_str(), kManagerExe) == 0)
            return it->path().parent_path().wstring();
    }
    return {};
}

// Copy src over dst. A running binary cannot be overwritten but can be renamed, so on
// sharing violations the old file is moved aside to <name>.old and retried.
bool ReplaceOne(const std::wstring& src, const std::wstring& dst, std::string& err) {
    DWORD last = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) return true;
        last = GetLastError();
        if (last == ERROR_SHARING_VIOLATION || last == ERROR_ACCESS_DENIED || last == ERROR_LOCK_VIOLATION ||
            last == ERROR_USER_MAPPED_FILE) {
            std::wstring old = dst + L".old";
            DeleteFileW(old.c_str());
            if (MoveFileExW(dst.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING) &&
                CopyFileW(src.c_str(), dst.c_str(), FALSE))
                return true;
            last = GetLastError();
        } else if (last == ERROR_FILE_NOT_FOUND || last == ERROR_PATH_NOT_FOUND) {
            break;
        }
        Sleep(500);
    }
    err = "替换 " + WideToUtf8(fs::path(dst).filename().wstring()) + " 失败 (错误 " + std::to_string(last) + ")";
    return false;
}

void RelaunchManager(const std::wstring& installDir, const std::wstring& stateToken) {
    std::wstring exe = installDir + L"\\" + kManagerExe;
    std::wstring params = L"--restore " + stateToken;
    ShellExecuteW(nullptr, L"open", exe.c_str(), params.c_str(), installDir.c_str(), SW_SHOWNORMAL);
}

} // namespace

NasCheck CheckNas(const std::string& nasUrl) {
    NasCheck c;
    c.localVersion = version::Full();
    if (!http::NasVersion(nasUrl, c.nasVersion, c.error)) return c;
    c.ok = true;
    c.sameRelease = version::SameRelease(c.localVersion, c.nasVersion);
    return c;
}

Release FetchLatestRelease() {
    Release rel;
    http::Response r = http::GetPublic(kGitHubLatestReleaseApi, 15000);
    if (!r.ok) { rel.error = r.error; return rel; }
    if (r.status == 404) { rel.error = "GitHub 上还没有正式发布（releases/latest 返回 404）"; return rel; }
    if (r.status == 403 || r.status == 429) { rel.error = "GitHub API 请求过于频繁，请稍后再试"; return rel; }
    if (r.status != 200) { rel.error = "GitHub 返回 HTTP " + std::to_string(r.status); return rel; }

    json::Value v;
    std::string perr;
    if (!json::Value::Parse(r.body, v, &perr)) { rel.error = "GitHub 响应解析失败: " + perr; return rel; }
    rel.tag = Str(v, "tag_name");
    rel.pageUrl = Str(v, "html_url");
    if (rel.pageUrl.empty()) rel.pageUrl = kGitHubReleasesPage;
    if (rel.tag.empty()) { rel.error = "GitHub 响应缺少 tag_name"; return rel; }

    int best = 0;
    if (const json::Value* assets = v.find("assets"); assets && assets->isArray()) {
        for (size_t i = 0; i < assets->size(); ++i) {
            const json::Value& a = (*assets)[i];
            std::string name = Str(a, "name");
            int score = AssetScore(name);
            if (score <= best) continue;
            best = score;
            rel.assetName = name;
            rel.assetUrl = Str(a, "browser_download_url");
            const json::Value* size = a.find("size");
            rel.assetSize = size && size->isNumber() ? static_cast<uint64_t>(size->asInt()) : 0;
        }
    }
    if (rel.assetUrl.empty()) { rel.assetName.clear(); rel.assetSize = 0; }
    rel.ok = true;
    return rel;
}

std::wstring WorkDirectory() {
    wchar_t tmp[MAX_PATH] = {};
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(tmp, n) : L"C:\\Windows\\Temp\\";
    while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
    dir += L"\\WRSUpdate";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

std::wstring InstallDirectory() {
    std::wstring dir = SelfPath();
    size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir.resize(slash);
    return dir;
}

bool DownloadAsset(const Release& rel, const std::wstring& dir, std::wstring& savedPath,
                   std::string& err, const std::function<bool(uint64_t, uint64_t)>& onProgress) {
    if (rel.assetUrl.empty()) { err = "发布中没有可下载的安装包"; return false; }
    std::wstring name = Utf8ToWide(rel.assetName.empty() ? std::string("WRS-Windows.zip") : rel.assetName);
    // Asset names come from the release feed: keep only a plain file name.
    for (wchar_t& ch : name)
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'"' || ch == L'<' || ch == L'>' ||
            ch == L'|' || ch == L'?' || ch == L'*' || ch < 32)
            ch = L'_';
    if (name.empty() || name == L"." || name == L"..") name = L"WRS-Windows.zip";
    savedPath = dir + L"\\" + name;
    return http::DownloadToFile(rel.assetUrl, savedPath, err, onProgress);
}

bool LaunchUpdater(const std::wstring& zipPath, const std::wstring& installDir,
                   const std::wstring& stateToken, std::string& err) {
    std::wstring work = WorkDirectory();
    std::wstring self = SelfPath();
    std::wstring runner = work + L"\\" + kUpdaterExe;
    if (!CopyFileW(self.c_str(), runner.c_str(), FALSE)) {
        err = "复制更新程序失败 (错误 " + std::to_string(GetLastError()) + ")";
        return false;
    }
    // The manager links OpenSSL; the copy needs the same runtime DLLs next to it.
    for (const wchar_t* dll : kRuntimeDlls) {
        std::wstring src = InstallDirectory() + L"\\" + dll;
        if (GetFileAttributesW(src.c_str()) != INVALID_FILE_ATTRIBUTES)
            CopyFileW(src.c_str(), (work + L"\\" + dll).c_str(), FALSE);
    }
    std::wstring params = L"--update " + Quote(zipPath) + L" " + Quote(installDir) + L" " +
                          std::to_wstring(GetCurrentProcessId()) + L" " + stateToken;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = runner.c_str();
    sei.lpParameters = params.c_str();
    sei.lpDirectory = work.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        err = "启动更新进程失败 (错误 " + std::to_string(GetLastError()) + ")";
        return false;
    }
    if (sei.hProcess) CloseHandle(sei.hProcess);
    Log(LogLevel::Info, "已启动更新进程: %s", WideToUtf8(params).c_str());
    return true;
}

int RunUpdaterMode(const std::vector<std::wstring>& args) {
    // args: --update <zip> <installDir> <parentPid> <stateToken>
    SetLogFile(GetManagerLogPath());
    if (args.size() < 5) {
        MessageBoxW(nullptr, L"更新进程参数不完整。", L"WRS 更新", MB_ICONERROR);
        return 2;
    }
    const std::wstring zip = args[1], installDir = args[2], stateToken = args[4];
    const DWORD parentPid = static_cast<DWORD>(_wtoi(args[3].c_str()));
    Log(LogLevel::Info, "更新进程启动: zip=%s install=%s state=%s",
        WideToUtf8(zip).c_str(), WideToUtf8(installDir).c_str(), WideToUtf8(stateToken).c_str());

    // Wait for the manager to exit so its executable can be replaced.
    if (HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, parentPid)) {
        WaitForSingleObject(parent, 30000);
        CloseHandle(parent);
    }

    std::string err;
    std::wstring staging = WorkDirectory() + L"\\staging";
    std::error_code ec;
    fs::remove_all(staging, ec);
    CreateDirectoryW(staging.c_str(), nullptr);

    int failures = 0;
    std::wstring failText;
    if (!ExtractZip(zip, staging, err)) {
        failText = Utf8ToWide(err);
        ++failures;
    } else {
        std::wstring root = FindPackageRoot(staging);
        if (root.empty()) {
            failText = L"压缩包中没有 WRSHostManager.exe，无法更新。";
            ++failures;
        } else {
            for (fs::directory_iterator it(root, ec), end; it != end && !ec; it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                std::wstring dst = installDir + L"\\" + it->path().filename().wstring();
                if (ReplaceOne(it->path().wstring(), dst, err)) {
                    Log(LogLevel::Info, "已替换 %s", WideToUtf8(it->path().filename().wstring()).c_str());
                } else {
                    Log(LogLevel::Error, "%s", err.c_str());
                    failText += Utf8ToWide(err) + L"\n";
                    ++failures;
                }
            }
        }
    }

    fs::remove_all(staging, ec);
    if (failures == 0) {
        DeleteFileW(zip.c_str());
        Log(LogLevel::Info, "文件替换完成，重新启动管理工具");
    } else {
        Log(LogLevel::Error, "更新未完全成功 (%d 项失败)", failures);
        MessageBoxW(nullptr,
                    (L"更新未完全成功：\n" + failText +
                     L"\n将重新打开管理工具并尝试恢复服务。可从 " + zip + L" 手动解压覆盖。").c_str(),
                    L"WRS 更新", MB_ICONWARNING);
    }
    RelaunchManager(installDir, stateToken);
    return failures == 0 ? 0 : 1;
}

void CleanupLeftovers() {
    std::error_code ec;
    for (fs::directory_iterator it(InstallDirectory(), ec), end; it != end && !ec; it.increment(ec)) {
        if (it->is_regular_file(ec) && it->path().extension() == L".old") fs::remove(it->path(), ec);
    }
    // The updater copy may still be exiting; ignore failures (retried next start).
    fs::remove_all(WorkDirectory(), ec);
}

} // namespace wrs::updater
