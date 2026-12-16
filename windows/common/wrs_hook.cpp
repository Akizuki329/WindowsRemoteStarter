#include "wrs_hook.h"
#include <wincrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include "wrs_util.h"

namespace wrs {
namespace {
constexpr DWORD kMaxHookBytes = 16u * 1024u * 1024u;

// 能修改或替换对象的权限。
constexpr DWORD kChangeMask = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE |
                              FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA |
                              FILE_WRITE_DATA | FILE_APPEND_DATA;
// 目录：能替换目录本身或其中已有条目的权限（新建子项不算）。
constexpr DWORD kReplaceMask = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE |
                               FILE_DELETE_CHILD;

// 新建受保护文件用：所有者固定为 Administrators，避免写入者之后自行改权限。
constexpr wchar_t kProtectedSddl[] = L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";

bool TrustedSid(PSID sid) {
    if (!sid) return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
    LPWSTR name{};
    if (!ConvertSidToStringSidW(sid, &name)) return false;
    bool ok = !wcscmp(name, L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    LocalFree(name);
    return ok;
}

std::string Digest(HANDLE file) {
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return {};
    bool ok = CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) != FALSE;
    BYTE buffer[8192];
    DWORD count = 0;
    while (ok) {
        ok = ReadFile(file, buffer, sizeof(buffer), &count, nullptr) != FALSE;
        if (!ok || !count) break;
        ok = CryptHashData(hash, buffer, count, 0) != FALSE;
    }
    BYTE digest[32];
    DWORD length = sizeof(digest);
    std::string result;
    if (ok && CryptGetHashParam(hash, HP_HASHVAL, digest, &length, 0) && length == sizeof(digest)) {
        constexpr char digits[] = "0123456789abcdef";
        for (BYTE byte : digest) {
            result += digits[byte >> 4];
            result += digits[byte & 15];
        }
    }
    if (hash) CryptDestroyHash(hash);
    CryptReleaseContext(provider, 0);
    return result;
}

// 打开的句柄必须落在预期路径上（目录被换成链接时会失败）。
bool AtExpectedPath(HANDLE file, const std::filesystem::path& expected) {
    wchar_t buffer[32768];
    DWORD n = GetFinalPathNameByHandleW(file, buffer, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n || n >= 32768) return false;
    auto text = expected.wstring();
    auto want = text.rfind(L"\\\\", 0) == 0 ? L"\\\\?\\UNC\\" + text.substr(2) : L"\\\\?\\" + text;
    return _wcsicmp(buffer, want.c_str()) == 0;
}

std::filesystem::path g_storeOverride;

// 以给定 SDDL 新建文件（已存在则失败），返回的句柄只允许写入。
HANDLE CreateProtected(const std::filesystem::path& dest, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    auto handle = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    auto error = GetLastError();
    LocalFree(sd);
    SetLastError(error);
    return handle;
}

// 把对象所有者改成 Administrators（需要管理员权限）。
bool SetOwnerToAdministrators(HANDLE object) {
    HANDLE token{};
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool elevated = OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token) &&
                    LookupPrivilegeValueW(nullptr, SE_TAKE_OWNERSHIP_NAME, &privileges.Privileges[0].Luid) &&
                    AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr) &&
                    GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    if (token) CloseHandle(token);
    PSID admins{};
    bool ok = elevated && ConvertStringSidToSidW(L"S-1-5-32-544", &admins) &&
              !SetSecurityInfo(object, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, admins, nullptr, nullptr, nullptr);
    if (admins) LocalFree(admins);
    return ok;
}
} // namespace

HookEditLock::HookEditLock() : handle_(CreateFileW((GetConfigPath() + L".hook-lock").c_str(),
    GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr)) {}

HookEditLock::~HookEditLock() {
    if (Acquired()) CloseHandle(handle_);
}

bool TrustedObject(HANDLE object, bool directory, std::wstring* why) {
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR sd{};
    if (GetSecurityInfo(object, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &sd)) {
        if (why) *why = L"无法读取权限信息";
        return false;
    }
    const DWORD unsafe = directory ? kReplaceMask : kChangeMask;
    bool ok = acl && TrustedSid(owner);
    if (!ok && why) *why = acl ? L"所有者不是 SYSTEM 或 Administrators" : L"权限列表为空";
    for (DWORD i = 0; ok && i < acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl, i, &raw)) {
            ok = false;
            if (why) *why = L"无法读取权限项";
            break;
        }
        auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) || ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
        ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && (!(ace->Mask & unsafe) || TrustedSid(&ace->SidStart));
        if (!ok && why) *why = L"存在可以修改该对象的非管理员主体";
    }
    LocalFree(sd);
    return ok;
}

bool TrustedPath(const std::wstring& path, bool directory, std::wstring* why) {
    auto handle = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0) | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        if (why) *why = L"无法打开（不存在或权限不足）";
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(handle, &info) &&
              !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
              ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory &&
              TrustedObject(handle, directory, why);
    if (!ok && why && why->empty()) *why = directory ? L"不是普通目录或存在链接" : L"不是普通文件或存在链接";
    CloseHandle(handle);
    return ok;
}

bool OwnerIsSelfOrTrusted(const std::wstring& path) {
    PSID owner{};
    PSECURITY_DESCRIPTOR sd{};
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                              nullptr, &sd))
        return false;
    bool ok = TrustedSid(owner);
    if (!ok) {
        HANDLE token{};
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            DWORD size = 0;
            GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            if (size) {
                std::vector<BYTE> buffer(size);
                if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
                    auto user = reinterpret_cast<TOKEN_USER*>(buffer.data());
                    ok = user->User.Sid && EqualSid(user->User.Sid, owner);
                }
            }
            CloseHandle(token);
        }
    }
    LocalFree(sd);
    return ok;
}

bool ReadProtectedFile(const std::wstring& path, std::string& text, std::wstring* why) {
    auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        if (why) *why = L"无法打开（不存在或权限不足）";
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    text.resize(65536);
    DWORD n{};
    bool ok = GetFileInformationByHandle(file, &info) && info.nNumberOfLinks == 1 &&
              !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && TrustedObject(file, false, why) &&
              ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &n, nullptr) && n && n < text.size();
    if (!ok && why && why->empty()) *why = L"文件过大、存在链接或无法读取";
    CloseHandle(file);
    text.resize(ok ? n : 0);
    return ok;
}

bool RepairProtectedObject(const std::wstring& path, bool directory, bool resetDacl, std::wstring& why) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        why = L"对象不存在";
        return false;
    }
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        why = L"对象是链接，请先手动删除";
        return false;
    }
    if (((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) {
        why = L"对象类型不符";
        return false;
    }

    HANDLE token{};
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool elevated = OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token) &&
                    LookupPrivilegeValueW(nullptr, SE_TAKE_OWNERSHIP_NAME, &privileges.Privileges[0].Luid) &&
                    AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr) &&
                    GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    if (token) CloseHandle(token);
    if (!elevated) {
        why = L"需要管理员权限";
        return false;
    }

    PSID admins{};
    PSECURITY_DESCRIPTOR sd{};
    PACL acl{};
    BOOL present = FALSE, defaulted = FALSE;
    if (!ConvertStringSidToSidW(L"S-1-5-32-544", &admins) ||
        (resetDacl && (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                           L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr) ||
                       !GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) || !present || !acl))) {
        if (admins) LocalFree(admins);
        if (sd) LocalFree(sd);
        why = L"无法构造权限描述";
        return false;
    }
    SECURITY_INFORMATION info = OWNER_SECURITY_INFORMATION;
    if (resetDacl) info |= DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    std::wstring target = path;
    DWORD error = SetNamedSecurityInfoW(target.data(), SE_FILE_OBJECT, info, admins, nullptr, acl, nullptr);
    LocalFree(admins);
    if (sd) LocalFree(sd);
    if (error) {
        why = L"无法设置权限（错误 " + std::to_wstring(error) + L"）";
        return false;
    }
    return TrustedPath(path, directory, &why);
}

bool ValidHookName(const std::wstring& name) {
    if (name.size() < 5 || name.size() > 100) return false;
    if (_wcsicmp(name.c_str() + name.size() - 4, L".ps1") != 0) return false;
    for (wchar_t c : name)
        if (c < 0x20 || wcschr(L"<>:\"/\\|?*", c)) return false;
    std::wstring stem = name.substr(0, name.size() - 4);
    if (stem.front() == L'.') return false;   // 保留给导入临时文件
    static const wchar_t* const reserved[] = {
        L"CON", L"PRN", L"AUX", L"NUL", L"COM1", L"COM2", L"COM3", L"COM4", L"COM5",
        L"COM6", L"COM7", L"COM8", L"COM9", L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5",
        L"LPT6", L"LPT7", L"LPT8", L"LPT9"};
    for (const wchar_t* device : reserved)
        if (_wcsicmp(stem.c_str(), device) == 0) return false;
    return true;
}

std::filesystem::path HookStoreDirectory() {
    return g_storeOverride.empty() ? std::filesystem::path(GetHookStoreDirectory()) : g_storeOverride;
}

void SetHookStoreDirectory(const std::filesystem::path& directory) {
    g_storeOverride = directory;   // 仅测试使用：把托管目录重定向到临时位置
}

std::filesystem::path HookScriptPath(const std::wstring& name) {
    return HookStoreDirectory() / name;
}

std::filesystem::path HookLogDirectory() {
    return std::filesystem::path(GetHookLogDirectory());
}

bool EnsureHookStore(std::wstring& why, bool create) {
    auto store = HookStoreDirectory();
    if (create) {
        if (auto parent = store.parent_path(); !parent.empty()) CreateDirectoryW(parent.c_str(), nullptr);
        CreateDirectoryW(store.c_str(), nullptr);
    }
    return TrustedPath(store.wstring(), true, &why) && TrustedPath(store.parent_path().wstring(), true, &why);
}

LockedScript::~LockedScript() {
    for (HANDLE handle : handles_) CloseHandle(handle);
}

void LockedScript::ReleaseFile() {
    if (handles_.empty()) return;
    CloseHandle(handles_.back());
    handles_.pop_back();
}

bool LockedScript::SameFile(const LockedScript& other) const {
    return identity_.dwVolumeSerialNumber == other.identity_.dwVolumeSerialNumber &&
           identity_.nFileIndexHigh == other.identity_.nFileIndexHigh &&
           identity_.nFileIndexLow == other.identity_.nFileIndexLow;
}

bool LockedScript::CopyTo(const std::filesystem::path& dest) {
    failure.clear();
    if (handles_.empty()) return false;
    HANDLE src = handles_.back();
    if (!SetFilePointerEx(src, {}, nullptr, FILE_BEGIN)) return false;
    // 所有者固定为 Administrators；令牌不允许直接指定时退回默认所有者，写入后再修正。
    auto out = CreateProtected(dest, kProtectedSddl);
    if (out == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_OWNER)
        out = CreateProtected(dest, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if (out == INVALID_HANDLE_VALUE) {
        failure = L"无法在托管目录中创建副本（错误 " + std::to_wstring(GetLastError()) + L"）";
        return false;
    }
    BYTE buf[16384];
    DWORD n{}, written{};
    bool ok = true;
    while (ok) {
        ok = ReadFile(src, buf, sizeof(buf), &n, nullptr) != FALSE;
        if (!ok || !n) break;
        ok = WriteFile(out, buf, n, &written, nullptr) && written == n;
    }
    ok = ok && FlushFileBuffers(out);
    if (ok && !TrustedObject(out, false, nullptr))
        ok = SetOwnerToAdministrators(out) && TrustedObject(out, false, &failure);
    if (!ok && failure.empty()) failure = L"写入托管副本失败";
    CloseHandle(out);
    if (!ok) DeleteFileW(dest.c_str());
    return ok;
}

std::string LockedScript::HashSource(const std::filesystem::path& path) {
    failure.clear();
    failedPath = path.wstring();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        failure = L"无法打开源文件（不存在或被其他程序占用）";
        return {};
    }
    handles_.push_back(file);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        GetFileType(file) != FILE_TYPE_DISK) {
        failure = L"源文件不是普通文件";
        return {};
    }
    if (info.nFileSizeHigh || info.nFileSizeLow > kMaxHookBytes) {
        failure = L"源文件超过 16 MB";
        return {};
    }
    identity_ = info;
    auto digest = Digest(file);
    if (digest.empty()) failure = L"读取源文件失败";
    return digest;
}

std::string LockedScript::Hash(const std::wstring& name) {
    failure.clear();
    if (!ValidHookName(name)) {
        failure = L"脚本名称不合法";
        return {};
    }
    auto path = HookScriptPath(name);
    failedPath = path.wstring();
    // 先固定托管目录，再打开脚本；目录句柄保留到进程结束。
    auto directory = CreateFileW(HookStoreDirectory().c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        failure = L"托管目录不存在";
        return {};
    }
    handles_.push_back(directory);
    BY_HANDLE_FILE_INFORMATION dirInfo{};
    if (!GetFileInformationByHandle(directory, &dirInfo) || !(dirInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (dirInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !TrustedObject(directory, true, &failure)) {
        if (failure.empty()) failure = L"托管目录不是普通目录或存在链接";
        return {};
    }
    auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        failure = GetLastError() == ERROR_ACCESS_DENIED ? L"无权读取脚本（需要管理员权限）" : L"脚本文件不存在或被占用";
        return {};
    }
    handles_.push_back(file);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        info.nNumberOfLinks != 1 || GetFileType(file) != FILE_TYPE_DISK) {
        failure = L"脚本不是普通文件，或存在链接";
        return {};
    }
    if (!TrustedObject(file, false, &failure)) return {};
    if (!AtExpectedPath(file, path)) {
        failure = L"脚本不在托管目录内";
        return {};
    }
    identity_ = info;
    auto digest = Digest(file);
    if (digest.empty()) failure = L"读取脚本失败";
    return digest;
}
} // namespace wrs

namespace wrs {
// Pass data separately as UTF-16 base64. Only built-in commands are used.
std::string RunHookTool(const std::wstring& body, const std::wstring& input) {
    wchar_t dir[MAX_PATH]{};
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return {};
    std::wstring exe = std::wstring(dir) + LR"(\WindowsPowerShell\v1.0\powershell.exe)";
    auto script = L"$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
        L"[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        L"$data=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" +
        Utf8ToWide(Base64Encode(input.data(),input.size()*2)) + L"')).Split([char]10);"
        L"function pin($c){[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','').ToLowerInvariant()};"
        LR"PS(try {
$env:PSModulePath=$PSHOME+'\Modules'
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
)PS" + body + L"} catch {exit 1}";
    auto command = L"\"" + exe + L"\" -NoLogo -NoProfile -NonInteractive -EncodedCommand " +
                   Utf8ToWide(Base64Encode(script.data(),script.size()*2));
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    HANDLE rd{},wr{};
    if (!CreatePipe(&rd,&wr,&sa,65536)) return {};
    SetHandleInformation(rd,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    bool started = CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,
                                  nullptr,dir,&si,&pi) != FALSE;
    CloseHandle(wr);
    std::string result;
    if (started) {
        DWORD code{}, n{};
        if (WaitForSingleObject(pi.hProcess,45000) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess,1);
            WaitForSingleObject(pi.hProcess,5000);
        } else if (GetExitCodeProcess(pi.hProcess,&code) && !code &&
                   PeekNamedPipe(rd,nullptr,0,nullptr,&n,nullptr) && n && n < 65536) {
            result.resize(n);
            if (!ReadFile(rd,result.data(),n,&n,nullptr)) n=0;
            result.resize(n);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rd);
    return result;
}

Signature InspectSignature(const std::filesystem::path& path) {
    auto result = RunHookTool(LR"PS(
$s=Get-AuthenticodeSignature -LiteralPath $data[0]
$c=$s.SignerCertificate
$status=$s.Status.ToString()
$id=''
$detail=''
if($c){
    $id=pin $c
    if(!(Test-Path -LiteralPath ('Cert:\LocalMachine\TrustedPublisher\'+$c.Thumbprint))){$status='Untrusted'}
    $detail=$c.Subject+'  '+$c.NotAfter.ToString('yyyy-MM-dd')
    if($c.NotAfter -lt (Get-Date).AddDays(30)){$detail+=' 即将到期，请轮换证书'}
} elseif($status -eq 'NotSigned' -and
    ([IO.File]::ReadAllText($data[0]) -match 'SIG # (Begin|End) signature block')){$status='Broken'}
[Console]::Write($status+"§"+$id+"§"+$detail)
)PS",path);
    auto a=result.find("§");
    if (a==std::string::npos) return {};
    auto b=result.find("§",a+2);
    if (b==std::string::npos) return {};
    return {result.substr(0,a),result.substr(a+2,b-a-2),result.substr(b+2)};
}
}
