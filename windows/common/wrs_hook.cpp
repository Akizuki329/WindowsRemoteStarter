#include "wrs_hook.h"
#include <wincrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <sstream>
#include "wrs_util.h"

namespace wrs {
HookEditLock::HookEditLock() : handle_(CreateFileW((GetConfigPath()+L".hook-lock").c_str(),
    GENERIC_WRITE,0,nullptr,OPEN_ALWAYS,FILE_FLAG_DELETE_ON_CLOSE,nullptr)) {}

HookEditLock::~HookEditLock() {
    if (Acquired()) CloseHandle(handle_);
}

bool HookEditLock::Ready() const {
    return Acquired() && GetFileAttributesW((GetConfigPath()+L".hook-pending").c_str())==INVALID_FILE_ATTRIBUTES
        && GetLastError()==ERROR_FILE_NOT_FOUND;
}

LockedScript::~LockedScript() {
    for (HANDLE handle : handles_) CloseHandle(handle);
}

// Fail closed for unknown owners, writable principals and unsupported ACEs.
static bool Protected(HANDLE h, bool root) {
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR sd{};
    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &sd)) return false;
    auto trusted = [](PSID sid) {
        if (!sid) return false;
        if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return true;
        LPWSTR name{};
        if (!ConvertSidToStringSidW(sid, &name)) return false;
        bool ok = !wcscmp(name,L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        LocalFree(name);
        return ok;
    };
    bool ok = acl && trusted(owner);
    DWORD unsafe = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE |
                   FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
    if (!root) unsafe |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    for (DWORD i = 0; ok && i < acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl, i, &raw)) { ok = false; break; }
        auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) || ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
        ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
             (!(ace->Mask & unsafe) || trusted(&ace->SidStart));
    }
    LocalFree(sd);
    return ok;
}

bool ReadHookJournal(std::string& text) {
    auto file=CreateFileW((GetConfigPath()+L".hook-pending").c_str(),GENERIC_READ,
        FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (file==INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    text.resize(65536);
    DWORD n{};
    bool ok=GetFileInformationByHandle(file,&info) && info.nNumberOfLinks==1 &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && Protected(file,false) &&
        ReadFile(file,text.data(),static_cast<DWORD>(text.size()),&n,nullptr) && n && n<text.size();
    CloseHandle(file);
    text.resize(ok ? n : 0);
    return ok;
}

void LockedScript::ReleaseFile() {
    CloseHandle(handles_.back());
    handles_.pop_back();
}

bool LockedScript::SameFile(const LockedScript& other) const {
    return identity_.dwVolumeSerialNumber == other.identity_.dwVolumeSerialNumber &&
           identity_.nFileIndexHigh == other.identity_.nFileIndexHigh &&
           identity_.nFileIndexLow == other.identity_.nFileIndexLow;
}

bool LockedScript::CopyTo(const std::filesystem::path& dest) {
    HANDLE src = handles_.back();
    if (!SetFilePointerEx(src, {}, nullptr, FILE_BEGIN)) return false;
    PSECURITY_DESCRIPTOR sd{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    auto out = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(sd);
    if (out == INVALID_HANDLE_VALUE) return false;
    BYTE buf[16384];
    DWORD n{}, written{};
    bool ok = true;
    while (ok) {
        ok = ReadFile(src,buf,sizeof(buf),&n,nullptr) != FALSE;
        if (!ok || !n) break;
        ok = WriteFile(out,buf,n,&written,nullptr) && written == n;
    }
    ok = ok && FlushFileBuffers(out);
    CloseHandle(out);
    if (!ok) DeleteFileW(dest.c_str());
    return ok;
}

std::string LockedScript::Hash(const std::filesystem::path& path, bool strict) {
    failedPath = path;
    // Pin the file and directory chain while PowerShell opens it by name.
    auto current = path.root_path();
    if (!path.is_absolute() || path.root_name().wstring().size() != 2 ||
        GetDriveTypeW(current.c_str()) != DRIVE_FIXED) return {};
    HANDLE file = INVALID_HANDLE_VALUE;
    if (strict) {
        auto root = CreateFileW(current.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (root == INVALID_HANDLE_VALUE) return {};
        handles_.push_back(root);
        if (!Protected(root,true)) { failedPath = current; return {}; }
    }
    for (const auto& part : path.relative_path()) {
        if (part == L"." || part == L".." || part.native().find(L':') != std::wstring::npos) return {};
        current /= part;
        failedPath = current;
        bool leaf = current == path;
        file = CreateFileW(current.c_str(), leaf ? GENERIC_READ : FILE_READ_ATTRIBUTES | (strict ? READ_CONTROL : 0),
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (file == INVALID_HANDLE_VALUE) return {};
        handles_.push_back(file);
        BY_HANDLE_FILE_INFORMATION info{};
        if (strict && !Protected(file,false)) return {};
        if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (leaf && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))) return {};
        if (strict && leaf && (info.nNumberOfLinks != 1 || GetFileType(file) != FILE_TYPE_DISK)) return {};
        if (leaf) identity_ = info;
    }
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
}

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
