#include "hook_sign.h"
#include "wrs_hook.h"
#include "wrs_util.h"
#include <sstream>
#include <objbase.h>
#include <commdlg.h>

namespace wrs {
namespace {
using Path = std::filesystem::path;

bool Error(HWND hwnd, const std::wstring& text) {
    MessageBoxW(hwnd,text.c_str(),L"Hook",MB_ICONERROR);
    return false;
}

bool Confirm(HWND hwnd, const std::wstring& text) {
    return MessageBoxW(hwnd,text.c_str(),L"Hook 签名",MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING)==IDYES;
}

std::wstring Journal() { return GetConfigPath()+L".hook-pending"; }

struct EditGuard : HookEditLock {
    bool Ready(HWND hwnd, const Config& cfg) {
        Config current;
        if (!HookEditLock::Ready())
            return Error(hwnd,L"存在未完成的保存，请稍后重开管理工具检查恢复记录。");
        if (current.Load() ? current.ToJson()!=cfg.ToJson() :
            (GetFileAttributesW(GetConfigPath().c_str())!=INVALID_FILE_ATTRIBUTES || GetLastError()!=ERROR_FILE_NOT_FOUND))
            return Error(hwnd,L"配置已更改或读取失败，请重新打开。");
        return true;
    }
};

// Store only the store location and SHA-256 of the exact DER certificate.
std::string Choose(HWND hwnd) {
    std::string sample;
    int choice=MessageBoxW(hwnd,L"按已签名 .ps1 样本查找证书？选择“否”浏览证书或创建新证书。",
                            L"签名证书来源",MB_YESNOCANCEL | MB_DEFBUTTON2);
    if (choice==IDCANCEL) return {};
    if (choice==IDYES) {
        wchar_t path[MAX_PATH]{};
        OPENFILENAMEW dialog{sizeof(dialog)};
        dialog.hwndOwner=hwnd;
        dialog.lpstrFilter=L"PowerShell (*.ps1)\0*.ps1\0";
        dialog.lpstrFile=path;
        dialog.nMaxFile=MAX_PATH;
        dialog.Flags=OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&dialog)) return {};
        auto sig=InspectSignature(path);
        if (sig.status!="Valid" || sig.pin.size()!=64) {
            Error(hwnd,L"样本签名无效或发布者未受信任。");
            return {};
        }
        sample=sig.pin;
    }
    auto list = RunHookTool(LR"PS(
foreach($store in 'CurrentUser','LocalMachine'){
    foreach($c in Get-ChildItem -LiteralPath ("Cert:\"+$store+"\My") -CodeSigningCert){
        if($c.Subject -eq 'CN=WRS Code Signing'){continue}
        $usable=$c.HasPrivateKey -and $c.Verify() -and
          (Test-Path -LiteralPath ('Cert:\LocalMachine\TrustedPublisher\'+$c.Thumbprint))
        [Console]::WriteLine($store+'\My:'+(pin $c)+'|'+[int]$usable+'|'+
            ($c.Subject -replace '[\r\n]',' ')+'  '+$c.NotBefore.ToString('yyyy-MM-dd')+' ~ '+
            $c.NotAfter.ToString('yyyy-MM-dd')+'  私钥: '+$c.HasPrivateKey)
    }
}
)PS",L"");
    std::istringstream lines(list);
    std::string line;
    while (std::getline(lines,line)) {
        auto pos=line.find('|');
        if (pos==std::string::npos || pos+3>line.size()) continue;
        auto id=line.substr(0,pos);
        if (!sample.empty() && id.substr(id.find(':')+1)!=sample) continue;
        auto label=Utf8ToWide(id+"\n"+line.substr(pos+3));
        if (line[pos+1]!='1') {
            MessageBoxW(hwnd,(label+L"\n私钥不可用、证书过期或发布者未受信任。").c_str(),L"不可用的证书",MB_ICONINFORMATION);
            continue;
        }
        int pick=MessageBoxW(hwnd,(label+L"\n使用此证书？选“否”查看下一个或创建证书。").c_str(),
            L"选择代码签名证书",MB_YESNOCANCEL | MB_DEFBUTTON2);
        if (pick==IDYES) return id;
        if (pick==IDCANCEL) return {};
    }
    if (!sample.empty()) MessageBoxW(hwnd,L"没有选中匹配的可用私钥。仅有样本无法重签。",L"签名证书",MB_ICONINFORMATION);
    if (!Confirm(hwnd,L"创建不可导出的 WRS Hook Scripts 专用证书，并将公钥加入本机受信任根和受信任发布者？"
        L"\n本机所有用户都将信任该证书签署的代码。此设置独立保留，删除 Hook 不会删除证书。")) return {};
    auto id=RunHookTool(LR"PS(
$c=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=WRS Hook Scripts' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -Provider 'Microsoft Software Key Storage Provider' -CertStoreLocation Cert:\LocalMachine\My -TextExtension '2.5.29.19={critical}{text}ca=0'
$added=@()
try {
    $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
    $path=Join-Path $env:ProgramData ('Microsoft\Crypto\Keys\'+$rsa.Key.UniqueName)
    $acl=Get-Acl -LiteralPath $path
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    Set-Acl -LiteralPath $path -AclObject $acl
    $pub=[Security.Cryptography.X509Certificates.X509Certificate2]::new($c.RawData)
    foreach($name in 'Root','TrustedPublisher'){
        $store=[Security.Cryptography.X509Certificates.X509Store]::new($name,'LocalMachine')
        $store.Open('ReadWrite')
        try {
            if(!$store.Certificates.Contains($pub)){$store.Add($pub);$added+=$name}
        } finally {$store.Close()}
    }
    if(!$c.Verify()){throw 'chain'}
    [Console]::Write('LocalMachine\My:'+(pin $c))
} catch {
    foreach($name in $added){Remove-Item -LiteralPath ("Cert:\LocalMachine\"+$name+'\'+$c.Thumbprint) -ErrorAction SilentlyContinue}
    Remove-Item -LiteralPath ('Cert:\LocalMachine\My\'+$c.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
    throw
}
)PS",L"");
    if (id.empty()) Error(hwnd,L"证书或本机信任配置失败，请检查管理员权限及证书策略。");
    return id;
}

bool Sign(const Path& path,const std::string& id) {
    return RunHookTool(LR"PS(
if($data[1] -cnotmatch '^(CurrentUser|LocalMachine)\\My:[a-f0-9]{64}$'){exit 2}
$store,$hash=$data[1].Split(':')
$c=@(Get-ChildItem -LiteralPath ('Cert:\'+$store) -CodeSigningCert | Where-Object {
    $_.Subject -ne 'CN=WRS Code Signing' -and (pin $_) -ceq $hash
})
if($c.Count -ne 1 -or !$c[0].HasPrivateKey -or !$c[0].Verify() -or
   !(Test-Path -LiteralPath ('Cert:\LocalMachine\TrustedPublisher\'+$c[0].Thumbprint))){exit 3}
$s=Set-AuthenticodeSignature -LiteralPath $data[0] -Certificate $c[0] -HashAlgorithm SHA256
if($s.Status -eq 'Valid'){[Console]::Write('OK')}
)PS",path.wstring()+L"\n"+Utf8ToWide(id))=="OK";
}

struct Temporary {
    Path path;
    ~Temporary() { if (!path.empty()) DeleteFileW(path.c_str()); }
};

// A protected journal never grants permission. Only restore if both hashes match.
bool Restore(const Path& path,const Path& backup,const std::string& before,const std::string& after) {
    LockedScript current, saved;
    if (current.Hash(path,true)!=after || saved.Hash(backup,true)!=before) return false;
    current.ReleaseFile();
    saved.ReleaseFile();
    if (!ReplaceFileW(path.c_str(),backup.c_str(),nullptr,0,nullptr,nullptr)) return false;
    LockedScript restored;
    return restored.Hash(path,true)==before;
}
} // namespace

void RecoverScript(HWND hwnd) {
    EditGuard guard;
    if (!guard.Acquired()) return;
    if (guard.HookEditLock::Ready()) return;
    std::string record;
    if (!ReadHookJournal(record)) {
        Error(hwnd,L"恢复记录权限异常或无法读取，请管理员检查。");
        return;
    }
    std::istringstream file(record);
    std::string key,bak,before,after;
    std::getline(file,key);
    std::getline(file,bak);
    std::getline(file,before);
    std::getline(file,after);
    Path path(Utf8ToWide(key)), backup(Utf8ToWide(bak));
    LockedScript target;
    Config config;
    bool done=false;
    if (before.size()==64 && after.size()==64 && backup.parent_path()==path.parent_path() &&
        !_wcsicmp(path.extension().c_str(),L".ps1") && backup.extension()==L".bak") {
        auto hash=target.Hash(path,true);
        if (hash==before || (hash==after && config.Load() && config.HookMode(key)==2 &&
                             config.hookHashes.at(key)==after)) {
            LockedScript saved;
            if (GetFileAttributesW(backup.c_str())==INVALID_FILE_ATTRIBUTES)
                done=GetLastError()==ERROR_FILE_NOT_FOUND;
            else if (saved.Hash(backup,true)==before) {
                saved.ReleaseFile();
                done=DeleteFileW(backup.c_str())!=FALSE;
            }
        } else if (hash==after && Confirm(hwnd,L"上次签名未保存，恢复原文件？\n"+path.wstring())) {
            target.ReleaseFile();
            done=Restore(path,backup,before,after);
        }
    }
    if (done) DeleteFileW(Journal().c_str());
    else Error(hwnd,L"签名保存中断，请人工核对文件与备份。未覆盖后续修改。\n"+path.wstring()+L"\n"+backup.wstring());
}

void ChangeSigningCertificate(HWND hwnd, Config& cfg) {
    EditGuard guard;
    if (!guard.Ready(hwnd,cfg)) return;
    auto next=cfg;
    next.hookSigningCert=Choose(hwnd);
    if (next.hookSigningCert.empty()) return;
    if (next.Save()) cfg=std::move(next);
    else Error(hwnd,L"默认签名证书保存失败。");
}


bool RegisterScript(HWND hwnd, Config& cfg, size_t index, const std::string& key, int mode) {
    EditGuard guard;
    if (!guard.Ready(hwnd,cfg)) return false;
    Config next=cfg;
    Path path(Utf8ToWide(key));
    std::string previous;
    if (index<next.hooks.size()) {
        auto old=next.hooks[index];
        if (!_wcsicmp(Utf8ToWide(old).c_str(),path.c_str()) && next.hookSigners.count(old))
            previous=next.hookSigners.at(old);
        next.hookHashes.erase(old);
        next.hookSigners.erase(old);
        next.hooks[index]=key;
    } else next.hooks.push_back(key);

    LockedScript source;
    if (mode) {
        auto hash=source.Hash(path,mode==2);
        if (hash.empty()) return Error(hwnd,L"文件被占用、存在链接或目录权限不安全，请使用管理员和 SYSTEM 控制的本机目录。\n"+source.failedPath);
        next.hookHashes[key]=hash;
    }
    bool saved=false;
    Signature sig;
    if (mode==2) {
        sig=InspectSignature(path);
        if (!previous.empty() && sig.pin!=previous)
            return Error(hwnd,L"已登记的签名者发生变化或签名丢失，拒绝覆盖。");
        if (sig.status=="Valid" && sig.pin.size()==64) {
            next.hookSigners[key]=sig.pin;
        } else {
            if (sig.status=="HashMismatch" && !previous.empty() && sig.pin==previous) {
                if (!Confirm(hwnd,L"脚本内容已更改。核对后使用默认签名证书重新签名？\n"+path.wstring())) return false;
            } else if (sig.status!="NotSigned") {
                return Error(hwnd,L"签名损坏、发布者未受信任或验签失败，未覆盖文件。\n"+Utf8ToWide(sig.status));
            }
            if (next.hookSigningCert.empty()) next.hookSigningCert=Choose(hwnd);
            if (next.hookSigningCert.empty()) return false;
            GUID guid{};
            wchar_t token[40]{};
            if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid,token,40)) return Error(hwnd,L"无法创建临时名称。");
            auto base=path.parent_path()/token;
            Path temp=base.wstring()+L".ps1", backup=base.wstring()+L".bak";
            if (!source.CopyTo(temp)) return Error(hwnd,L"无法创建受保护副本。\n"+temp.wstring());
            Temporary cleanup{temp};
            const auto before=next.hookHashes.at(key);
            {
                LockedScript copy;
                if (copy.Hash(temp,true)!=before) return Error(hwnd,L"副本校验失败。");
            }
            if (!Sign(temp,next.hookSigningCert))
                return Error(hwnd,L"签名失败。请检查私钥权限、证书有效期和发布者信任，必要时在已注册列表更换证书。");
            {
                LockedScript signedCopy;
                auto after=signedCopy.Hash(temp,true);
                sig=InspectSignature(temp);
                if (after.empty() || sig.status!="Valid" || sig.pin.size()!=64 ||
                    sig.pin!=next.hookSigningCert.substr(next.hookSigningCert.find(':')+1))
                    return Error(hwnd,L"签名副本验证失败。");
                next.hookHashes[key]=after;
                next.hookSigners[key]=sig.pin;
            }
            LockedScript check;
            if (check.Hash(path,true)!=before || !source.SameFile(check))
                return Error(hwnd,L"文件已变化，保存中止。");
            auto after=next.hookHashes.at(key);
            if (!WriteProtectedFile(Journal(),key+"\n"+WideToUtf8(backup.wstring())+"\n"+before+"\n"+after,false))
                return Error(hwnd,L"无法写入恢复记录。");
            check.ReleaseFile();
            source.ReleaseFile();
            // ReplaceFile preserves the destination ACL and named streams (including Zone.Identifier).
            if (!ReplaceFileW(path.c_str(),temp.c_str(),backup.c_str(),0,nullptr,nullptr)) {
                LockedScript unchanged;
                if (unchanged.Hash(path,true)==before && source.SameFile(unchanged) &&
                    GetFileAttributesW(backup.c_str())==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND) {
                    DeleteFileW(Journal().c_str());
                    return Error(hwnd,L"文件被占用或替换失败，原文件未变。");
                }
                return Error(hwnd,L"文件被占用或替换失败。请重新打开管理工具检查恢复记录。\n"+backup.wstring());
            }
            cleanup.path.clear();
            bool committed=false;
            {
                LockedScript finalFile,original;
                if (finalFile.Hash(path,true)==after && original.Hash(backup,true)==before &&
                    source.SameFile(original)) {
                    auto verified=InspectSignature(path);
                    committed=verified.status=="Valid" && verified.pin==sig.pin && next.Save();
                }
            }
            if (!committed) {
                if (Restore(path,backup,before,after)) {
                    DeleteFileW(Journal().c_str());
                    return Error(hwnd,L"复验或配置保存失败，已恢复原文件。");
                }
                return Error(hwnd,L"保存中断，请检查原稿备份并重开管理工具。\n"+backup.wstring());
            }
            if (DeleteFileW(backup.c_str())) DeleteFileW(Journal().c_str());
            saved=true;
        }
    }
    if (!saved && !next.Save()) return Error(hwnd,L"配置保存失败，请检查写入权限。");
    cfg=std::move(next);
    if (mode==2) {
        auto message=path.filename().wstring()+L"\n签名者及到期日期："+Utf8ToWide(sig.details)+
            L"\n已保存。可在“查看已注册”中选择“试运行”。";
        MessageBoxW(hwnd,message.c_str(),L"Hook",MB_ICONINFORMATION);
    }
    return true;
}
} // namespace
