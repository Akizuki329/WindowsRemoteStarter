#include "hook_sign.h"
#include "wrs_hook.h"
#include "wrs_util.h"

#include <commdlg.h>
#include <objbase.h>

#include <cwctype>
#include <fstream>
#include <iterator>
#include <sstream>
#include <system_error>
#include <utility>

namespace wrs {
namespace {
using Path = std::filesystem::path;

bool Error(HWND hwnd, const std::wstring& text) {
    MessageBoxW(hwnd, text.c_str(), L"Hook 脚本", MB_ICONERROR);
    return false;
}

bool Confirm(HWND hwnd, const std::wstring& text) {
    return MessageBoxW(hwnd, text.c_str(), L"Hook 脚本", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) == IDYES;
}

struct EditGuard : HookEditLock {
    bool Ready(HWND hwnd, const Config& cfg) {
        Config current;
        if (!HookEditLock::Ready())
            return Error(hwnd, L"另一个管理工具正在保存配置，请稍后重试。");
        if (current.Load() ? current.ToJson() != cfg.ToJson()
                           : (GetFileAttributesW(GetConfigPath().c_str()) != INVALID_FILE_ATTRIBUTES ||
                              GetLastError() != ERROR_FILE_NOT_FOUND))
            return Error(hwnd, L"配置已更改或读取失败，请重新打开。");
        return true;
    }
};

// Store only the store location and SHA-256 of the exact DER certificate.
std::string Choose(HWND hwnd) {
    std::string sample;
    int choice = MessageBoxW(hwnd, L"按已签名 .ps1 样本查找证书？选择“否”浏览证书或创建新证书。",
                             L"签名证书来源", MB_YESNOCANCEL | MB_DEFBUTTON2);
    if (choice == IDCANCEL) return {};
    if (choice == IDYES) {
        wchar_t path[MAX_PATH]{};
        OPENFILENAMEW dialog{sizeof(dialog)};
        dialog.hwndOwner = hwnd;
        dialog.lpstrFilter = L"PowerShell (*.ps1)\0*.ps1\0";
        dialog.lpstrFile = path;
        dialog.nMaxFile = MAX_PATH;
        dialog.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
        if (!GetOpenFileNameW(&dialog)) return {};
        auto sig = InspectSignature(path);
        if (sig.status != "Valid" || sig.pin.size() != 64) {
            Error(hwnd, L"样本签名无效或发布者未受信任。");
            return {};
        }
        sample = sig.pin;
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
)PS", L"");
    std::istringstream lines(list);
    std::string line;
    while (std::getline(lines, line)) {
        auto pos = line.find('|');
        if (pos == std::string::npos || pos + 3 > line.size()) continue;
        auto id = line.substr(0, pos);
        if (!sample.empty() && id.substr(id.find(':') + 1) != sample) continue;
        auto label = Utf8ToWide(id + "\n" + line.substr(pos + 3));
        if (line[pos + 1] != '1') {
            MessageBoxW(hwnd, (label + L"\n私钥不可用、证书过期或发布者未受信任。").c_str(), L"不可用的证书",
                        MB_ICONINFORMATION);
            continue;
        }
        int pick = MessageBoxW(hwnd, (label + L"\n使用此证书？选“否”查看下一个或创建证书。").c_str(),
                               L"选择代码签名证书", MB_YESNOCANCEL | MB_DEFBUTTON2);
        if (pick == IDYES) return id;
        if (pick == IDCANCEL) return {};
    }
    if (!sample.empty()) MessageBoxW(hwnd, L"没有选中匹配的可用私钥。仅有样本无法重签。", L"签名证书", MB_ICONINFORMATION);
    if (!Confirm(hwnd, L"创建不可导出的 WRS Hook Scripts 专用证书，并将公钥加入本机受信任根和受信任发布者？"
                        L"\n本机所有用户都将信任该证书签署的代码。此设置独立保留，删除 Hook 不会删除证书。"))
        return {};
    auto id = RunHookTool(LR"PS(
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
)PS", L"");
    if (id.empty()) Error(hwnd, L"证书或本机信任配置失败，请检查管理员权限及证书策略。");
    return id;
}

bool Sign(const Path& path, const std::string& id) {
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
)PS", path.wstring() + L"\n" + Utf8ToWide(id)) == "OK";
}

struct Temporary {
    Path path;
    ~Temporary() { if (!path.empty()) DeleteFileW(path.c_str()); }
};

std::wstring Lower(std::wstring text) {
    for (auto& c : text) c = static_cast<wchar_t>(towlower(c));
    return text;
}

// 含分隔符但没有盘符、UNC 或变量前缀的路径片段。
bool RelativePathToken(const std::wstring& token) {
    if (token.find_first_of(L"\\/") == std::wstring::npos) return false;
    if (token.find(L':') != std::wstring::npos) return false;
    switch (token.front()) {
    case L'\\': case L'/': case L'$': case L'%': case L'#': case L'~': case L'-': case L'*': case L'?': case L'@':
        return false;
    }
    return true;
}

bool StartsWithDotPath(const std::wstring& token) {
    return token.rfind(L".\\", 0) == 0 || token.rfind(L"..\\", 0) == 0 ||
           token.rfind(L"./", 0) == 0 || token.rfind(L"../", 0) == 0;
}

bool HasExtension(const std::wstring& token) {
    static const wchar_t* const extensions[] = {L".ps1", L".psm1", L".psd1", L".dll", L".exe", L".bat", L".cmd"};
    for (const wchar_t* extension : extensions) {
        auto size = wcslen(extension);
        if (token.size() > size && _wcsicmp(token.c_str() + token.size() - size, extension) == 0) return true;
    }
    return false;
}

// 只做提示：列出可能依赖脚本所在目录的行。动态调用无法可靠识别，因此不阻断导入。
std::vector<std::wstring> DirectoryDependencies(const Path& path) {
    std::vector<std::wstring> hits;
    std::ifstream in(path, std::ios::binary);
    if (!in) return hits;
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::wistringstream lines(Utf8ToWide(bytes));
    static const wchar_t* const dynamicMarkers[] = {
        L"$psscriptroot", L"$pscommandpath", L"$myinvocation", L"invoke-expression", L"scriptblock]::create",
        L"-encodedcommand"};
    static const wchar_t* const pathCommands[] = {
        L"join-path", L"start-process", L"get-content", L"set-content", L"add-content", L"test-path", L"new-item",
        L"copy-item", L"move-item", L"remove-item", L"get-item", L"get-childitem", L"resolve-path",
        L"set-location", L"push-location", L"invoke-item", L"out-file", L"select-string", L"expand-archive",
        L"import-module", L"using module", L"cmd"};
    std::wstring line;
    for (int number = 1; hits.size() < 8u && std::getline(lines, line); ++number) {
        auto first = line.find_first_not_of(L" \t\r");
        if (first == std::wstring::npos || line[first] == L'#') continue;
        auto lower = Lower(line);
        std::vector<std::wstring> tokens;
        std::wstring token;
        for (wchar_t c : line + L" ") {
            if (iswspace(c) || wcschr(L"\"'(),;|&{}", c)) {
                if (!token.empty()) tokens.push_back(std::exchange(token, std::wstring()));
            } else {
                token += c;
            }
        }
        bool dynamic = false, command = false, relative = false, dotPath = false, moduleFile = false;
        for (const auto* marker : dynamicMarkers)
            if (lower.find(marker) != std::wstring::npos) { dynamic = true; break; }
        for (const auto* name : pathCommands)
            if (lower.find(name) != std::wstring::npos) { command = true; break; }
        for (const auto& item : tokens) {
            if (RelativePathToken(item)) relative = true;
            if (StartsWithDotPath(item)) dotPath = true;
            if (HasExtension(item) && item.find(L':') == std::wstring::npos &&
                item.find_first_of(L"\\/$%~") != 0)
                moduleFile = true;
        }
        bool imports = lower.find(L"import-module") != std::wstring::npos ||
                       lower.find(L"using module") != std::wstring::npos;
        if (!dynamic && !(command && relative) && !dotPath && !(imports && moduleFile)) continue;
        auto text = line.substr(first);
        while (!text.empty() && (text.back() == L'\r' || text.back() == L' ')) text.pop_back();
        if (text.size() > 90) text = text.substr(0, 90) + L"…";
        hits.push_back(L"第 " + std::to_wstring(number) + L" 行：" + text);
    }
    return hits;
}

// 创建并校验托管目录；目录所有者异常时让管理员确认后修复（不改权限列表）。
bool EnsureStore(HWND hwnd) {
    std::wstring why;
    if (EnsureHookStore(why, true)) return true;
    auto store = HookStoreDirectory();
    auto parent = store.parent_path();
    if (!Confirm(hwnd, L"托管目录不可用：" + why + L"\n\n" + parent.wstring() + L"\n" + store.wstring() +
                        L"\n\n是否把这两个目录的所有者改为 Administrators 后重试？（不修改权限列表）"))
        return Error(hwnd, L"托管目录不可用：" + why + L"\n请以管理员身份检查目录的所有者与权限。");
    std::wstring failure;
    bool fixed = RepairProtectedObject(parent.wstring(), true, false, failure) &&
                 RepairProtectedObject(store.wstring(), true, false, failure);
    if (!fixed || !EnsureHookStore(why, false))
        return Error(hwnd, L"托管目录仍不可用：" + (failure.empty() ? why : failure) +
                            L"\n请以管理员身份检查目录的所有者与权限。");
    return true;
}

void RemoveStaleImports() {
    std::error_code ec;
    for (std::filesystem::directory_iterator it(HookStoreDirectory(), ec), end; !ec && it != end; it.increment(ec)) {
        auto name = it->path().filename().wstring();
        if (name.rfind(L".import-", 0) == 0 && name.size() > 12 &&
            _wcsicmp(name.c_str() + name.size() - 4, L".ps1") == 0)
            DeleteFileW(it->path().c_str());
    }
}
} // namespace

HookState CheckScript(const Config& cfg, const std::string& name, std::wstring& detail) {
    auto wide = Utf8ToWide(name);
    if (!cfg.HasHookPins(name)) {
        detail = L"缺少签名锁定信息，请删除后重新导入";
        return HookState::Unreadable;
    }
    LockedScript script;
    auto hash = script.Hash(wide);
    if (hash.empty()) {
        bool missing = GetFileAttributesW(HookScriptPath(wide).c_str()) == INVALID_FILE_ATTRIBUTES &&
                       GetLastError() == ERROR_FILE_NOT_FOUND;
        detail = script.failure;
        return missing ? HookState::Missing : HookState::Unreadable;
    }
    if (hash != cfg.hookHashes.at(name)) {
        detail = L"文件内容与登记时不一致";
        return HookState::Tampered;
    }
    detail = L"内容与登记一致";
    return HookState::Ok;
}

bool ImportScript(HWND hwnd, Config& cfg) {
    wchar_t file[32768]{};
    OPENFILENAMEW dialog{sizeof(dialog)};
    dialog.hwndOwner = hwnd;
    dialog.lpstrFilter = L"PowerShell 脚本 (*.ps1)\0*.ps1\0所有文件 (*.*)\0*.*\0";
    dialog.lpstrFile = file;
    dialog.nMaxFile = static_cast<DWORD>(std::size(file));
    dialog.lpstrTitle = L"选择要导入的 Hook 脚本";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (!GetOpenFileNameW(&dialog)) return false;

    Path source(file);
    LockedScript locked;
    auto sourceHash = locked.HashSource(source);
    if (sourceHash.empty())
        return Error(hwnd, L"无法读取脚本：" + locked.failure + L"\n" + source.wstring());

    EditGuard guard;
    if (!guard.Ready(hwnd, cfg)) return false;

    auto name = source.filename().wstring();
    if (!ValidHookName(name))
        return Error(hwnd, L"文件名不合法：脚本必须是 .ps1 文件，且文件名不能包含路径分隔符或特殊字符。\n" + name);
    for (const auto& existing : cfg.hooks)
        if (!_wcsicmp(Utf8ToWide(existing).c_str(), name.c_str()))
            return Error(hwnd, L"已登记同名脚本 " + name + L"。要更换内容，请先删除再导入。");
    if (!EnsureStore(hwnd)) return false;

    GUID guid{};
    wchar_t token[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, token, 40)) return Error(hwnd, L"无法创建临时名称。");
    RemoveStaleImports();
    Path temp = HookStoreDirectory() / (std::wstring(L".import-") + token + L".ps1");
    Temporary cleanup{temp};
    if (!locked.CopyTo(temp))
        return Error(hwnd, L"无法在托管目录创建受保护副本：" +
                            (locked.failure.empty() ? std::wstring(L"无法创建文件") : locked.failure));
    locked.ReleaseFile();
    {
        LockedScript copy;
        if (copy.HashSource(temp) != sourceHash)
            return Error(hwnd, L"副本校验失败，源文件可能在复制过程中被修改。");
    }
    auto hits = DirectoryDependencies(temp);
    if (!hits.empty()) {
        std::wstring text = L"脚本可能引用了它所在目录下的其他文件：\n\n";
        for (const auto& hit : hits) text += hit + L"\n";
        text += L"\n导入后脚本只在托管目录中运行，这些引用会失效。仍要导入吗？";
        if (!Confirm(hwnd, text)) return false;
    }

    Config next = cfg;
    auto signature = InspectSignature(temp);
    if (signature.status != "Valid" || signature.pin.size() != 64) {
        if (next.hookSigningCert.empty()) {
            next.hookSigningCert = Choose(hwnd);
            if (next.hookSigningCert.empty()) return Error(hwnd, L"未选择签名证书，已取消导入。");
        }
        if (!Sign(temp, next.hookSigningCert)) {
            if (!Confirm(hwnd, L"使用已配置的签名证书失败（证书不可用、已过期或发布者未受信任）。"
                                L"\n\n是否重新选择或创建签名证书后重试？"))
                return Error(hwnd, L"签名失败。请检查私钥权限、证书有效期和发布者信任，"
                                    L"或在“查看已注册”中更换证书。");
            next.hookSigningCert = Choose(hwnd);
            if (next.hookSigningCert.empty()) return Error(hwnd, L"未选择签名证书，已取消导入。");
            if (!Sign(temp, next.hookSigningCert))
                return Error(hwnd, L"签名失败。请检查私钥权限、证书有效期和发布者信任。");
        }
        signature = InspectSignature(temp);
        if (signature.status != "Valid" || signature.pin.size() != 64 ||
            signature.pin != next.hookSigningCert.substr(next.hookSigningCert.find(':') + 1))
            return Error(hwnd, L"签名后校验失败（" + Utf8ToWide(signature.status) + L"）。");
    }

    Path target = HookScriptPath(name);
    if (GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES) {
        // 同名文件未登记（例如上次删除时脚本正在执行），确认后清掉再导入。
        if (!Confirm(hwnd, L"托管目录中已存在同名文件（未登记）：\n" + target.wstring() +
                            L"\n\n是否删除后继续导入？"))
            return Error(hwnd, L"托管目录中已存在同名文件，请先手动删除再导入。");
        if (!DeleteFileW(target.c_str()))
            return Error(hwnd, L"无法删除同名文件：" + target.wstring());
    }
    if (!MoveFileExW(temp.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH))
        return Error(hwnd, GetLastError() == ERROR_ALREADY_EXISTS
                              ? L"托管目录中已存在同名文件，请先删除再导入。"
                              : L"无法写入托管目录：" + target.wstring());
    cleanup.path.clear();
    Temporary finalCleanup{target};
    // 签名工具可能重写文件并改变权限，这里统一恢复为“仅 SYSTEM 与 Administrators 可访问”。
    std::wstring hardenWhy;
    if (!RepairProtectedObject(target.wstring(), false, true, hardenWhy))
        return Error(hwnd, L"托管文件权限设置失败：" + hardenWhy);
    LockedScript stored;
    auto hash = stored.Hash(name);
    if (hash.empty()) return Error(hwnd, L"托管文件校验失败：" + stored.failure);

    auto key = WideToUtf8(name);
    next.hooks.push_back(key);
    next.hookHashes[key] = hash;
    next.hookSigners[key] = signature.pin;
    if (!next.Save()) return Error(hwnd, L"配置保存失败：" + Utf8ToWide(next.saveError));
    finalCleanup.path.clear();
    cfg = std::move(next);
    MessageBoxW(hwnd, (name + L"\n签名者及到期日期：" + Utf8ToWide(signature.details) +
                       L"\n\n已导入并锁定，原文件未被修改。可在“查看已注册”中试运行。")
                         .c_str(),
                 L"Hook 脚本", MB_ICONINFORMATION);
    return true;
}

bool RemoveScript(HWND hwnd, Config& cfg, size_t index) {
    if (index >= cfg.hooks.size()) return false;
    EditGuard guard;
    if (!guard.Ready(hwnd, cfg)) return false;
    Config next = cfg;
    auto key = next.hooks[index];
    next.hooks.erase(next.hooks.begin() + index);
    next.hookHashes.erase(key);
    next.hookSigners.erase(key);
    if (!next.Save()) return Error(hwnd, L"配置保存失败：" + Utf8ToWide(next.saveError));
    cfg = std::move(next);
    auto path = HookScriptPath(Utf8ToWide(key));
    if (!DeleteFileW(path.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND)
        MessageBoxW(hwnd, (L"已从列表移除，但未能删除托管文件：\n" + path.wstring()).c_str(), L"Hook 脚本",
                    MB_ICONWARNING);
    return true;
}

void ChangeSigningCertificate(HWND hwnd, Config& cfg) {
    EditGuard guard;
    if (!guard.Ready(hwnd, cfg)) return;
    auto next = cfg;
    next.hookSigningCert = Choose(hwnd);
    if (next.hookSigningCert.empty()) return;
    if (next.Save()) cfg = std::move(next);
    else Error(hwnd, L"默认签名证书保存失败：" + Utf8ToWide(next.saveError));
}
} // namespace wrs
