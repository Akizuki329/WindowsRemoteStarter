#include "manager.h"

#include "wrs_config.h"
#include "wrs_crypto.h"
#include "wrs_http.h"
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>

#include <string>
#include <vector>
#include <cwchar>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace wrs::manager {

namespace {

std::wstring QuoteExe() {
    std::wstring exe = ServiceExePath();
    if (exe.empty()) return exe;
    return L"\"" + exe + L"\"";
}

} // namespace

std::wstring ServiceExePath() {
    // 1. same directory as this executable.
    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir.resize(slash + 1);
    std::wstring candidate = dir + kServiceName + L".exe";
    if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) return candidate;

    // 2. installed location.
    std::wstring installed = L"C:\\Program Files\\WRS\\" + std::wstring(kServiceName) + L".exe";
    if (GetFileAttributesW(installed.c_str()) != INVALID_FILE_ATTRIBUTES) return installed;
    return {};
}

namespace {

// Run regsvr32.exe [/u] /s on the given DLL and wait for it.
bool RunRegsvr32(const std::wstring& dllPath, bool unregister, std::string& err) {
    std::wstring cmdline = L"regsvr32.exe " + std::wstring(unregister ? L"/u " : L"") +
                           L"/s \"" + dllPath + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        err = "regsvr32 启动失败（错误 " + std::to_string(GetLastError()) + "）";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exitCode != 0) {
        err = "regsvr32 返回错误码 " + std::to_string(exitCode);
        return false;
    }
    return true;
}

} // namespace

std::wstring CredentialProviderDllPath() {
    // 1. same directory as this executable.
    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir.resize(slash + 1);
    std::wstring candidate = dir + L"WRSProvider.dll";
    if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) return candidate;
    // 2. installed location.
    std::wstring installed = L"C:\\Program Files\\WRS\\WRSProvider.dll";
    if (GetFileAttributesW(installed.c_str()) != INVALID_FILE_ATTRIBUTES) return installed;
    return {};
}

bool RegisterCredentialProvider(std::string& err) {
    std::wstring src = CredentialProviderDllPath();
    if (src.empty()) { err = "未找到 WRSProvider.dll（请与 GUI 放同一目录）"; return false; }

    CreateDirectoryW(L"C:\\Program Files\\WRS", nullptr);
    std::wstring dst = L"C:\\Program Files\\WRS\\WRSProvider.dll";
    if (_wcsicmp(src.c_str(), dst.c_str()) != 0) {
        if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
            DWORD e = GetLastError();
            err = "复制 WRSProvider.dll 失败（错误 " + std::to_string(e) + "）";
            return false;
        }
    }
    return RunRegsvr32(dst, false, err);
}

bool UnregisterCredentialProvider(std::string& err) {
    std::wstring dst = L"C:\\Program Files\\WRS\\WRSProvider.dll";
    if (GetFileAttributesW(dst.c_str()) == INVALID_FILE_ATTRIBUTES) return true; // not installed
    return RunRegsvr32(dst, true, err);
}

bool TrustCodeSigningCert(std::string& err) {
    // Resolve wrs-codesign.cer (next to the GUI, then Program Files\WRS).
    wchar_t self[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    size_t slash = dir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) dir.resize(slash + 1);
    std::wstring cerPath = dir + L"wrs-codesign.cer";
    if (GetFileAttributesW(cerPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        cerPath = L"C:\\Program Files\\WRS\\wrs-codesign.cer";
        if (GetFileAttributesW(cerPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            err = "未找到 wrs-codesign.cer（请与 GUI 放同一目录）";
            return false;
        }
    }

    HANDLE h = CreateFileW(cerPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = "读取 wrs-codesign.cer 失败"; return false; }
    DWORD size = GetFileSize(h, nullptr);
    std::vector<BYTE> der(size ? size : 1);
    DWORD read = 0;
    ReadFile(h, der.data(), size, &read, nullptr);
    CloseHandle(h);
    if (read == 0) { err = "wrs-codesign.cer 为空"; return false; }

    PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), read);
    if (!ctx) { err = "解析 wrs-codesign.cer 失败"; return false; }

    bool ok = true;
    for (const wchar_t* storeName : { L"Root", L"TrustedPublisher" }) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                         CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName);
        if (!store) { ok = false; continue; }
        if (!CertAddCertificateContextToStore(store, ctx, CERT_STORE_ADD_REPLACE_EXISTING, nullptr))
            ok = false;
        CertCloseStore(store, 0);
    }
    CertFreeCertificateContext(ctx);
    if (!ok) err = "导入代码签名证书到受信任存储失败";
    return ok;
}

bool RegisterFirewallRule(std::string& err) {
    std::wstring cmdline = L"netsh advfirewall firewall add rule name=\"WRS Host Listener\" dir=in action=allow protocol=TCP localport=" +
                           std::to_wstring(kDefaultListenPort);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        err = "启动 netsh 失败（错误 " + std::to_string(GetLastError()) + "）";
        return false;
    }
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exitCode != 0) {
        err = "防火墙规则添加失败（netsh 错误码 " + std::to_string(exitCode) + "）";
        return false;
    }
    return true;
}

bool RegisterService(std::string& err) {
    std::wstring exe = QuoteExe();
    if (exe.empty()) { err = "未找到 WRSHostService.exe（请与 GUI 放同一目录，或安装到 Program Files\\WRS）"; return false; }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { err = "OpenSCManager 失败（请以管理员运行，错误 " + std::to_string(GetLastError()) + "）"; return false; }

    SC_HANDLE svc = CreateServiceW(scm, kServiceName, kServiceDisplayName,
                                   SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                   exe.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_EXISTS) return true;   // already registered
        err = "CreateService 失败（错误 " + std::to_string(e) + "）";
        return false;
    }

    // Failure recovery: restart after 10s, then 30s.
    SERVICE_FAILURE_ACTIONSW sfa{};
    SC_ACTION actions[2]{};
    actions[0].Type = SC_ACTION_RESTART; actions[0].Delay = 10000;
    actions[1].Type = SC_ACTION_RESTART; actions[1].Delay = 30000;
    sfa.dwResetPeriod = 86400;
    sfa.cActions = 2;
    sfa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

    SERVICE_DESCRIPTIONW sd{};
    std::wstring desc = L"Windows Remote Starter 主机服务：证书申请 / 报备 / 心跳 / mTLS 反向监听";
    sd.lpDescription = desc.data();
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &sd);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool UnregisterService(std::string& err) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { err = "OpenSCManager 失败（请以管理员运行）"; return false; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, DELETE | SERVICE_STOP);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        err = "OpenService 失败（错误 " + std::to_string(e) + "）";
        return false;
    }
    SERVICE_STATUS ss{};
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    bool ok = DeleteService(svc) != FALSE;
    if (!ok) err = "DeleteService 失败（错误 " + std::to_string(GetLastError()) + "）";
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static bool ControlServiceByCode(DWORD code, std::string& err) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { err = "OpenSCManager 失败（请以管理员运行）"; return false; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        err = (e == ERROR_SERVICE_DOES_NOT_EXIST) ? "服务尚未注册" : ("OpenService 失败（错误 " + std::to_string(e) + "）");
        return false;
    }
    bool ok = false;
    if (code == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS ss{};
        ok = ControlService(svc, SERVICE_CONTROL_STOP, &ss) != FALSE;
    } else {
        ok = StartServiceW(svc, 0, nullptr) != FALSE;
    }
    if (!ok) err = "操作失败（错误 " + std::to_string(GetLastError()) + "）";
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool StartWrsService(std::string& err) { return ControlServiceByCode(0, err); }
bool StopWrsService(std::string& err)  { return ControlServiceByCode(SERVICE_CONTROL_STOP, err); }

std::string ServiceState() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return "unknown";
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return "not_installed"; }
    SERVICE_STATUS ss{};
    std::string state = "unknown";
    if (QueryServiceStatus(svc, &ss)) {
        switch (ss.dwCurrentState) {
        case SERVICE_RUNNING: state = "running"; break;
        case SERVICE_STOPPED: state = "stopped"; break;
        case SERVICE_START_PENDING: state = "starting"; break;
        case SERVICE_STOP_PENDING: state = "stopping"; break;
        default: state = "unknown"; break;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return state;
}

bool Enroll(const std::string& nasUrl, const std::string& mac, LogFn log, std::string& err) {
    log(L"正在生成 ECDSA P-256 密钥与证书请求 (CSR) ...");

    auto ips = GetLocalIPv4s();
    std::string cerr;
    bool ok = crypto::EnrollAndInstall(mac, ips,
        [&](const std::string& csr, std::string& certPem, std::string& caPem, std::string& serr) {
            // Long-poll with the SAME CSR until approved/rejected (mirrors enroll-demo).
            for (int attempt = 1; ; ++attempt) {
                auto o = http::Enroll(nasUrl, mac, GetHostname(), csr, ips, wrs::kEnrollTimeoutMs);
                if (o.approved) {
                    certPem = o.certPem;
                    caPem = o.caPem;
                    log(L"已获批准，正在安装主机证书 ...");
                    return true;
                }
                if (o.rejected) { serr = "证书申请被拒绝: " + o.msg; return false; }
                log(L"第 " + std::to_wstring(attempt) + L" 次：等待审批中 ...");
                Sleep(3000);
            }
        }, cerr);

    if (ok) {
        log(L"证书已安装到 LocalMachine\\My（CA 已写入受信任根）。");
        return true;
    }
    err = cerr;
    return false;
}

} // namespace wrs::manager
