// WRS — GUI entry point (Win32 dialog): one-click service registration + key enrollment.
#include "resource.h"
#include "manager.h"
#include "wrs_config.h"
#include "wrs_crypto.h"
#include "wrs_util.h"

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>

#include <string>
#include <cstdlib>

#pragma comment(lib, "comctl32.lib")

namespace {

constexpr UINT WM_LOG = WM_APP + 1;
constexpr UINT WM_ENROLL_DONE = WM_APP + 2;

struct EnrollCtx {
    HWND hwnd;
    std::string nasUrl;
    std::string mac;
};

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &sz);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

void AppendLog(HWND hwnd, const std::wstring& text) {
    HWND log = GetDlgItem(hwnd, IDC_LOG);
    int len = GetWindowTextLengthW(log);
    std::wstring cur;
    if (len > 0) {
        cur.resize(len + 1);
        GetWindowTextW(log, cur.data(), len + 1);
        cur.resize(len);
        if (!cur.empty() && cur.back() != L'\n') cur += L"\r\n";
    }
    cur += text;
    cur += L"\r\n";
    SetWindowTextW(log, cur.c_str());
    SendMessageW(log, EM_SETSEL, (WPARAM)cur.size(), (LPARAM)cur.size());
    SendMessageW(log, EM_SCROLLCARET, 0, 0);
}

std::wstring DlgText(HWND hwnd, int id) {
    HWND ctl = GetDlgItem(hwnd, id);
    int n = GetWindowTextLengthW(ctl);
    std::wstring s;
    if (n > 0) {
        s.resize(n + 1);
        GetWindowTextW(ctl, s.data(), n + 1);
        s.resize(n);
    }
    return s;
}

void RefreshStatus(HWND hwnd, const std::string& mac) {
    std::string svc = wrs::manager::ServiceState();
    std::wstring svcText;
    if (svc == "running") svcText = L"运行中";
    else if (svc == "stopped") svcText = L"已停止";
    else if (svc == "not_installed") svcText = L"未注册";
    else svcText = wrs::Utf8ToWide(svc);

    std::wstring cert = wrs::crypto::HasValidHostCertificate(mac) ? L"有" : L"无";
    std::wstring status = L"服务: " + svcText + L"    主机证书: " + cert;
    SetDlgItemTextW(hwnd, IDC_STATUS, status.c_str());
}

void SaveConfigFromDlg(HWND hwnd) {
    wrs::Config cfg;
    cfg.Load();
    cfg.nas_url = wrs::WideToUtf8(DlgText(hwnd, IDC_NAS_URL));
    int hostPort = _wtoi(DlgText(hwnd, IDC_NAS_HOST_PORT).c_str());
    if (hostPort > 0) cfg.nas_host_port = hostPort;
    int port = _wtoi(DlgText(hwnd, IDC_LISTEN_PORT).c_str());
    if (port > 0) cfg.listen_port = port;
    cfg.Save();
}

DWORD WINAPI EnrollThread(LPVOID p) {
    EnrollCtx* ctx = static_cast<EnrollCtx*>(p);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    auto log = [hwnd = ctx->hwnd](const std::wstring& s) {
        PostMessageW(hwnd, WM_LOG, 0, (LPARAM)new std::wstring(s));
    };

    std::string err;
    bool ok = wrs::manager::Enroll(ctx->nasUrl, ctx->mac, log, err);
    std::wstring msg = ok ? L"申请密钥成功" : wrs::Utf8ToWide("申请密钥失败: " + err);
    PostMessageW(ctx->hwnd, WM_ENROLL_DONE, ok ? 1 : 0, (LPARAM)new std::wstring(msg));

    CoUninitialize();
    delete ctx;
    return 0;
}

INT_PTR CALLBACK MainDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG: {
        wrs::SetLogFile(wrs::GetManagerLogPath());
        std::string mac = wrs::GetPrimaryMacAddress();
        SetDlgItemTextW(hwnd, IDC_MAC, wrs::Utf8ToWide(mac).c_str());

        wrs::Config cfg;
        cfg.Load();
        SetDlgItemTextW(hwnd, IDC_NAS_URL, wrs::Utf8ToWide(cfg.nas_url).c_str());
        SetDlgItemTextW(hwnd, IDC_NAS_HOST_PORT, std::to_wstring(cfg.nas_host_port).c_str());
        SetDlgItemTextW(hwnd, IDC_LISTEN_PORT, std::to_wstring(cfg.listen_port).c_str());

        RefreshStatus(hwnd, mac);
        if (IsElevated()) {
            AppendLog(hwnd, L"已以管理员身份运行。填写 NAS 地址后点「保存配置」，再「注册服务」并「申请密钥」。");
        } else {
            AppendLog(hwnd, L"警告：当前不是管理员身份，「注册服务」和「申请密钥」需要管理员权限。请右键以管理员身份运行本工具。");
        }
        return TRUE;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        std::string mac = wrs::GetPrimaryMacAddress();
        switch (id) {
        case IDC_SAVE:
            SaveConfigFromDlg(hwnd);
            AppendLog(hwnd, L"配置已保存到 " + wrs::GetConfigPath());
            break;

        case IDC_REGISTER: {
            SaveConfigFromDlg(hwnd);
            std::string err;
            if (wrs::manager::TrustCodeSigningCert(err)) {
                AppendLog(hwnd, L"代码签名证书已导入受信任存储。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("代码签名证书导入失败: " + err));
            }
            if (wrs::manager::RegisterFirewallRule(err)) {
                AppendLog(hwnd, L"已添加 15888 入站防火墙规则。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("防火墙规则添加失败: " + err));
            }
            if (wrs::manager::RegisterService(err)) {
                AppendLog(hwnd, L"Windows 服务已注册（开机自启，LocalSystem）。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("服务注册失败: " + err));
            }
            if (wrs::manager::RegisterCredentialProvider(err)) {
                AppendLog(hwnd, L"凭据提供程序已注册（自动登录组件）。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("凭据提供程序注册失败: " + err));
            }
            RefreshStatus(hwnd, mac);
            break;
        }
        case IDC_UNREGISTER: {
            std::string err;
            if (wrs::manager::UnregisterService(err)) {
                AppendLog(hwnd, L"Windows 服务已卸载。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("服务卸载失败: " + err));
            }
            if (wrs::manager::UnregisterCredentialProvider(err)) {
                AppendLog(hwnd, L"凭据提供程序已卸载。");
            } else {
                AppendLog(hwnd, wrs::Utf8ToWide("凭据提供程序卸载失败: " + err));
            }
            RefreshStatus(hwnd, mac);
            break;
        }
        case IDC_START: {
            std::string err;
            if (wrs::manager::StartWrsService(err)) AppendLog(hwnd, L"服务已启动。");
            else AppendLog(hwnd, wrs::Utf8ToWide(err));
            RefreshStatus(hwnd, mac);
            break;
        }
        case IDC_STOP: {
            std::string err;
            if (wrs::manager::StopWrsService(err)) AppendLog(hwnd, L"服务已停止。");
            else AppendLog(hwnd, wrs::Utf8ToWide(err));
            RefreshStatus(hwnd, mac);
            break;
        }
        case IDC_ENROLL: {
            std::string nasUrl = wrs::WideToUtf8(DlgText(hwnd, IDC_NAS_URL));
            if (nasUrl.empty()) {
                AppendLog(hwnd, L"请先填写 NAS 地址。");
                break;
            }
            SaveConfigFromDlg(hwnd);
            EnableWindow(GetDlgItem(hwnd, IDC_ENROLL), FALSE);
            AppendLog(hwnd, L"开始申请密钥 ...");

            EnrollCtx* ctx = new EnrollCtx{hwnd, nasUrl, mac};
            CreateThread(nullptr, 0, EnrollThread, ctx, 0, nullptr);
            break;
        }
        }
        return TRUE;
    }

    case WM_LOG: {
        std::wstring* s = reinterpret_cast<std::wstring*>(lParam);
        if (s) { AppendLog(hwnd, *s); delete s; }
        return TRUE;
    }

    case WM_ENROLL_DONE: {
        std::wstring* s = reinterpret_cast<std::wstring*>(lParam);
        if (s) { AppendLog(hwnd, *s); delete s; }
        EnableWindow(GetDlgItem(hwnd, IDC_ENROLL), TRUE);
        RefreshStatus(hwnd, wrs::GetPrimaryMacAddress());
        return TRUE;
    }

    case WM_CLOSE:
        EndDialog(hwnd, 0);
        return TRUE;
    }
    return FALSE;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    DialogBoxParamW(hInstance, MAKEINTRESOURCEW(IDD_MAIN), nullptr, MainDlgProc, 0);
    return 0;
}
