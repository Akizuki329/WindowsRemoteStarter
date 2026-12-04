// WRS — Win32 dialog for service management and host configuration.
#include "resource.h"
#include "manager.h"
#include "wrs_config.h"
#include "wrs_crypto.h"
#include "wrs_util.h"

#include <windows.h>
#include <commctrl.h>

#include <string>
#include <cstdlib>

#pragma comment(lib, "comctl32.lib")

namespace {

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

    std::wstring cert = !mac.empty() && wrs::crypto::HasValidHostCertificate(mac) ? L"有" : L"无";
    std::wstring status = L"服务: " + svcText + L"    主机证书: " + cert;
    SetDlgItemTextW(hwnd, IDC_STATUS, status.c_str());
}

std::vector<wrs::NetworkAdapter> adapters;

void LoadAdapters(HWND hwnd, const std::string& savedMac) {
    adapters = wrs::GetPhysicalAdapters();
    SendDlgItemMessageW(hwnd, IDC_MAC, CB_RESETCONTENT, 0, 0);
    int selection = -1;
    for (const auto& adapter : adapters) {
        auto label = adapter.name + L" (" + wrs::Utf8ToWide(adapter.mac) + L")";
        auto index = SendDlgItemMessageW(hwnd, IDC_MAC, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index < 0) continue;
        SendDlgItemMessageW(hwnd, IDC_MAC, CB_SETITEMDATA, index, &adapter - adapters.data());
        if (adapter.mac == savedMac) selection = static_cast<int>(index);
    }
    SendDlgItemMessageW(hwnd, IDC_MAC, CB_SETCURSEL, selection, 0);
    if (adapters.empty()) AppendLog(hwnd, L"未检测到已连接的物理以太网或 Wi-Fi 网卡。");
}

bool SaveConfigFromDlg(HWND hwnd, wrs::Config& cfg, bool requireAdapter) {
    auto selected = SendDlgItemMessageW(hwnd, IDC_MAC, CB_GETCURSEL, 0, 0);
    if (selected == CB_ERR && requireAdapter && cfg.adapter_mac.empty()) {
        LoadAdapters(hwnd, cfg.adapter_mac);
        AppendLog(hwnd, L"请从下拉框选择物理网卡，再重试。");
        SendDlgItemMessageW(hwnd, IDC_MAC, CB_SHOWDROPDOWN, TRUE, 0);
        return false;
    }
    if (selected != CB_ERR) {
        auto index = SendDlgItemMessageW(hwnd, IDC_MAC, CB_GETITEMDATA, selected, 0);
        if (index < 0 || static_cast<size_t>(index) >= adapters.size()) return false;
        const auto& mac = adapters[static_cast<size_t>(index)].mac;
        if (mac != cfg.adapter_mac && wrs::manager::ServiceState() == "running") {
            AppendLog(hwnd, L"请先停止服务，再更换网卡。");
            return false;
        }
        cfg.adapter_mac = mac;
    }
    cfg.nas_url = wrs::WideToUtf8(DlgText(hwnd, IDC_NAS_URL));
    int hostPort = _wtoi(DlgText(hwnd, IDC_NAS_HOST_PORT).c_str());
    if (hostPort > 0) cfg.nas_host_port = hostPort;
    int port = _wtoi(DlgText(hwnd, IDC_LISTEN_PORT).c_str());
    if (port > 0) cfg.listen_port = port;
    if (cfg.Save()) {
        return true;
    }
    AppendLog(hwnd, L"配置写入失败：" + wrs::GetConfigPath());
    return false;
}

INT_PTR CALLBACK MainDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG: {
        wrs::SetLogFile(wrs::GetManagerLogPath());
        wrs::Config cfg;
        cfg.Load();
        LoadAdapters(hwnd, cfg.adapter_mac);
        SetDlgItemTextW(hwnd, IDC_NAS_URL, wrs::Utf8ToWide(cfg.nas_url).c_str());
        SetDlgItemTextW(hwnd, IDC_NAS_HOST_PORT, std::to_wstring(cfg.nas_host_port).c_str());
        SetDlgItemTextW(hwnd, IDC_LISTEN_PORT, std::to_wstring(cfg.listen_port).c_str());

        RefreshStatus(hwnd, cfg.adapter_mac);
        if (IsElevated()) {
            AppendLog(hwnd, L"已以管理员身份运行。填写 NAS 地址并选择网卡后，注册并启动服务。");
        } else {
            AppendLog(hwnd, L"警告：当前不是管理员身份，服务管理需要管理员权限。请右键以管理员身份运行本工具。");
        }
        return TRUE;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        wrs::Config cfg;
        cfg.Load();
        switch (id) {
        case IDC_MAC:
            if (HIWORD(wParam) == CBN_DROPDOWN) {
                auto selected = SendDlgItemMessageW(hwnd, IDC_MAC, CB_GETCURSEL, 0, 0);
                auto index = SendDlgItemMessageW(hwnd, IDC_MAC, CB_GETITEMDATA, selected, 0);
                auto mac = index >= 0 && static_cast<size_t>(index) < adapters.size()
                    ? adapters[static_cast<size_t>(index)].mac : cfg.adapter_mac;
                LoadAdapters(hwnd, mac);
            }
            break;
        case IDC_SAVE:
            if (!SaveConfigFromDlg(hwnd, cfg, false)) break;
            RefreshStatus(hwnd, cfg.adapter_mac);
            AppendLog(hwnd, L"配置已保存到 " + wrs::GetConfigPath());
            break;

        case IDC_REGISTER: {
            if (!SaveConfigFromDlg(hwnd, cfg, true)) break;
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
            RefreshStatus(hwnd, cfg.adapter_mac);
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
            RefreshStatus(hwnd, cfg.adapter_mac);
            break;
        }
        case IDC_START: {
            if (!SaveConfigFromDlg(hwnd, cfg, true)) break;
            std::string err;
            if (wrs::manager::StartWrsService(err)) AppendLog(hwnd, L"服务已启动。");
            else AppendLog(hwnd, wrs::Utf8ToWide(err));
            RefreshStatus(hwnd, cfg.adapter_mac);
            break;
        }
        case IDC_STOP: {
            std::string err;
            if (wrs::manager::StopWrsService(err)) AppendLog(hwnd, L"服务已停止。");
            else AppendLog(hwnd, wrs::Utf8ToWide(err));
            RefreshStatus(hwnd, cfg.adapter_mac);
            break;
        }
        }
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
