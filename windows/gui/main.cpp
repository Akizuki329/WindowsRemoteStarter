// WRS — Win32 dialog for service management and host configuration.
#include "resource.h"
#include "wrs_hook.h"
#include "manager.h"
#include "wrs_config.h"
#include "wrs_crypto.h"
#include "wrs_util.h"

#include <windows.h>
#include <commctrl.h>

#include <string>
#include <cstdlib>
#include <filesystem>
#include <ws2tcpip.h>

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
    cfg.nas_lan_ip = wrs::Trim(wrs::WideToUtf8(DlgText(hwnd, IDC_LAN_IP)));
    IN6_ADDR address{};
    if (!cfg.nas_lan_ip.empty() && InetPtonA(AF_INET, cfg.nas_lan_ip.c_str(), &address) != 1 &&
        InetPtonA(AF_INET6, cfg.nas_lan_ip.c_str(), &address) != 1) {
        AppendLog(hwnd, L"请输入有效的 NAS 内网 IP。");
        return false;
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

constexpr wchar_t kUrlTip[] = L"如果服务器使用 Let's Encrypt（LE）证书，请在此填写包含证书域名的 HTTPS 地址。";
constexpr wchar_t kLanTip[] = L"如果服务器地址在内网可直接访问，此处无需填写。";

void AddTips(HWND hwnd) {
    HWND tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
                               CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                               hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!tip) return;
    SendMessageW(tip, TTM_SETMAXTIPWIDTH, 0, 320);
    for (int id : {IDC_URL_TIP, IDC_LAN_TIP}) {
        TOOLINFOW tool{sizeof(tool)};
        tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        tool.hwnd = hwnd;
        tool.uId = reinterpret_cast<UINT_PTR>(GetDlgItem(hwnd, id));
        tool.lpszText = const_cast<wchar_t*>(id == IDC_URL_TIP ? kUrlTip : kLanTip);
        SendMessageW(tip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    }
}

// The append position denotes registration; other positions replace one entry.
bool SaveHook(HWND hwnd, wrs::Config& cfg, size_t index) {
    auto value = DlgText(hwnd, IDC_HOOKS);
    std::filesystem::path path(value);
    DWORD attrs = GetFileAttributesW(value.c_str());
    if (!path.is_absolute() || value.size() < 3 || value[1] != L':' ||
        _wcsicmp(path.extension().c_str(), L".ps1") || attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        MessageBoxW(hwnd, L"请填写本地 .ps1 脚本的绝对路径。", L"Hook 路径", MB_ICONINFORMATION);
        return false;
    }
    for (size_t i = 0; i < cfg.hooks.size(); ++i) {
        std::filesystem::path registered(wrs::Utf8ToWide(cfg.hooks[i]));
        if (i != index && !_wcsicmp(registered.filename().c_str(), path.filename().c_str())) {
            MessageBoxW(hwnd, L"已有同名脚本。请修改已注册项或更换脚本名称。", L"Hook 路径", MB_ICONINFORMATION);
            return false;
        }
    }
    if (!IsElevated()) {
        MessageBoxW(hwnd, L"请以管理员身份注册或修改 Hook。", L"Hook", MB_ICONERROR);
        return false;
    }
    auto key = wrs::WideToUtf8(value);
    std::string hash;
    if (IsDlgButtonChecked(hwnd, IDC_HOOK_ALLOW) == BST_CHECKED) {
        wrs::LockedScript script;
        hash = script.Hash(path);
        if (hash.empty()) {
            MessageBoxW(hwnd, L"无法锁定并读取本地脚本。请选择固定磁盘上的常规文件，避免链接目录。", L"授权失败", MB_ICONERROR);
            return false;
        }
    }
    if (index < cfg.hooks.size()) cfg.hookHashes.erase(cfg.hooks[index]);
    if (!hash.empty()) cfg.hookHashes[key] = hash;
    if (index == cfg.hooks.size()) cfg.hooks.push_back(wrs::WideToUtf8(value));
    else cfg.hooks[index] = wrs::WideToUtf8(value);
    if (cfg.Save()) return true;
    MessageBoxW(hwnd, L"保存失败，请检查配置文件的写入权限。", L"Hook 路径", MB_ICONERROR);
    return false;
}

std::wstring TrialRequest(const std::string& path, bool start) {
    if (!WaitNamedPipeW(wrs::kTrialPipe, 500)) return L"无法连接试运行接口，请确认新版服务已启动。";
    HANDLE pipe = CreateFileW(wrs::kTrialPipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return L"无法连接服务，请以管理员身份运行管理工具。";
    std::string request = (start ? "R" : "S") + path;
    DWORD n = 0;
    char reply[2048]{};
    bool ok = WriteFile(pipe, request.data(), static_cast<DWORD>(request.size()), &n, nullptr) &&
              ReadFile(pipe, reply, sizeof(reply), &n, nullptr);
    CloseHandle(pipe);
    return ok ? wrs::Utf8ToWide(std::string(reply, n)) : L"试运行通信失败，请检查服务状态。";
}

void SelectHook(HWND hwnd, wrs::Config& cfg, int index) {
    bool selected = index >= 0 && static_cast<size_t>(index) < cfg.hooks.size();
    SetDlgItemTextW(hwnd, IDC_HOOKS, selected ? wrs::Utf8ToWide(cfg.hooks[index]).c_str() : L"");
    CheckDlgButton(hwnd, IDC_HOOK_ALLOW, selected && cfg.hookHashes.count(cfg.hooks[index]) ? BST_CHECKED : BST_UNCHECKED);
    KillTimer(hwnd, 1);
    SetDlgItemTextW(hwnd, IDC_TRIAL_STATUS, L"");
    for (int id : {IDC_HOOKS, IDC_HOOK_UPDATE, IDC_HOOK_REMOVE, IDC_HOOK_ALLOW, IDC_HOOK_TRIAL})
        EnableWindow(GetDlgItem(hwnd, id), selected);
}

INT_PTR CALLBACK HookManagerProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto cfg = reinterpret_cast<wrs::Config*>(GetWindowLongPtrW(hwnd, DWLP_USER));
    if (msg == WM_INITDIALOG) {
        cfg = reinterpret_cast<wrs::Config*>(lp);
        SetWindowLongPtrW(hwnd, DWLP_USER, lp);
        for (const auto& path : cfg->hooks)
            SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_ADDSTRING, 0,
                                reinterpret_cast<LPARAM>(wrs::Utf8ToWide(path).c_str()));
        SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_SETCURSEL, 0, 0);
        SelectHook(hwnd, *cfg, 0);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        EndDialog(hwnd, 0);
        return TRUE;
    }
    if ((msg != WM_COMMAND && msg != WM_TIMER) || !cfg) return FALSE;
    int index = static_cast<int>(SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_GETCURSEL, 0, 0));
    if (index < 0 || static_cast<size_t>(index) >= cfg->hooks.size()) return FALSE;
    if (LOWORD(wp) == IDC_HOOK_LIST && HIWORD(wp) == LBN_SELCHANGE) {
        SelectHook(hwnd, *cfg, index);
        return TRUE;
    }
    if (msg == WM_TIMER || LOWORD(wp) == IDC_HOOK_TRIAL) {
        bool start = msg == WM_COMMAND;
        if (start && (DlgText(hwnd, IDC_HOOKS) != wrs::Utf8ToWide(cfg->hooks[index]) ||
            (IsDlgButtonChecked(hwnd, IDC_HOOK_ALLOW) == BST_CHECKED) != (cfg->hookHashes.count(cfg->hooks[index]) != 0))) {
            SetDlgItemTextW(hwnd, IDC_TRIAL_STATUS, L"请先保存修改，再试运行。");
            return TRUE;
        }
        auto status = TrialRequest(cfg->hooks[index], start);
        SetDlgItemTextW(hwnd, IDC_TRIAL_STATUS, status.c_str());
        if (status == L"执行中") SetTimer(hwnd, 1, 750, nullptr);
        else KillTimer(hwnd, 1);
        return TRUE;
    }
    auto updated = *cfg;
    if (LOWORD(wp) == IDC_HOOK_UPDATE) {
        if (!SaveHook(hwnd, updated, index)) return TRUE;
    } else if (LOWORD(wp) == IDC_HOOK_REMOVE) {
        updated.hookHashes.erase(updated.hooks[index]);
        updated.hooks.erase(updated.hooks.begin() + index);
        if (!updated.Save()) {
            MessageBoxW(hwnd, L"删除失败，请检查配置文件的写入权限。", L"已注册 Hook", MB_ICONERROR);
            return TRUE;
        }
    } else return FALSE;
    *cfg = std::move(updated);
    SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_DELETESTRING, index, 0);
    if (LOWORD(wp) == IDC_HOOK_UPDATE)
        SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_INSERTSTRING, index,
                            reinterpret_cast<LPARAM>(wrs::Utf8ToWide(cfg->hooks[index]).c_str()));
    if (index >= static_cast<int>(cfg->hooks.size())) --index;
    SendDlgItemMessageW(hwnd, IDC_HOOK_LIST, LB_SETCURSEL, index, 0);
    SelectHook(hwnd, *cfg, index);
    return TRUE;
}

INT_PTR CALLBACK MainDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG: {
        wrs::SetLogFile(wrs::GetManagerLogPath());
        wrs::Config cfg;
        cfg.Load();
        AddTips(hwnd);
        SetDlgItemTextW(hwnd, IDC_LAN_IP, wrs::Utf8ToWide(cfg.nas_lan_ip).c_str());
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
        case IDC_URL_TIP:
        case IDC_LAN_TIP:
            MessageBoxW(hwnd, id == IDC_URL_TIP ? kUrlTip : kLanTip, L"连接设置", MB_ICONINFORMATION);
            break;
        case IDC_HOOK_REGISTER:
            if (SaveHook(hwnd, cfg, cfg.hooks.size())) {
                CheckDlgButton(hwnd, IDC_HOOK_ALLOW, BST_UNCHECKED);
                SetDlgItemTextW(hwnd, IDC_HOOKS, L"");
                AppendLog(hwnd, L"已注册 Hook：" + wrs::Utf8ToWide(cfg.hooks.back()));
            }
            break;
        case IDC_HOOK_VIEW:
            DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_HOOK_MANAGER),
                            hwnd, HookManagerProc, reinterpret_cast<LPARAM>(&cfg));
            break;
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
