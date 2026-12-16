#include "wrs_util.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <wincrypt.h>
#include <iphlpapi.h>
#include <algorithm>
#include <utility>
#include <netioapi.h>
#include <cwchar>
#include <cstdarg>
#include <mutex>
#include <cstdio>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "crypt32.lib")

namespace wrs {

bool WriteProtectedFile(const std::wstring& path, const std::string& text, bool replace) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    // 所有者固定为 Administrators：非提权进程无法创建，之后也无法自行改权限。
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    auto temp = path + L"." + std::to_wstring(GetCurrentProcessId()) + L"." +
                std::to_wstring(GetTickCount64()) + L".tmp";
    HANDLE h = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, &security, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(descriptor);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(h, text.data(), (DWORD)text.size(), &written, nullptr) &&
              written == text.size() && FlushFileBuffers(h);
    CloseHandle(h);
    if (ok && MoveFileExW(temp.c_str(), path.c_str(), (replace ? MOVEFILE_REPLACE_EXISTING : 0) | MOVEFILE_WRITE_THROUGH))
        return true;
    DeleteFileW(temp.c_str());
    return false;
}



// ---------------------------------------------------------------------------
// string conversion
// ---------------------------------------------------------------------------
std::wstring Utf8ToWide(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

std::string WideToUtf8(std::wstring_view s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::string Trim(std::string_view s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return std::string(s.substr(b, e - b));
}

// ---------------------------------------------------------------------------
// base64
// ---------------------------------------------------------------------------
std::string Base64Encode(const void* data, size_t len) {
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(static_cast<const BYTE*>(data), (DWORD)len,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &outLen))
        return {};
    std::string out(outLen, '\0');
    if (!CryptBinaryToStringA(static_cast<const BYTE*>(data), (DWORD)len,
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &outLen))
        return {};
    out.resize(outLen);
    return out;
}

std::string Base64Encode(std::string_view data) {
    return Base64Encode(data.data(), data.size());
}

bool Base64Decode(std::string_view b64, std::vector<uint8_t>& out) {
    out.clear();
    if (b64.empty()) return true;
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(b64.data(), (DWORD)b64.size(), CRYPT_STRING_BASE64,
                              nullptr, &outLen, nullptr, nullptr))
        return false;
    out.resize(outLen);
    return CryptStringToBinaryA(b64.data(), (DWORD)b64.size(), CRYPT_STRING_BASE64,
                                out.data(), &outLen, nullptr, nullptr) != FALSE;
}

// ---------------------------------------------------------------------------
// MAC address
// ---------------------------------------------------------------------------
namespace {

std::string FormatMac(const BYTE* bytes, ULONG length) {
    if (length != 6 || (bytes[0] & 1) ||
        std::all_of(bytes, bytes + length, [](BYTE byte) { return byte == 0; }))
        return {};
    char mac[18];
    std::snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                  bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    return mac;
}

} // namespace

std::vector<NetworkAdapter> GetPhysicalAdapters() {
    std::vector<NetworkAdapter> out;
    MIB_IF_TABLE2* table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR) return out;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.OperStatus != IfOperStatusUp || row.MediaConnectState == MediaConnectStateDisconnected)
            continue;
        if (!row.InterfaceAndOperStatusFlags.HardwareInterface ||
            row.InterfaceAndOperStatusFlags.FilterInterface ||
            (row.Type != IF_TYPE_ETHERNET_CSMACD && row.Type != IF_TYPE_IEEE80211)) continue;
        auto mac = FormatMac(row.PermanentPhysicalAddress, row.PhysicalAddressLength);
        if (mac.empty()) mac = FormatMac(row.PhysicalAddress, row.PhysicalAddressLength);
        if (!mac.empty()) out.push_back({row.Alias, std::move(mac)});
    }
    FreeMibTable(table);
    return out;
}

std::vector<std::string> GetLocalIPv4s(const std::string& mac) {
    std::vector<std::string> out;
    if (mac.empty()) return out;
    ULONG bufLen = 15000;
    std::vector<BYTE> buf;
    IP_ADAPTER_ADDRESSES* addrs = nullptr;
    ULONG result;
    do {
        buf.resize(bufLen);
        addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        result = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                      nullptr, addrs, &bufLen);
    } while (result == ERROR_BUFFER_OVERFLOW);
    if (result != NO_ERROR) return out;
    for (auto* a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = a->Luid;
        if (GetIfEntry2(&row) != NO_ERROR) continue;
        auto adapterMac = FormatMac(row.PermanentPhysicalAddress, row.PhysicalAddressLength);
        if (adapterMac.empty()) adapterMac = FormatMac(row.PhysicalAddress, row.PhysicalAddressLength);
        if (adapterMac != mac) continue;
        for (auto* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
            auto* sa = ua->Address.lpSockaddr;
            if (!sa || sa->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<SOCKADDR_IN*>(sa);
            char ip[INET_ADDRSTRLEN];
            if (InetNtopA(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
                std::string s(ip);
                if (s.rfind("127.", 0) != 0) out.push_back(s);
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

// ---------------------------------------------------------------------------
// host info
// ---------------------------------------------------------------------------
std::string GetHostname() {
    wchar_t buf[256] = {};
    DWORD n = _countof(buf);
    GetComputerNameW(buf, &n);
    return WideToUtf8(buf);
}

std::string GetOsDescription() {
    // Use RtlGetVersion for accurate build number.
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOEXW);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    std::string product;
    if (ntdll) {
        auto* pfn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
        if (pfn) {
            RTL_OSVERSIONINFOEXW v{};
            v.dwOSVersionInfoSize = sizeof(v);
            if (pfn(&v) == 0) {
                product = (v.wProductType == VER_NT_WORKSTATION) ? "Windows" : "Windows Server";
                if (v.dwMajorVersion == 10 && v.dwMinorVersion == 0) {
                    if (v.dwBuildNumber >= 22000) product += " 11";
                    else product += " 10";
                }
                char ver[128];
                std::snprintf(ver, sizeof(ver), "%s %lu.%lu.%lu", product.c_str(),
                              v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber);
                return ver;
            }
        }
    }
    return "Windows";
}

std::string GetCpuDescription() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return {};
    wchar_t name[256] = {};
    DWORD n = sizeof(name);
    LONG rc = RegQueryValueExW(hk, L"ProcessorNameString", nullptr, nullptr,
                               reinterpret_cast<BYTE*>(name), &n);
    RegCloseKey(hk);
    return (rc == ERROR_SUCCESS) ? Trim(WideToUtf8(name)) : std::string{};
}

unsigned GetMemoryGb() {
    MEMORYSTATUSEX st{};
    st.dwLength = sizeof(st);
    if (!GlobalMemoryStatusEx(&st)) return 0;
    return static_cast<unsigned>((st.ullTotalPhys + (1ull << 30) - 1) >> 30);
}

// ---------------------------------------------------------------------------
// paths
// ---------------------------------------------------------------------------
static std::wstring GetBaseDataDir() {
    // 服务与管理工具必须落在同一目录，因此不做按用户回退。
    wchar_t programData[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", programData, MAX_PATH);
    if (n > 0 && n < MAX_PATH) return std::wstring(programData) + L"\\WRS";
    return L"C:\\ProgramData\\WRS";
}

std::wstring GetDataDirectory() {
    std::wstring dir = GetBaseDataDir();
    // ProgramData already exists, so a single level is enough;
    // still walk parents defensively in case the base path is unusual.
    for (size_t i = 2; i < dir.size(); ++i) {
        if (dir[i] == L'\\')
            CreateDirectoryW(dir.substr(0, i).c_str(), nullptr);
    }
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

std::wstring GetConfigPath()         { return GetDataDirectory() + L"\\config.json"; }
std::wstring GetLogPath()            { return GetDataDirectory(); }
std::wstring GetServiceLogPath()     { return GetDataDirectory() + L"\\wrs-service.log"; }
std::wstring GetManagerLogPath()     { return GetDataDirectory() + L"\\wrs-manager.log"; }
// 已注册脚本只从这里读取；目录本身由 EnsureHookStore 创建。
std::wstring GetHookStoreDirectory() { return GetDataDirectory() + L"\\HookScripts"; }
std::wstring GetHookLogDirectory()   { return GetDataDirectory() + L"\\logs"; }

// ---------------------------------------------------------------------------
// logging
// ---------------------------------------------------------------------------
static std::mutex g_logMutex;
static std::wstring g_logFile;

void SetLogFile(const std::wstring& path) {
    std::lock_guard<std::mutex> lk(g_logMutex);
    g_logFile = path;
}

static void LogV(LogLevel level, const wchar_t* text) {
    static const wchar_t* names[] = { L"INFO", L"WARN", L"ERROR" };
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t ts[64];
    std::swprintf(ts, _countof(ts), L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    const wchar_t* lvl = names[static_cast<int>(level)];

    std::wstring line = std::wstring(ts) + L" [" + lvl + L"] " + text + L"\r\n";
    OutputDebugStringW(line.c_str());

    std::lock_guard<std::mutex> lk(g_logMutex);
    if (g_logFile.empty()) return;
    // Rotate: if the log grows past ~2 MB, truncate it so it stays readable.
    {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(g_logFile.c_str(), GetFileExInfoStandard, &fad)) {
            LARGE_INTEGER sz;
            sz.HighPart = fad.nFileSizeHigh;
            sz.LowPart = fad.nFileSizeLow;
            if (sz.QuadPart > 2 * 1024 * 1024) {
                FILE* tf = _wfopen(g_logFile.c_str(), L"wb");
                if (tf) fclose(tf);
            }
        }
    }
    FILE* f = _wfopen(g_logFile.c_str(), L"ab");
    if (!f) return;
    // Write UTF-8 (with a BOM the first time the file is created) so the log
    // is human-readable in Notepad / editors.
    fseek(f, 0, SEEK_END);
    if (ftell(f) == 0) {
        const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        fwrite(bom, 1, 3, f);
    }
    std::string utf8 = WideToUtf8(line);
    fwrite(utf8.data(), 1, utf8.size(), f);
    fclose(f);
}

void Log(LogLevel level, const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    LogV(level, Utf8ToWide(buf).c_str());
}

void LogW(LogLevel level, const wchar_t* fmt, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    std::vswprintf(buf, _countof(buf), fmt, ap);
    va_end(ap);
    LogV(level, buf);
}

} // namespace wrs
