// WRS — small utility helpers (wide<->utf8, base64, MAC, logging, paths).
#pragma once

#include <string>
#include <string_view>
#include <vector>
#include <cstdint>

namespace wrs {

// ---- string conversion ----
std::wstring Utf8ToWide(std::string_view s);
std::string  WideToUtf8(std::wstring_view s);

// ---- trimming ----
std::string Trim(std::string_view s);

// ---- base64 (uses Crypt32) ----
// encode(raw bytes) -> base64 text (no line breaks); decode() -> raw bytes.
std::string Base64Encode(const void* data, size_t len);
std::string Base64Encode(std::string_view data);
bool Base64Decode(std::string_view b64, std::vector<uint8_t>& out);

// ---- network adapters ----
struct NetworkAdapter {
    std::wstring name;
    std::string mac;
};
std::vector<NetworkAdapter> GetPhysicalAdapters();
std::vector<std::string> GetLocalIPv4s(const std::string& mac);

// ---- host info ----
std::string GetHostname();
std::string GetOsDescription();      // e.g. "Windows 11 Pro 23H2"
std::string GetCpuDescription();
unsigned   GetMemoryGb();

// 新建只允许 SYSTEM 与 Administrators 访问的文件（先写临时文件再改名）。
bool WriteProtectedFile(const std::wstring& path, const std::string& text, bool replace = true);

// ---- paths ----
// %ProgramData%\WRS\... (C:\ProgramData\WRS); 服务与管理工具必须一致。
std::wstring GetDataDirectory();
std::wstring GetConfigPath();
std::wstring GetLogPath();
std::wstring GetServiceLogPath();
std::wstring GetManagerLogPath();
// 已注册 Hook 脚本的托管目录与运行日志目录。
std::wstring GetHookStoreDirectory();
std::wstring GetHookLogDirectory();

// ---- logging ----
enum class LogLevel { Info, Warn, Error };
void SetLogFile(const std::wstring& path);
void Log(LogLevel level, const char* fmt, ...);   // printf-style, thread-safe
void LogW(LogLevel level, const wchar_t* fmt, ...);

} // namespace wrs
