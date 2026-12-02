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

// ---- MAC address ----
// Returns the first physical (Ethernet/Wi-Fi) adapter's MAC as
// "AA:BB:CC:DD:EE:FF" (upper-case). Empty on failure.
std::string GetPrimaryMacAddress();

// All unicast IPv4 addresses of up adapters (loopback excluded).
std::vector<std::string> GetLocalIPv4s();

// ---- host info ----
std::string GetHostname();
std::string GetOsDescription();      // e.g. "Windows 11 Pro 23H2"
std::string GetCpuDescription();
unsigned   GetMemoryGb();

// ---- paths ----
// %ProgramData%\WRS\... (falls back to LocalAppData if ProgramData unwritable).
std::wstring GetDataDirectory();
std::wstring GetConfigPath();
std::wstring GetLogPath();
std::wstring GetServiceLogPath();
std::wstring GetManagerLogPath();

// ---- logging ----
enum class LogLevel { Info, Warn, Error };
void SetLogFile(const std::wstring& path);
void Log(LogLevel level, const char* fmt, ...);   // printf-style, thread-safe
void LogW(LogLevel level, const wchar_t* fmt, ...);

} // namespace wrs
