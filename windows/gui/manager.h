// WRS — Windows service and credential provider management.
#pragma once

#include <string>

namespace wrs::manager {

// Service control (require elevation).
bool RegisterService(std::string& err);
bool UnregisterService(std::string& err);
bool StartWrsService(std::string& err);
bool StopWrsService(std::string& err);

// "running" | "stopped" | "not_installed" | "unknown"
std::string ServiceState();

// Poll until the service reports stopped / not installed (true) or timeout (false).
bool WaitForServiceStopped(int timeoutMs);

// Resolve WRSHostService.exe (same dir as this exe, then Program Files\WRS).
std::wstring ServiceExePath();

// Credential provider (auto-login): copy WRSProvider.dll to Program Files\WRS and
// regsvr32 it (register) / regsvr32 /u (unregister).
bool RegisterCredentialProvider(std::string& err);
bool UnregisterCredentialProvider(std::string& err);

// Import the bundled wrs-codesign.cer into LocalMachine Root + TrustedPublisher so
// the signed binaries (incl. the credential provider) are trusted on this machine.
bool TrustCodeSigningCert(std::string& err);

// Add an inbound firewall rule allowing the NAS to reach the reverse listener port.
bool RegisterFirewallRule(std::string& err);

} // namespace wrs::manager
