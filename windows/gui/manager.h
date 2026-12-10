// WRS — Windows service and credential provider management.
#pragma once

#include <string>

namespace wrs::manager {

bool InstallAndRegister(std::string& err);

// Service control (require elevation).
bool RegisterService(std::string& err);
bool UnregisterService(std::string& err);
bool StartWrsService(std::string& err);
bool StopWrsService(std::string& err);

// "running" | "stopped" | "not_installed" | "unknown"
std::string ServiceState();

// Poll until the service reports stopped / not installed (true) or timeout (false).
bool WaitForServiceStopped(int timeoutMs);

// Register or unregister the installed credential provider.
bool RegisterCredentialProvider(std::string& err);
bool UnregisterCredentialProvider(std::string& err);

// Import the bundled wrs-codesign.cer into LocalMachine Root + TrustedPublisher so
// the signed binaries (incl. the credential provider) are trusted on this machine.
bool TrustCodeSigningCert(std::string& err);

// Add an inbound firewall rule allowing the NAS to reach the reverse listener port.
bool RegisterFirewallRule(std::string& err);

} // namespace wrs::manager
