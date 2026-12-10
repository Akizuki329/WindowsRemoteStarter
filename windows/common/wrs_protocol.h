// WRS Windows side — protocol constants shared by service and GUI.
// Mirrors docs/https-api.md (v2, certificate-enrollment + mTLS architecture).
#pragma once

namespace wrs {

// ---- Defaults (see design.md §9.5) ----
constexpr int    kProtocolVersion        = 1;
constexpr int    kDefaultListenPort      = 15888; // host reverse-delivery listener
constexpr int    kDefaultNasHostPort     = 8444;  // NAS host mTLS port (register/heartbeat)
constexpr int    kEnrollRetrySeconds     = 3;
constexpr int    kEnrollTimeoutMs        = 10000;
constexpr int    kRegisterRetrySeconds   = 3;
constexpr int    kHeartbeatIntervalSec   = 60;
constexpr int    kHeartbeatFailThreshold = 2;   // consecutive failures -> back to registering
constexpr int    kPasswordTtlSeconds     = 120; // service-side password holder TTL
constexpr int    kReverseTsWindowSeconds = 60;  // anti-replay window for reverse delivery

// ---- Well-known names ----
inline constexpr wchar_t kInstallDir[] = LR"(C:\Program Files\WRS)";
constexpr wchar_t kServiceName[]      = L"WRSHostService";
constexpr wchar_t kServiceDisplayName[] = L"Windows Remote Starter Host Service";
constexpr wchar_t kProductDir[]       = L"WRS";
constexpr wchar_t kConfigFileName[]   = L"config.json";
constexpr wchar_t kPipeName[]         = L"\\\\.\\pipe\\WRS\\Password";

// ---- API endpoints (appended to nas_url) ----
constexpr char kApiEnroll[]       = "/api/v1/hosts/enroll";
constexpr char kApiRegister[]     = "/api/v1/hosts/register";
constexpr char kApiHeartbeat[]    = "/api/v1/hosts/{mac}/heartbeat";
constexpr char kApiHealth[]       = "/healthz";
constexpr char kApiVersion[]      = "/api/v1/version";   // NAS build version (no auth)
constexpr char kApiReversePassword[] = "/api/v1/password";

// ---- Self-update (GUI「检查更新」) ----
// The NAS version is authoritative. When the local release differs from the NAS
// release the GUI fetches the latest GitHub release and downloads its Windows package.
constexpr char kGitHubLatestReleaseApi[] =
    "https://api.github.com/repos/Akizuki329/WindowsRemoteStarter/releases/latest";
constexpr char kGitHubReleasesPage[] =
    "https://github.com/Akizuki329/WindowsRemoteStarter/releases/latest";

// ---- NAS error codes (docs/https-api.md §6) ----
constexpr int kErrHostUnknown      = 2001;
constexpr int kErrClientCert       = 2002;
constexpr int kErrDeliverFailed    = 2003;
constexpr int kErrHostOffline      = 2004;
constexpr int kErrParamOrAuth      = 2005;
constexpr int kErrEnrollRejected   = 2006;

// ---- Reverse delivery status codes (docs/https-api.md §7) ----
constexpr int kReverseStatusOk      = 0;
constexpr int kReverseStatusDecrypt = 1;
constexpr int kReverseStatusInternal = 2;
constexpr int kReverseStatusExpired = 3;

// ---- Service status (SERVICE_STATUS.dwCurrentState exposed to GUI) ----
// We keep standard SCM states; the state machine lives inside the service
// and is surfaced via a lightweight status pipe/marker for the GUI.

} // namespace wrs
