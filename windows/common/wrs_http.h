// WRS — HTTPS client over WinHTTP (plain + mTLS client certificate).
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wrs::http {

struct Response {
    long        status = 0;   // HTTP status code (0 on transport failure)
    std::string body;
    std::string error;        // transport error description (empty on success)
    bool        ok = false;   // transport completed (HTTP error codes still yield ok=true)
};

// POST a JSON body to <baseUrl><path>. When clientCertThumbprint is non-empty the
// request presents that certificate from LocalMachine\My (mTLS).
Response PostJson(const std::string& baseUrl,
                  const std::string& path,
                  const std::string& jsonBody,
                  const std::string& clientCertThumbprint,
                  int timeoutMs);

// GET <baseUrl><path> on the NAS with the same transport rules as PostJson
// (HTTPS only, nas_lan_ip resolution, NAS certificate identity check), no client cert.
Response GetJson(const std::string& baseUrl, const std::string& path, int timeoutMs);

// ---- public internet (GitHub release feed / package download) ----

// Plain HTTPS GET to an arbitrary public URL: system proxy settings, system root
// store, HTTPS->HTTPS redirects followed. Never used for NAS traffic.
Response GetPublic(const std::string& url, int timeoutMs);

// Stream an HTTPS GET into `path` (written to `path`.part first, renamed on success).
// onProgress(bytesSoFar, totalBytesOrZero) may return false to cancel the download.
bool DownloadToFile(const std::string& url, const std::wstring& path, std::string& err,
                    const std::function<bool(uint64_t, uint64_t)>& onProgress = {});

// ---- high-level host-side operations (parse responses) ----

// NAS build version (GET /api/v1/version), e.g. "V1.3-20f3c58".
bool NasVersion(const std::string& baseUrl, std::string& version, std::string& err);

// Enroll: generate CSR externally, then submit it. Returns the enrollment state.
// On "approved", certPem/caPem are populated. err carries a human-readable message.
struct EnrollOutcome {
    bool        approved = false;
    std::string certPem;
    std::string caPem;
    std::string controlKey;
    std::string msg;   // error text
};
EnrollOutcome Enroll(const std::string& baseUrl, const std::string& mac,
                     const std::string& hostname, const std::string& csrPem,
                     const std::vector<std::string>& ips, int timeoutMs);

// Register (mTLS). On success sets heartbeatIntervalS from the response.
// certError (optional) is set true when the NAS rejected the client certificate
// (HTTP 403 / code 2002), so the caller can trigger re-enrollment.
bool RegisterHost(const std::string& baseUrl, const std::string& mac,
                  const std::string& clientCertThumbprint,
                  const std::string& jsonRegisterBody,
                  int& heartbeatIntervalS, std::string& err,
                  bool* certError = nullptr);

// Heartbeat (mTLS).
bool Heartbeat(const std::string& baseUrl, const std::string& mac,
               const std::string& clientCertThumbprint, std::string& err);

} // namespace wrs::http
