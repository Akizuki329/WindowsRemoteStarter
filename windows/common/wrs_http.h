// WRS — HTTPS client over WinHTTP (plain + mTLS client certificate).
#pragma once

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
// request presents that certificate from LocalMachine\My (mTLS). When
// verifyServerCert is false, server certificate errors are ignored (TOFU enroll).
Response PostJson(const std::string& baseUrl,
                  const std::string& path,
                  const std::string& jsonBody,
                  bool verifyServerCert,
                  const std::string& clientCertThumbprint,
                  int timeoutMs);

// ---- high-level host-side operations (parse responses) ----

// Enroll: generate CSR externally, then submit it. Returns the enrollment state.
// On "approved", certPem/caPem are populated. err carries a human-readable message.
struct EnrollOutcome {
    bool        approved = false;
    bool        rejected = false;
    std::string certPem;
    std::string caPem;
    std::string msg;   // pending message / error text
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
