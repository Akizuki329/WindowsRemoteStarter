// WRS — certificate enrollment & store helpers (ECDSA P-256 via CertEnroll).
#pragma once

#include <windows.h>
#include <wincrypt.h>

#include <functional>
#include <string>
#include <vector>

namespace wrs::crypto {

// Callback that submits the CSR to the NAS (HTTP long-poll) and, once approved,
// fills certPem/caPem. Returns true only when a certificate was obtained.
using EnrollSubmitFn = std::function<bool(const std::string& csrPem,
                                          std::string& certPem,
                                          std::string& caPem,
                                          std::string& err)>;

// Generate an ECDSA P-256 key pair + PKCS#10 CSR (CN=<mac>, IP SANs), submit it via
// `submit`, then install the issued host certificate and CA. The private key stays
// open across submit(), so no reopen-by-container-name is ever required.
bool EnrollAndInstall(const std::string& mac,
                      const std::vector<std::string>& ips,
                      EnrollSubmitFn submit,
                      std::string& err);

// Locate an installed host certificate whose CN == mac in LocalMachine\My.
// On success sets thumbprint (hex, no spaces).
bool FindHostCertificate(const std::string& mac, std::string& thumbprint);

// Remove the host certificate (and key association) for the given MAC.
bool DeleteHostCertificate(const std::string& mac);

// Return true if the host certificate (CN==mac) is present and currently valid
// (not expired); used by the service state machine to decide enroll vs. register.
bool HasValidHostCertificate(const std::string& mac);

// True if the OpenSSL listener PEM files (host-cert/host-key/ca) exist in the data dir.
bool HasListenerPemFiles();

// Extract the base64 DER body from a PEM blob ("-----BEGIN X-----" ... "-----END X-----").
std::string PemToBase64(const std::string& pem, const char* label);

// True if a PEM block of the given label is present.
bool HasPemBlock(const std::string& pem, const char* label);

// For the reverse-delivery listener: open the host certificate (server identity,
// by thumbprint from LocalMachine\My) and the CA that issued it (from
// LocalMachine\Root). The caller must CertFreeCertificateContext() both contexts.
bool OpenHostAndCa(const std::string& hostThumbprint,
                   PCCERT_CONTEXT& hostCert,
                   PCCERT_CONTEXT& caCert);

} // namespace wrs::crypto
