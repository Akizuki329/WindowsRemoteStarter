// WRS — certificate enrollment & store helpers (ECDSA P-256 via CertEnroll).
#pragma once

#include <windows.h>
#include <wincrypt.h>

#include <string>
#include <vector>

namespace wrs::crypto {

// Generate an ECDSA P-256 key pair (machine store, fixed container) and a PKCS#10
// CSR with CN=<mac> and IP SANs = <ips>. Returns the CSR in PEM form.
bool GenerateEnrollmentCsr(const std::string& mac,
                           const std::vector<std::string>& ips,
                           std::string& csrPem,
                           std::string& err);

// Install the NAS-issued host certificate (PEM) linking it to the key created by
// GenerateEnrollmentCsr, and install the CA (PEM) into LocalMachine\Root.
bool InstallHostCertificate(const std::string& certPem,
                            const std::string& caPem,
                            std::string& err);

// Locate an installed host certificate whose CN == mac in LocalMachine\My.
// On success sets thumbprint (hex, no spaces).
bool FindHostCertificate(const std::string& mac, std::string& thumbprint);

// Remove the host certificate (and key association) for the given MAC.
bool DeleteHostCertificate(const std::string& mac);

// Return true if the host certificate (CN==mac) is present and currently valid
// (not expired); used by the service state machine to decide enroll vs. register.
bool HasValidHostCertificate(const std::string& mac);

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
