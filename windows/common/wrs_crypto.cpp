#include "wrs_crypto.h"

#include "wrs_util.h"

#include <windows.h>
#include <wincrypt.h>
#include <comdef.h>
#include <objbase.h>
#include <cstdio>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "crypt32.lib")

// CertEnroll COM type library (C:\Windows\System32\certEnroll.dll, registered).
#import "certEnroll.dll" no_namespace named_guids

namespace wrs::crypto {

namespace {

// Key container (fixed name so GUI and service share one host identity).
constexpr wchar_t kKeyContainer[] = L"WRSHostKey";
constexpr wchar_t kKeyProvider[] = L"Microsoft Software Key Storage Provider";

void EnsureCom() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    (void)hr; // S_OK / S_FALSE / RPC_E_CHANGED_MODE are all acceptable
}

std::string HrMsg(HRESULT hr) {
    std::string s = WideToUtf8(_com_error(hr).ErrorMessage());
    char buf[32];
    std::snprintf(buf, sizeof(buf), " (0x%08X)", static_cast<unsigned>(hr));
    return s + buf;
}

bool Check(HRESULT hr, const char* what, std::string& err) {
    if (SUCCEEDED(hr)) return true;
    err = std::string(what) + " 失败: " + HrMsg(hr);
    return false;
}

// Run a throwing #import wrapper and swallow the error (best-effort ops such as
// Delete() when the key container does not exist yet).
template <typename Fn>
void TryIgnore(Fn&& fn) noexcept {
    try { fn(); } catch (...) {}
}

// Configure + create/open the host private key in the fixed machine container.
// When `create` is true, any prior key in the container is removed first.
bool OpenOrCreateKey(bool create, IX509PrivateKeyPtr& out, std::string& err) {
    EnsureCom();
    try {
        HRESULT hr = out.CreateInstance(__uuidof(CX509PrivateKey));
        if (FAILED(hr)) { err = "创建 IX509PrivateKey 失败: " + HrMsg(hr); return false; }

        out->put_ProviderName(_bstr_t(kKeyProvider));
        out->put_ContainerName(_bstr_t(kKeyContainer));
        out->put_MachineContext(VARIANT_TRUE);
        out->put_LegacyCsp(VARIANT_FALSE);
        out->put_Silent(VARIANT_TRUE);
        out->put_KeySpec(XCN_AT_SIGNATURE);
        out->put_ExportPolicy(XCN_NCRYPT_ALLOW_EXPORT_NONE);
        out->put_KeyUsage(XCN_NCRYPT_ALLOW_SIGNING_FLAG);

        IObjectIdPtr pAlg;
        hr = pAlg.CreateInstance(__uuidof(CObjectId));
        if (SUCCEEDED(hr)) {
            pAlg->InitializeFromAlgorithmName(XCN_CRYPT_PUBKEY_ALG_OID_GROUP_ID,
                                              XCN_CRYPT_OID_INFO_PUBKEY_ANY,
                                              AlgorithmFlagsNone, _bstr_t(L"ECDSA_P256"));
            out->put_Algorithm(pAlg);
        }

        if (create) {
            // Idempotent: reuse an existing key in the fixed container, else create.
            if (SUCCEEDED(out->raw_Open())) return true;
            TryIgnore([&] { out->raw_Delete(); }); // clear any partial key
            hr = out->raw_Create();
            if (FAILED(hr)) { err = "创建密钥对失败: " + HrMsg(hr); return false; }
        } else {
            hr = out->raw_Open();
            if (FAILED(hr)) { err = "打开密钥对失败: " + HrMsg(hr); return false; }
        }
        return true;
    } catch (const _com_error& e) {
        err = std::string(create ? "创建密钥对失败: " : "打开密钥对失败: ") + HrMsg(e.Error());
        return false;
    }
}

std::vector<std::string> NonEmptyIps(const std::vector<std::string>& ips) {
    std::vector<std::string> out;
    for (const auto& ip : ips) {
        std::string t = Trim(ip);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// PEM helpers
// ---------------------------------------------------------------------------
std::string PemToBase64(const std::string& pem, const char* label) {
    std::string begin = std::string("-----BEGIN ") + label + "-----";
    std::string end = std::string("-----END ") + label + "-----";
    size_t b = pem.find(begin);
    if (b == std::string::npos) return {};
    b += begin.size();
    size_t e = pem.find(end, b);
    if (e == std::string::npos) return {};
    std::string body = pem.substr(b, e - b);
    std::string out;
    out.reserve(body.size());
    for (char c : body) {
        if (c != '\r' && c != '\n' && c != ' ' && c != '\t') out += c;
    }
    return out;
}

bool HasPemBlock(const std::string& pem, const char* label) {
    return pem.find(std::string("-----BEGIN ") + label + "-----") != std::string::npos;
}

// ---------------------------------------------------------------------------
// enrollment
// ---------------------------------------------------------------------------
bool GenerateEnrollmentCsr(const std::string& mac,
                           const std::vector<std::string>& ips,
                           std::string& csrPem,
                           std::string& err) {
    EnsureCom();
    csrPem.clear();

    try {
        IX509PrivateKeyPtr pKey;
        if (!OpenOrCreateKey(true, pKey, err)) return false;

        IX509CertificateRequestPkcs10Ptr pCsr;
        HRESULT hr = pCsr.CreateInstance(__uuidof(CX509CertificateRequestPkcs10));
        if (!Check(hr, "创建 IX509CertificateRequestPkcs10", err)) return false;

        pCsr->InitializeFromPrivateKey(ContextMachine, pKey, L"");

        // Subject CN = MAC.
        IX500DistinguishedNamePtr pDn;
        hr = pDn.CreateInstance(__uuidof(CX500DistinguishedName));
        if (!Check(hr, "创建 IX500DistinguishedName", err)) return false;
        std::wstring subject = L"CN=" + Utf8ToWide(mac);
        pDn->Encode(_bstr_t(subject.c_str()), XCN_CERT_NAME_STR_COMMA_FLAG);
        pCsr->put_Subject(pDn);

        // IP SAN extension (optional; NAS falls back to the ips field when absent).
        auto ipList = NonEmptyIps(ips);
        if (!ipList.empty()) {
            IX509ExtensionAlternativeNamesPtr pAlt;
            hr = pAlt.CreateInstance(__uuidof(CX509ExtensionAlternativeNames));
            if (Check(hr, "创建 IX509ExtensionAlternativeNames", err)) {
                IAlternativeNamesPtr pNames;
                hr = pNames.CreateInstance(__uuidof(CAlternativeNames));
                if (Check(hr, "创建 IAlternativeNames", err)) {
                    for (const auto& ip : ipList) {
                        IAlternativeNamePtr pName;
                        if (FAILED(pName.CreateInstance(__uuidof(CAlternativeName)))) continue;
                        std::wstring wip = Utf8ToWide(ip);
                        pName->InitializeFromString(XCN_CERT_ALT_NAME_IP_ADDRESS, _bstr_t(wip.c_str()));
                        pNames->Add(pName);
                    }
                    pAlt->InitializeEncode(pNames);
                    IX509ExtensionsPtr exts;
                    pCsr->get_X509Extensions(&exts);
                    if (exts) exts->Add(pAlt);
                }
            }
        }

        BSTR b64 = nullptr;
        pCsr->get_RawData(XCN_CRYPT_STRING_BASE64, &b64);
        std::string raw = WideToUtf8(b64 ? b64 : L"");
        if (b64) SysFreeString(b64);

        // Wrap into 64-column PEM.
        std::string body;
        body.reserve(raw.size() + raw.size() / 64 + 2);
        for (size_t i = 0; i < raw.size(); i += 64) {
            if (i) body += '\n';
            body += raw.substr(i, 64);
        }
        csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + body +
                 "\n-----END CERTIFICATE REQUEST-----\n";
        return true;
    } catch (const _com_error& e) {
        err = "生成 CSR 失败: " + HrMsg(e.Error());
        return false;
    }
}

// ---------------------------------------------------------------------------
// install
// ---------------------------------------------------------------------------
namespace {

bool InstallCaToRoot(const std::string& caPem, std::string& err) {
    std::string b64 = PemToBase64(caPem, "CERTIFICATE");
    std::vector<uint8_t> der;
    if (b64.empty() || !Base64Decode(b64, der)) { err = "CA 证书 PEM 解析失败"; return false; }
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), (DWORD)der.size());
    if (!ctx) { err = "创建 CA 证书上下文失败"; return false; }
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    bool ok = false;
    if (store) {
        ok = CertAddCertificateContextToStore(store, ctx, CERT_STORE_ADD_REPLACE_EXISTING, nullptr) != FALSE;
        CertCloseStore(store, 0);
    }
    CertFreeCertificateContext(ctx);
    if (!ok) err = "CA 证书写入受信任根失败";
    return ok;
}

} // namespace

bool InstallHostCertificate(const std::string& certPem, const std::string& caPem, std::string& err) {
    EnsureCom();

    // Install CA first so chain validation can succeed.
    if (!caPem.empty()) InstallCaToRoot(caPem, err); // best effort; log by caller

    try {
        IX509PrivateKeyPtr pKey;
        // Prefer opening the existing key; create only if it vanished.
        if (!OpenOrCreateKey(false, pKey, err)) {
            if (!OpenOrCreateKey(true, pKey, err)) return false;
        }

        IX509CertificateRequestPkcs10Ptr pCsr;
        HRESULT hr = pCsr.CreateInstance(__uuidof(CX509CertificateRequestPkcs10));
        if (!Check(hr, "创建 CSR 对象", err)) return false;
        pCsr->InitializeFromPrivateKey(ContextMachine, pKey, L"");

        IX509EnrollmentPtr pEnroll;
        hr = pEnroll.CreateInstance(__uuidof(CX509Enrollment));
        if (!Check(hr, "创建 IX509Enrollment", err)) return false;
        pEnroll->InitializeFromRequest(pCsr);

        std::string b64 = PemToBase64(certPem, "CERTIFICATE");
        if (b64.empty()) { err = "主机证书 PEM 解析失败"; return false; }
        std::wstring b64w = Utf8ToWide(b64);

        pEnroll->InstallResponse((InstallResponseRestrictionFlags)(AllowNoOutstandingRequest | AllowUntrustedCertificate | AllowUntrustedRoot),
                                 _bstr_t(b64w.c_str()), XCN_CRYPT_STRING_BASE64, _bstr_t(L""));
        return true;
    } catch (const _com_error& e) {
        err = "安装主机证书失败: " + HrMsg(e.Error());
        return false;
    }
}

// ---------------------------------------------------------------------------
// store queries
// ---------------------------------------------------------------------------
bool FindHostCertificate(const std::string& mac, std::string& thumbprint) {
    thumbprint.clear();
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
    if (!store) return false;

    std::wstring want = Utf8ToWide(mac);
    bool found = false;
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        wchar_t cn[256] = {};
        if (CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn, _countof(cn)) > 1 &&
            _wcsicmp(cn, want.c_str()) == 0) {
            BYTE hash[20];
            DWORD len = sizeof(hash);
            if (CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash, &len)) {
                char hex[41];
                for (DWORD i = 0; i < len; ++i) std::snprintf(hex + i * 2, 3, "%02X", hash[i]);
                hex[40] = 0;
                thumbprint = hex;
                found = true;
            }
            break;
        }
    }
    CertCloseStore(store, 0);
    return found;
}

bool HasValidHostCertificate(const std::string& mac) {
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
    if (!store) return false;

    std::wstring want = Utf8ToWide(mac);
    bool found = false;
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        wchar_t cn[256] = {};
        if (CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn, _countof(cn)) > 1 &&
            _wcsicmp(cn, want.c_str()) == 0) {
            found = (CertVerifyTimeValidity(nullptr, ctx->pCertInfo) == 0);
            break;
        }
    }
    CertCloseStore(store, 0);
    return found;
}

namespace {

std::vector<BYTE> HexToBytesLocal(const std::string& hex) {
    std::vector<BYTE> out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back((BYTE)((hi << 4) | lo));
    }
    return out;
}

PCCERT_CONTEXT OpenCertByThumbprint(const wchar_t* storeName, const std::string& thumbprint) {
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, storeName);
    if (!store) return nullptr;
    PCCERT_CONTEXT out = nullptr;
    std::vector<BYTE> hash = HexToBytesLocal(thumbprint);
    if (!hash.empty()) {
        CRYPT_HASH_BLOB blob{};
        blob.pbData = hash.data();
        blob.cbData = (DWORD)hash.size();
        PCCERT_CONTEXT found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0,
                                                          CERT_FIND_SHA1_HASH, &blob, nullptr);
        if (found) out = CertDuplicateCertificateContext(found);
    }
    CertCloseStore(store, 0);
    return out;
}

} // namespace

bool OpenHostAndCa(const std::string& hostThumbprint,
                   PCCERT_CONTEXT& hostCert,
                   PCCERT_CONTEXT& caCert) {
    hostCert = nullptr;
    caCert = nullptr;
    PCCERT_CONTEXT host = OpenCertByThumbprint(L"My", hostThumbprint);
    if (!host) return false;

    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                    CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    PCCERT_CONTEXT ca = nullptr;
    if (root) {
        PCCERT_CONTEXT c = nullptr;
        while ((c = CertEnumCertificatesInStore(root, c)) != nullptr) {
            DWORD flags = 0;
            if (CertVerifySubjectCertificateContext(host, c, &flags)) {
                ca = CertDuplicateCertificateContext(c);
                break;
            }
        }
        CertCloseStore(root, 0);
    }
    if (!ca) { CertFreeCertificateContext(host); return false; }

    hostCert = host;
    caCert = ca;
    return true;
}

bool DeleteHostCertificate(const std::string& mac) {
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                     CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
    if (!store) return false;

    std::wstring want = Utf8ToWide(mac);
    bool deleted = false;
    PCCERT_CONTEXT ctx = nullptr;
    while ((ctx = CertEnumCertificatesInStore(store, ctx)) != nullptr) {
        wchar_t cn[256] = {};
        if (CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, cn, _countof(cn)) > 1 &&
            _wcsicmp(cn, want.c_str()) == 0) {
            deleted = CertDeleteCertificateFromStore(ctx) != FALSE;
            break;
        }
    }
    CertCloseStore(store, 0);
    return deleted;
}

} // namespace wrs::crypto
