#include "wrs_crypto.h"

#include "wrs_util.h"

#include <windows.h>
#include <wincrypt.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/err.h>

#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "crypt32.lib")

namespace wrs::crypto {

namespace {

// ---------------------------------------------------------------------------
// minimal OpenSSL RAII wrappers
// ---------------------------------------------------------------------------
template <typename T, auto FreeFn>
struct OsslPtr {
    T* p = nullptr;
    OsslPtr() = default;
    explicit OsslPtr(T* v) : p(v) {}
    ~OsslPtr() { if (p) FreeFn(p); }
    T* get() const { return p; }
    T** put() { return &p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    OsslPtr(const OsslPtr&) = delete;
    OsslPtr& operator=(const OsslPtr&) = delete;
};

using EvpKeyPtr   = OsslPtr<EVP_PKEY, EVP_PKEY_free>;
using X509ReqPtr  = OsslPtr<X509_REQ, X509_REQ_free>;
using X509Ptr     = OsslPtr<X509, X509_free>;
using X509StorePtr = OsslPtr<X509_STORE, X509_STORE_free>;
using BioPtr      = OsslPtr<BIO, BIO_free>;
using Pkcs12Ptr   = OsslPtr<PKCS12, PKCS12_free>;

std::string OsslErr() {
    unsigned long e = ERR_get_error();
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return buf;
}

// Write a text file (UTF-8 bytes) to %ProgramData%\WRS\<name>.
bool WriteDataFile(const std::wstring& name, const std::string& content, std::string& err) {
    std::wstring path = GetDataDirectory() + L"\\" + name;
    if (WriteProtectedFile(path, content)) return true;
    err = "无法保存 " + WideToUtf8(name);
    return false;
}

// Save host cert/key + CA as PEM files for the OpenSSL-based reverse listener.
bool SavePemFiles(const std::string& certPem, const std::string& caPem, std::string& err) {
    if (!WriteDataFile(L"host-cert.pem", certPem, err)) return false;

    if (!caPem.empty() && !WriteDataFile(L"ca.pem", caPem, err)) return false;
    return true;
}

// Generate an ECDSA P-256 key pair.
EVP_PKEY* GenerateEcKey() {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!ctx) return nullptr;
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) {
        key = nullptr;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

// Build the SAN extension ("IP:a,IP:b,...") or nullptr when there are no IPs.
X509_EXTENSION* BuildSanExtension(const std::vector<std::string>& ips) {
    std::string conf;
    for (size_t i = 0; i < ips.size(); ++i) {
        std::string ip = Trim(ips[i]);
        if (ip.empty()) continue;
        if (!conf.empty()) conf += ",";
        conf += "IP:" + ip;
    }
    if (conf.empty()) return nullptr;
    return X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, conf.c_str());
}

std::string BioToString(BIO* bio) {
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    return std::string(data, (size_t)len);
}

// Build a PKCS#10 CSR (CN=mac, IP SANs) and sign it; returns PEM.
bool BuildCsr(const std::string& mac, const std::vector<std::string>& ips,
              EVP_PKEY* pkey, std::string& csrPem, std::string& err) {
    X509ReqPtr req(X509_REQ_new());
    if (!req) { err = "创建 X509_REQ 失败"; return false; }

    X509_REQ_set_version(req.get(), 0);

    X509_NAME* subj = X509_REQ_get_subject_name(req.get());
    if (X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                   (const unsigned char*)mac.c_str(), -1, -1, 0) != 1) {
        err = "设置 CN 失败"; return false;
    }

    if (X509_REQ_set_pubkey(req.get(), pkey) != 1) { err = "设置公钥失败"; return false; }

    X509_EXTENSION* san = BuildSanExtension(ips);
    if (san) {
        STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();
        if (exts) {
            sk_X509_EXTENSION_push(exts, san);
            X509_REQ_add_extensions(req.get(), exts);
            sk_X509_EXTENSION_free(exts);
        }
        X509_EXTENSION_free(san);
    }

    if (X509_REQ_sign(req.get(), pkey, EVP_sha256()) <= 0) { err = "CSR 签名失败: " + OsslErr(); return false; }

    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) { err = "CSR 编码失败"; return false; }
    csrPem = BioToString(bio.get());
    return true;
}

X509* PemToCert(const std::string& pem) {
    BioPtr bio(BIO_new_mem_buf(pem.data(), (int)pem.size()));
    return PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
}

// Validate the issued cert: chains to the supplied CA and CN == mac.
bool ValidateIssuedCert(const std::string& certPem, const std::string& caPem,
                        const std::string& mac, std::string& err) {
    X509Ptr cert(PemToCert(certPem));
    if (!cert) { err = "证书 PEM 解析失败"; return false; }
    X509Ptr ca(PemToCert(caPem));
    if (!ca) { err = "CA PEM 解析失败"; return false; }

    X509StorePtr store(X509_STORE_new());
    if (!store || X509_STORE_add_cert(store.get(), ca.get()) != 1) { err = "构建信任库失败"; return false; }

    X509_STORE_CTX* vctx = X509_STORE_CTX_new();
    if (!vctx) { err = "分配校验上下文失败"; return false; }
    bool ok = false;
    if (X509_STORE_CTX_init(vctx, store.get(), cert.get(), nullptr) == 1) {
        X509_STORE_CTX_set_purpose(vctx, X509_PURPOSE_SSL_CLIENT);
        ok = X509_verify_cert(vctx) == 1;
    }
    X509_STORE_CTX_free(vctx);
    if (!ok) { err = "证书链校验失败: " + OsslErr(); return false; }

    X509_NAME* subj = X509_get_subject_name(cert.get());
    char cn[256] = {};
    if (X509_NAME_get_text_by_NID(subj, NID_commonName, cn, sizeof(cn)) <= 0 ||
        _stricmp(cn, mac.c_str()) != 0) {
        err = "证书 CN 与 MAC 不一致: " + std::string(cn);
        return false;
    }
    return true;
}

// Import the issued cert + private key into LocalMachine\My via a transient PFX.
bool ImportCertWithKey(const std::string& certPem, EVP_PKEY* pkey, std::string& err) {
    X509Ptr cert(PemToCert(certPem));
    if (!cert) { err = "证书 PEM 解析失败"; return false; }

    Pkcs12Ptr p12(PKCS12_create("WRS", "WRSHost", pkey, cert.get(), nullptr,
                                0, 0, 0, 0, 0));
    if (!p12) { err = "构建 PFX 失败: " + OsslErr(); return false; }

    int len = i2d_PKCS12(p12.get(), nullptr);
    if (len <= 0) { err = "PFX 编码失败"; return false; }
    std::vector<BYTE> der((size_t)len);
    BYTE* p = der.data();
    i2d_PKCS12(p12.get(), &p);

    CRYPT_DATA_BLOB blob{ (DWORD)der.size(), der.data() };
    HCERTSTORE pfxStore = PFXImportCertStore(&blob, L"WRS", CRYPT_MACHINE_KEYSET);
    SecureZeroMemory(der.data(), der.size());
    if (!pfxStore) { err = "PFX 导入失败（错误 " + std::to_string(GetLastError()) + "）"; return false; }

    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
                                  CERT_SYSTEM_STORE_LOCAL_MACHINE, L"My");
    if (!my) { CertCloseStore(pfxStore, 0); err = "打开 MY 存储失败"; return false; }

    bool added = false;
    PCCERT_CONTEXT c = nullptr;
    while ((c = CertEnumCertificatesInStore(pfxStore, c)) != nullptr) {
        if (CertAddCertificateContextToStore(my, c, CERT_STORE_ADD_REPLACE_EXISTING, nullptr))
            added = true;
    }
    CertCloseStore(my, 0);
    CertCloseStore(pfxStore, 0);
    if (!added) { err = "证书写入 MY 存储失败"; return false; }
    return true;
}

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
bool EnrollAndInstall(const std::string& mac,
                      const std::vector<std::string>& ips,
                      EnrollSubmitFn submit,
                      std::string& err) {
    // 1. Generate ECDSA P-256 key pair.
    auto keyPath = GetDataDirectory() + L"\\host-key.pem";
    bool haveKeyFile = GetFileAttributesW(keyPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    EVP_PKEY* rawKey = nullptr;
    if (haveKeyFile) {
        // Keep file I/O inside the OpenSSL DLL rather than passing it a CRT FILE*.
        BioPtr existing(BIO_new_file(WideToUtf8(keyPath).c_str(), "rb"));
        auto noPassword = [](char*, int, int, void*) -> int { return -1; };
        if (existing) rawKey = PEM_read_bio_PrivateKey(existing.get(), nullptr, noPassword, nullptr);
        if (!rawKey) { err = "读取已有主机私钥失败: " + OsslErr(); return false; }
    } else if (GetLastError() == ERROR_FILE_NOT_FOUND) {
        rawKey = GenerateEcKey();
    }
    bool migrateKey = haveKeyFile && GetFileAttributesW((GetDataDirectory() + L"\\nas-control.sha256").c_str()) ==
                                      INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
    if (rawKey && (!haveKeyFile || migrateKey)) {
        BioPtr bio(BIO_new(BIO_s_mem()));
        char* bytes = nullptr;
        bool saved = bio && PEM_write_bio_PrivateKey(bio.get(), rawKey, nullptr, nullptr, 0, nullptr, nullptr) == 1;
        if (saved) {
            long n = BIO_get_mem_data(bio.get(), &bytes);
            saved = n > 0 && WriteProtectedFile(keyPath, std::string(bytes, n), migrateKey);
        }
        if (!saved) {
            EVP_PKEY_free(rawKey);
            err = "无法保存主机身份私钥";
            return false;
        }
    }
    EvpKeyPtr pkey(rawKey);
    if (!pkey) { err = "生成密钥对失败: " + OsslErr(); return false; }

    // 2. Build + sign CSR.
    std::string csrPem;
    if (!BuildCsr(mac, ips, pkey.get(), csrPem, err)) return false;

    // 3. Submit the CSR.
    std::string certPem, caPem, controlKey;
    if (!submit(csrPem, certPem, caPem, controlKey, err)) return false;
    if (!HasPemBlock(certPem, "CERTIFICATE")) { err = "签发响应缺少证书"; return false; }

    // 4. Validate chain + CN.
    if (!ValidateIssuedCert(certPem, caPem, mac, err)) return false;
    X509Ptr issued(PemToCert(certPem));
    if (!issued || X509_check_private_key(issued.get(), pkey.get()) != 1) {
        err = "签发证书与本机私钥不匹配";
        return false;
    }

    auto pinPath = GetDataDirectory() + L"\\nas-control.sha256";
    FILE* pinFile = _wfopen(pinPath.c_str(), L"rb");
    if (pinFile) {
        char pin[65]{};
        size_t n = fread(pin, 1, sizeof(pin), pinFile);
        fclose(pinFile);
        if (n != controlKey.size() || memcmp(pin, controlKey.data(), n) != 0) {
            err = "NAS 控制公钥已更改，请核实并在本机重新配对";
            return false;
        }
    } else if (errno != ENOENT || !WriteProtectedFile(pinPath, controlKey, false)) {
        err = "无法读取 NAS 控制公钥";
        return false;
    }
    // 5. Remove any previous cert with the same CN (re-enrollment / CA rotation
    //    would otherwise leave multiple certs sharing one CN), install the CA, and
    //    import the new cert + key into LocalMachine\My.
    DeleteHostCertificate(mac);
    if (!caPem.empty() && !InstallCaToRoot(caPem, err))
        Log(LogLevel::Warn, "CA 安装到受信任根失败: %s", err.c_str());
    if (!ImportCertWithKey(certPem, pkey.get(), err)) return false;

    // 6. Persist cert/key/CA as PEM for the OpenSSL reverse listener.
    return SavePemFiles(certPem, caPem, err);
}

bool HasListenerCertificate(const std::string& mac) {
    std::wstring dir = GetDataDirectory();
    for (const wchar_t* name : { L"host-cert.pem", L"host-key.pem", L"ca.pem", L"nas-control.sha256" }) {
        if (GetFileAttributesW((dir + L"\\" + name).c_str()) == INVALID_FILE_ATTRIBUTES)
            return false;
    }
    BioPtr file(BIO_new_file(WideToUtf8(dir + L"\\host-cert.pem").c_str(), "rb"));
    if (!file) return false;
    X509Ptr cert(PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr));
    if (!cert) return false;
    char cn[18]{};
    if (X509_NAME_get_text_by_NID(X509_get_subject_name(cert.get()), NID_commonName,
                                 cn, sizeof(cn)) != 17 || _stricmp(cn, mac.c_str()) != 0)
        return false;
    return true;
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
