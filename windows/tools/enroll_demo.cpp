// Minimal enrollment demo: generate key+CSR step by step (printing every HRESULT),
// submit to the NAS, and (if approved) install the certificate.
// Run as administrator. Usage: enroll_demo.exe <nas_url>  (default https://192.168.1.220:8443)
#include "wrs_json.h"
#include "wrs_http.h"
#include "wrs_util.h"
#include "wrs_crypto.h"
#include "wrs_protocol.h"

#include <windows.h>
#include <wincrypt.h>
#include <ws2tcpip.h>
#include <comdef.h>
#include <objbase.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#import "certEnroll.dll" no_namespace named_guids

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// Run one step; prints OK or the HRESULT, returns false on failure.
template <typename Fn>
bool Step(const char* name, Fn&& fn) {
    try {
        HRESULT hr = fn();
        if (FAILED(hr)) { printf("  %-30s -> 0x%08X\n", name, (unsigned)hr); return false; }
        printf("  %-30s -> OK\n", name);
        return true;
    } catch (const _com_error& e) {
        printf("  %-30s -> 0x%08X (throw)\n", name, (unsigned)e.Error());
        return false;
    }
}

static std::string WrapPem(const std::string& raw, const char* label) {
    std::string body;
    for (size_t i = 0; i < raw.size(); i += 64) { if (i) body += '\n'; body += raw.substr(i, 64); }
    return std::string("-----BEGIN ") + label + "-----\n" + body + "\n-----END " + label + "-----\n";
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    std::string nasUrl = (argc > 1) ? argv[1] : "https://192.168.1.220:8443";
    std::string mac = wrs::GetPrimaryMacAddress();
    auto ips = wrs::GetLocalIPv4s();

    printf("MAC: %s\nIPs:", mac.c_str());
    for (auto& ip : ips) printf(" %s", ip.c_str());
    printf("\nNAS: %s\n", nasUrl.c_str());

    try {
        // ---------- 1. private key ----------
        std::wstring container = L"WRSDemo" + std::to_wstring(GetTickCount64());
        printf("[1] 创建密钥对 (容器名 %ls)\n", container.c_str());
        IX509PrivateKeyPtr pKey;
        if (!Step("CreateInstance key", [&] { return pKey.CreateInstance(__uuidof(CX509PrivateKey)); })) return 1;
        Step("put_ProviderName", [&] { return pKey->put_ProviderName(_bstr_t(L"Microsoft Software Key Storage Provider")); });
        Step("put_ContainerName", [&] { return pKey->put_ContainerName(_bstr_t(container.c_str())); });
        Step("put_MachineContext", [&] { return pKey->put_MachineContext(VARIANT_TRUE); });
        Step("put_LegacyCsp", [&] { return pKey->put_LegacyCsp(VARIANT_FALSE); });
        Step("put_Silent", [&] { return pKey->put_Silent(VARIANT_TRUE); });
        Step("put_KeySpec", [&] { return pKey->put_KeySpec(XCN_AT_SIGNATURE); });

        IObjectIdPtr pAlg;
        if (Step("CreateInstance OID", [&] { return pAlg.CreateInstance(__uuidof(CObjectId)); })) {
            Step("InitFromAlgorithmName", [&] { return pAlg->raw_InitializeFromAlgorithmName(XCN_CRYPT_PUBKEY_ALG_OID_GROUP_ID, XCN_CRYPT_OID_INFO_PUBKEY_ANY, AlgorithmFlagsNone, _bstr_t(L"ECDSA_P256")); });
            Step("put_Algorithm", [&] { return pKey->put_Algorithm(pAlg); });
        }
        Step("raw_Delete(ignore)", [&] { pKey->raw_Delete(); return S_OK; });
        if (!Step("Create key", [&] { return pKey->raw_Create(); })) return 1;

        // ---------- 2. CSR ----------
        printf("[2] 构建 CSR (CN=%s)\n", mac.c_str());
        IX509CertificateRequestPkcs10Ptr pCsr;
        if (!Step("CreateInstance CSR", [&] { return pCsr.CreateInstance(__uuidof(CX509CertificateRequestPkcs10)); })) return 1;
        if (!Step("InitializeFromPrivateKey", [&] { return pCsr->raw_InitializeFromPrivateKey(ContextMachine, pKey, _bstr_t(L"")); })) return 1;

        IX500DistinguishedNamePtr pDn;
        Step("CreateInstance DN", [&] { return pDn.CreateInstance(__uuidof(CX500DistinguishedName)); });
        std::wstring subject = L"CN=" + wrs::Utf8ToWide(mac);
        Step("Encode DN", [&] { return pDn->raw_Encode(_bstr_t(subject.c_str()), XCN_CERT_NAME_STR_COMMA_FLAG); });
        Step("put_Subject", [&] { return pCsr->put_Subject(pDn); });

        if (!ips.empty()) {
            IX509ExtensionAlternativeNamesPtr pAlt;
            if (Step("CreateInstance AltExt", [&] { return pAlt.CreateInstance(__uuidof(CX509ExtensionAlternativeNames)); })) {
                IAlternativeNamesPtr pNames;
                if (Step("CreateInstance AltNames", [&] { return pNames.CreateInstance(__uuidof(CAlternativeNames)); })) {
                    for (auto& ip : ips) {
                        unsigned char ipb[16]; int iplen = 0;
                        IN_ADDR a4{}; IN6_ADDR a6{};
                        if (InetPtonA(AF_INET, ip.c_str(), &a4) == 1) { memcpy(ipb, &a4, 4); iplen = 4; }
                        else if (InetPtonA(AF_INET6, ip.c_str(), &a6) == 1) { memcpy(ipb, &a6, 16); iplen = 16; }
                        if (iplen == 0) continue;
                        IAlternativeNamePtr pName;
                        if (!Step("CreateInstance AltName", [&] { return pName.CreateInstance(__uuidof(CAlternativeName)); })) continue;
                        std::string b64 = wrs::Base64Encode(ipb, iplen);
                        Step("InitFromRawData(IP)", [&] { return pName->raw_InitializeFromRawData(XCN_CERT_ALT_NAME_IP_ADDRESS, XCN_CRYPT_STRING_BASE64, _bstr_t(wrs::Utf8ToWide(b64).c_str())); });
                        Step("AltNames.Add", [&] { return pNames->raw_Add(pName); });
                    }
                    Step("AltExt.InitializeEncode", [&] { return pAlt->raw_InitializeEncode(pNames); });
                    IX509ExtensionsPtr exts;
                    Step("get_X509Extensions", [&] { return pCsr->get_X509Extensions(&exts); });
                    if (exts) Step("exts.Add", [&] { return exts->raw_Add(pAlt); });
                }
            }
        }

        BSTR b64 = nullptr;
        if (!Step("get_RawData", [&] { return pCsr->get_RawData(XCN_CRYPT_STRING_BASE64, &b64); })) return 1;
        std::string csrPem = WrapPem(wrs::WideToUtf8(b64 ? b64 : L""), "CERTIFICATE REQUEST");
        SysFreeString(b64);
        printf("  CSR OK (%zu bytes)\n", csrPem.size());

        // ---------- 3. submit to NAS ----------
        printf("[3] 提交申请到 %s\n", nasUrl.c_str());
        wrs::json::Value body = wrs::json::Value::MakeObject();
        body.set("protocol", wrs::json::Value::IntVal(1));
        body.set("mac", wrs::json::Value::StrVal(mac));
        body.set("hostname", wrs::json::Value::StrVal(wrs::GetHostname()));
        body.set("csr_pem", wrs::json::Value::StrVal(csrPem));
        wrs::json::Value arr = wrs::json::Value::MakeArray();
        for (auto& ip : ips) arr.push_back(wrs::json::Value::StrVal(ip));
        body.set("ips", std::move(arr));

        auto r = wrs::http::PostJson(nasUrl, "/api/v1/hosts/enroll", body.Dump(),
                                     /*verifyServerCert=*/false, /*clientCert=*/"", wrs::kEnrollTimeoutMs);
        printf("  HTTP status=%ld, transport=%s\n", r.status, r.ok ? "ok" : "FAIL");
        if (!r.ok) { printf("  transport error: %s\n", r.error.c_str()); return 1; }
        printf("  响应体:\n%s\n", r.body.c_str());

        wrs::json::Value v; std::string perr;
        if (!wrs::json::Value::Parse(r.body, v, &perr)) { printf("  解析失败: %s\n", perr.c_str()); return 1; }
        std::string state = v["state"].isString() ? v["state"].asString() : "(none)";
        printf("  state = %s\n", state.c_str());

        // ---------- 4. install if approved ----------
        if (state == "approved") {
            printf("[4] 已批准，安装证书\n");
            std::string certPem = v["cert_pem"].asString();
            std::string caPem = v["ca_pem"].asString();
            IX509EnrollmentPtr pEnroll;
            if (!Step("CreateInstance Enroll", [&] { return pEnroll.CreateInstance(__uuidof(CX509Enrollment)); })) return 1;
            Step("InitializeFromRequest", [&] { return pEnroll->raw_InitializeFromRequest(pCsr); });
            std::string cb64 = wrs::crypto::PemToBase64(certPem, "CERTIFICATE");
            Step("InstallResponse", [&] { return pEnroll->raw_InstallResponse((InstallResponseRestrictionFlags)(AllowNoOutstandingRequest | AllowUntrustedCertificate | AllowUntrustedRoot), _bstr_t(wrs::Utf8ToWide(cb64).c_str()), XCN_CRYPT_STRING_BASE64, _bstr_t(L"")); });
            printf("  安装完成\n");
        } else {
            printf("  (非 approved，未安装。请在 NAS 前端批准后重跑本 demo)\n");
        }
        return 0;
    } catch (const _com_error& e) {
        printf("UNCAUGHT COM: 0x%08X\n", (unsigned)e.Error());
        return 2;
    }
}
