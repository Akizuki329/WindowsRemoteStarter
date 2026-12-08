// Read the certificate selected by the Windows RDP listener. Only its public
// digest leaves the machine, in the service's authenticated registration.
#include <windows.h>
#include <wincrypt.h>
#include <wbemidl.h>
#include <wrl/client.h>
#include <comdef.h>
#include <string>

namespace wrs {
using Microsoft::WRL::ComPtr;

std::string ReadRdpFingerprint() {
    ComPtr<IWbemLocator> locator;
    ComPtr<IWbemServices> services;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(locator.GetAddressOf()))) ||
        FAILED(locator->ConnectServer(_bstr_t(L"ROOT\\CIMV2\\TerminalServices"),
                                      nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
                                      nullptr, nullptr, services.GetAddressOf())))
        return {};
    if (FAILED(CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
                                 nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                 RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE)))
        return {};
    ComPtr<IEnumWbemClassObject> rows;
    if (FAILED(services->ExecQuery(_bstr_t(L"WQL"),
            _bstr_t(L"SELECT SSLCertificateSHA1Hash FROM Win32_TSGeneralSetting WHERE TerminalName='RDP-tcp'"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, rows.GetAddressOf())))
        return {};
    ULONG count = 0;
    ComPtr<IWbemClassObject> row;
    if (rows->Next(3000, 1, row.GetAddressOf(), &count) != WBEM_S_NO_ERROR || count != 1)
        return {};
    _variant_t value;
    if (FAILED(row->Get(L"SSLCertificateSHA1Hash", 0, &value, nullptr, nullptr)) ||
        value.vt != VT_BSTR || !value.bstrVal)
        return {};
    BYTE hash[20];
    DWORD size = sizeof(hash);
    if (!CryptStringToBinaryW(value.bstrVal, 0, CRYPT_STRING_HEX, hash, &size, nullptr, nullptr) ||
        size != sizeof(hash))
        return {};
    CRYPT_HASH_BLOB lookup{size, hash};
    for (auto name : {L"Remote Desktop", L"MY"}) {
        HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG, name);
        if (!store) continue;
        PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0, CERT_FIND_SHA1_HASH, &lookup, nullptr);
        BYTE digest[32];
        DWORD length = sizeof(digest);
        bool ok = cert && CryptHashCertificate2(L"SHA256", 0, nullptr, cert->pbCertEncoded,
                                                cert->cbCertEncoded, digest, &length);
        if (cert) CertFreeCertificateContext(cert);
        CertCloseStore(store, 0);
        if (ok && length == sizeof(digest)) {
            constexpr char hex[] = "0123456789abcdef";
            std::string fingerprint;
            for (BYTE b : digest) { fingerprint += hex[b >> 4]; fingerprint += hex[b & 15]; }
            return fingerprint;
        }
    }
    return {};
}
} // namespace wrs
