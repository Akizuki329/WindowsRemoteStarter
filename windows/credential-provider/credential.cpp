#include "credential.h"
#include "pipe_client.h"
#include "wrs_cp.h"

#include <wincred.h>
#include <ntsecapi.h>

#include <string>
#include <cstring>
#include <cwchar>

#pragma comment(lib, "credui.lib")
#pragma comment(lib, "secur32.lib")

namespace {

// Retrieve the "Negotiate" authentication package id (the CP sample uses this,
// not 0, for ulAuthenticationPackage).
ULONG GetNegotiatePackage() {
    ULONG pkg = 0;
    HANDLE lsa = nullptr;
    if (LsaConnectUntrusted(&lsa) == 0) {
        char name[] = "Negotiate";
        LSA_STRING lsaname;
        lsaname.Buffer = name;
        lsaname.Length = (USHORT)strlen(name);
        lsaname.MaximumLength = lsaname.Length + 1;
        LsaLookupAuthenticationPackage(lsa, &lsaname, &pkg);
        LsaDeregisterLogonProcess(lsa);
    }
    return pkg;
}

} // namespace

CCredential::CCredential() = default;

CCredential::~CCredential() {
    if (_pcpce) _pcpce->Release();
}

ULONG CCredential::AddRef() { return InterlockedIncrement(&_cRef); }

ULONG CCredential::Release() {
    long c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

HRESULT CCredential::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
        *ppv = static_cast<ICredentialProviderCredential*>(this);
    } else {
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
}

HRESULT CCredential::Advise(ICredentialProviderCredentialEvents* pcpce) {
    if (_pcpce) _pcpce->Release();
    _pcpce = pcpce;
    if (_pcpce) _pcpce->AddRef();
    return S_OK;
}

HRESULT CCredential::UnAdvise() {
    if (_pcpce) { _pcpce->Release(); _pcpce = nullptr; }
    return S_OK;
}

HRESULT CCredential::SetSelected(BOOL* pbAutoLogon) {
    if (pbAutoLogon) *pbAutoLogon = TRUE;   // auto-submit this credential
    return S_OK;
}
HRESULT CCredential::SetDeselected() { return S_OK; }

HRESULT CCredential::GetFieldState(DWORD, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                   CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) {
    if (!pcpfs || !pcpfis) return E_POINTER;
    *pcpfs = CPFS_HIDDEN;
    *pcpfis = CPFIS_NONE;
    return S_OK;
}

HRESULT CCredential::GetStringValue(DWORD, LPWSTR* ppwsz) {
    if (!ppwsz) return E_POINTER;
    *ppwsz = nullptr;
    return E_INVALIDARG;
}

HRESULT CCredential::GetSubmitButtonValue(DWORD, DWORD* pdwAdjacentTo) {
    if (!pdwAdjacentTo) return E_POINTER;
    *pdwAdjacentTo = 0;
    return E_INVALIDARG;
}

HRESULT CCredential::SetStringValue(DWORD, LPCWSTR) { return E_NOTIMPL; }
HRESULT CCredential::GetBitmapValue(DWORD, HBITMAP*) { return E_NOTIMPL; }
HRESULT CCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }
HRESULT CCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
HRESULT CCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }
HRESULT CCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
HRESULT CCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
HRESULT CCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

HRESULT CCredential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                      CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                      LPWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) {
    if (!pcpgsr || !pcpcs) return E_POINTER;

    std::wstring user, pass;
    uint32_t sequence = 0;
    if (!wrs::cp::State().Get(user, pass, sequence) || user.empty()) {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // Build a packed KerbInteractiveUnlockLogon (Microsoft sample format):
    // UNICODE_STRING.Buffer holds a BYTE OFFSET into the blob, not a real pointer;
    // strings are NOT null-terminated (Length == MaximumLength == bytes).
    const std::wstring domain = L".";
    size_t domBytes = domain.size() * sizeof(wchar_t);
    size_t userBytes = user.size() * sizeof(wchar_t);
    size_t passBytes = pass.size() * sizeof(wchar_t);
    size_t total = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + domBytes + userBytes + passBytes;

    KERB_INTERACTIVE_UNLOCK_LOGON* pkil =
        static_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(CoTaskMemAlloc(total));
    if (!pkil) return E_OUTOFMEMORY;
    SecureZeroMemory(pkil, total);

    pkil->Logon.MessageType = KerbInteractiveLogon;
    // pkil->LogonId already {0,0} from SecureZeroMemory.

    BYTE* cur = reinterpret_cast<BYTE*>(pkil + 1);
    pkil->Logon.LogonDomainName.Length = (USHORT)domBytes;
    pkil->Logon.LogonDomainName.MaximumLength = (USHORT)domBytes;
    pkil->Logon.LogonDomainName.Buffer = reinterpret_cast<PWSTR>((size_t)(cur - reinterpret_cast<BYTE*>(pkil)));
    memcpy(cur, domain.c_str(), domBytes);
    cur += domBytes;

    pkil->Logon.UserName.Length = (USHORT)userBytes;
    pkil->Logon.UserName.MaximumLength = (USHORT)userBytes;
    pkil->Logon.UserName.Buffer = reinterpret_cast<PWSTR>((size_t)(cur - reinterpret_cast<BYTE*>(pkil)));
    memcpy(cur, user.c_str(), userBytes);
    cur += userBytes;

    pkil->Logon.Password.Length = (USHORT)passBytes;
    pkil->Logon.Password.MaximumLength = (USHORT)passBytes;
    pkil->Logon.Password.Buffer = reinterpret_cast<PWSTR>((size_t)(cur - reinterpret_cast<BYTE*>(pkil)));
    memcpy(cur, pass.c_str(), passBytes);

    pcpcs->ulAuthenticationPackage = GetNegotiatePackage();
    pcpcs->clsidCredentialProvider = CLSID_WRSProvider;
    pcpcs->cbSerialization = (DWORD)total;
    pcpcs->rgbSerialization = reinterpret_cast<BYTE*>(pkil);

    // One-shot: consume the password so a failed attempt cannot loop forever.
    wrs::cp::State().Clear();

    _submittedSequence = sequence;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

HRESULT CCredential::ReportResult(NTSTATUS ntsStatus, NTSTATUS, LPWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) {
    // Always clear (success or failure); on failure hide the tile from now on.
    if (ntsStatus != 0) {
        wrs::cp::State().RecordFailure();
        wrs::cp::ReportLoginFailure(_submittedSequence);
    }
    _submittedSequence = 0;
    wrs::cp::State().Clear();
    return S_OK;
}
