#include "credential.h"
#include "pipe_client.h"
#include "wrs_cp.h"

#include <wincred.h>
#include <ntsecapi.h>

#include <string>
#include <cstring>
#include <cwchar>

#pragma comment(lib, "credui.lib")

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
    if (!wrs::cp::State().Get(user, pass) || user.empty()) {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // Normalize to a down-level logon name: a bare local username -> ".\user"
    // (CredPackAuthenticationBuffer expects domain\user or UPN).
    std::wstring logonUser = user;
    if (logonUser.find(L'\\') == std::wstring::npos && logonUser.find(L'@') == std::wstring::npos)
        logonUser = L".\\" + logonUser;

    // Pack username+password into a protected credential buffer (KERB blob).
    DWORD size = 0;
    if (!CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS,
                                       const_cast<LPWSTR>(logonUser.c_str()),
                                       const_cast<LPWSTR>(pass.c_str()),
                                       nullptr, &size) || size == 0) {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    BYTE* packed = static_cast<BYTE*>(CoTaskMemAlloc(size));
    if (!packed) return E_OUTOFMEMORY;
    if (!CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS,
                                       const_cast<LPWSTR>(logonUser.c_str()),
                                       const_cast<LPWSTR>(pass.c_str()),
                                       packed, &size)) {
        CoTaskMemFree(packed);
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // Return the packed KERB blob directly (Winlogon frees rgbSerialization).
    pcpcs->ulAuthenticationPackage = 0;
    pcpcs->clsidCredentialProvider = CLSID_WRSProvider;
    pcpcs->cbSerialization = size;
    pcpcs->rgbSerialization = packed;

    // One-shot: consume the password so a failed attempt cannot loop forever.
    wrs::cp::State().Clear();

    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

HRESULT CCredential::ReportResult(NTSTATUS ntsStatus, NTSTATUS, LPWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) {
    // Always clear (success or failure); on failure hide the tile from now on.
    if (ntsStatus != 0) wrs::cp::State().RecordFailure();
    wrs::cp::State().Clear();
    return S_OK;
}
