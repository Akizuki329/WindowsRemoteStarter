// WRS — ICredentialProviderFilter implementation (minimal pass-through).
#pragma once

#include <windows.h>
#include <credentialprovider.h>

class CFilter : public ICredentialProviderFilter {
public:
    CFilter() = default;

    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() {
        long c = InterlockedDecrement(&_cRef);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderFilter) {
            *ppv = static_cast<ICredentialProviderFilter*>(this);
        } else {
            *ppv = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    IFACEMETHODIMP Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO, DWORD) { return S_OK; }

    // Allow every other provider (so the system password box stays available).
    IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO, DWORD, GUID*, BOOL* rgbAllow, DWORD cProviders) {
        for (DWORD i = 0; i < cProviders; ++i) rgbAllow[i] = TRUE;
        return S_OK;
    }

    IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*,
                                          CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
        // WRS does not replace credentials supplied by the RDP client.
        // S_OK would tell LogonUI to use the unpopulated output serialization.
        return E_NOTIMPL;
    }

private:
    long _cRef = 1;
};
