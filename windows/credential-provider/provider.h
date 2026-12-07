// WRS — ICredentialProvider implementation.
#pragma once

#include <windows.h>
#include <credentialprovider.h>

class CProvider : public ICredentialProvider {
public:
    CProvider();
    virtual ~CProvider();

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef();
    IFACEMETHODIMP_(ULONG) Release();
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv);

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags);
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs);
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext);
    IFACEMETHODIMP UnAdvise();
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount);
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd);
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault);
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc);

    // Called by the pipe thread once a password is available: tells LogonUI to
    // re-enumerate so auto-logon can proceed even if the password arrived late.
    void NotifyPasswordReady();
    HANDLE StopEvent() const { return _stopEvent; }

private:
    SRWLOCK _eventsLock = SRWLOCK_INIT;
    long _cRef = 1;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
    ICredentialProviderEvents* _pcpe = nullptr;
    UINT_PTR _upAdviseContext = 0;
    HANDLE _pipeThread = nullptr;
    HANDLE _stopEvent = nullptr;
};
