#include "provider.h"
#include "credential.h"
#include "pipe_client.h"

#include <new>

namespace {

DWORD WINAPI PipeThreadProc(LPVOID p) {
    CProvider* self = static_cast<CProvider*>(p);
    while (wrs::cp::PipeClientLoop(self->StopEvent())) self->NotifyPasswordReady();
    return 0;
}

} // namespace

CProvider::CProvider() = default;

CProvider::~CProvider() {
    if (_stopEvent) SetEvent(_stopEvent);
    if (_pipeThread) {
        WaitForSingleObject(_pipeThread, INFINITE);
        CloseHandle(_pipeThread);
    }
    if (_stopEvent) CloseHandle(_stopEvent);
    if (_pcpe) _pcpe->Release();
}

ULONG CProvider::AddRef() { return InterlockedIncrement(&_cRef); }

ULONG CProvider::Release() {
    long c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

HRESULT CProvider::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
        *ppv = static_cast<ICredentialProvider*>(this);
    } else {
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    AddRef();
    return S_OK;
}

HRESULT CProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) {
    _cpus = cpus;
    if (cpus == CPUS_LOGON && !_pipeThread) {
        // Start the pipe-client thread: it reads the password the service holds.
        _stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        _pipeThread = CreateThread(nullptr, 0, PipeThreadProc, this, 0, nullptr);
    }
    return S_OK;
}

HRESULT CProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
    return E_NOTIMPL;
}

HRESULT CProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) {
    if (pcpe) pcpe->AddRef();
    AcquireSRWLockExclusive(&_eventsLock);
    auto previous = _pcpe;
    _pcpe = pcpe;
    _upAdviseContext = upAdviseContext;
    ReleaseSRWLockExclusive(&_eventsLock);
    if (previous) previous->Release();
    return S_OK;
}

HRESULT CProvider::UnAdvise() {
    return Advise(nullptr, 0);
}

HRESULT CProvider::GetFieldDescriptorCount(DWORD* pdwCount) {
    if (!pdwCount) return E_POINTER;
    *pdwCount = 0;   // no interactive fields (auto-submit only)
    return S_OK;
}

HRESULT CProvider::GetFieldDescriptorAt(DWORD, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR**) {
    return E_INVALIDARG;
}

HRESULT CProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) {
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    // Wait briefly for the pipe thread to obtain the password (the service pushes
    // it before/around the login screen). Bounded so the UI isn't stuck long.
    if (wrs::cp::State().readyEvent)
        WaitForSingleObject(wrs::cp::State().readyEvent, 5000);

    std::wstring user, pass;
    uint32_t sequence = 0;
    if (wrs::cp::State().Get(user, pass, sequence)) {
        *pdwCount = 1;
        *pdwDefault = 0;
        *pbAutoLogonWithDefault = TRUE;   // auto-submit
    } else {
        *pdwCount = 0;                    // no password / already failed -> system UI
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
    }
    return S_OK;
}

HRESULT CProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) {
    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;
    if (dwIndex != 0) return E_INVALIDARG;
    CCredential* p = new (std::nothrow) CCredential();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(IID_ICredentialProviderCredential, (void**)ppcpc);
    p->Release();
    return hr;
}

void CProvider::NotifyPasswordReady() {
    AcquireSRWLockShared(&_eventsLock);
    auto events = _pcpe;
    auto context = _upAdviseContext;
    if (events) events->AddRef();
    ReleaseSRWLockShared(&_eventsLock);
    if (events) {
        events->CredentialsChanged(context);
        events->Release();
    }
}
