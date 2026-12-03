// WRS — credential provider DLL entry point + class factory + registration.
#include "wrs_cp.h"
#include "provider.h"
#include "credential.h"
#include "filter.h"
#include "pipe_client.h"

#include <windows.h>
#include <credentialprovider.h>
#include <objbase.h>

#include <string>
#include <new>

namespace {

long g_cLocks = 0;
CRITICAL_SECTION g_cs;
HINSTANCE g_hinst = nullptr;

std::wstring GuidStr(const GUID& g) {
    wchar_t buf[40];
    StringFromGUID2(g, buf, _countof(buf));
    return buf;
}

class CClassFactory : public IClassFactory {
public:
    explicit CClassFactory(const CLSID& clsid) : _clsid(clsid) {}

    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() {
        long c = InterlockedDecrement(&_cRef);
        if (c == 0) delete this;
        return c;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown*, REFIID riid, void** ppv) {
        *ppv = nullptr;
        HRESULT hr;
        if (_clsid == CLSID_WRSProvider) {
            CProvider* p = new (std::nothrow) CProvider();
            if (!p) return E_OUTOFMEMORY;
            hr = p->QueryInterface(riid, ppv);
            p->Release();
        } else if (_clsid == CLSID_WRSCredential) {
            CCredential* p = new (std::nothrow) CCredential();
            if (!p) return E_OUTOFMEMORY;
            hr = p->QueryInterface(riid, ppv);
            p->Release();
        } else if (_clsid == CLSID_WRSFilter) {
            CFilter* p = new (std::nothrow) CFilter();
            if (!p) return E_OUTOFMEMORY;
            hr = p->QueryInterface(riid, ppv);
            p->Release();
        } else {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) {
        if (fLock) InterlockedIncrement(&g_cLocks);
        else InterlockedDecrement(&g_cLocks);
        return S_OK;
    }

private:
    long _cRef = 1;
    CLSID _clsid;
};

void SetRegValue(HKEY root, const std::wstring& key, const std::wstring& valueName,
                 const std::wstring& value) {
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) return;
    RegSetValueExW(hk, valueName.c_str(), 0, REG_SZ,
                   (const BYTE*)value.c_str(), (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hk);
}

void RegisterClsid(const GUID& clsid, const wchar_t* name, const wchar_t* dllPath,
                   bool asProvider, bool asFilter) {
    std::wstring cs = GuidStr(clsid);
    std::wstring cls = L"SOFTWARE\\Classes\\CLSID\\" + cs;
    SetRegValue(HKEY_LOCAL_MACHINE, cls, L"", name);
    SetRegValue(HKEY_LOCAL_MACHINE, cls + L"\\InprocServer32", L"", dllPath);
    SetRegValue(HKEY_LOCAL_MACHINE, cls + L"\\InprocServer32", L"ThreadingModel", L"Apartment");

    if (asProvider) {
        SetRegValue(HKEY_LOCAL_MACHINE,
                    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\" + cs,
                    L"", name);
    }
    if (asFilter) {
        SetRegValue(HKEY_LOCAL_MACHINE,
                    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters\\" + cs,
                    L"", name);
    }
}

void UnregisterClsid(const GUID& clsid, bool asProvider, bool asFilter) {
    std::wstring cs = GuidStr(clsid);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (L"SOFTWARE\\Classes\\CLSID\\" + cs).c_str());
    if (asProvider)
        RegDeleteTreeW(HKEY_LOCAL_MACHINE,
                       (L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\" + cs).c_str());
    if (asFilter)
        RegDeleteTreeW(HKEY_LOCAL_MACHINE,
                       (L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters\\" + cs).c_str());
}

std::wstring ModulePath() {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(g_hinst, path, MAX_PATH);
    return path;
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        g_hinst = hinst;
        InitializeCriticalSection(&g_cs);
        // 关键：初始化 CP 全局状态的临界区与就绪事件。
        // 此前未调用，未初始化的 CRITICAL_SECTION 导致 LogonUI 加载即崩溃、
        // Winlogon 反复重启 LogonUI 形成登录循环。
        wrs::cp::State().Init();
        break;
    case DLL_PROCESS_DETACH:
        wrs::cp::State().Destroy();
        DeleteCriticalSection(&g_cs);
        break;
    }
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (rclsid != CLSID_WRSProvider && rclsid != CLSID_WRSCredential && rclsid != CLSID_WRSFilter)
        return CLASS_E_CLASSNOTAVAILABLE;

    CClassFactory* p = new (std::nothrow) CClassFactory(rclsid);
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(riid, ppv);
    p->Release();
    return hr;
}

STDAPI DllCanUnloadNow() {
    return (g_cLocks == 0) ? S_OK : S_FALSE;
}

STDAPI DllRegisterServer() {
    std::wstring path = ModulePath();
    RegisterClsid(CLSID_WRSProvider, L"WRS Credential Provider", path.c_str(), true, false);
    RegisterClsid(CLSID_WRSCredential, L"WRS Credential", path.c_str(), false, false);
    RegisterClsid(CLSID_WRSFilter, L"WRS Credential Provider Filter", path.c_str(), false, true);
    return S_OK;
}

STDAPI DllUnregisterServer() {
    UnregisterClsid(CLSID_WRSProvider, true, false);
    UnregisterClsid(CLSID_WRSCredential, false, false);
    UnregisterClsid(CLSID_WRSFilter, false, true);
    return S_OK;
}
