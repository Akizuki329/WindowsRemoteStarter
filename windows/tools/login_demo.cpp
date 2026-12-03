// Standalone login test: build a KerbInteractiveLogon blob (exactly as the CP does)
// and submit it to LsaLogonUser to verify the credential blob is accepted.
// Usage: login_demo.exe [user] [password] [domain]
#include <windows.h>
#include <ntsecapi.h>
#include <objbase.h>

#include <cstdio>
#include <cstring>
#include <string>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

static void P(const char* f, ...) {
    va_list ap; va_start(ap, f); vprintf(f, ap); va_end(ap); fflush(stdout);
}

static NTSTATUS LogonOnce(const std::wstring& user, const std::wstring& pass,
                          const std::wstring& domain) {
    // 1. Build KerbInteractiveLogon.
    size_t userBytes = (user.size() + 1) * sizeof(wchar_t);
    size_t passBytes = (pass.size() + 1) * sizeof(wchar_t);
    size_t domBytes = (domain.size() + 1) * sizeof(wchar_t);
    size_t total = sizeof(KERB_INTERACTIVE_LOGON) + userBytes + passBytes + domBytes;

    KERB_INTERACTIVE_LOGON* pkil = (KERB_INTERACTIVE_LOGON*)CoTaskMemAlloc(total);
    if (!pkil) { P("alloc fail\n"); return (NTSTATUS)0xC000009A; }
    SecureZeroMemory(pkil, total);

    pkil->MessageType = KerbInteractiveLogon;

    BYTE* cur = (BYTE*)(pkil + 1);
    if (!domain.empty()) {
        pkil->LogonDomainName.Buffer = (PWSTR)cur;
        pkil->LogonDomainName.Length = (USHORT)(domain.size() * sizeof(wchar_t));
        pkil->LogonDomainName.MaximumLength = (USHORT)domBytes;
        memcpy(cur, domain.c_str(), domBytes);
        cur += domBytes;
    } else {
        pkil->LogonDomainName.Length = 0;
        pkil->LogonDomainName.MaximumLength = 0;
        pkil->LogonDomainName.Buffer = nullptr;
    }

    pkil->UserName.Buffer = (PWSTR)cur;
    pkil->UserName.Length = (USHORT)(user.size() * sizeof(wchar_t));
    pkil->UserName.MaximumLength = (USHORT)userBytes;
    memcpy(cur, user.c_str(), userBytes);
    cur += userBytes;

    pkil->Password.Buffer = (PWSTR)cur;
    pkil->Password.Length = (USHORT)(pass.size() * sizeof(wchar_t));
    pkil->Password.MaximumLength = (USHORT)passBytes;
    memcpy(cur, pass.c_str(), passBytes);

    // 2. Connect to LSA + lookup the auth package.
    HANDLE lsa = nullptr;
    NTSTATUS st = LsaConnectUntrusted(&lsa);
    if (st != 0) { P("LsaConnectUntrusted fail 0x%08X\n", (unsigned)st); CoTaskMemFree(pkil); return st; }

    char pkgNameBytes[] = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
    LSA_STRING pkgName;
    pkgName.Buffer = pkgNameBytes;
    pkgName.Length = (USHORT)strlen(pkgNameBytes);
    pkgName.MaximumLength = pkgName.Length;

    ULONG pkgId = 0;
    st = LsaLookupAuthenticationPackage(lsa, &pkgName, &pkgId);
    if (st != 0) { P("LsaLookupAuthenticationPackage fail 0x%08X\n", (unsigned)st); LsaDeregisterLogonProcess(lsa); CoTaskMemFree(pkil); return st; }

    TOKEN_SOURCE ts{};
    memcpy(ts.SourceName, "WRS", 3);
    ts.SourceIdentifier.HighPart = 0x1234;
    ts.SourceIdentifier.LowPart = 0x5678;
    AllocateLocallyUniqueId(&ts.SourceIdentifier);

    char originBytes[] = "WRS-login-demo";
    LSA_STRING origin;
    origin.Buffer = originBytes;
    origin.Length = (USHORT)strlen(originBytes);
    origin.MaximumLength = origin.Length;

    void* profile = nullptr;
    ULONG profileLen = 0;
    LUID logonId{};
    HANDLE token = nullptr;
    QUOTA_LIMITS quotas{};
    NTSTATUS subStatus = 0;

    st = LsaLogonUser(lsa, &origin, Interactive, pkgId, pkil, (ULONG)total,
                      nullptr, &ts, &profile, &profileLen, &logonId, &token, &quotas, &subStatus);

    P("LsaLogonUser -> 0x%08X (substatus 0x%08X)\n", (unsigned)st, (unsigned)subStatus);
    if (st == 0) P("LOGON OK — credential blob is valid\n");
    else P("LOGON FAIL\n");

    if (token) CloseHandle(token);
    if (profile) LsaFreeReturnBuffer(profile);
    LsaDeregisterLogonProcess(lsa);
    CoTaskMemFree(pkil);
    return st;
}

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::wstring user = argc > 1 ? argv[1] : L"lizongze";
    std::wstring pass = argc > 2 ? argv[2] : L"rongsheng@001";
    std::wstring domain = argc > 3 ? argv[3] : L"";
    P("testing user=[%ls] domain=[%ls]\n", user.c_str(), domain.c_str());

    // Try empty domain first; if that fails, retry with ".\" and the machine name.
    NTSTATUS st = LogonOnce(user, pass, domain);
    if (st != 0 && domain.empty()) {
        wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
        GetComputerNameW(comp, &n);
        P("retry domain=[.%s] and [%s]...\n", L"", comp);
        st = LogonOnce(user, pass, std::wstring(L"."));
        if (st != 0) LogonOnce(user, pass, std::wstring(comp));
    }
    return st == 0 ? 0 : 1;
}
