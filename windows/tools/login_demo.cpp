// Standalone login test: replicate the CP's exact blob + package and test
// every domain/package combination via LsaLogonUser.
#include <windows.h>
#include <ntsecapi.h>
#include <objbase.h>

#include <cstdio>
#include <cstring>
#include <string>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

static void P(const char* f, ...) { va_list ap; va_start(ap, f); vprintf(f, ap); va_end(ap); fflush(stdout); }

// Build a KerbInteractiveUnlockLogon blob (like the CP), return malloc'd buffer.
static void* BuildBlob(const std::wstring& user, const std::wstring& pass,
                       const std::wstring& domain, DWORD* outSize) {
    size_t userBytes = (user.size() + 1) * sizeof(wchar_t);
    size_t passBytes = (pass.size() + 1) * sizeof(wchar_t);
    size_t domBytes = (domain.size() + 1) * sizeof(wchar_t);
    size_t total = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + userBytes + passBytes + domBytes;

    KERB_INTERACTIVE_UNLOCK_LOGON* p = (KERB_INTERACTIVE_UNLOCK_LOGON*)CoTaskMemAlloc(total);
    SecureZeroMemory(p, total);
    p->Logon.MessageType = KerbInteractiveLogon;   // fresh logon

    BYTE* cur = (BYTE*)(p + 1);
    if (!domain.empty()) {
        p->Logon.LogonDomainName.Buffer = (PWSTR)cur;
        p->Logon.LogonDomainName.Length = (USHORT)(domain.size() * sizeof(wchar_t));
        p->Logon.LogonDomainName.MaximumLength = (USHORT)domBytes;
        memcpy(cur, domain.c_str(), domBytes);
        cur += domBytes;
    }
    p->Logon.UserName.Buffer = (PWSTR)cur;
    p->Logon.UserName.Length = (USHORT)(user.size() * sizeof(wchar_t));
    p->Logon.UserName.MaximumLength = (USHORT)userBytes;
    memcpy(cur, user.c_str(), userBytes);
    cur += userBytes;
    p->Logon.Password.Buffer = (PWSTR)cur;
    p->Logon.Password.Length = (USHORT)(pass.size() * sizeof(wchar_t));
    p->Logon.Password.MaximumLength = (USHORT)passBytes;
    memcpy(cur, pass.c_str(), passBytes);

    *outSize = (DWORD)total;
    return p;
}

static NTSTATUS LogonOnce(const std::wstring& user, const std::wstring& pass,
                          const std::wstring& domain, const char* pkgName) {
    DWORD blobSize = 0;
    void* blob = BuildBlob(user, pass, domain, &blobSize);

    HANDLE lsa = nullptr;
    NTSTATUS st = LsaConnectUntrusted(&lsa);
    if (st != 0) { P("  LsaConnectUntrusted 0x%08X\n", (unsigned)st); CoTaskMemFree(blob); return st; }

    LSA_STRING pn; pn.Buffer = (char*)pkgName; pn.Length = (USHORT)strlen(pkgName); pn.MaximumLength = pn.Length;
    ULONG pkgId = 0;
    st = LsaLookupAuthenticationPackage(lsa, &pn, &pkgId);
    if (st != 0) { P("  LsaLookupAuthenticationPackage(%s) 0x%08X\n", pkgName, (unsigned)st); LsaDeregisterLogonProcess(lsa); CoTaskMemFree(blob); return st; }

    TOKEN_SOURCE ts{}; memcpy(ts.SourceName, "WRS", 3); ts.SourceIdentifier.HighPart = 1; ts.SourceIdentifier.LowPart = 2;
    AllocateLocallyUniqueId(&ts.SourceIdentifier);
    char origin[] = "WRS-demo";
    LSA_STRING ori; ori.Buffer = origin; ori.Length = (USHORT)strlen(origin); ori.MaximumLength = ori.Length;

    void* prof = nullptr; ULONG profLen = 0; LUID logonId{}; HANDLE tok = nullptr; QUOTA_LIMITS q{}; NTSTATUS sub = 0;
    st = LsaLogonUser(lsa, &ori, Interactive, pkgId, blob, blobSize, nullptr, &ts, &prof, &profLen, &logonId, &tok, &q, &sub);
    P("  [pkg=%s domain=%ls] -> 0x%08X sub=0x%08X %s\n", pkgName, domain.c_str(),
      (unsigned)st, (unsigned)sub, st == 0 ? "OK" : "FAIL");

    if (tok) CloseHandle(tok);
    if (prof) LsaFreeReturnBuffer(prof);
    LsaDeregisterLogonProcess(lsa);
    CoTaskMemFree(blob);
    return st;
}

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::wstring user = argc > 1 ? argv[1] : L"lizongze";
    std::wstring pass = argc > 2 ? argv[2] : L"rongsheng@001";

    wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = {}; DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(comp, &n);

    P("user=[%ls] machine=[%ls]\n", user.c_str(), comp);
    LogonOnce(user, pass, L"", "Negotiate");
    LogonOnce(user, pass, L".", "Negotiate");
    LogonOnce(user, pass, comp, "Negotiate");
    LogonOnce(user, pass, L"", "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
    LogonOnce(user, pass, comp, "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
    return 0;
}
