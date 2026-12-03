// Standalone Schannel SERVER handshake demo for debugging the reverse listener.
// Usage: tls_demo.exe [port] [cert_subject]
//   - binds to 0.0.0.0:<port> (default 15889)
//   - uses a cert from CurrentUser\My whose subject contains <cert_subject> (default "WRS Code Signing")
//   - accepts one connection, runs the SAME handshake logic as the service listener,
//     prints every SSPI status, then reads/prints one HTTP request and closes.
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>

#include <cstdio>
#include <cstdarg>
#include <string>
#include <vector>

#define UNISP_NAME L"Microsoft Unified Security Protocol Provider"

static void P(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

struct TlsSession {
    SOCKET s = INVALID_SOCKET;
    CredHandle cred{};
    CtxtHandle ctxt{};
    std::vector<char> rawPending;
};

static bool SendAll(SOCKET s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(s, data + sent, (int)(len - sent), 0);
        if (n == SOCKET_ERROR) return false;
        sent += (size_t)n;
    }
    return true;
}

// ---- same logic as windows/service/listener.cpp TlsHandshake ----
static bool TlsHandshake(TlsSession& t, PCCERT_CONTEXT hostCert, PCCERT_CONTEXT& remoteCert) {
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &hostCert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_2_CLIENT; // TLS 1.2 only
    sc.dwFlags = 0;

    TimeStamp expiry{};
    SECURITY_STATUS ac = AcquireCredentialsHandleW(nullptr, (SEC_WCHAR*)UNISP_NAME, SECPKG_CRED_INBOUND,
                                                   nullptr, &sc, nullptr, nullptr, &t.cred, &expiry);
    if (ac != SEC_E_OK) {
        P("AcquireCredentialsHandle FAILED 0x%08X\n", (unsigned)ac);
        return false;
    }
    P("AcquireCredentialsHandle OK\n");

    SecInvalidateHandle(&t.ctxt);
    DWORD ctxAttr = 0;
    std::vector<char> inbuf;

    {
        char buf[16384];
        int n = ::recv(t.s, buf, sizeof(buf), 0);
        if (n <= 0) { P("recv ClientHello failed n=%d err=%d\n", n, WSAGetLastError()); return false; }
        inbuf.assign(buf, buf + n);
        P("recv ClientHello %d bytes\n", n);
    }

    bool firstCall = true;
    for (int round = 0; round < 128; ++round) {
        DWORD req = ASC_REQ_MUTUAL_AUTH | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY |
                    ASC_REQ_STREAM | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT;

        SecBufferDesc inDesc{};
        SecBuffer inSec{};
        if (!inbuf.empty()) {
            inSec.pvBuffer = inbuf.data();
            inSec.cbBuffer = (DWORD)inbuf.size();
            inSec.BufferType = SECBUFFER_TOKEN;
            inDesc.ulVersion = SECBUFFER_VERSION; inDesc.cBuffers = 1; inDesc.pBuffers = &inSec;
        }

        SecBufferDesc outDesc{};
        SecBuffer outSec{};
        outSec.BufferType = SECBUFFER_TOKEN;
        outDesc.ulVersion = SECBUFFER_VERSION; outDesc.cBuffers = 1; outDesc.pBuffers = &outSec;

        SECURITY_STATUS sc = InitializeSecurityContextW(
            &t.cred, firstCall ? nullptr : &t.ctxt, nullptr, req, 0,
            SECURITY_NATIVE_DREP, &inDesc, 0,
            &t.ctxt, &outDesc, &ctxAttr, &expiry);
        firstCall = false;
        P("round %d sc=0x%08X out=%u in=%u\n", round, (unsigned)sc,
          (unsigned)(outSec.pvBuffer ? outSec.cbBuffer : 0), (unsigned)inbuf.size());

        if (outSec.pvBuffer && outSec.cbBuffer > 0) {
            bool ok = SendAll(t.s, (const char*)outSec.pvBuffer, outSec.cbBuffer);
            FreeContextBuffer(outSec.pvBuffer);
            if (!ok) { P("send handshake failed\n"); return false; }
        }

        if (sc == SEC_E_OK) {
            PCCERT_CONTEXT rc = nullptr;
            if (QueryContextAttributesW(&t.ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rc) == SEC_E_OK)
                remoteCert = rc;
            P("SEC_E_OK remoteCert=%s\n", remoteCert ? "yes" : "NO");
            return remoteCert != nullptr;
        }
        if (sc == SEC_I_CONTINUE_NEEDED || sc == SEC_I_COMPLETE_AND_CONTINUE || sc == SEC_I_COMPLETE_NEEDED) {
            char buf[16384];
            int n = ::recv(t.s, buf, sizeof(buf), 0);
            if (n <= 0) { P("recv continue n=%d err=%d\n", n, WSAGetLastError()); return false; }
            inbuf.assign(buf, buf + n);
            continue;
        }
        if (sc == SEC_E_INCOMPLETE_MESSAGE) {
            char buf[16384];
            int n = ::recv(t.s, buf, sizeof(buf), 0);
            if (n <= 0) { P("recv incomplete n=%d err=%d\n", n, WSAGetLastError()); return false; }
            inbuf.insert(inbuf.end(), buf, buf + n);
            continue;
        }
        P("handshake gave up sc=0x%08X\n", (unsigned)sc);
        return false;
    }
    return false;
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0); // unbuffered so redirected output appears immediately
    int port = (argc > 1) ? atoi(argv[1]) : 15889;
    const char* pfxPath = (argc > 2) ? argv[2] : "demo.pfx";

    // Load cert + key from a PFX file (avoids the cert store entirely).
    FILE* pf = nullptr;
    if (fopen_s(&pf, pfxPath, "rb") != 0 || !pf) { P("cannot open %s\n", pfxPath); return 1; }
    fseek(pf, 0, SEEK_END); long sz = ftell(pf); fseek(pf, 0, SEEK_SET);
    std::vector<BYTE> pfx(sz > 0 ? sz : 1);
    fread(pfx.data(), 1, sz, pf);
    fclose(pf);

    CRYPT_DATA_BLOB blob{ (DWORD)pfx.size(), pfx.data() };
    HCERTSTORE store = PFXImportCertStore(&blob, L"wrsdemo", 0);
    if (!store) { P("PFXImportCertStore failed 0x%08X\n", (unsigned)GetLastError()); return 1; }
    PCCERT_CONTEXT cert = CertEnumCertificatesInStore(store, nullptr);
    if (!cert) { P("no cert in PFX\n"); CertCloseStore(store, 0); return 1; }
    {
        char name[256] = {};
        CertGetNameStringA(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, sizeof(name));
        P("using cert: %s\n", name);
    }

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((u_short)port);
    bind(ls, (sockaddr*)&addr, sizeof(addr));
    listen(ls, 1);
    P("listening on 0.0.0.0:%d (waiting for one client)...\n", port);

    SOCKET c = accept(ls, nullptr, nullptr);
    if (c == INVALID_SOCKET) { P("accept failed\n"); return 1; }
    int tmo = 10000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof(tmo));

    TlsSession t;
    t.s = c;
    PCCERT_CONTEXT remote = nullptr;
    bool ok = TlsHandshake(t, cert, remote);
    P("=== handshake result: %s ===\n", ok ? "OK" : "FAIL");
    if (remote) CertFreeCertificateContext(remote);
    CertFreeCertificateContext(cert);
    CertCloseStore(store, 0);
    closesocket(c);
    closesocket(ls);
    WSACleanup();
    return ok ? 0 : 2;
}
