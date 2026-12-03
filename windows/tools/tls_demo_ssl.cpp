// Standalone OpenSSL SERVER handshake demo (mirrors the listener's SSL_CTX setup).
// Usage: tls_demo_ssl.exe <cert_dir> <port>
//   Loads <cert_dir>/host-cert.pem + host-key.pem + ca.pem, binds 0.0.0.0:<port>,
//   accepts one client, runs SSL_accept (mTLS), prints the result.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <cstdio>
#include <string>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

static void P(const char* f, ...) {
    va_list ap; va_start(ap, f); vprintf(f, ap); va_end(ap); fflush(stdout);
}

static std::string sslErr() {
    char buf[256];
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    return buf;
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::string dir = (argc > 1) ? argv[1] : ".";
    int port = (argc > 2) ? atoi(argv[2]) : 15899;

    std::string certPath = dir + "\\host-cert.pem";
    std::string keyPath = dir + "\\host-key.pem";
    std::string caPath = dir + "\\ca.pem";

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, certPath.c_str(), SSL_FILETYPE_PEM) != 1) {
        P("use_certificate_file FAIL: %s\n", sslErr().c_str()); return 1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyPath.c_str(), SSL_FILETYPE_PEM) != 1) {
        P("use_PrivateKey_file FAIL: %s\n", sslErr().c_str()); return 1;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) { P("check_private_key FAIL\n"); return 1; }
    if (SSL_CTX_load_verify_locations(ctx, caPath.c_str(), nullptr) != 1) {
        P("load_verify_locations FAIL: %s\n", sslErr().c_str()); return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    P("SSL_CTX ready\n");

    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY); a.sin_port = htons((u_short)port);
    bind(ls, (sockaddr*)&a, sizeof(a));
    listen(ls, 1);
    P("listening on %d...\n", port);

    SOCKET c = accept(ls, nullptr, nullptr);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, (int)c);
    int r = SSL_accept(ssl);
    if (r == 1) {
        P("SSL_accept OK version=%s cipher=%s\n", SSL_get_version(ssl), SSL_get_cipher(ssl));
        X509* peer = SSL_get_peer_certificate(ssl);
        P("peer cert: %s\n", peer ? "present" : "NONE");
        if (peer) X509_free(peer);
    } else {
        int e = SSL_get_error(ssl, r);
        P("SSL_accept FAIL r=%d err=%d: %s\n", r, e, sslErr().c_str());
    }
    SSL_free(ssl); closesocket(c); closesocket(ls); SSL_CTX_free(ctx); WSACleanup();
    return 0;
}
