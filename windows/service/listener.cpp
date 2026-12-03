#define SECURITY_WIN32
#include "listener.h"

#include "wrs_crypto.h"
#include "wrs_json.h"
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winreg.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>

#include <string>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <cstdio>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")

namespace wrs {

namespace {

// ---- minimal TLS-over-Schannel session over a blocking socket ----
struct TlsSession {
    SOCKET s = INVALID_SOCKET;
    CredHandle cred{};
    CtxtHandle ctxt{};
    std::vector<char> rawPending;   // raw (encrypted) bytes not yet decrypted

    ~TlsSession() {
        if (SecIsValidHandle(&ctxt)) DeleteSecurityContext(&ctxt);
        if (SecIsValidHandle(&cred)) FreeCredentialsHandle(&cred);
    }
};

bool SendAll(SOCKET s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(s, data + sent, (int)(len - sent), 0);
        if (n == SOCKET_ERROR) return false;
        sent += (size_t)n;
    }
    return true;
}

// Encrypt + send a plaintext chunk.
bool TlsWrite(TlsSession& t, const char* data, size_t len) {
    SecPkgContext_StreamSizes sizes{};
    if (QueryContextAttributes(&t.ctxt, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK) return false;

    std::vector<char> msg(sizes.cbHeader + len + sizes.cbTrailer);
    memcpy(msg.data() + sizes.cbHeader, data, len);

    SecBufferDesc desc{};
    SecBuffer bufs[4]{};
    bufs[0].pvBuffer = msg.data(); bufs[0].cbBuffer = sizes.cbHeader; bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
    bufs[1].pvBuffer = msg.data() + sizes.cbHeader; bufs[1].cbBuffer = (DWORD)len; bufs[1].BufferType = SECBUFFER_DATA;
    bufs[2].pvBuffer = msg.data() + sizes.cbHeader + len; bufs[2].cbBuffer = sizes.cbTrailer; bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
    bufs[3].pvBuffer = nullptr; bufs[3].cbBuffer = 0; bufs[3].BufferType = SECBUFFER_EMPTY;
    desc.ulVersion = SECBUFFER_VERSION; desc.cBuffers = 4; desc.pBuffers = bufs;

    if (EncryptMessage(&t.ctxt, 0, &desc, 0) != SEC_E_OK) return false;
    size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
    return SendAll(t.s, msg.data(), total);
}

// Decrypt the next complete TLS record and append its plaintext to `out`.
// Returns false on connection close or fatal error.
bool TlsReadSome(TlsSession& t, std::string& out) {
    for (;;) {
        if (!t.rawPending.empty()) {
            SecBufferDesc desc{};
            SecBuffer bufs[4]{};
            bufs[0].pvBuffer = t.rawPending.data();
            bufs[0].cbBuffer = (DWORD)t.rawPending.size();
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[1].BufferType = SECBUFFER_EMPTY;
            bufs[2].BufferType = SECBUFFER_EMPTY;
            bufs[3].BufferType = SECBUFFER_EMPTY;
            desc.ulVersion = SECBUFFER_VERSION; desc.cBuffers = 4; desc.pBuffers = bufs;

            SECURITY_STATUS sc = DecryptMessage(&t.ctxt, &desc, 0, nullptr);
            if (sc == SEC_E_OK) {
                std::vector<char> extra;
                for (int i = 0; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].pvBuffer && bufs[i].cbBuffer)
                        out.append((const char*)bufs[i].pvBuffer, bufs[i].cbBuffer);
                    else if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].pvBuffer && bufs[i].cbBuffer) {
                        const char* p = (const char*)bufs[i].pvBuffer;
                        extra.assign(p, p + bufs[i].cbBuffer);
                    }
                }
                t.rawPending.swap(extra);
                return true;
            }
            if (sc == SEC_E_INCOMPLETE_MESSAGE) {
                // fall through to read more raw bytes
            } else {
                return false;
            }
        }
        char buf[16384];
        int n = ::recv(t.s, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        t.rawPending.insert(t.rawPending.end(), buf, buf + n);
    }
}

// Server-side TLS handshake with mutual auth (requests a client certificate).
bool TlsHandshake(TlsSession& t, PCCERT_CONTEXT hostCert, PCCERT_CONTEXT& remoteCert) {
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &hostCert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER; // server credential: SERVER flag only
    sc.dwFlags = 0;

    TimeStamp expiry{};
    if (AcquireCredentialsHandleW(nullptr, (SEC_WCHAR*)UNISP_NAME, SECPKG_CRED_INBOUND,
                                  nullptr, &sc, nullptr, nullptr, &t.cred, &expiry) != SEC_E_OK)
        return false;

    SecInvalidateHandle(&t.ctxt);
    DWORD ctxAttr = 0;
    std::vector<char> inbuf;

    // Server must read the client's ClientHello before the first security-context call.
    {
        char buf[16384];
        int n = ::recv(t.s, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        inbuf.assign(buf, buf + n);
    }

    // Debug: parse the ClientHello cipher suites (version+random+session_id, then list).
    {
        size_t pos = 2 + 32;
        if (inbuf.size() > pos) {
            size_t sidLen = (unsigned char)inbuf[pos++];
            pos += sidLen;
            if (inbuf.size() >= pos + 2) {
                size_t csLen = ((unsigned char)inbuf[pos] << 8) | (unsigned char)inbuf[pos + 1];
                pos += 2;
                std::string cs;
                for (size_t i = 0; i < csLen && pos + 1 < inbuf.size(); i += 2, pos += 2) {
                    char b[8];
                    snprintf(b, sizeof(b), "0x%02X%02X ", (unsigned char)inbuf[pos], (unsigned char)inbuf[pos + 1]);
                    cs += b;
                }
                Log(LogLevel::Info, "listener: cipher suites: %s", cs.c_str());
            }
        }
    }

    Log(LogLevel::Info, "listener: TLS 握手开始");
    bool firstCall = true;
    for (int round = 0; round < 128; ++round) {
        DWORD req = ASC_REQ_MUTUAL_AUTH | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY |
                    ASC_REQ_STREAM | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT;

        SecBufferDesc inDesc{};
        SecBuffer inSec[2]{};
        if (!inbuf.empty()) {
            inSec[0].pvBuffer = inbuf.data();
            inSec[0].cbBuffer = (DWORD)inbuf.size();
            inSec[0].BufferType = SECBUFFER_TOKEN;
            inSec[1].pvBuffer = nullptr;
            inSec[1].cbBuffer = 0;
            inSec[1].BufferType = SECBUFFER_EMPTY;
            inDesc.ulVersion = SECBUFFER_VERSION; inDesc.cBuffers = 2; inDesc.pBuffers = inSec;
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
        Log(LogLevel::Info, "listener: TLS round %d sc=0x%08X out=%u in=%u",
            round, (unsigned)sc, (unsigned)(outSec.pvBuffer ? outSec.cbBuffer : 0), (unsigned)inbuf.size());

        if (outSec.pvBuffer && outSec.cbBuffer > 0) {
            bool ok = SendAll(t.s, (const char*)outSec.pvBuffer, outSec.cbBuffer);
            FreeContextBuffer(outSec.pvBuffer);
            if (!ok) return false;
        }

        if (sc == SEC_E_OK) {
            PCCERT_CONTEXT rc = nullptr;
            if (QueryContextAttributesW(&t.ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rc) == SEC_E_OK)
                remoteCert = rc;
            return remoteCert != nullptr;
        }
        if (sc == SEC_I_CONTINUE_NEEDED || sc == SEC_I_COMPLETE_AND_CONTINUE || sc == SEC_I_COMPLETE_NEEDED) {
            char buf[16384];
            int n = ::recv(t.s, buf, sizeof(buf), 0);
            if (n <= 0) return false;
            inbuf.assign(buf, buf + n);
            continue;
        }
        if (sc == SEC_E_INCOMPLETE_MESSAGE) {
            char buf[16384];
            int n = ::recv(t.s, buf, sizeof(buf), 0);
            if (n <= 0) return false;
            inbuf.insert(inbuf.end(), buf, buf + n);
            continue;
        }
        return false;
    }
    return false;
}

// Read the full HTTP request (head + body). Returns false on error.
bool ReadHttpRequest(TlsSession& t, std::string& request) {
    request.clear();
    size_t headerEnd = std::string::npos;
    for (int i = 0; i < 8192; ++i) {
        headerEnd = request.find("\r\n\r\n");
        if (headerEnd != std::string::npos) break;
        if (!TlsReadSome(t, request)) return false;
    }
    if (headerEnd == std::string::npos) return false;

    int contentLength = 0;
    {
        size_t p = 0;
        std::string head = request.substr(0, headerEnd + 2);
        while ((p = head.find("\r\n")) != std::string::npos) {
            std::string line = head.substr(0, p);
            if (line.size() > 15 && _strnicmp(line.c_str(), "Content-Length:", 15) == 0)
                contentLength = atoi(line.c_str() + 15);
            head.erase(0, p + 2);
        }
    }

    size_t bodyStart = headerEnd + 4;
    while (request.size() < bodyStart + (size_t)contentLength) {
        if (!TlsReadSome(t, request)) return false;
    }
    if (request.size() > bodyStart + (size_t)contentLength)
        request.resize(bodyStart + (size_t)contentLength);
    return true;
}

bool StartsWithI(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    return _strnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", c); out += b; }
                else out += (char)c;
        }
    }
    return out;
}

// Handle one accepted connection.
void HandleConnection(SOCKET s, const std::string& thumbprint, IPasswordReceiver* receiver) {
    int timeout = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    TlsSession tls;
    tls.s = s;

    PCCERT_CONTEXT hostCert = nullptr, caCert = nullptr;
    if (!crypto::OpenHostAndCa(thumbprint, hostCert, caCert)) {
        Log(LogLevel::Error, "listener: 无法打开主机证书/CA");
        closesocket(s);
        return;
    }

    PCCERT_CONTEXT remoteCert = nullptr;
    if (!TlsHandshake(tls, hostCert, remoteCert)) {
        Log(LogLevel::Warn, "listener: TLS 握手失败或缺少客户端证书");
        if (remoteCert) CertFreeCertificateContext(remoteCert);
        CertFreeCertificateContext(hostCert);
        CertFreeCertificateContext(caCert);
        closesocket(s);
        return;
    }
    Log(LogLevel::Info, "listener: TLS 握手完成");

    // Validate the client cert: signed by our CA and currently valid.
    bool clientOk = false;
    DWORD vflags = 0;
    if (CertVerifySubjectCertificateContext(remoteCert, caCert, &vflags) &&
        CertVerifyTimeValidity(nullptr, remoteCert->pCertInfo) == 0) {
        clientOk = true;
    }
    if (!clientOk) {
        Log(LogLevel::Warn, "listener: 客户端证书校验失败");
        CertFreeCertificateContext(remoteCert);
        CertFreeCertificateContext(hostCert);
        CertFreeCertificateContext(caCert);
        closesocket(s);
        return;
    }

    std::string request;
    int statusCode = 404;
    std::string responseBody = "{\"status\":2}";
    bool doShutdown = false;
    bool doReboot = false;

    if (ReadHttpRequest(tls, request)) {
        size_t lineEnd = request.find("\r\n");
        std::string firstLine = request.substr(0, lineEnd);
        Log(LogLevel::Info, "listener: 收到请求 [%s]", firstLine.c_str());
        size_t hdrEnd = request.find("\r\n\r\n");
        std::string body = (hdrEnd == std::string::npos) ? "" : request.substr(hdrEnd + 4);

        if (StartsWithI(firstLine, "POST ") && firstLine.find("/api/v1/password") != std::string::npos) {
            json::Value v;
            std::string perr;
            if (json::Value::Parse(body, v, &perr) && v.isObject()) {
                ReversePassword rp;
                if (const auto* c = v.find("cmd_id"); c && c->isString()) rp.cmd_id = c->asString();
                if (const auto* c = v.find("username"); c && c->isString()) rp.username = c->asString();
                if (const auto* c = v.find("password"); c && c->isString()) rp.password = c->asString();
                if (const auto* c = v.find("ts"); c && c->isNumber()) rp.ts = c->asInt();

                long long now = (long long)time(nullptr);
                bool expired = (rp.ts != 0) && (now - rp.ts > kReverseTsWindowSeconds || rp.ts - now > kReverseTsWindowSeconds);
                if (expired) {
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(rp.cmd_id) + "\",\"status\":3}";
                } else if (rp.cmd_id.empty() || rp.password.empty()) {
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(rp.cmd_id) + "\",\"status\":2}";
                } else {
                    if (receiver) receiver->OnPassword(rp);
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(rp.cmd_id) + "\",\"status\":0}";
                }
                statusCode = 200;
            } else {
                statusCode = 200;
                responseBody = "{\"cmd_id\":\"\",\"status\":2}";
            }
        } else if (StartsWithI(firstLine, "POST ") && firstLine.find("/api/v1/shutdown") != std::string::npos) {
            std::string cmdId;
            long long ts = 0;
            json::Value v;
            std::string perr;
            if (json::Value::Parse(body, v, &perr) && v.isObject()) {
                if (const auto* c = v.find("cmd_id"); c && c->isString()) cmdId = c->asString();
                if (const auto* c = v.find("reboot"); c && c->isBool()) doReboot = c->asBool();
                if (const auto* c = v.find("ts"); c && c->isNumber()) ts = c->asInt();

                long long now = (long long)time(nullptr);
                bool expired = (ts != 0) && (now - ts > kReverseTsWindowSeconds || ts - now > kReverseTsWindowSeconds);
                if (expired) {
                    statusCode = 200;
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(cmdId) + "\",\"status\":3}";
                } else if (cmdId.empty()) {
                    statusCode = 200;
                    responseBody = "{\"cmd_id\":\"\",\"status\":2}";
                } else {
                    statusCode = 200;
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(cmdId) + "\",\"status\":0}";
                    doShutdown = true;
                }
            } else {
                statusCode = 200;
                responseBody = "{\"cmd_id\":\"\",\"status\":2}";
            }
        } else if (StartsWithI(firstLine, "POST ") && firstLine.find("/api/v1/ping") != std::string::npos) {
            statusCode = 200;
            responseBody = "{\"ok\":true}";
        }
    }

    std::string reason = (statusCode == 200) ? "OK" : "Not Found";
    std::string resp = "HTTP/1.1 " + std::to_string(statusCode) + " " + reason + "\r\n" +
                       "Content-Type: application/json\r\n" +
                       "Content-Length: " + std::to_string(responseBody.size()) + "\r\n" +
                       "Connection: close\r\n\r\n" + responseBody;
    TlsWrite(tls, resp.data(), resp.size());

    CertFreeCertificateContext(remoteCert);
    CertFreeCertificateContext(hostCert);
    CertFreeCertificateContext(caCert);
    shutdown(s, SD_BOTH);
    closesocket(s);

    // ACK has been written above; give it a moment to reach the NAS, then act.
    if (doShutdown) {
        Log(LogLevel::Info, "收到%s命令，正在执行", doReboot ? "重启" : "关机");
        Sleep(500);
        InitiateSystemShutdownExW(nullptr, nullptr, 0, TRUE, doReboot,
                                  SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER);
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------
DWORD WINAPI Listener::ThreadProc(LPVOID p) {
    static_cast<Listener*>(p)->Run();
    return 0;
}

void Listener::Run() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) {
        Log(LogLevel::Error, "listener: socket 失败");
        WSACleanup();
        return;
    }

    BOOL reuse = TRUE;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((u_short)port_);
    if (bind(ls, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        Log(LogLevel::Error, "listener: bind :%d 失败 (%d)", port_, WSAGetLastError());
        closesocket(ls);
        WSACleanup();
        return;
    }
    if (listen(ls, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(ls);
        WSACleanup();
        return;
    }

    Log(LogLevel::Info, "listener: 监听 https://0.0.0.0:%d", port_);

    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        fd_set fds; FD_ZERO(&fds); FD_SET(ls, &fds);
        timeval tv{ 0, 300000 }; // 300 ms
        int sel = select(0, &fds, nullptr, nullptr, &tv);
        if (sel == SOCKET_ERROR) break;
        if (sel == 0) continue;
        if (!FD_ISSET(ls, &fds)) continue;

        SOCKET c = accept(ls, nullptr, nullptr);
        if (c == INVALID_SOCKET) continue;
        HandleConnection(c, thumbprint_, receiver_);
    }

    closesocket(ls);
    WSACleanup();
    Log(LogLevel::Info, "listener: 已停止");
}

Listener::~Listener() { Stop(); }

bool Listener::Start(int port, const std::string& hostThumbprint, IPasswordReceiver* receiver) {
    Stop();
    port_ = port;
    thumbprint_ = hostThumbprint;
    receiver_ = receiver;
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    thread_ = CreateThread(nullptr, 0, &Listener::ThreadProc, this, 0, nullptr);
    return thread_ != nullptr;
}

void Listener::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (thread_) {
        WaitForSingleObject(thread_, 5000);
        CloseHandle(thread_);
        thread_ = nullptr;
    }
    if (stopEvent_) { CloseHandle(stopEvent_); stopEvent_ = nullptr; }
}

bool Listener::Running() const { return thread_ != nullptr; }

} // namespace wrs
