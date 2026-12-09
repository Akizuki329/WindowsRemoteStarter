// WRS — reverse-delivery mTLS HTTPS listener (OpenSSL server).
// Accepts NAS connections on <listen_port>, requires a client certificate signed
// by our private CA, and routes POST /api/v1/{password,shutdown,ping}.
#include "listener.h"
#include "host_update.h"
#include "wrs_hook.h"
#include <mutex>
#include <memory>

#include "wrs_json.h"
#include "wrs_config.h"
#include <filesystem>
#include <algorithm>
#include <map>
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winreg.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include <cstdio>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace wrs {

namespace {

std::string SslErr() {
    unsigned long e = ERR_get_error();
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return buf;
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

bool StartsWithI(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) return false;
    return _strnicmp(s.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool SslReadSome(SSL* ssl, std::string& out) {
    char buf[16384];
    int n = SSL_read(ssl, buf, sizeof(buf));
    if (n <= 0) return false;
    out.append(buf, n);
    return true;
}

bool ReadHttpRequest(SSL* ssl, std::string& request) {
    request.clear();
    size_t headerEnd = std::string::npos;
    for (int i = 0; i < 8192; ++i) {
        headerEnd = request.find("\r\n\r\n");
        if (headerEnd != std::string::npos) break;
        if (!SslReadSome(ssl, request)) return false;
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
        if (!SslReadSome(ssl, request)) return false;
    }
    if (request.size() > bodyStart + (size_t)contentLength)
        request.resize(bodyStart + (size_t)contentLength);
    return true;
}

int VerifyNasPeer(int verified, X509_STORE_CTX* store) {
    if (!verified || X509_STORE_CTX_get_error_depth(store) != 0) return verified;
    X509* leaf = X509_STORE_CTX_get_current_cert(store);
    FILE* file = _wfopen((GetDataDirectory() + L"\\nas-control.sha256").c_str(), L"rb");
    char expected[65]{};
    size_t size = file ? fread(expected, 1, sizeof(expected), file) : 0;
    if (file) fclose(file);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    unsigned char* der = nullptr;
    int derLength = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &der);
    bool hashed = derLength > 0 && EVP_Digest(der, derLength, digest, &length, EVP_sha256(), nullptr);
    OPENSSL_free(der);
    if (size == 64 && hashed && length == 32) {
        char actual[65]{};
        for (unsigned int i = 0; i < length; ++i) snprintf(actual + i*2, 3, "%02x", digest[i]);
        if (CRYPTO_memcmp(actual, expected, 64) == 0) return 1;
    }
    X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

// Build the server SSL_CTX from %ProgramData%\WRS\*.pem (loaded once).
SSL_CTX* LoadSslCtx() {
    std::wstring dir = GetDataDirectory();
    std::string certPath = WideToUtf8(dir) + "\\host-cert.pem";
    std::string keyPath = WideToUtf8(dir) + "\\host-key.pem";
    std::string caPath = WideToUtf8(dir) + "\\ca.pem";

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { Log(LogLevel::Error, "listener: SSL_CTX_new 失败"); return nullptr; }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_file(ctx, certPath.c_str(), SSL_FILETYPE_PEM) != 1) {
        Log(LogLevel::Error, "listener: 加载 host-cert.pem 失败: %s", SslErr().c_str());
        SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyPath.c_str(), SSL_FILETYPE_PEM) != 1) {
        Log(LogLevel::Error, "listener: 加载 host-key.pem 失败: %s", SslErr().c_str());
        SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        Log(LogLevel::Error, "listener: 证书与私钥不匹配");
        SSL_CTX_free(ctx); return nullptr;
    }
    if (SSL_CTX_load_verify_locations(ctx, caPath.c_str(), nullptr) != 1) {
        Log(LogLevel::Error, "listener: 加载 ca.pem 失败: %s", SslErr().c_str());
        SSL_CTX_free(ctx); return nullptr;
    }
    // Require + verify the client (NAS) certificate against the private CA.
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, VerifyNasPeer);
    return ctx;
}

std::mutex hookMutex;
struct HookRun {
    std::unique_ptr<LockedScript> locked;
    std::string error;
    HANDLE process = nullptr;
    const char* state = "idle";
    DWORD exitCode = 0;
    bool hasExitCode = false;

    ~HookRun() { if (process) CloseHandle(process); }

    void Refresh() {
        if (!process) return;
        DWORD wait = WaitForSingleObject(process, 0);
        if (wait == WAIT_TIMEOUT) return;
        hasExitCode = wait == WAIT_OBJECT_0 && GetExitCodeProcess(process, &exitCode);
        state = hasExitCode && exitCode == 0 ? "completed" : "failed";
        CloseHandle(process);
        process = nullptr;
        locked.reset();
    }
};

std::map<std::string, HookRun> hookRuns;

HANDLE StartHook(const std::filesystem::path& script, bool approved) {
    wchar_t system[MAX_PATH]{};
    UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH || !script.is_absolute() ||
        _wcsicmp(script.extension().c_str(), L".ps1") ||
        script.native().find(L'"') != std::wstring::npos ||
        GetFileAttributesW(script.c_str()) == INVALID_FILE_ATTRIBUTES) return nullptr;
    auto exe = std::filesystem::path(system) / L"WindowsPowerShell\\v1.0\\powershell.exe";
    auto command = L"\"" + exe.wstring() + L"\" -NoProfile -NonInteractive " +
                   (approved ? L"-ExecutionPolicy RemoteSigned " : L"") + L"-File \"" + script.wstring() + L"\"";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(exe.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, script.parent_path().c_str(), &startup, &process)) return nullptr;
    CloseHandle(process.hThread);
    return process.hProcess;
}

int LaunchRegisteredHook(const Config& config, const std::string& entry, HookRun& run) {
    if (run.process) return 409;
    run.hasExitCode = false;
    run.error.clear();
    run.state = "failed";
    std::filesystem::path script(Utf8ToWide(entry));
    auto approval = config.hookHashes.find(entry);
    bool approved = approval != config.hookHashes.end();
    if (approved) {
        auto locked = std::make_unique<LockedScript>();
        auto hash = locked->Hash(script);
        if (hash.empty() || hash != approval->second) {
            run.error = "脚本已更改或无法锁定，请核对路径和内容后重新授权";
            return 403;
        }
        run.locked = std::move(locked);
    }
    run.process = StartHook(script, approved);
    if (!run.process) {
        run.locked.reset();
        run.error = "无法启动 PowerShell，请检查脚本路径和服务账户权限";
        return 500;
    }
    run.state = "running";
    return 200;
}

void HandleConnection(SOCKET s, SSL_CTX* ctx, IPasswordReceiver* receiver, HANDLE serviceStopEvent) {
    int timeout = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    SSL* ssl = SSL_new(ctx);
    if (!ssl) { closesocket(s); return; }
    SSL_set_fd(ssl, (int)s);

    Log(LogLevel::Info, "listener: TLS 握手开始");
    if (SSL_accept(ssl) != 1) {
        Log(LogLevel::Warn, "listener: TLS 握手失败: %s", SslErr().c_str());
        SSL_free(ssl);
        closesocket(s);
        return;
    }
    Log(LogLevel::Info, "listener: TLS 握手完成 (version=%s cipher=%s)",
        SSL_get_version(ssl), SSL_get_cipher(ssl));

    std::string request;
    int statusCode = 404;
    std::string responseBody = "{\"status\":2}";
    bool doShutdown = false;
    bool doReboot = false;
    bool doStop = false;

    if (ReadHttpRequest(ssl, request)) {
        size_t lineEnd = request.find("\r\n");
        std::string firstLine = request.substr(0, lineEnd);
        Log(LogLevel::Info, "listener: 收到请求 [%s]", firstLine.c_str());
        size_t hdrEnd = request.find("\r\n\r\n");
        std::string body = (hdrEnd == std::string::npos) ? "" : request.substr(hdrEnd + 4);

        bool listHooks = firstLine == "POST /api/v1/hooks HTTP/1.1";
        bool runHook = firstLine == "POST /api/v1/hooks/run HTTP/1.1";
        bool startUpdate = firstLine == "POST /api/v1/update/start HTTP/1.1";
        if (startUpdate || firstLine == "POST /api/v1/update/status HTTP/1.1") {
            responseBody = HostUpdate(startUpdate);
            statusCode = 200;
        } else if (listHooks || runHook) {
            std::lock_guard<std::mutex> guard(hookMutex);
            Config config;
            json::Value input;
            auto statuses = json::Value::MakeObject();
            auto names = json::Value::MakeArray();
            auto result = json::Value::MakeObject();
            bool valid = config.Load() && (listHooks ||
                (json::Value::Parse(body, input) && input["name"].isString()));
            if (valid) {
                for (auto it = hookRuns.begin(); it != hookRuns.end();) {
                    it->second.Refresh();
                    if (!it->second.process && std::find(config.hooks.begin(), config.hooks.end(), it->first) == config.hooks.end())
                        it = hookRuns.erase(it);
                    else ++it;
                }
                for (const auto& entry : config.hooks) {
                    std::filesystem::path script(Utf8ToWide(entry));
                    auto name = WideToUtf8(script.filename().wstring());
                    auto& run = hookRuns[entry];
                    run.Refresh();
                    if (listHooks) {
                        names.push_back(json::Value::StrVal(name));
                        auto info = json::Value::MakeObject();
                        info.set("state", json::Value::StrVal(run.state));
                        if (run.hasExitCode) info.set("exit_code", json::Value::IntVal(run.exitCode));
                        if (!run.error.empty()) info.set("error", json::Value::StrVal(run.error));
                        statuses.set(name, info);
                    } else if (input["name"].asString() == name) {
                        statusCode = LaunchRegisteredHook(config, entry, run);
                        if (statusCode != 200) result.set("msg", json::Value::StrVal(
                            statusCode == 409 ? "脚本正在执行" : run.error));
                        break;
                    }
                }
                if (listHooks) {
                    statusCode = 200;
                    result.set("hooks", names);
                    result.set("hook_status", statuses);
                }
            }
            result.set("ok", json::Value::BoolVal(statusCode == 200));
            responseBody = result.Dump();
        } else if (StartsWithI(firstLine, "POST ") && firstLine.find("/api/v1/password") != std::string::npos) {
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
                    int ack = receiver && receiver->OnPassword(rp) ? 0 : 2;
                    responseBody = "{\"cmd_id\":\"" + JsonEscape(rp.cmd_id) + "\",\"status\":" + std::to_string(ack) + "}";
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
            responseBody = std::string("{\"ok\":true,\"login_state\":\"") +
                           (receiver ? receiver->LoginState() : "unknown") + "\"}";
        } else if (StartsWithI(firstLine, "POST ") && firstLine.find("/api/v1/stop") != std::string::npos) {
            std::string cmdId;
            long long ts = 0;
            json::Value v;
            std::string perr;
            if (json::Value::Parse(body, v, &perr) && v.isObject()) {
                if (const auto* c = v.find("cmd_id"); c && c->isString()) cmdId = c->asString();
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
                    doStop = true;
                }
            } else {
                statusCode = 200;
                responseBody = "{\"cmd_id\":\"\",\"status\":2}";
            }
        }
    }

    std::string reason = statusCode == 200 ? "OK" : statusCode == 409 ? "Conflict" :
                         statusCode == 500 ? "Internal Server Error" : "Not Found";
    std::string resp = "HTTP/1.1 " + std::to_string(statusCode) + " " + reason + "\r\n" +
                       "Content-Type: application/json\r\n" +
                       "Content-Length: " + std::to_string(responseBody.size()) + "\r\n" +
                       "Connection: close\r\n\r\n" + responseBody;
    SSL_write(ssl, resp.data(), (int)resp.size());

    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(s);

    if (doShutdown) {
        Log(LogLevel::Info, "收到%s命令，正在执行", doReboot ? "重启" : "关机");
        Sleep(500);
        // Enable SE_SHUTDOWN_NAME (InitiateSystemShutdownEx requires it; a console
        // process may have it present but not enabled).
        HANDLE tok = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
            TOKEN_PRIVILEGES tp{};
            if (LookupPrivilegeValueW(nullptr, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid)) {
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
            }
            CloseHandle(tok);
        }
        BOOL ok = InitiateSystemShutdownExW(nullptr, nullptr, 0, TRUE, doReboot,
                                            SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER);
        if (!ok) Log(LogLevel::Error, "关机失败 (错误 %d)", GetLastError());
    }

    if (doStop) {
        Log(LogLevel::Info, "收到急停命令，正在停止服务");
        Sleep(500);
        if (serviceStopEvent) SetEvent(serviceStopEvent);
    }
}

} // namespace

std::string LocalHookTrial(const std::string& path, bool start) {
    std::lock_guard<std::mutex> guard(hookMutex);
    Config config;
    if (!config.Load() || std::find(config.hooks.begin(), config.hooks.end(), path) == config.hooks.end())
        return "脚本未注册，请先保存";
    auto& run = hookRuns[path];
    run.Refresh();
    if (start) LaunchRegisteredHook(config, path, run);
    if (!run.error.empty()) return run.error;
    if (run.process) return "执行中";
    if (run.hasExitCode) return std::string(run.exitCode ? "执行失败" : "已完成") +
        "（退出码 " + std::to_string(run.exitCode) + "）";
    return run.state == std::string("failed") ? "执行失败" : "未执行";
}

void RefreshHookProcesses() {
    std::lock_guard<std::mutex> guard(hookMutex);
    for (auto& entry : hookRuns) entry.second.Refresh();
}

// ---------------------------------------------------------------------------
// Listener
// ---------------------------------------------------------------------------
DWORD WINAPI Listener::ThreadProc(LPVOID p) {
    static_cast<Listener*>(p)->Run();
    return 0;
}

void Listener::Run() {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;

    SSL_CTX* ctx = LoadSslCtx();
    if (!ctx) {
        Log(LogLevel::Error, "listener: SSL 上下文初始化失败");
        WSACleanup();
        return;
    }

    std::vector<SOCKET> sockets;
    for (const auto& ip : addresses_) {
        if (sockets.size() == FD_SETSIZE) break;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons((u_short)port_);
        if (InetPtonA(AF_INET, ip.c_str(), &addr.sin_addr) != 1) continue;
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls == INVALID_SOCKET) continue;
        BOOL exclusive = TRUE;
        setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        if (bind(ls, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR ||
            listen(ls, SOMAXCONN) == SOCKET_ERROR) {
            Log(LogLevel::Error, "listener: bind/listen %s:%d 失败 (%d)", ip.c_str(), port_, WSAGetLastError());
            closesocket(ls);
            continue;
        }
        sockets.push_back(ls);
        Log(LogLevel::Info, "listener: 监听 https://%s:%d (OpenSSL)", ip.c_str(), port_);
    }

    if (!sockets.empty()) SetEvent(readyEvent_);
    while (!sockets.empty() && WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        fd_set fds;
        FD_ZERO(&fds);
        for (SOCKET ls : sockets) FD_SET(ls, &fds);
        timeval tv{0, 300000};
        int sel = select(0, &fds, nullptr, nullptr, &tv);
        if (sel == SOCKET_ERROR) break;
        for (SOCKET ls : sockets) {
            if (!FD_ISSET(ls, &fds) || WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) continue;
            SOCKET client = accept(ls, nullptr, nullptr);
            if (client != INVALID_SOCKET) HandleConnection(client, ctx, receiver_, serviceStopEvent_);
        }
    }

    for (SOCKET ls : sockets) closesocket(ls);
    SSL_CTX_free(ctx);
    WSACleanup();
    Log(LogLevel::Info, "listener: 已停止");
}

Listener::~Listener() { Stop(); }

bool Listener::Start(int port, const std::vector<std::string>& addresses, IPasswordReceiver* receiver,
                     HANDLE serviceStopEvent) {
    Stop();
    port_ = port;
    addresses_ = addresses;
    receiver_ = receiver;
    serviceStopEvent_ = serviceStopEvent;
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    readyEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stopEvent_ && readyEvent_) {
        thread_ = CreateThread(nullptr, 0, ThreadProc, this, 0, nullptr);
        if (thread_) {
            HANDLE events[] = {readyEvent_, thread_};
            if (WaitForMultipleObjects(2, events, FALSE, INFINITE) == WAIT_OBJECT_0)
                return true;
        }
    }
    Stop();
    return false;
}

void Listener::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (thread_) {
        WaitForSingleObject(thread_, INFINITE);
        CloseHandle(thread_);
        thread_ = nullptr;
    }
    if (stopEvent_) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (readyEvent_) {
        CloseHandle(readyEvent_);
        readyEvent_ = nullptr;
    }
    receiver_ = nullptr;
}

bool Listener::Running() const {
    return thread_ && WaitForSingleObject(thread_, 0) == WAIT_TIMEOUT;
}

} // namespace wrs
