#include "pipe_server.h"
#include "wrs_hook.h"
#include "wrs_version.h"

#include "wrs_frame.h"
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <vector>
#include <cstring>

#pragma comment(lib, "crypt32.lib")

namespace wrs {

namespace {
constexpr wchar_t kPipeSecurity[] =
    L"D:P(A;;GA;;;SY)(A;;GR;;;BA)";   // SYSTEM full, Administrators read, deny others

bool WaitForPipeIO(HANDLE pipe, OVERLAPPED& operation, HANDLE stop, DWORD timeout, DWORD& bytes) {
    if (GetLastError() != ERROR_IO_PENDING) return false;
    HANDLE events[] = {stop, operation.hEvent};
    if (WaitForMultipleObjects(2, events, FALSE, timeout) == WAIT_OBJECT_0 + 1)
        return GetOverlappedResult(pipe, &operation, &bytes, FALSE) != FALSE;
    CancelIoEx(pipe, &operation);
    GetOverlappedResult(pipe, &operation, &bytes, TRUE);
    return false;
}
}

// ---------------------------------------------------------------------------
// Local-only trial requests from the elevated manager. Use overlapped operations
// so service shutdown can cancel a disconnected or stalled client.
DWORD WINAPI HookTrialServer(void* arg) {
    HANDLE stop = static_cast<HANDLE>(arg);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GRGW;;;BA)", SDDL_REVISION_1, &sd, nullptr)) return 1;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HANDLE pipe = CreateNamedPipeW(kTrialPipe, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
        PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 65536, 0, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) return 1;
    OVERLAPPED op{};
    op.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    while (op.hEvent && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        ResetEvent(op.hEvent);
        DWORD n = 0;
        bool connected = ConnectNamedPipe(pipe, &op) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (!connected && GetLastError() == ERROR_IO_PENDING) {
            HANDLE events[] = {stop, op.hEvent};
            DWORD wait;
            while ((wait = WaitForMultipleObjects(2, events, FALSE, 1000)) == WAIT_TIMEOUT)
                RefreshHookProcesses();
            if (wait == WAIT_OBJECT_0 + 1) connected = GetOverlappedResult(pipe, &op, &n, FALSE);
            else {
                CancelIoEx(pipe, &op);
                GetOverlappedResult(pipe, &op, &n, TRUE);
            }
        }
        if (connected) {
            char request[65536];
            ResetEvent(op.hEvent);
            if ((ReadFile(pipe, request, sizeof(request), &n, &op) ||
                 WaitForPipeIO(pipe, op, stop, 2000, n)) && n > 1 &&
                (request[0] == 'R' || request[0] == 'S')) {
                auto reply = std::string(request, n) == "S:capabilities" ?
                    WideToUtf8(kHookCapability) + "/" + version::Full() :
                    LocalHookTrial(std::string(request + 1, n - 1), request[0] == 'R');
                ResetEvent(op.hEvent);
                if (WriteFile(pipe, reply.data(), static_cast<DWORD>(reply.size()), &n, &op) ||
                    WaitForPipeIO(pipe, op, stop, 2000, n)) {
                    // Let the client consume the response before disconnecting.
                    ResetEvent(op.hEvent);
                    if (!ReadFile(pipe, request, 1, &n, &op)) WaitForPipeIO(pipe, op, stop, 2000, n);
                }
            }
        }
        DisconnectNamedPipe(pipe);
    }
    if (op.hEvent) CloseHandle(op.hEvent);
    CloseHandle(pipe);
    return 0;
}

// PasswordHolder
// ---------------------------------------------------------------------------
PasswordHolder::PasswordHolder(int ttlSeconds) : ttlSeconds_(ttlSeconds) {
    InitializeCriticalSection(&cs_);
}

PasswordHolder::~PasswordHolder() {
    ClearBlob();
    DeleteCriticalSection(&cs_);
}

void PasswordHolder::ClearBlob() {
    if (!blob_.empty()) {
        SecureZeroMemory(blob_.data(), blob_.size());
        blob_.clear();
    }
    expiryTick_ = 0;
}

bool PasswordHolder::OnPassword(const ReversePassword& p) {
    // Reject invalid local credentials before LogonUI can enter its modal
    // authentication-error screen. Match the provider's local interactive logon.
    auto user = Utf8ToWide(p.username);
    auto password = Utf8ToWide(p.password);
    HANDLE token = nullptr;
    BOOL accepted = !user.empty() && !password.empty() &&
        LogonUserW(user.c_str(), L".", password.c_str(), LOGON32_LOGON_INTERACTIVE,
                   LOGON32_PROVIDER_DEFAULT, &token);
    SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
    if (!accepted) {
        EnterCriticalSection(&cs_);
        if (++sequence_ == 0) ++sequence_;
        ClearBlob();
        loginUntil_ = 0;
        failed_ = true;
        LeaveCriticalSection(&cs_);
        Log(LogLevel::Warn, "pipe: 本地交互登录验证失败 (cmd=%s)", p.cmd_id.c_str());
        // Delivery succeeded. A queued command must not retry a bad password.
        return true;
    }
    CloseHandle(token);

    // Encrypt immediately with DPAPI (LOCAL_MACHINE); plaintext = "user\0password".
    std::string plain = p.username;
    plain.push_back('\0');
    plain += p.password;

    DATA_BLOB in{};
    in.pbData = (BYTE*)plain.data();
    in.cbData = (DWORD)plain.size();

    DATA_BLOB entropy{};
    const char* ent = "WRS-DPAPI-ENTROPY-v1";
    entropy.pbData = (BYTE*)ent;
    entropy.cbData = (DWORD)strlen(ent);

    DATA_BLOB out{};
    if (!CryptProtectData(&in, L"WRS", &entropy, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE, &out) || !out.pbData) {
        SecureZeroMemory(plain.data(), plain.size());
        Log(LogLevel::Error, "pipe: CryptProtectData 失败");
        return false;
    }
    SecureZeroMemory(plain.data(), plain.size());

    EnterCriticalSection(&cs_);
    if (!blob_.empty()) SecureZeroMemory(blob_.data(), blob_.size());
    blob_.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    if (++sequence_ == 0) ++sequence_;
    expiryTick_ = GetTickCount64() + (ULONGLONG)ttlSeconds_ * 1000;
    loginUntil_ = expiryTick_;
    failed_ = false;
    LeaveCriticalSection(&cs_);

    Log(LogLevel::Info, "pipe: 已驻留密码 (cmd=%s, user=%s, ttl=%ds)",
        p.cmd_id.c_str(), p.username.c_str(), ttlSeconds_);
    return true;
}

const char* PasswordHolder::LoginState() {
    EnterCriticalSection(&cs_);
    uint32_t observedSequence = sequence_;
    LeaveCriticalSection(&cs_);

    PWTS_SESSION_INFOW sessions = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &sessions, &count))
        return "unknown";
    bool loggedIn = false;
    bool queryFailed = false;
    for (DWORD i = 0; i < count && !loggedIn; ++i) {
        const auto& session = sessions[i];
        if (session.SessionId == 0 ||
            (session.State != WTSActive && session.State != WTSDisconnected)) continue;
        LPWSTR username = nullptr;
        DWORD bytes = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session.SessionId,
                                        WTSUserName, &username, &bytes)) {
            loggedIn = username && bytes >= sizeof(wchar_t) && username[0] != L'\0';
            WTSFreeMemory(username);
        } else {
            queryFailed = true;
        }
    }
    WTSFreeMemory(sessions);
    EnterCriticalSection(&cs_);
    if (loggedIn && observedSequence == sequence_) loginUntil_ = 0;
    bool failed = failed_;
    bool queued = !blob_.empty();
    bool pending = GetTickCount64() < loginUntil_;
    LeaveCriticalSection(&cs_);
    if (loggedIn) return "logged_in";
    if (queryFailed) return "unknown";
    if (failed) return "login_failed";
    if (pending && queued) return "awaiting_provider";
    return pending ? "logging_in" : "logged_out";
}

void PasswordHolder::ExpireIfNeeded() {
    EnterCriticalSection(&cs_);
    if (expiryTick_ != 0 && GetTickCount64() >= expiryTick_) ClearBlob();
    LeaveCriticalSection(&cs_);
}

std::vector<uint8_t> PasswordHolder::GetBlob(uint32_t& sequence) const {
    EnterCriticalSection(&cs_);
    sequence = sequence_;
    auto copy = blob_;
    LeaveCriticalSection(&cs_);
    return copy;
}

void PasswordHolder::Acknowledge(uint32_t sequence) {
    EnterCriticalSection(&cs_);
    if (sequence == sequence_) ClearBlob();
    LeaveCriticalSection(&cs_);
}

void PasswordHolder::LoginFailed(uint32_t sequence) {
    EnterCriticalSection(&cs_);
    if (sequence == sequence_) {
        ClearBlob();
        loginUntil_ = 0;
        failed_ = true;
    }
    LeaveCriticalSection(&cs_);
}

// ---------------------------------------------------------------------------
// PipeServer
// ---------------------------------------------------------------------------
DWORD WINAPI PipeServer::ThreadProc(LPVOID p) {
    static_cast<PipeServer*>(p)->Run();
    return 0;
}

void PipeServer::Run() {
    DWORD lastPipeError = 0;
    while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = FALSE;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                kPipeSecurity, SDDL_REVISION_1, &sd, nullptr)) {
            sa.lpSecurityDescriptor = sd;
        } else {
            Log(LogLevel::Error, "pipe: 无法设置访问权限");
            return;
        }

        HANDLE pipe = CreateNamedPipeW(kPipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                       1, 4096, 4096, 0, &sa);
        if (sd) LocalFree(sd);
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (e != lastPipeError) {  // log only on change, avoid per-second spam
                Log(LogLevel::Warn, "pipe: 创建命名管道失败 (%d)", e);
                lastPipeError = e;
            }
            WaitForSingleObject(stopEvent_, 5000);
            continue;
        }
        lastPipeError = 0;

        OVERLAPPED connect{};
        connect.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!connect.hEvent) {
            CloseHandle(pipe);
            return;
        }
        DWORD bytes = 0;
        bool connected = ConnectNamedPipe(pipe, &connect) ||
                         GetLastError() == ERROR_PIPE_CONNECTED ||
                         WaitForPipeIO(pipe, connect, stopEvent_, INFINITE, bytes);

        if (connected) {
            holder_->ExpireIfNeeded();
            uint32_t sequence = 0;
            auto blob = holder_->GetBlob(sequence);
            std::vector<uint8_t> frame(frame::kHeaderSize + blob.size());
            uint8_t* h = frame.data();
            frame::WriteU32(h, frame::kMagic);
            h[4] = blob.empty() ? (uint8_t)frame::Type::Empty : (uint8_t)frame::Type::Password;
            frame::WriteU32(h + 5, sequence);
            frame::WriteU32(h + 9, (uint32_t)blob.size());
            if (!blob.empty()) memcpy(h + frame::kHeaderSize, blob.data(), blob.size());

            OVERLAPPED write{};
            write.hEvent = connect.hEvent;
            ResetEvent(write.hEvent);
            bool sent = WriteFile(pipe, frame.data(), (DWORD)frame.size(), &bytes, &write) ||
                        WaitForPipeIO(pipe, write, stopEvent_, 2000, bytes);
            if (sent) {
                OVERLAPPED read{};
                read.hEvent = connect.hEvent;
                ResetEvent(read.hEvent);
                BYTE reply[frame::kHeaderSize];
                bool received = ReadFile(pipe, reply, sizeof(reply), &bytes, &read) ||
                                WaitForPipeIO(pipe, read, stopEvent_, 2000, bytes);
                if (received && bytes == sizeof(reply) && frame::ReadU32(reply) == frame::kMagic &&
                    frame::ReadU32(reply + 9) == 0) {
                    uint32_t replySeq = frame::ReadU32(reply + 5);
                    if (reply[4] == (uint8_t)frame::Type::Ack)
                        holder_->Acknowledge(replySeq);
                    if (reply[4] == (uint8_t)frame::Type::LoginFailed)
                        holder_->LoginFailed(replySeq);
                }
            }
            if (!blob.empty()) SecureZeroMemory(blob.data(), blob.size());
            SecureZeroMemory(frame.data(), frame.size());
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(connect.hEvent);
        CloseHandle(pipe);
    }
}

PipeServer::~PipeServer() { Stop(); }

bool PipeServer::Start() {
    Stop();
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stopEvent_) return false;
    thread_ = CreateThread(nullptr, 0, &PipeServer::ThreadProc, this, 0, nullptr);
    return thread_ != nullptr;
}

void PipeServer::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (thread_) {
        WaitForSingleObject(thread_, INFINITE);
        CloseHandle(thread_);
        thread_ = nullptr;
    }
    if (stopEvent_) { CloseHandle(stopEvent_); stopEvent_ = nullptr; }
}

bool PipeServer::Running() const { return thread_ != nullptr; }

} // namespace wrs
