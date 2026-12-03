#include "pipe_server.h"

#include "wrs_frame.h"
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>

#include <vector>
#include <cstring>

#pragma comment(lib, "crypt32.lib")

namespace wrs {

namespace {
constexpr wchar_t kPipeSecurity[] =
    L"D:P(A;;GA;;;SY)(A;;GR;;;BA)";   // SYSTEM full, Administrators read, deny others
}

// ---------------------------------------------------------------------------
// PasswordHolder
// ---------------------------------------------------------------------------
PasswordHolder::PasswordHolder(int ttlSeconds) : ttlSeconds_(ttlSeconds) {
    InitializeCriticalSection(&cs_);
}

PasswordHolder::~PasswordHolder() {
    Clear();
    DeleteCriticalSection(&cs_);
}

void PasswordHolder::Clear() {
    EnterCriticalSection(&cs_);
    if (!blob_.empty()) {
        SecureZeroMemory(blob_.data(), blob_.size());
        blob_.clear();
    }
    if (!username_.empty()) {
        SecureZeroMemory(username_.data(), username_.size());
        username_.clear();
    }
    expiryTick_ = 0;
    LeaveCriticalSection(&cs_);
}

void PasswordHolder::OnPassword(const ReversePassword& p) {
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
        return;
    }
    SecureZeroMemory(plain.data(), plain.size());

    EnterCriticalSection(&cs_);
    if (!blob_.empty()) SecureZeroMemory(blob_.data(), blob_.size());
    blob_.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    username_.assign(p.username);
    expiryTick_ = GetTickCount64() + (ULONGLONG)ttlSeconds_ * 1000;
    LeaveCriticalSection(&cs_);

    Log(LogLevel::Info, "pipe: 已驻留密码 (cmd=%s, user=%s, ttl=%ds)",
        p.cmd_id.c_str(), p.username.c_str(), ttlSeconds_);
}

void PasswordHolder::ExpireIfNeeded() {
    EnterCriticalSection(&cs_);
    bool expired = (expiryTick_ != 0 && GetTickCount64() >= expiryTick_);
    LeaveCriticalSection(&cs_);
    if (expired) {
        Log(LogLevel::Warn, "pipe: 密码 TTL 到期，销毁");
        Clear();
    }
}

bool PasswordHolder::HasBlob() const {
    EnterCriticalSection(&cs_);
    bool h = !blob_.empty();
    LeaveCriticalSection(&cs_);
    return h;
}

std::vector<uint8_t> PasswordHolder::GetBlob() const {
    EnterCriticalSection(&cs_);
    std::vector<uint8_t> copy = blob_;
    LeaveCriticalSection(&cs_);
    return copy;
}

std::string PasswordHolder::Username() const {
    EnterCriticalSection(&cs_);
    std::string u = username_;
    LeaveCriticalSection(&cs_);
    return u;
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
        }

        HANDLE pipe = CreateNamedPipeW(kPipeName, PIPE_ACCESS_DUPLEX,
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                       1, 4096, 4096, 0, &sa);
        if (sd) LocalFree(sd);
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (e != lastPipeError) {  // log only on change, avoid per-second spam
                Log(LogLevel::Warn, "pipe: 创建命名管道失败 (%d)", e);
                lastPipeError = e;
            }
            Sleep(5000);
            continue;
        }
        lastPipeError = 0;

        // Wait for a client with a bounded timeout so we can observe stopEvent_.
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        if (!connected && GetLastError() == ERROR_IO_PENDING) {
            DWORD r = WaitForSingleObject(ov.hEvent, 1000);
            if (r != WAIT_OBJECT_0) CancelIoEx(pipe, &ov);
            connected = (r == WAIT_OBJECT_0);
        }
        CloseHandle(ov.hEvent);

        if (connected) {
            holder_->ExpireIfNeeded();
            // Pull model: hand the current blob (if any) to the client.
            std::vector<uint8_t> blob = holder_->GetBlob();
            std::vector<uint8_t> frame;
            frame.resize(frame::kHeaderSize + blob.size());
            uint8_t* h = frame.data();
            uint32_t magic = frame::kMagic;
            memcpy(h, &magic, 4);
            h[4] = blob.empty() ? (uint8_t)frame::Type::Empty : (uint8_t)frame::Type::Password;
            frame::WriteU32(h + 5, 0 /*seq*/);
            frame::WriteU32(h + 9, (uint32_t)blob.size());
            if (!blob.empty()) memcpy(h + frame::kHeaderSize, blob.data(), blob.size());

            DWORD written = 0;
            if (!WriteFile(pipe, frame.data(), (DWORD)frame.size(), &written, nullptr))
                Log(LogLevel::Warn, "pipe: 写入失败 (%d)", GetLastError());
            FlushFileBuffers(pipe);

            // Wait for the CP's ACK (type 0x02) and zeroize immediately on receipt.
            if (!blob.empty()) {
                BYTE ack[frame::kHeaderSize];
                DWORD got = 0;
                if (ReadFile(pipe, ack, sizeof(ack), &got, nullptr) &&
                    got >= 5 && ack[4] == (uint8_t)frame::Type::Ack) {
                    holder_->Clear();
                    Log(LogLevel::Info, "pipe: 收到 ACK，密码已销毁");
                }
            }
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }
}

PipeServer::~PipeServer() { Stop(); }

bool PipeServer::Start() {
    Stop();
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    thread_ = CreateThread(nullptr, 0, &PipeServer::ThreadProc, this, 0, nullptr);
    return thread_ != nullptr;
}

void PipeServer::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (thread_) {
        WaitForSingleObject(thread_, 5000);
        CloseHandle(thread_);
        thread_ = nullptr;
    }
    if (stopEvent_) { CloseHandle(stopEvent_); stopEvent_ = nullptr; }
}

bool PipeServer::Running() const { return thread_ != nullptr; }

} // namespace wrs
