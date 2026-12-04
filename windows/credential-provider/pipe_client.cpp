#include "pipe_client.h"

#include "wrs_frame.h"
#include "wrs_protocol.h"

#include <windows.h>
#include <wincrypt.h>
#include <dpapi.h>

#include <string>
#include <vector>
#include <cstring>

#pragma comment(lib, "crypt32.lib")

namespace {

// Local UTF-8 -> wide (keeps the CP DLL free of the common library).
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

} // namespace

namespace wrs::cp {

// ---------------------------------------------------------------------------
// CredentialState
// ---------------------------------------------------------------------------
static CredentialState g_state;

void CredentialState::Init() {
    InitializeCriticalSection(&cs);
    readyEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

void CredentialState::Destroy() {
    if (readyEvent) { CloseHandle(readyEvent); readyEvent = nullptr; }
    DeleteCriticalSection(&cs);
}

void CredentialState::Set(const std::wstring& user, const std::wstring& pass, uint32_t seq) {
    EnterCriticalSection(&cs);
    username = user;
    password = pass;
    sequence = seq;
    hasPassword = true;
    LeaveCriticalSection(&cs);
    if (readyEvent) SetEvent(readyEvent);
}

bool CredentialState::Get(std::wstring& user, std::wstring& pass, uint32_t& seq) const {
    EnterCriticalSection(&cs);
    bool ok = hasPassword;
    user = username;
    pass = password;
    seq = sequence;
    LeaveCriticalSection(&cs);
    return ok;
}

void CredentialState::Clear() {
    EnterCriticalSection(&cs);
    username.clear();
    password.clear();
    hasPassword = false;
    LeaveCriticalSection(&cs);
    if (readyEvent) ResetEvent(readyEvent);
}

void CredentialState::RecordFailure() {
    EnterCriticalSection(&cs);
    ++failures;
    LeaveCriticalSection(&cs);
}

int CredentialState::FailureCount() const {
    EnterCriticalSection(&cs);
    int n = failures;
    LeaveCriticalSection(&cs);
    return n;
}

CredentialState& State() { return g_state; }

namespace {

// Decrypt the DPAPI blob ("username\0password", UTF-8).
bool DecryptBlob(const std::vector<BYTE>& blob, std::wstring& user, std::wstring& pass) {
    DATA_BLOB in{};
    in.pbData = const_cast<BYTE*>(blob.data());
    in.cbData = (DWORD)blob.size();

    DATA_BLOB entropy{};
    const char* ent = "WRS-DPAPI-ENTROPY-v1";
    entropy.pbData = (BYTE*)ent;
    entropy.cbData = (DWORD)strlen(ent);

    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_LOCAL_MACHINE, &out) || !out.pbData)
        return false;

    std::string plain((char*)out.pbData, out.cbData);
    LocalFree(out.pbData);

    size_t pos = plain.find('\0');
    if (pos == std::string::npos) { SecureZeroMemory(plain.data(), plain.size()); return false; }
    user = Utf8ToWide(plain.substr(0, pos));
    pass = Utf8ToWide(plain.substr(pos + 1));
    SecureZeroMemory(plain.data(), plain.size());
    return !user.empty();
}

// Read one frame (message-mode pipe); returns payload + type + seq.
bool ReadFrame(HANDLE pipe, std::vector<BYTE>& payload, uint8_t& type, uint32_t& seq) {
    BYTE buf[4096];
    DWORD read = 0;
    if (!ReadFile(pipe, buf, sizeof(buf), &read, nullptr) || read < frame::kHeaderSize)
        return false;
    if (frame::ReadU32(buf) != frame::kMagic) return false;
    type = buf[4];
    seq = frame::ReadU32(buf + 5);
    uint32_t len = frame::ReadU32(buf + 9);
    if (len > read - frame::kHeaderSize) return false;
    payload.assign(buf + frame::kHeaderSize, buf + frame::kHeaderSize + len);
    return true;
}

void SendReply(HANDLE pipe, frame::Type type, uint32_t seq) {
    BYTE hdr[frame::kHeaderSize];
    frame::WriteU32(hdr, frame::kMagic);
    hdr[4] = (uint8_t)type;
    frame::WriteU32(hdr + 5, seq);
    frame::WriteU32(hdr + 9, 0);
    DWORD written = 0;
    WriteFile(pipe, hdr, sizeof(hdr), &written, nullptr);
}

} // namespace

bool ReadPasswordOnce(DWORD timeoutMs) {
    if (!WaitNamedPipeW(kPipeName, timeoutMs)) return false;
    HANDLE pipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return false;

    bool ok = false;
    std::vector<BYTE> payload;
    uint8_t type = 0;
    uint32_t seq = 0;
    if (ReadFrame(pipe, payload, type, seq) && type == (uint8_t)frame::Type::Password) {
        std::wstring user, pass;
        if (DecryptBlob(payload, user, pass)) {
            State().Set(user, pass, seq);
            SendReply(pipe, frame::Type::Ack, seq);
            ok = true;
        }
    }
    CloseHandle(pipe);
    return ok;
}

void ReportLoginFailure(uint32_t sequence) {
    if (!sequence || !WaitNamedPipeW(kPipeName, 250)) return;
    HANDLE pipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return;
    std::vector<BYTE> payload;
    uint8_t type = 0;
    uint32_t ignored = 0;
    if (ReadFrame(pipe, payload, type, ignored))
        SendReply(pipe, frame::Type::LoginFailed, sequence);
    if (!payload.empty()) SecureZeroMemory(payload.data(), payload.size());
    CloseHandle(pipe);
}

bool PipeClientLoop(HANDLE stopEvent) {
    while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
        if (ReadPasswordOnce(2000)) {
            // Password obtained; done (the credential will be submitted).
            return true;
        }
        if (WaitForSingleObject(stopEvent, 2000) == WAIT_OBJECT_0) return false;
    }
    return false;
}

} // namespace wrs::cp
