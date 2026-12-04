// WRS — CP-side named-pipe client + shared credential state.
#pragma once

#include <windows.h>
#include <string>
#include <cstdint>

namespace wrs::cp {

// Shared credential state, populated by the pipe-client thread and read by the
// COM credential object.
struct CredentialState {
    mutable CRITICAL_SECTION cs{};
    HANDLE readyEvent = nullptr;   // signaled once a password is available
    std::wstring username;
    std::wstring password;
    bool hasPassword = false;
    uint32_t sequence = 0;
    int failures = 0;              // consecutive auth failures (hides the tile after >=1)

    void Init();
    void Destroy();
    void Set(const std::wstring& user, const std::wstring& pass, uint32_t seq);
    bool Get(std::wstring& user, std::wstring& pass, uint32_t& seq) const;
    void Clear();                  // one-shot: consume username/password + reset event
    void RecordFailure();          // ++failures
    int FailureCount() const;      // snapshot of failures
};

// Global singleton (the COM objects and the pipe thread all use it).
CredentialState& State();

// Blocking pipe-client worker: connect to \\.\pipe\WRS\Password, read the DPAPI
// blob frame, decrypt into username+password, and ACK so the service zeroizes.
// Retries until `stopEvent` is signaled. Returns true once a password was obtained.
// Runs on a background thread.
bool PipeClientLoop(HANDLE stopEvent);

// One-shot synchronous read (bounded by `timeoutMs`): connect, read, decrypt, ACK.
// Returns true if a password was obtained (stored into State()).
bool ReadPasswordOnce(DWORD timeoutMs);
void ReportLoginFailure(uint32_t sequence);

} // namespace wrs::cp
