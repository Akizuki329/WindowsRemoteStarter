// WRS — password holder (DPAPI, in-memory, TTL) + named-pipe skeleton for the
// future credential provider.
#pragma once

#include "listener.h" // ReversePassword / IPasswordReceiver

#include <windows.h>

#include <string>
#include <vector>

namespace wrs {

DWORD WINAPI HookTrialServer(void* stopEvent);

class PasswordHolder : public IPasswordReceiver {
public:
    explicit PasswordHolder(int ttlSeconds);
    ~PasswordHolder();

    bool OnPassword(const ReversePassword& p) override;   // DPAPI-encrypt + hold
    const char* LoginState() override;
    void ExpireIfNeeded();                                // zeroize if TTL elapsed
    std::vector<uint8_t> GetBlob(uint32_t& sequence) const;
    void Acknowledge(uint32_t sequence);
    void LoginFailed(uint32_t sequence);

private:
    void ClearBlob(); // Caller holds cs_.
    mutable CRITICAL_SECTION cs_;
    std::vector<uint8_t> blob_;
    uint32_t sequence_ = static_cast<uint32_t>(GetTickCount64());
    ULONGLONG expiryTick_ = 0;
    ULONGLONG loginUntil_ = 0;
    bool failed_ = false;
    int ttlSeconds_;
};

class PipeServer {
public:
    explicit PipeServer(PasswordHolder* holder) : holder_(holder) {}
    ~PipeServer();

    bool Start();
    void Stop();
    bool Running() const;

private:
    void Run();
    static DWORD WINAPI ThreadProc(LPVOID p);

    PasswordHolder* holder_ = nullptr;
    HANDLE thread_ = nullptr;
    HANDLE stopEvent_ = nullptr;
};

} // namespace wrs
