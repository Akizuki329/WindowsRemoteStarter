// WRS — password holder (DPAPI, in-memory, TTL) + named-pipe skeleton for the
// future credential provider.
#pragma once

#include "listener.h" // ReversePassword / IPasswordReceiver

#include <windows.h>

#include <string>
#include <vector>

namespace wrs {

class PasswordHolder : public IPasswordReceiver {
public:
    explicit PasswordHolder(int ttlSeconds);
    ~PasswordHolder();

    void OnPassword(const ReversePassword& p) override;   // DPAPI-encrypt + hold
    void ExpireIfNeeded();                                // zeroize if TTL elapsed
    void Clear();                                         // zeroize immediately

    bool HasBlob() const;
    std::vector<uint8_t> GetBlob() const;                 // copy of DPAPI blob
    std::string Username() const;

private:
    mutable CRITICAL_SECTION cs_;
    std::vector<uint8_t> blob_;
    std::string username_;
    ULONGLONG expiryTick_ = 0;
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
