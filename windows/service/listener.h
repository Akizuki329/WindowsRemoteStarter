// WRS — reverse-delivery mTLS HTTPS listener (OpenSSL).
// Accepts NAS connections on <listen_port>, requires a client certificate signed
// by our private CA, and routes POST /api/v1/{password,shutdown,stop,ping}.
#pragma once

#include <windows.h>

#include <string>
#include <vector>

namespace wrs {

std::string LocalHookTrial(const std::string& path, bool start);
void RefreshHookProcesses();

struct ReversePassword {
    std::string cmd_id;
    std::string username;
    std::string password;
    long long   ts = 0;
};

class IPasswordReceiver {
public:
    virtual ~IPasswordReceiver() = default;
    virtual bool OnPassword(const ReversePassword& p) = 0;
    virtual const char* LoginState() = 0;
};

class Listener {
public:
    Listener() = default;
    ~Listener();

    // Start a worker thread listening on the selected adapter addresses.
    // serviceStopEvent: optional; set when /api/v1/stop is received (stops the service).
    bool Start(int port, const std::vector<std::string>& addresses, IPasswordReceiver* receiver,
               HANDLE serviceStopEvent = nullptr);
    void Stop();
    bool Running() const;

private:
    void Run();
    static DWORD WINAPI ThreadProc(LPVOID p);

    HANDLE thread_ = nullptr;
    HANDLE stopEvent_ = nullptr;
    HANDLE readyEvent_ = nullptr;
    HANDLE serviceStopEvent_ = nullptr;
    int port_ = 0;
    std::vector<std::string> addresses_;
    IPasswordReceiver* receiver_ = nullptr;
};

} // namespace wrs
