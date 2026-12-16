// WRS — host configuration (%ProgramData%\WRS\config.json).
#pragma once

#include <string>
#include <vector>
#include <map>

namespace wrs {

struct Config {
    std::string nas_url = "https://nas.local:8443";  // management port (frontend/enroll)
    std::string adapter_mac;
    std::string nas_lan_ip;
    int         nas_lan_port = 0; // 0 keeps the management URL port
    std::vector<std::string> hooks;
    std::map<std::string, std::string> hookHashes, hookSigners;
    std::string hookSigningCert;
    // 0 system, 1 RemoteSigned, 2 pinned Authenticode, -1 invalid.
    int HookMode(const std::string& path) const;
    int         nas_host_port = 8444;                // NAS host mTLS port (register/heartbeat)
    int         listen_port = 15888;                 // host reverse-delivery listener
    int         register_retry_s = 3;
    int         enroll_retry_s = 3;
    int         heartbeat_interval_s = 60;
    int         password_ttl_s = 120;

    // Base URL for the NAS host (mTLS) interface: same scheme+host as nas_url,
    // but with nas_host_port. e.g. "https://nas.local:8443" -> "https://nas.local:8444".
    std::string HostUrl() const;

    bool Load();                 // reads GetConfigPath(); on failure keeps defaults
    bool Save() const;           // writes GetConfigPath()
    std::string ToJson() const;
    static Config FromJson(const std::string& text, bool* ok = nullptr);
};

} // namespace wrs
