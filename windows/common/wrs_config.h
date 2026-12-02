// WRS — host configuration (%ProgramData%\WRS\config.json).
#pragma once

#include <string>

namespace wrs {

struct Config {
    std::string nas_url = "https://nas.local:8443";
    int         listen_port = 15888;
    int         register_retry_s = 3;
    int         enroll_retry_s = 3;
    int         heartbeat_interval_s = 60;
    int         password_ttl_s = 120;

    bool Load();                 // reads GetConfigPath(); on failure keeps defaults
    bool Save() const;           // writes GetConfigPath()
    std::string ToJson() const;
    static Config FromJson(const std::string& text, bool* ok = nullptr);
};

} // namespace wrs
