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
    std::vector<std::string> hooks;                 // 已注册脚本的文件名（不含路径）
    std::map<std::string, std::string> hookHashes, hookSigners;   // 以文件名为键
    std::string hookSigningCert;
    std::vector<std::string> legacyHooks;            // 旧版绝对路径条目：不再执行，需重新导入
    std::string loadError;                           // 最近一次 Load() 失败的原因
    mutable std::string saveError;                   // 最近一次 Save() 失败的原因
    bool HasHookPins(const std::string& name) const;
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
