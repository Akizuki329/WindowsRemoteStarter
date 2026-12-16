#include "wrs_config.h"

#include "wrs_hook.h"
#include "wrs_json.h"
#include "wrs_util.h"

#include <windows.h>
#include <sddl.h>
#include <cstdio>
#include <cstring>

namespace wrs {

Config Config::FromJson(const std::string& text, bool* ok) {
    Config c;
    json::Value v;
    std::string err;
    if (!json::Value::Parse(text, v, &err) || !v.isObject()) {
        if (ok) *ok = false;
        return c;
    }
    if (auto* p = v.find("nas_lan_ip"); p && p->isString()) c.nas_lan_ip = p->asString();
    if (auto* p = v.find("nas_lan_port"); p && p->isNumber() && p->asInt() > 0 && p->asInt() <= 65535)
        c.nas_lan_port = static_cast<int>(p->asInt());
    if (auto* p = v.find("hooks"); p && p->isArray()) {
        for (size_t i = 0; i < p->size(); ++i) {
            if (!(*p)[i].isString()) continue;
            auto entry = (*p)[i].asString();
            if (!ValidHookName(Utf8ToWide(entry))) {
                c.legacyHooks.push_back(entry);   // 旧版绝对路径：不再执行，保存时丢弃
                continue;
            }
            bool duplicate = false;
            for (const auto& kept : c.hooks)
                if (_stricmp(kept.c_str(), entry.c_str()) == 0) { duplicate = true; break; }
            if (!duplicate) c.hooks.push_back(entry);
        }
    }
    for (const auto& name : c.hooks) {
        auto read = [&](const char* field, auto& map) {
            if (auto obj = v.find(field)) {
                if (!obj->isObject()) map[name] = "";
                else if (auto item = obj->find(name))
                    map[name] = item->isString() ? item->asString() : "";
            }
        };
        read("hook_hashes", c.hookHashes);
        read("hook_signers", c.hookSigners);
    }
    if (auto cert = v.find("hook_signing_cert")) {
        c.hookSigningCert = cert->isString() ? cert->asString() : "invalid";
    }
    if (auto* p = v.find("adapter_mac"); p && p->isString()) c.adapter_mac = p->asString();
    if (auto* p = v.find("nas_url"); p && p->isString()) c.nas_url = p->asString();
    if (auto* p = v.find("nas_host_port"); p && p->isNumber()) c.nas_host_port = (int)p->asInt();
    if (auto* p = v.find("listen_port"); p && p->isNumber()) c.listen_port = (int)p->asInt();
    if (auto* p = v.find("register_retry_s"); p && p->isNumber()) c.register_retry_s = (int)p->asInt();
    if (auto* p = v.find("enroll_retry_s"); p && p->isNumber()) c.enroll_retry_s = (int)p->asInt();
    if (auto* p = v.find("heartbeat_interval_s"); p && p->isNumber()) c.heartbeat_interval_s = (int)p->asInt();
    if (auto* p = v.find("password_ttl_s"); p && p->isNumber()) c.password_ttl_s = (int)p->asInt();
    if (ok) *ok = true;
    return c;
}

std::string Config::HostUrl() const {
    // Derive "https://<host>:<nas_host_port>" from nas_url, replacing/inserting the port.
    std::string u = Trim(nas_url);
    size_t scheme = u.find("://");
    if (scheme == std::string::npos) return u;
    size_t hostStart = scheme + 3;
    size_t slash = u.find('/', hostStart);
    size_t hostEnd = (slash == std::string::npos) ? u.size() : slash;
    std::string host = u.substr(hostStart, hostEnd - hostStart);
    if (!nas_lan_ip.empty()) {
        host = nas_lan_ip.find(':') == std::string::npos ? nas_lan_ip : "[" + nas_lan_ip + "]";
    } else {
        auto port = host.find(':', !host.empty() && host.front() == '[' ? host.find(']') : 0);
        if (port != std::string::npos) host.resize(port);
    }
    return u.substr(0, hostStart) + host + ":" + std::to_string(nas_host_port) + u.substr(hostEnd);
}

std::string Config::ToJson() const {
    json::Value o = json::Value::MakeObject();
    o.set("nas_lan_ip", json::Value::StrVal(nas_lan_ip));
    auto scripts = json::Value::MakeArray();
    for (const auto& name : hooks) scripts.push_back(json::Value::StrVal(name));
    o.set("hooks", scripts);
    auto hashes = json::Value::MakeObject();
    for (const auto& [name, hash] : hookHashes) hashes.set(name, json::Value::StrVal(hash));
    o.set("hook_hashes", hashes);
    auto signers = json::Value::MakeObject();
    for (const auto& [name, pin] : hookSigners) signers.set(name, json::Value::StrVal(pin));
    o.set("hook_signers", signers);
    o.set("hook_signing_cert", json::Value::StrVal(hookSigningCert));
    o.set("adapter_mac", json::Value::StrVal(adapter_mac));
    o.set("nas_url", json::Value::StrVal(nas_url));
    if (nas_lan_port) o.set("nas_lan_port", json::Value::IntVal(nas_lan_port));
    o.set("nas_host_port", json::Value::IntVal(nas_host_port));
    o.set("listen_port", json::Value::IntVal(listen_port));
    o.set("register_retry_s", json::Value::IntVal(register_retry_s));
    o.set("enroll_retry_s", json::Value::IntVal(enroll_retry_s));
    o.set("heartbeat_interval_s", json::Value::IntVal(heartbeat_interval_s));
    o.set("password_ttl_s", json::Value::IntVal(password_ttl_s));
    return o.Dump();
}

bool Config::HasHookPins(const std::string& name) const {
    auto valid = [](const std::string& digest) {
        return digest.size() == 64 && digest.find_first_not_of("0123456789abcdef") == std::string::npos;
    };
    auto h = hookHashes.find(name), s = hookSigners.find(name);
    return h != hookHashes.end() && s != hookSigners.end() &&
           valid(h->second) && valid(s->second);
}

bool Config::Load() {
    loadError.clear();
    std::wstring why;
    std::string text;
    if (!ReadProtectedFile(GetConfigPath(), text, &why)) {
        bool missing = GetFileAttributesW(GetConfigPath().c_str()) == INVALID_FILE_ATTRIBUTES &&
                       GetLastError() == ERROR_FILE_NOT_FOUND;
        loadError = missing ? "配置文件不存在" : "配置文件无法安全读取：" + WideToUtf8(why);
        return false;
    }
    if (!TrustedPath(GetDataDirectory(), true, &why)) {
        loadError = "数据目录权限异常：" + WideToUtf8(why);
        return false;
    }
    bool ok = false;
    Config c = FromJson(text, &ok);
    if (!ok) {
        loadError = "配置文件格式无效";
        return false;
    }
    *this = c;
    return true;
}

bool Config::Save() const {
    saveError.clear();
    auto text = ToJson();
    if (!WriteProtectedFile(GetConfigPath(), text)) {
        saveError = "无法写入配置文件（需要管理员权限）";
        Log(LogLevel::Error, "保存配置失败：%s", saveError.c_str());
        return false;
    }
    std::wstring why;
    std::string check;
    if (!ReadProtectedFile(GetConfigPath(), check, &why) || check != text) {
        saveError = "配置文件写入后校验失败：" + WideToUtf8(why);
        Log(LogLevel::Error, "保存配置失败：%s", saveError.c_str());
        return false;
    }
    return true;
}

} // namespace wrs
