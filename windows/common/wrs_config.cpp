#include "wrs_config.h"

#include "wrs_json.h"
#include "wrs_util.h"

#include <windows.h>
#include <cstdio>

namespace wrs {

static std::string ReadAllText(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string out;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n > 0) out.append(buf, n);
    CloseHandle(h);
    return out;
}

static bool WriteAllText(const std::wstring& path, const std::string& text) {
    GetDataDirectory(); // ensure directory
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(h, text.data(), (DWORD)text.size(), &written, nullptr) != FALSE;
    CloseHandle(h);
    return ok;
}

Config Config::FromJson(const std::string& text, bool* ok) {
    Config c;
    json::Value v;
    std::string err;
    if (!json::Value::Parse(text, v, &err) || !v.isObject()) {
        if (ok) *ok = false;
        return c;
    }
    if (auto* p = v.find("nas_url"); p && p->isString()) c.nas_url = p->asString();
    if (auto* p = v.find("listen_port"); p && p->isNumber()) c.listen_port = (int)p->asInt();
    if (auto* p = v.find("register_retry_s"); p && p->isNumber()) c.register_retry_s = (int)p->asInt();
    if (auto* p = v.find("enroll_retry_s"); p && p->isNumber()) c.enroll_retry_s = (int)p->asInt();
    if (auto* p = v.find("heartbeat_interval_s"); p && p->isNumber()) c.heartbeat_interval_s = (int)p->asInt();
    if (auto* p = v.find("password_ttl_s"); p && p->isNumber()) c.password_ttl_s = (int)p->asInt();
    if (ok) *ok = true;
    return c;
}

std::string Config::ToJson() const {
    json::Value o = json::Value::MakeObject();
    o.set("nas_url", json::Value::StrVal(nas_url));
    o.set("listen_port", json::Value::IntVal(listen_port));
    o.set("register_retry_s", json::Value::IntVal(register_retry_s));
    o.set("enroll_retry_s", json::Value::IntVal(enroll_retry_s));
    o.set("heartbeat_interval_s", json::Value::IntVal(heartbeat_interval_s));
    o.set("password_ttl_s", json::Value::IntVal(password_ttl_s));
    return o.Dump();
}

bool Config::Load() {
    std::string text = ReadAllText(GetConfigPath());
    if (text.empty()) return false;
    bool ok = false;
    Config c = FromJson(text, &ok);
    if (ok) *this = c;
    return ok;
}

bool Config::Save() const {
    return WriteAllText(GetConfigPath(), ToJson());
}

} // namespace wrs
