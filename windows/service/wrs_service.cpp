#include "wrs_service.h"

#include "wrs_config.h"
#include "wrs_crypto.h"
#include "wrs_http.h"
#include "wrs_json.h"
#include "wrs_protocol.h"
#include "wrs_util.h"
#include "listener.h"
#include "pipe_server.h"

#include <windows.h>
#include <objbase.h>

#include <string>

namespace wrs {

namespace {

std::string BuildRegisterBody(const Config& cfg, const std::string& mac) {
    json::Value body = json::Value::MakeObject();
    body.set("protocol", json::Value::IntVal(kProtocolVersion));
    body.set("mac", json::Value::StrVal(mac));

    json::Value host = json::Value::MakeObject();
    host.set("hostname", json::Value::StrVal(GetHostname()));
    host.set("os", json::Value::StrVal(GetOsDescription()));
    host.set("arch", json::Value::StrVal("x64"));
    host.set("cpu", json::Value::StrVal(GetCpuDescription()));
    host.set("memory_gb", json::Value::IntVal(GetMemoryGb()));
    body.set("host", std::move(host));

    json::Value net = json::Value::MakeObject();
    json::Value ips = json::Value::MakeArray();
    for (const auto& ip : GetLocalIPv4s()) ips.push_back(json::Value::StrVal(ip));
    net.set("ips", std::move(ips));
    net.set("listen_port", json::Value::IntVal(cfg.listen_port));
    body.set("network", std::move(net));

    return body.Dump();
}

} // namespace

void RunServiceWorker(HANDLE stopEvent) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    Config cfg;
    if (!cfg.Load())
        Log(LogLevel::Warn, "配置加载失败，使用默认值");

    std::string mac = GetPrimaryMacAddress();
    if (mac.empty()) {
        Log(LogLevel::Error, "无法获取主机 MAC 地址");
        mac = "00:00:00:00:00:00";
    }

    std::string thumbprint;
    bool haveCert = crypto::FindHostCertificate(mac, thumbprint);
    if (haveCert && !crypto::HasListenerPemFiles()) {
        // Cert installed by an older flow without PEM files for the OpenSSL listener.
        // Re-enroll to regenerate them (deletes the old cert + installs a fresh one).
        Log(LogLevel::Info, "证书存在但监听器 PEM 文件缺失，重新申请");
        haveCert = false;
    }

    enum class State { Enrolling, Registering, Registered };
    State st = haveCert ? State::Registering : State::Enrolling;

    PasswordHolder holder(cfg.password_ttl_s);
    Listener listener;
    PipeServer pipe(&holder);

    int hbInterval = cfg.heartbeat_interval_s;
    int hbFails = 0;
    ULONGLONG lastHb = 0;

    Log(LogLevel::Info, "worker 启动 mac=%s cert=%s", mac.c_str(), haveCert ? "有" : "无");

    while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
        holder.ExpireIfNeeded();

        switch (st) {
        case State::Enrolling: {
            auto ips = GetLocalIPv4s();
            std::string err;
            bool ok = crypto::EnrollAndInstall(mac, ips,
                [&](const std::string& csr, std::string& certPem, std::string& caPem, std::string& serr) {
                    // Long-poll with the SAME CSR until approved/rejected/stopped.
                    for (int attempt = 1; ; ++attempt) {
                        auto o = http::Enroll(cfg.nas_url, mac, GetHostname(), csr, ips, kEnrollTimeoutMs);
                        if (o.approved) { certPem = o.certPem; caPem = o.caPem; return true; }
                        if (o.rejected) { serr = "证书申请被拒绝: " + o.msg; return false; }
                        Log(LogLevel::Info, "等待审批(第 %d 次): %s", attempt, o.msg.c_str());
                        if (WaitForSingleObject(stopEvent, (DWORD)cfg.enroll_retry_s * 1000) == WAIT_OBJECT_0) {
                            serr = "服务停止";
                            return false;
                        }
                    }
                }, err);
            if (ok) {
                thumbprint.clear();
                if (!crypto::FindHostCertificate(mac, thumbprint)) {
                    Log(LogLevel::Error, "证书安装后未能在存储中找到，重试申请");
                    st = State::Enrolling;
                } else {
                    Log(LogLevel::Info, "证书已签发并安装，进入报备");
                    st = State::Registering;
                }
            } else {
                Log(LogLevel::Warn, "%s", err.c_str());
            }
            break;
        }
        case State::Registering: {
            std::string err;
            int hbOut = 0;
            bool certError = false;
            if (http::RegisterHost(cfg.HostUrl(), mac, thumbprint, BuildRegisterBody(cfg, mac),
                                   hbOut, err, &certError)) {
                if (hbOut > 0) hbInterval = hbOut;
                Log(LogLevel::Info, "报备成功 (heartbeat=%ds)，启动监听", hbInterval);
                listener.Start(cfg.listen_port, thumbprint, &holder, stopEvent);
                pipe.Start();
                hbFails = 0;
                lastHb = GetTickCount64();
                st = State::Registered;
            } else if (certError) {
                // NAS rejected the client certificate -> re-enroll from scratch.
                Log(LogLevel::Warn, "报备被拒（证书无效），删除证书重新申请: %s", err.c_str());
                crypto::DeleteHostCertificate(mac);
                thumbprint.clear();
                st = State::Enrolling;
            } else {
                Log(LogLevel::Error, "报备失败: %s", err.c_str());
            }
            break;
        }
        case State::Registered: {
            ULONGLONG now = GetTickCount64();
            if (now - lastHb >= (ULONGLONG)hbInterval * 1000) {
                lastHb = now;
                std::string err;
                if (http::Heartbeat(cfg.HostUrl(), mac, thumbprint, err)) {
                    if (hbFails) Log(LogLevel::Info, "心跳恢复");
                    hbFails = 0;
                } else {
                    ++hbFails;
                    Log(LogLevel::Warn, "心跳失败(%d): %s", hbFails, err.c_str());
                    if (hbFails >= kHeartbeatFailThreshold) {
                        Log(LogLevel::Warn, "NAS 失联，关闭监听并回到报备");
                        listener.Stop();
                        pipe.Stop();
                        st = State::Registering;
                    }
                }
            }
            // Periodic certificate validity check.
            if (!crypto::HasValidHostCertificate(mac)) {
                Log(LogLevel::Warn, "主机证书失效，重新申请");
                listener.Stop();
                pipe.Stop();
                crypto::DeleteHostCertificate(mac);
                thumbprint.clear();
                st = State::Enrolling;
            }
            break;
        }
        }

        WaitForSingleObject(stopEvent, 500);
    }

    listener.Stop();
    pipe.Stop();
    Log(LogLevel::Info, "worker 停止");
    CoUninitialize();
}

} // namespace wrs
