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

std::string ReadRdpFingerprint();

namespace {

std::string BuildRegisterBody(const Config& cfg, const std::string& mac, const std::vector<std::string>& addresses, const std::string& rdpFingerprint) {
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
    for (const auto& ip : addresses) ips.push_back(json::Value::StrVal(ip));
    net.set("ips", std::move(ips));
    net.set("listen_port", json::Value::IntVal(cfg.listen_port));
    body.set("network", std::move(net));
    body.set("rdp_sha256", json::Value::StrVal(rdpFingerprint));

    return body.Dump();
}

} // namespace

void RunServiceWorker(HANDLE stopEvent) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    Config cfg;
    if (!cfg.Load())
        Log(LogLevel::Warn, "配置加载失败（%s），使用默认值", cfg.loadError.c_str());

    const auto& mac = cfg.adapter_mac;
    if (mac.empty()) {
        Log(LogLevel::Error, "未配置物理网卡，请在 WRS 主机管理工具中选择网卡");
        CoUninitialize();
        return;
    }

    std::string thumbprint;
    bool haveCert = crypto::FindHostCertificate(mac, thumbprint);
    enum class State { Enrolling, Registering, Registered };
    State st = haveCert ? State::Registering : State::Enrolling;

    PasswordHolder holder(cfg.password_ttl_s);
    Listener listener;
    PipeServer pipe(&holder);

    bool waitingForAddress = false;
    auto adapterAddresses = [&] {
        auto ips = GetLocalIPv4s(mac);
        if (ips.empty() && !waitingForAddress)
            Log(LogLevel::Info, "等待所选网卡 %s 获取 IPv4 地址", mac.c_str());
        waitingForAddress = ips.empty();
        return ips;
    };
    std::vector<std::string> listenerIPs;
    int hbInterval = cfg.heartbeat_interval_s;
    std::string reportedFingerprint;
    int hbFails = 0;
    ULONGLONG lastHb = 0;

    Log(LogLevel::Info, "worker 启动 mac=%s cert=%s", mac.c_str(), haveCert ? "有" : "无");

    while (WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0) {
        holder.ExpireIfNeeded();

        switch (st) {
        case State::Enrolling: {
            auto ips = adapterAddresses();
            if (ips.empty()) break;
            std::string err;
            bool ok = crypto::EnrollAndInstall(mac, ips,
                [&](const std::string& csr, std::string& certPem, std::string& caPem, std::string& controlKey, std::string& serr) {
                    auto result = http::Enroll(cfg.nas_url, mac, GetHostname(), csr, ips, kEnrollTimeoutMs);
                    if (!result.approved) { serr = result.msg; return false; }
                    certPem = std::move(result.certPem);
                    caPem = std::move(result.caPem);
                    controlKey = std::move(result.controlKey);
                    return true;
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
                WaitForSingleObject(stopEvent, (DWORD)cfg.enroll_retry_s * 1000);
            }
            break;
        }
        case State::Registering: {
            auto ips = adapterAddresses();
            if (ips.empty()) break;
            if (!crypto::HasListenerCertificate(mac)) {
                listener.Stop();
                Log(LogLevel::Info, "主机证书或 NAS 配对信息不可用，重新申请");
                st = State::Enrolling;
                break;
            }
            std::string err;
            // The NAS may deliver a queued password as soon as it receives registration.
            if (!pipe.Running()) pipe.Start();
            if (!listener.Running() || ips != listenerIPs) {
                if (!listener.Start(cfg.listen_port, ips, &holder, stopEvent)) {
                    Log(LogLevel::Error, "无法在所选网卡上启动监听");
                    WaitForSingleObject(stopEvent, (DWORD)cfg.register_retry_s * 1000);
                    break;
                }
                listenerIPs = ips;
            }
            int hbOut = 0;
            bool certError = false;
            auto fingerprint = ReadRdpFingerprint();
            if (http::RegisterHost(cfg.HostUrl(), mac, thumbprint, BuildRegisterBody(cfg, mac, ips, fingerprint),
                                   hbOut, err, &certError)) {
                reportedFingerprint = fingerprint;
                if (hbOut > 0) hbInterval = hbOut;
                Log(LogLevel::Info, "报备成功 (heartbeat=%ds)", hbInterval);
                hbFails = 0;
                lastHb = GetTickCount64();
                st = State::Registered;
            } else if (certError) {
                listener.Stop();
                // NAS rejected the client certificate -> re-enroll from scratch.
                Log(LogLevel::Warn, "报备被拒（证书无效），删除证书重新申请: %s", err.c_str());
                crypto::DeleteHostCertificate(mac);
                thumbprint.clear();
                st = State::Enrolling;
            } else {
                Log(LogLevel::Error, "报备失败: %s", err.c_str());
                WaitForSingleObject(stopEvent, (DWORD)cfg.register_retry_s * 1000);
            }
            break;
        }
        case State::Registered: {
            ULONGLONG now = GetTickCount64();
            if (now - lastHb >= (ULONGLONG)hbInterval * 1000) {
                lastHb = now;
                if (!listener.Running() || adapterAddresses() != listenerIPs) {
                    listener.Stop();
                    st = State::Registering;
                    break;
                }
                if (ReadRdpFingerprint() != reportedFingerprint) {
                    st = State::Registering;
                    break;
                }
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
