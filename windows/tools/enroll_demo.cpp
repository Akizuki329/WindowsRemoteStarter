// Minimal enrollment demo: uses the production OpenSSL-based EnrollAndInstall
// (generate EC key + CSR, submit, validate, import into cert store).
// Run as administrator. Usage: enroll_demo.exe [nas_url]
#include "wrs_config.h"
#include "wrs_crypto.h"
#include <windows.h>
#include "wrs_http.h"
#include "wrs_protocol.h"
#include "wrs_util.h"

#include <cstdio>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    wrs::Config cfg;
    cfg.Load();
    std::string nasUrl = (argc > 1) ? argv[1] : cfg.nas_url;
    const auto& mac = cfg.adapter_mac;
    auto ips = wrs::GetLocalIPv4s(mac);
    if (mac.empty() || ips.empty()) {
        fprintf(stderr, "请在管理工具中选择可用的物理网卡。\n");
        return 1;
    }

    printf("MAC: %s\nNAS: %s\nIPs:", mac.c_str(), nasUrl.c_str());
    for (auto& ip : ips) printf(" %s", ip.c_str());
    printf("\n");

    std::string err;
    bool ok = wrs::crypto::EnrollAndInstall(mac, ips,
        [&](const std::string& csr, std::string& certPem, std::string& caPem, std::string& controlKey, std::string& serr) {
            printf("CSR 已生成 (%zu 字节)，提交申请...\n", csr.size());
            auto o = wrs::http::Enroll(nasUrl, mac, wrs::GetHostname(), csr, ips, wrs::kEnrollTimeoutMs);
            if (o.approved) { certPem = o.certPem; caPem = o.caPem; controlKey = o.controlKey; return true; }
            serr = o.msg;
            return false;
        }, err);

    if (ok) {
        printf("OK 证书已申请并安装\n");
        std::string thumb;
        if (wrs::crypto::FindHostCertificate(mac, thumb))
            printf("证书指纹: %s\n", thumb.c_str());
        return 0;
    }
    printf("申请失败: %s\n", err.c_str());
    return 1;
}
