# Windows 客户端内网管理端口修复报告

2026-12-13 对 `V1.4-8484ec4` 的源码核查确认，Windows 客户端配置服务器内网 IP 后，版本查询和证书申请仍使用服务器 URL 的端口。当公网使用 443、内网管理服务只监听 8443 时，客户端会连接内网 IP 的 443，导致请求失败。用户已反馈版本查询失败，证书申请受同一逻辑影响。已在源码中修复，Windows 实机验证待完成。下文记录修复前的行为。

## 复现条件与影响

在 Windows 管理工具中将服务器地址设为 `https://wrs.example.com:443`，服务器内网 IP 设为 `192.168.1.100`，服务器内网端口设为 `8444`。保存后重新打开管理工具，触发版本查询。示例 NAS 在内网监听管理端口 8443 和主机通信端口 8444，内网 443 无服务。

| 请求 | 当前代码选择的目标 | 预期目标 |
| --- | --- | --- |
| 版本查询 GET `/api/v1/version` | `192.168.1.100:443` | `192.168.1.100:8443` |
| 证书申请 POST `/api/v1/hosts/enroll` | `192.168.1.100:443` | `192.168.1.100:8443` |
| 主机注册与心跳 | `192.168.1.100:8444` | `192.168.1.100:8444` |

已有有效证书的主机可能继续在线。首次安装的主机若无法取得证书，也就无法进入注册和心跳阶段。

## 原因

1. [管理工具](../windows/gui/main.cpp#L352) 将服务器 URL 传给 [CheckNas](../windows/gui/updater.cpp#L139)。版本查询和证书申请都通过 [NasRequest](../windows/common/wrs_http.cpp#L141) 发出。
2. `WinHttpConnect` 使用从 URL 解析的 `uc.nPort`。对于 HTTPS，显式写入 443 或省略端口都会选用 443。随后设置的 `WINHTTP_OPTION_RESOLUTION_HOSTNAME` 仅将解析目标改为内网 IP。
3. [配置结构](../windows/common/wrs_config.h#L11) 缺少内网管理端口。[界面](../windows/gui/resources.rc#L21) 中的“服务器内网端口”绑定到 `nas_host_port`，由 [HostUrl](../windows/common/wrs_config.cpp#L53) 用于注册和心跳。把它改为 8443 会将主机通信发往管理端口，版本查询仍走 443。

## 修复方案

在 Windows 客户端增加可选的内网管理端口。示例配置如下。

```json
{
  "nas_url": "https://wrs.example.com:443",
  "nas_lan_ip": "192.168.1.100",
  "nas_lan_port": 8443,
  "nas_host_port": 8444,
  "listen_port": 15888
}
```

| 文件 | 建议改动 |
| --- | --- |
| `windows/common/wrs_config.h`、`wrs_config.cpp` | 增加可选的 `nas_lan_port` 并支持读写。旧配置缺少该字段时沿用 URL 端口。 |
| `windows/common/wrs_http.cpp` | 管理请求同时配置内网 IP 和内网管理端口时，使用该 IP 和端口建立连接，保留 URL 主机名用于 SNI 和 TLS 证书校验。未配置内网 IP 时使用原 URL。 |
| `windows/gui/resources.rc`、`resource.h`、`main.cpp` | 新增“服务器内网管理端口”，允许留空，填写时校验范围 1–65535。将原“服务器内网端口”改名为“服务器主机通信端口”，保持其绑定为 `nas_host_port`。 |

## Windows 实机验收清单

- [ ] 公网 URL 分别显式填写 443 和省略端口，确认两次版本查询均连接内网 8443 并返回正确版本。
- [ ] 在首次安装的测试环境中确认申请证书走内网 8443，随后注册和心跳走 8444。
- [ ] 直连内网 IP 时，确认使用原域名进行 TLS 校验，匹配的证书通过，域名不匹配的证书被拒绝。
- [ ] 清空内网 IP 后确认管理请求使用原 URL，即使内网管理端口仍有值。
- [ ] 加载缺少 `nas_lan_port` 的旧配置，确认沿用 URL 端口。
- [ ] 保存新配置并重启管理工具及 Windows 服务，确认两个 NAS 端口分别生效，本机监听端口仍为 15888。
