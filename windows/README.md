# Windows 侧（C++ 原生 Win32）

远程开机与自动登录系统的**目标主机端**：一个 Win32 GUI 管理工具 + 一个 Windows 服务。对应设计文档 `docs/design.md` §5（Windows 服务），**凭据提供程序（自动登录 CP）不在本次范围内**。

## 已实现

| 组件 | 文件 | 说明 |
|---|---|---|
| GUI 管理工具 | `WRSHostManager.exe` | 一键注册/卸载/启动/停止 Windows 服务；一键申请密钥（证书）；状态与日志展示 |
| Windows 服务 | `WRSHostService.exe` | Session 0 / LocalSystem 开机自启；证书申请→报备→心跳状态机；mTLS 反向监听；密码 DPAPI 驻留 + 命名管道骨架 |

两个 GUI 核心功能对应本次需求：

- **一键注册 Windows 服务**：`sc.exe` 等价操作，`CreateService` 注册为 `WRSHostService`（`SERVICE_AUTO_START`、LocalSystem），并配置失败恢复（10s/30s 重启）与服务描述。
- **申请密钥**：用 CertEnroll 生成 ECDSA P-256 密钥对 + PKCS#10 CSR（CN=本机 MAC，含 IP SAN），`POST /api/v1/hosts/enroll` 长轮询等待 NAS 前端审批，签发后把主机证书装入 `LocalMachine\My`、CA 装入受信任根。

## 目录结构

```
windows/
├── CMakeLists.txt
├── common/                  # 服务与 GUI 共用
│   ├── wrs_protocol.h       # 协议常量（端口/端点/错误码/默认值）
│   ├── wrs_util.h/.cpp      # 宽窄字符/base64/MAC/IP/主机信息/日志/路径
│   ├── wrs_json.h/.cpp      # 极简 JSON 解析与序列化（零依赖）
│   ├── wrs_config.h/.cpp    # %ProgramData%\WRS\config.json 读写
│   ├── wrs_crypto.h/.cpp    # CertEnroll：ECDSA 密钥 + CSR、证书/CA 安装、证书查询
│   └── wrs_http.h/.cpp      # WinHTTP HTTPS 客户端（普通 + mTLS 客户端证书）
├── shared/
│   └── wrs_frame.h          # 命名管道帧协议（供未来 CP 复用）
├── service/
│   ├── main.cpp             # SCM 入口（ServiceMain/CtrlHandler），支持 console 调试
│   ├── wrs_service.h/.cpp   # 状态机 enroll→register→heartbeat
│   ├── listener.h/.cpp      # Schannel mTLS HTTPS 反向监听（/api/v1/password）
│   └── pipe_server.h/.cpp   # 密码 DPAPI 驻留（TTL 销毁）+ 命名管道骨架
└── gui/
    ├── main.cpp             # Win32 对话框与交互/线程
    ├── manager.h/.cpp       # 服务管理 + 一次性申请密钥流程
    ├── resource.h
    └── resources.rc
```

## 构建

要求：Windows 10/11 + Visual Studio 2022（MSVC 19.3x）+ CMake 3.20+。

```powershell
cd windows
cmake -S . -B build/out -G "Visual Studio 17 2022" -A x64
cmake --build build/out --config Release
```

产物：

- `build/out/Release/WRSHostManager.exe`（GUI）
- `build/out/Release/WRSHostService.exe`（服务）

> 源码为 UTF-8；CMake 已加 `/utf-8`。密钥生成走 CertEnroll COM（`#import "certEnroll.dll"`）。

## 部署与使用

1. **准备**：先按 `nas/README.md` 部署 NAS 并生成私有 CA / 服务器证书（`gen-certs.sh`）。
2. **运行 GUI**：右键以管理员身份运行 `WRSHostManager.exe`（注册服务与申请密钥都需要管理员权限）。
3. 填写 **NAS 地址**（如 `https://nas.local:8443`）与 **监听端口**（默认 `15888`），点 **保存配置**。
4. 点 **注册服务** —— 注册 `WRSHostService`（开机自启、LocalSystem、失败自动重启）。
5. 点 **申请密钥** —— 生成 CSR 并提交申请，等待 NAS 前端「待审批主机」面板点批准；获批后自动装证书。
6. 点 **启动服务**（或重启主机）。服务进入 `registered` 后即出现在 NAS 前端主机列表为 `online`。

> 服务本身也会在启动时**自动**申请密钥（本地无证书时）并报备/心跳；GUI 的「申请密钥」是等价的显式入口。

## 配置

`%ProgramData%\WRS\config.json`（GUI「保存配置」写入，LocalSystem 可读）：

```json
{
  "nas_url": "https://nas.local:8443",
  "listen_port": 15888,
  "register_retry_s": 3,
  "enroll_retry_s": 3,
  "heartbeat_interval_s": 60,
  "password_ttl_s": 120
}
```

无任何密钥/令牌配置：主机身份完全由证书承载。

## 服务状态机

```
本地无证书 ──ENROLLING──► 生成 CSR + 长轮询申请 → 获批装证书
                                │
本地有证书 ──REGISTERING──► mTLS POST /register（每 3s 重试）
                                │
                          REGISTERED ─► 开启 mTLS 监听 + 每 60s 心跳
                                │
           连续 2 次心跳失败 / 证书失效 → 关闭监听，回到 REGISTERING/ENROLLING
```

日志：`%ProgramData%\WRS\wrs-service.log`（服务）、`wrs-manager.log`（GUI）。

## 说明与后续

- **凭据提供程序（自动登录）未实现**：反向下发的密码目前由服务经 DPAPI 加密后驻留内存（TTL 120s），并通过命名管道骨架（`\\.\pipe\WRS\Password`，ACL `SYSTEM 全权/Admins 只读`）暴露给未来的 CP。CP 接入后即可闭环自动登录。
- **防火墙**：反向监听端口 `15888` 需要放行（建议限制来源 IP 为 NAS）。可手动：
  `New-NetFirewallRule -DisplayName "WRS Reverse" -Direction Inbound -Protocol TCP -LocalPort 15888 -RemoteAddress <NAS_IP> -Action Allow`
- **代码签名**：正式部署建议对 `WRSHostService.exe` 签名（Win11 对未签名服务/凭据组件可能拦截）；测试可用测试签名模式，见设计文档 §12.5。
- **已知边界**：密钥生成需要管理员权限（机器级密钥库）；首次申请为 TOFU（先信任后验证），批准后校验证书链与 CN 才入网。

## 验证说明（本仓库开发环境）

本环境（DSH 沙箱）为受限 token，CNG 密钥库写入会被文件沙箱以 `NTE_PERM(0x80090010)` 拒绝，因此「申请密钥」的密钥生成需在真实 Windows（管理员）上运行。已用诊断程序逐步验证：CertEnroll 全部参数设置与接口调用均成功，仅最终 `Create()`（写密钥库）被沙箱拦截，属环境限制而非代码缺陷。
