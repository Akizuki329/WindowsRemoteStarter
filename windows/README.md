# Windows 侧（C++ 原生 Win32）

远程开机与自动登录系统的**目标主机端**：一个 Win32 GUI 管理工具 + 一个 Windows 服务 + 一个自动登录凭据提供程序。对应设计文档 `docs/design.md` §5（服务）/§6（凭据提供程序）。

## 已实现

| 组件 | 文件 | 说明 |
|---|---|---|
| GUI 管理工具 | `WRSHostManager.exe` | 一键注册/卸载/启动/停止 Windows 服务；一键申请密钥（证书）；状态与日志展示 |
| Windows 服务 | `WRSHostService.exe` | Session 0 / LocalSystem 开机自启；证书申请→报备→心跳状态机；mTLS 反向监听；密码 DPAPI 驻留 + 命名管道 |
| 凭据提供程序 | `WRSProvider.dll` | Winlogon 登录界面自动提交凭据（免密登录），从命名管道读取服务驻留的密码 |

核心功能：

- **一键注册 Windows 服务**：`CreateService` 注册为 `WRSHostService`（`SERVICE_AUTO_START`、LocalSystem），配置失败恢复（10s/30s 重启）与服务描述。
- **申请密钥**：用 OpenSSL 生成 ECDSA P-256 密钥对 + PKCS#10 CSR（CN=本机 MAC），`POST /api/v1/hosts/enroll` 长轮询等待 NAS 前端审批，签发后把主机证书装入 `LocalMachine\My`、CA 装入受信任根。
- **自动登录**：服务收到 NAS 反向下发的密码后 DPAPI 加密驻留内存；`WRSProvider.dll` 在登录界面读取并解密，`CredPackAuthenticationBuffer` + `CredMarshalCredential` 自动提交，进入桌面。

## 目录结构

```
windows/
├── CMakeLists.txt
├── common/                  # 服务与 GUI 共用
│   ├── wrs_protocol.h       # 协议常量（端口/端点/错误码/默认值）
│   ├── wrs_util.h/.cpp      # 宽窄字符/base64/MAC/IP/主机信息/日志/路径
│   ├── wrs_json.h/.cpp      # 极简 JSON 解析与序列化（零依赖）
│   ├── wrs_config.h/.cpp    # %ProgramData%\WRS\config.json 读写
│   ├── wrs_crypto.h/.cpp    # OpenSSL：ECDSA 密钥 + CSR、链校验、PFX 导入证书库
│   └── wrs_http.h/.cpp      # WinHTTP HTTPS 客户端（普通 + mTLS 客户端证书）
├── shared/
│   └── wrs_frame.h          # 命名管道帧协议（服务与 CP 共用）
├── service/
│   ├── main.cpp             # SCM 入口（ServiceMain/CtrlHandler），支持 console 调试
│   ├── wrs_service.h/.cpp   # 状态机 enroll→register→heartbeat
│   ├── listener.h/.cpp      # Schannel mTLS HTTPS 反向监听（/api/v1/password）
│   └── pipe_server.h/.cpp   # 密码 DPAPI 驻留（TTL 销毁）+ 命名管道服务端
├── credential-provider/
│   ├── dllmain.cpp          # DllGetClassObject / DllRegisterServer 等
│   ├── provider.h/.cpp      # ICredentialProvider
│   ├── credential.h/.cpp    # ICredentialProviderCredential（自动提交）
│   ├── filter.h             # ICredentialProviderFilter（最小放行）
│   ├── pipe_client.h/.cpp   # 管道客户端 + DPAPI 解密
│   └── WRSProvider.def      # 导出
└── gui/
    ├── main.cpp             # Win32 对话框与交互/线程
    ├── manager.h/.cpp       # 服务管理 + 一次性申请密钥流程
    ├── resource.h
    └── resources.rc
```

## 构建

要求：Windows 10/11 + Visual Studio 2022（MSVC 19.3x）+ CMake 3.20+ + OpenSSL（`C:\Program Files\OpenSSL-Win64`，含 libcrypto；CMake 已写死该路径，可按需改）。

```powershell
cd windows
cmake -S . -B build/out -G "Visual Studio 17 2022" -A x64
cmake --build build/out --config Release
```

产物：

- `build/out/Release/WRSHostManager.exe`（GUI）
- `build/out/Release/WRSHostService.exe`（服务）
- `build/out/Release/WRSProvider.dll`（凭据提供程序）
- `build/out/Release/libcrypto-3-x64.dll`（OpenSSL 运行时，服务/GUI/demo 依赖，CP 不依赖）

## 部署与使用

1. **准备**：先按 `nas/README.md` 部署 NAS 并生成私有 CA / 服务器证书（`gen-certs.sh`）。
2. **运行 GUI**：右键以管理员身份运行 `WRSHostManager.exe`。
3. 填写 **NAS 地址** 与 **监听端口**（默认 `15888`），点 **保存配置**。
4. 点 **注册服务** —— 注册 `WRSHostService`。
5. 点 **申请密钥** —— 生成 CSR 并提交，NAS 前端「待审批主机」面板点批准；获批后自动装证书。
6. 点 **启动服务**（或重启主机）。服务进入 `registered` 后主机即 `online`。

### 安装凭据提供程序（自动登录）

把 `WRSProvider.dll` 与 `libcrypto-3-x64.dll`（如有依赖，CP 本身无此依赖）复制到 `C:\Program Files\WRS\`，然后以管理员注册：

```powershell
regsvr32 "C:\Program Files\WRS\WRSProvider.dll"
# 或（等价）
rundll32 "C:\Program Files\WRS\WRSProvider.dll",DllRegisterServer
```

注册会写入：

- `HKLM\...\Authentication\Credential Providers\{12ABEA8D-...}`（Provider）
- `HKLM\...\Authentication\Credential Provider Filters\{052297DC-...}`（Filter）
- `HKLM\SOFTWARE\Classes\CLSID\{...}`（Provider/Credential/Filter 的 InprocServer32）

卸载：`regsvr32 /u "C:\Program Files\WRS\WRSProvider.dll"`。

> **自动登录触发条件**：服务驻留密码期间（TTL 120s 内），登录/锁屏界面出现时 CP 会读取密码并自动提交进入桌面；无密码时 CP 返回 0 磁贴，系统密码框照常可用（兜底）。

## 配置

`%ProgramData%\WRS\config.json`（GUI「保存配置」写入，LocalSystem 可读）：

```json
{
  "nas_url": "https://nas.local:8443",
  "nas_host_port": 8444,
  "listen_port": 15888,
  "register_retry_s": 3,
  "enroll_retry_s": 3,
  "heartbeat_interval_s": 60,
  "password_ttl_s": 120
}
```

> `nas_url`（管理端口，默认 8443）用于证书申请；`nas_host_port`（主机 mTLS 端口，默认 8444）用于报备/心跳——对应 NAS 双端口架构。无任何密钥/令牌配置：主机身份完全由证书承载。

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

## 说明与注意事项

- **防火墙**：反向监听端口 `15888` 需要放行（建议限制来源 IP 为 NAS）：
  `New-NetFirewallRule -DisplayName "WRS Reverse" -Direction Inbound -Protocol TCP -LocalPort 15888 -RemoteAddress <NAS_IP> -Action Allow`
- **代码签名**：`WRSProvider.dll` 与 `WRSHostService.exe` 建议签名；Win11 对未签名的凭据提供程序可能拒绝加载。测试可自签代码签名证书 + `signtool sign`（见设计文档 §12.5）。
- **安全边界**：密码全程不落盘（DPAPI 仅内存驻留、ACK/TTL 销毁）；首次申请为 TOFU，获批后校验证书链与 CN 才入网。
- **CP 依赖最小化**：`WRSProvider.dll` 只链接 crypt32/credui/advapi32/ole32，不引入 OpenSSL，避免污染 LogonUI 进程。
