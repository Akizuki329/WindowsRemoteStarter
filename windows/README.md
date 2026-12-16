# Windows 侧（C++ 原生 Win32）

远程开机与自动登录系统的**目标主机端**：一个 Win32 GUI 管理工具 + 一个 Windows 服务 + 一个自动登录凭据提供程序。对应设计文档 `docs/design.md` §5（服务）/§6（凭据提供程序）。

## 已实现

| 组件 | 文件 | 说明 |
|---|---|---|
| GUI 管理工具 | `WRSHostManager.exe` | 一键注册/卸载/启动/停止 Windows 服务；物理网卡选择；状态与日志展示；检查更新（与 NAS 版本比对，从 NAS 下载新包） |
| Windows 服务 | `WRSHostService.exe` | Session 0 / LocalSystem 开机自启；证书申请→报备→心跳状态机；mTLS 反向监听；密码 DPAPI 驻留 + 命名管道 |
| 凭据提供程序 | `WRSProvider.dll` | Winlogon 登录界面自动提交凭据（免密登录），从命名管道读取服务驻留的密码 |

核心功能：

- **一键注册 Windows 服务**：`CreateService` 注册为 `WRSHostService`（`SERVICE_AUTO_START`、LocalSystem），配置失败恢复（10s/30s 重启）与服务描述。
- **自动申请证书**：服务启动后使用所选物理网卡的 MAC 生成 CSR，经 HTTPS 向 NAS 提交。NAS 校验 CSR 和 MAC 的公钥绑定后立即签发证书。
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
│   ├── wrs_http.h/.cpp      # WinHTTP HTTPS 客户端（NAS 普通/mTLS 请求 + NAS 包下载）
│   └── wrs_version.h/.cpp   # 构建版本（<repo>/windows/__version__ + git 短哈希，见 cmake/version.cmake）
├── cmake/
│   └── version.cmake        # 生成 wrs_version_gen.h（每次构建刷新）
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
├── scripts/
│   ├── package.ps1          # 构建 + 验签 + 打分发 zip（版本取自 <repo>/windows/__version__）
│   ├── sign.ps1             # 代码签名证书生成与签名
│   └── cleanup.ps1          # 完全清理（模拟全新环境）
└── gui/
    ├── main.cpp             # Win32 对话框与交互/线程
    ├── manager.h/.cpp       # Windows 服务管理
    ├── updater.h/.cpp       # 自动更新：NAS 版本比对、NAS 包下载、--update 替换进程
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

打分发包：在仓库根目录运行 `powershell -ExecutionPolicy Bypass -File windows\scripts\package.ps1`，不带版本参数。脚本自动读取 `windows/__version__`，重新构建、校验签名并生成 `dist/WRS-windows-v<版本>.zip`，说明见根 `README.md`「打包 Windows 分发包」。

## 物理网卡与证书注册

升级已有安装时，以管理员身份打开管理工具，停止服务并在下拉框选择网卡。注册、启动或保存配置会持久化网卡 MAC。换网卡前先停止服务。

Windows 必须信任 NAS 管理端口的 HTTPS 证书。使用项目自签证书时，先将 NAS 的 `ca.crt` 导入本地计算机的「受信任的根证书颁发机构」，并使用匹配证书 SAN 的 NAS 地址。

## 部署与使用

1. **准备**：先按 `nas/README.md` 部署 NAS 并生成私有 CA / 服务器证书（`gen-certs.sh`）。
2. **运行 GUI**：右键以管理员身份运行 `WRSHostManager.exe`。
3. 填写 **NAS 地址** 与 **监听端口**（默认 `15888`），选择物理网卡并保存。
4. 点 **注册服务** —— 注册 `WRSHostService`。
5. 点 **启动服务**。首次启动时，服务自动申请证书并报备。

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
  "nas_lan_port": 8443,
  "nas_host_port": 8444,
  "listen_port": 15888,
  "register_retry_s": 3,
  "enroll_retry_s": 3,
  "heartbeat_interval_s": 60,
  "password_ttl_s": 120
}
```

> `nas_url`（管理端口，默认 8443）用于证书申请、版本查询和更新下载。填写 `nas_lan_ip` 后，可用 `nas_lan_port` 指定内网管理端口，留空时沿用 URL 端口；`nas_host_port`（主机 mTLS 端口，默认 8444）用于报备/心跳——对应 NAS 双端口架构。无任何密钥/令牌配置：主机身份完全由证书承载。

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

## 版本与自动更新

版本号 = `windows/__version__`（`V1.x`）+ 构建时 git 短哈希，如 `V1.4-20f3c58`，显示在 GUI 标题栏与服务日志中。GUI 启动时自动提权（UAC），并在后台请求 NAS 的 `GET /api/v1/version`，比较 `windows_version` 与本机完整版本；不一致时标题栏提示「发现新版本」。点「立即更新」后：下载 NAS 分发的 Windows ZIP→ 记录并卸载服务 → 以管理员权限运行自身副本（`--update`）替换文件 → 以 `--restore` 重新拉起 GUI 并恢复服务状态。流程细节与发布约定见 `docs/windows-build-deploy.md` §3.1/§3.2。

## 说明与注意事项

- **防火墙**：反向监听端口 `15888` 需要放行（建议限制来源 IP 为 NAS）：
  `New-NetFirewallRule -DisplayName "WRS Reverse" -Direction Inbound -Protocol TCP -LocalPort 15888 -RemoteAddress <NAS_IP> -Action Allow`
- **代码签名**：`WRSProvider.dll` 与 `WRSHostService.exe` 建议签名；Win11 对未签名的凭据提供程序可能拒绝加载。测试可自签代码签名证书 + `signtool sign`（见设计文档 §12.5）。
- **安全边界**：密码全程不落盘（DPAPI 仅内存驻留、ACK/TTL 销毁）；首次申请验证 NAS HTTPS 证书，收到签发结果后校验主机证书链与 CN。
- **CP 依赖最小化**：`WRSProvider.dll` 只链接 crypt32/credui/advapi32/ole32，不引入 OpenSSL，避免污染 LogonUI 进程。

首次登记通过受信任的 HTTPS 固定 NAS 控制公钥。NAS 在主机状态文件中保存 MAC 和主机公钥指纹。重装导致主机私钥丢失时，在管理页删除旧主机，再启动新服务登记。删除同时清除暂存密码。首次登记采用先到先绑定。

从没有公钥绑定的旧版本升级时，已有报备记录需先在管理页删除，再用新版登记。NAS 控制私钥轮换时，先在可信渠道核实新身份，再在 Windows 本机停止服务并移除旧的 `nas-control.sha256`，然后启动服务重新配对。

## 内网连接和 Hook

使用 Let's Encrypt 时，在管理工具的「服务器地址」填写含证书域名的 HTTPS 地址，在「服务器内网 IP」填写 Windows 可直连的地址。管理端口使用证书域名进行 TLS 校验，主机端口使用内网 IP 校验 WRS 私有证书。部署时将 NAS 的 `WRS_NAS_IP` 配成这个地址。保存网络配置后重启 Windows 服务。

点击「导入脚本…」，选择本机任意位置的 `.ps1`。管理工具把脚本复制到托管目录 `%ProgramData%\WRS\HookScripts\<文件名>` 并签名锁定，原文件不会被修改。配置只保存文件名，管理器只显示名称和状态。「查看已注册」可试运行或删除选中的脚本，删除会一并删除托管文件。脚本文件名须唯一（含空格、单引号、方括号和中文的名称都可以）；要更换内容只能删除后重新导入。NAS 主机卡片的「Hook 脚本」按钮读取列表并可启动选中的脚本。脚本在已登录用户的交互桌面上以提权令牌非交互运行，工作目录是托管目录，并遵循系统的 PowerShell 执行策略。界面显示「已启动」表示进程已创建。

NAS 管理 API 使用现有管理认证。`GET /api/v1/hosts/{mac}/hooks` 返回 `hooks` 文件名数组，`POST /api/v1/hosts/{mac}/hooks/run` 接受 `{"name":"backup.ps1"}`。Windows 端通过现有 mTLS 监听器接受 `POST /api/v1/hooks` 和 `POST /api/v1/hooks/run`。

列表同时返回 `hook_status`，以文件名为键。例如 `{"hooks":["backup.ps1"],"hook_status":{"backup.ps1":{"state":"failed","exit_code":2}},"ok":true}`。状态为 `idle`（本次服务启动后未执行）、`running`、`completed`（退出码 0）或 `failed`（启动失败或进程异常退出、退出码非零）。进程结束且退出码可读时返回 `exit_code`。同一脚本运行期间再次启动会返回冲突。执行状态保存在服务进程内，服务重启后重新计数。

导入时管理工具自动签名并锁定版本：已有有效且受信任的签名会原样保留，否则用 WRS Hook 证书签名。托管文件只有 Administrators 和 SYSTEM 可访问，目录本身沿用 `%ProgramData%\WRS` 的权限，不做修改。旧版本按路径登记的条目不再执行，列表里会提示重新导入。管理工具必须以管理员运行，且服务与管理工具版本一致时才允许导入。试运行和 NAS 调用均只从托管目录读取脚本，检查文件 SHA-256、签名及签名者、托管目录和文件本身是否为普通对象，并使用进程级 AllSigned。组策略优先，依赖脚本和模块也可能需要签名。

在「查看已注册」中选择脚本，点击「试运行」。这会让本机 Windows 服务实际执行一次脚本，使用与 NAS 相同的运行身份、权限、工作目录和运行状态。弹窗会自动更新至完成或失败，并显示可用的退出码。试运行要求管理员身份和已启动的新版服务。
