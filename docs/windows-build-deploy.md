# Windows 端：编译、分发与全新环境部署指南

> 适用于 Windows 主机端（`windows/`）：服务、GUI 管理工具、凭据提供程序。
> 本文假定 NAS 端（`nas/`）已按根 `README.md` 部署并运行。

---

## 1. 产物清单

编译完成后，所有可分发文件都在 `windows/build/out/Release/`：

| 文件 | 说明 | 是否分发 |
|---|---|---|
| `WRSHostService.exe` | Windows 服务（证书申请/报备/心跳/反向监听/关机/急停） | ✅ 必发 |
| `WRSHostManager.exe` | GUI 管理工具（注册服务/申请密钥/启停） | ✅ 必发 |
| `WRSProvider.dll` | 凭据提供程序（自动登录，Winlogon 加载） | ✅ 必发 |
| `libcrypto-3-x64.dll` | OpenSSL 运行时 | ✅ 必发 |
| `libssl-3-x64.dll` | OpenSSL 运行时 | ✅ 必发 |
| `wrs-codesign.cer` | 代码签名公钥（安装时自动导入信任） | ✅ 必发 |
| `enroll_demo.exe` / `tls_demo.exe` / `tls_demo_ssl.exe` / `login_demo.exe` | 调试/联调工具 | ❌ 不分发 |

---

## 2. 编译（开发机）

### 2.1 依赖

- **Visual Studio 2022**（含「使用 C++ 的桌面开发」工作负载，MSVC v143、Windows SDK）
- **CMake** ≥ 3.15
- **OpenSSL 3.x（Win64）**，默认安装到 `C:\Program Files\OpenSSL-Win64`（需含 `include/`、`lib/VC/x64/MD/`、`bin/libcrypto-3-x64.dll`、`bin/libssl-3-x64.dll`）
  - 若装在别处，改 `windows/CMakeLists.txt` 里的 `OPENSSL_ROOT`

### 2.2 一次性：生成代码签名证书

> Win11 要求凭据提供程序必须签名；项目用自签测试证书 + 分发公钥的方式解决。

管理员 PowerShell 运行一次：

```powershell
cd windows
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Setup
```

这一步会：
1. 生成 `CN=WRS Code Signing` 自签代码签名证书（私钥留在开发机 `CurrentUser\My`）
2. 导出公钥到 `windows/certs/wrs-codesign.cer`
3. 加入本机受信任根 + 受信任发布者

### 2.3 构建

```powershell
cd windows
cmake -S . -B build/out -G "Visual Studio 17 2022" -A x64
cmake --build build/out --config Release
```

构建完成后会自动：
- 用 `WRS Code Signing` 证书给三个二进制签名
- 复制 `wrs-codesign.cer`、`libcrypto-3-x64.dll`、`libssl-3-x64.dll` 到输出目录

产物在 `windows/build/out/Release/`。

> 换开发机/换证书：`sign.ps1 -Setup` 会复用或新建证书并重新导出 `.cer`。私钥请自行备份（`certmgr.msc` 导出 `WRS Code Signing` 的 .pfx）。

---

## 3. 分发

把下面 **6 个文件**打包（zip / 或上传 Gitea Release）：

```
WRSHostService.exe
WRSHostManager.exe
WRSProvider.dll
libcrypto-3-x64.dll
libssl-3-x64.dll
wrs-codesign.cer
```

> 自签签名只对「安装了 `wrs-codesign.cer` 的机器」受信任。目标机在「注册服务」时会把 `.cer` 自动导入本机信任，所以整包分发即可，无需人工装证书。若未来要公开发布，请改用公共 CA 的代码签名证书。

---

## 4. 全新环境部署（目标 Windows 机器）

### 4.1 前置

1. Windows 10/11（64 位）
2. **关闭快速启动**（关机变混合休眠会导致密码残留 + WOL 失效）：
   控制面板 → 电源选项 → 选择电源按钮的功能 → 取消勾选「启用快速启动」
3. 网卡 BIOS 开启 **WOL（网络唤醒）**（如需远程开机）

### 4.2 安装步骤

1. 把 6 个分发文件拷到目标机**同一个目录**（例如 `C:\WRS\`）
2. 以**管理员**运行 `WRSHostManager.exe`
3. 填写配置：
   - **NAS 地址**：管理端口，如 `https://192.168.1.220:8443`
   - **NAS 主机端口**：主机 mTLS 端口，默认 `8444`
   - **本机监听端口**：反向监听端口，默认 `15888`
4. 点「**保存配置**」
5. 点「**注册服务**」——会自动完成：
   - 导入 `wrs-codesign.cer` 到受信任根 + 受信任发布者
   - 添加 `15888` 入站防火墙规则
   - 注册 `WRSHostService` 服务（LocalSystem，开机自启 + 失败重启）
   - 复制并注册 `WRSProvider.dll`（凭据提供程序）
6. 点「**申请密钥**」——本机生成 ECDSA 密钥 + CSR，提交到 NAS 等待审批
7. 在 **NAS 前端批准**这次申请
8. 点「**启动服务**」（或等它自动进入报备）

完成后，NAS 前端「主机列表」应显示这台机器**在线**。

### 4.3 NAS 侧配置要点

- 管理端口 `8443`：前端 + 证书审批（Basic Auth）
- 主机端口 `8444`：报备/心跳/反向下发（mTLS）
- 下发密码时，**用户名填目标机的本地账户名**（例如 `lizongze`），密码填该账户的登录密码

---

## 5. 功能验收清单

| 功能 | 操作 | 预期 |
|---|---|---|
| 报备在线 | 启动服务 | NAS 主机列表显示「在线」 |
| 关机 | NAS 前端「关机」 | 主机 ACK 后关机 |
| 自动登录 | NAS 下发密码 → 注销 | 登录界面自动登录进桌面 |
| 密码错误 | NAS 下发错误密码 | 自动提交 1 次失败 → 磁贴消失 → 可手动登录 |
| 开机（远程开机） | NAS 前端「亮机」+ 下发密码 → 主机开机 | 开机后自动报备 → 补发密码 → 自动登录 |
| 急停 | NAS 前端「急停」 | 主机服务正常退出（不触发失败重启） |
| 刷新探测 | NAS 前端「刷新探测」 | 在线主机回应、离线主机标记离线 |

> 自动登录时序：密码 TTL 默认 120 秒。无论是「注销前发密码」还是「登录界面出现后再发密码」，CP 拿到密码后都会触发重查（已修复），无需严格卡时序。

---

## 6. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| 登录界面循环（跳转后弹回） | 旧版 CP 的 bug，已修复；若复现用安全模式删 CP 注册（见 `docs/windows-fix-guide.md`） |
| 关机/密码/急停「连接超时」 | 目标机防火墙没放行 15888；重新点「注册服务」会自动加规则 |
| 登录报「参数错误」 | 旧版凭据序列化 bug，已修复；用最新 `WRSProvider.dll` |
| 自动登录没反应 | 确认服务在运行 + 密码未过期（120s 内注销）|
| NAS 报「所有候选地址不可达」 | 主机多网卡时 NAS 会多 IP 尝试；确保至少一个 IP 可达 + 防火墙放行 |
| 服务 exe 更新后 | 重新「注册服务」或 `sc config` 更新 ImagePath，再启动 |

---

## 7. 调试工具（开发机用，不分发）

| 工具 | 用途 |
|---|---|
| `login_demo.exe [user] [pass]` | 用 `LsaLogonUser` 验证凭据 blob（不含 Winlogon 提交路径） |
| `tls_demo_ssl.exe <cert_dir> <port>` | OpenSSL mTLS 服务端握手测试 |
| `tls_demo.exe <port>` | Schannel 握手测试（已弃用，历史遗留） |
| `enroll_demo.exe` | 命令行证书申请流程 |

---

## 8. 代码签名说明（为什么这样设计）

- Windows 11 要求凭据提供程序 `WRSProvider.dll` 必须签名，否则拒绝加载。
- 项目采用「自签证书 + 分发公钥」：开发机签一次，`wrs-codesign.cer`（仅公钥）随包分发，目标机「注册服务」时自动导入信任。
- 私钥只留在开发机，从不分发。局域网自用足够；公开发布请换公共 CA 代码签名证书。
