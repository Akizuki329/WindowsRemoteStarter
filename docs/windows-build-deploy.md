# Windows 端：编译、分发与全新环境部署指南

> 适用于 Windows 主机端（`windows/`）：服务、GUI 管理工具、凭据提供程序。
> 本文假定 NAS 端（`nas/`）已按根 `README.md` 部署并运行。

---

## 1. 产物清单

编译完成后，所有可分发文件都在 `windows/build/out/Release/`：

| 文件 | 说明 | 是否分发 |
|---|---|---|
| `WRSHostService.exe` | Windows 服务（证书申请/报备/心跳/反向监听/关机/急停） | ✅ 必发 |
| `WRSHostManager.exe` | GUI 管理工具（服务管理和物理网卡选择） | ✅ 必发 |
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

构建版本号自动生成：`windows/cmake/version.cmake` 读取仓库根目录 `__version__`（发布版本，如 `V1.3`）并取当前提交哈希的前 7 位（与 NAS 镜像的截取方式相同，同一提交两端版本号完全一致），生成 `build/out/generated/wrs_version_gen.h`（每次构建刷新）。GUI 标题栏、GUI 日志和服务日志都会显示完整版本号 `V1.3-20f3c58`。

> 换开发机/换证书：`sign.ps1 -Setup` 会复用或新建证书并重新导出 `.cer`。私钥请自行备份（`certmgr.msc` 导出 `WRS Code Signing` 的 .pfx）。

---

## 3. 分发

分发包由打包脚本生成。在仓库根目录运行，不带版本参数（版本号自动读取仓库根目录 `__version__`，与 NAS 镜像同源）：

```powershell
powershell -ExecutionPolicy Bypass -File windows\scripts\package.ps1
```

脚本依次完成：

1. 读取 `__version__`，文件缺失、为空或格式不合法时报错退出。
2. 重新配置并 `--clean-first` 构建 `WRSHostService`、`WRSHostManager`、`WRSProvider`（等同 §2.3）。
3. 校验三个二进制的签名有效，且签名证书与 `wrs-codesign.cer` 一致，不通过则报错退出。
4. 签署更新脚本和 SHA-256 清单，把下面 **8 个文件**打进 `dist/WRS-windows-v<版本>.zip`（包内顶层目录 `WRS-windows/`），并输出 zip 的 SHA-256。`__version__` 为 `V1.4` 时得到 `dist/WRS-windows-v1.4.zip`。

```
WRSHostService.exe
WRSHostManager.exe
WRSProvider.dll
libcrypto-3-x64.dll
libssl-3-x64.dll
wrs-codesign.cer
Update-WRS.ps1
WRS-release.psd1
```

`dist/` 不入库。没有签名证书的机器可加 `-AllowUnsigned` 试打包（未签名的二进制只告警）；这样的包不要发布。

> 自签签名只对「安装了 `wrs-codesign.cer` 的机器」受信任。目标机在「注册服务」时会把 `.cer` 自动导入本机信任，所以整包分发即可，无需人工装证书。若未来要公开发布，请改用公共 CA 的代码签名证书。

### 3.1 发布到 GitHub Release（供「检查更新」自动下载）

版本以 NAS 为准。版本号只在 `__version__` 一处维护，NAS 镜像、Windows 二进制和 zip 文件名都从它读取。发布顺序如下：

1. 修改仓库根目录 `__version__`（如 `V1.4`），提交。
2. 在该提交上运行 `windows\scripts\package.ps1`（§3），得到 `dist/WRS-windows-v1.4.zip`。
3. 在 GitHub 仓库 `Akizuki329/WindowsRemoteStarter` 新建 Release：**tag 与 `__version__` 相同**（`V1.4`），把该 zip 作为附件上传。
4. NAS 侧重新 `docker compose up -d --build`（手动更新）。

「检查更新」只认 `releases/latest`，附件优先选 `.zip`（其次 `.exe/.msi/.7z`；`.sha256/.txt` 等不会被下载），请保证最新 Release 带 Windows 包。

### 3.2 目标机上的自动更新

管理工具启动时会要求管理员权限（UAC 弹窗；拒绝则只能查看，不能管理服务或更新），然后在后台静默核对 NAS 版本：

- 请求 NAS 管理端口 `GET /api/v1/version`，比较完整版本号，包括提交哈希。
- 一致：顶部状态行显示「与 NAS 一致」，没有其他动作。
- 不一致：标题栏追加「发现新版本」及 NAS 完整版本号，例「发现新版本 V1.4-7f33aff」，顶部状态行提示，右上角按钮变为「立即更新」。
- 核对失败（NAS 不可达 / 旧版 NAS 没有该接口）：状态行显示原因，不影响其他功能。

点击「立即更新」后全自动完成，期间不需要手动操作：

1. 重新核对 NAS 版本；确认不一致后查询 GitHub 最新 Release，取 zip 附件。若 Release 的 tag 与本机发布版本相同，但与 NAS 发布版本不同，提示「对应的 Windows 包尚未发布」并停止。
2. 确认后下载 zip 到 `%TEMP%\WRSUpdate\`。
3. 记录当前服务状态（是否已注册、是否在运行），停止并卸载 `WRSHostService`。
4. 把管理工具自身复制为 `%TEMP%\WRSUpdate\WRSUpdater.exe`，以管理员权限用 `--update` 参数启动它，管理工具退出。
5. 更新进程等待管理工具退出，用系统自带 `tar.exe`（备选 PowerShell `Expand-Archive`）解压，把包内文件覆盖到管理工具所在目录（正在占用的旧文件会先改名为 `.old`），然后用 `--restore <状态>` 重新启动管理工具。
6. 新版管理工具按记录的状态自动执行「注册服务」和「启动服务」（注册时会重新复制并注册新的 `WRSProvider.dll`），并清理 `.old` 与临时目录。

替换失败时更新进程会弹窗说明，并仍然重新打开管理工具恢复服务；此时可从 `%TEMP%\WRSUpdate\` 中的 zip 手动解压覆盖。

---

## 4. 全新环境部署（目标 Windows 机器）

### 4.1 前置

1. Windows 10/11（64 位）
2. **关闭快速启动**（关机变混合休眠会导致密码残留 + WOL 失效）：
   控制面板 → 电源选项 → 选择电源按钮的功能 → 取消勾选「启用快速启动」
3. 网卡 BIOS 开启 **WOL（网络唤醒）**（如需远程开机）

### 4.2 安装步骤

1. 把分发 zip 解压，将包内所有文件放到目标机**同一个目录**，解压位置可自行选择
2. 以**管理员**运行 `WRSHostManager.exe`
3. 填写配置：
   - **NAS 地址**：管理端口，如 `https://192.168.1.220:8443`
   - **NAS 主机端口**：主机 mTLS 端口，默认 `8444`
   - **本机监听端口**：反向监听端口，默认 `15888`
4. 选择物理网卡并保存。自签 HTTPS 部署需先在本机信任 NAS CA。
5. 点「**注册服务**」——会自动完成：
   - 导入 `wrs-codesign.cer` 到受信任根 + 受信任发布者
   - 添加 `15888` 入站防火墙规则
   - 注册 `WRSHostService` 服务（LocalSystem，开机自启 + 失败重启）
   - 自动将 §3 所列的八个发布文件安装到 `C:\Program Files\WRS`，释放管理工具内置的更新脚本，并注册凭据提供程序
6. 点「**启动服务**」。首次启动时，服务自动申请证书并报备。

完成后，NAS 前端「主机列表」应显示这台机器**在线**。

若网页显示「尚未启用网页更新」，可在目标 Windows 的 PowerShell 核对服务位置和脚本：

```powershell
$service = Get-CimInstance Win32_Service -Filter "Name='WRSHostService'"
$service.PathName
if ($service.State -eq 'Running') { (Get-Process -Id $service.ProcessId).Path }
Test-Path -LiteralPath 'C:\Program Files\WRS\Update-WRS.ps1' -PathType Leaf
```

服务路径应为 `C:\Program Files\WRS\WRSHostService.exe`。旧版服务仍指向解压目录、或脚本缺失时，从包含此修复的完整签名发布包运行管理工具，点击「注册服务」即可修复。

### 4.3 NAS 侧配置要点

- 管理端口 `8443`：前端管理（Basic Auth）和证书签发（首次绑定公钥）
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
| 顶部提示「NAS 不支持版本查询」 | NAS 镜像太旧，没有 `/api/v1/version`；先更新 NAS（根 README「版本与更新」） |
| 更新时连不上 GitHub | 走的是系统代理设置；无法直连时按提示打开发布页手动下载 zip，停止服务后解压覆盖、重新注册并启动 |
| 更新后服务没有恢复 | 查看 `%ProgramData%\WRS\wrs-manager.log`；手动点「注册服务」「启动服务」即可 |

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
