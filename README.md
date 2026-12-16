# 远程开机与自动登录系统（WRS）

局域网内的**远程开机 + 免密自动登录**闭环：网页点一下「亮机」，目标 Windows 主机被网络唤醒（WOL）后开机自启的服务自动报备上线，再下发一次密码，登录界面由凭据提供程序自动提交进入桌面。全链路不依赖 RDP、不配置 AutoAdminLogon。

```
浏览器 ──HTTPS──► NAS(Go 服务) ──WOL(UDP 9)──► Windows 主机
                       ▲                            │
                       └──── mTLS 报备/心跳 ────────┘
                            └── mTLS 反向下发密码 ──► 服务 ──命名管道──► 凭据提供程序 ──► 自动登录
```

- 目标平台：NAS（Docker）+ Winext_trading_day_rangendows 11（23H2+）目标主机
- 认证：主机证书自动签发 + mTLS 双向认证（私有 CA 签发主机证书，CN=主机 MAC）

## 组件总览

| 组件 | 位置 | 技术栈 | 说明 |
|---|---|---|---|
| NAS 中转服务 | `nas/` | Go + Docker | REST API / WOL / 动态主机注册表 / 私有 CA 签发 / mTLS 反向密码下发 |
| 网页前端 | `nas/web/` | 原生 HTML/JS | 登录、主机列表、亮机、密码下发、登录状态 |
| Windows 服务 | `windows/` | C++ | 证书申请→报备→心跳状态机 + mTLS 监听 + 密码驻留 |
| Windows GUI | `windows/` | C++/Win32 | 服务管理、物理网卡选择、状态与日志 |
| 凭据提供程序 | `windows/` | C++/COM | Winlogon 登录界面自动提交凭据（免密登录） |

## 快速部署

### 1. 部署 NAS（Docker，宿主机无需安装 Go/OpenSSL）

在 NAS 容器管理器中创建 Compose 项目，粘贴仓库的 `docker-compose.yml`，设置 `WRS_ADMIN_PASSWORD`、`WRS_NAS_IP` 后点击部署。首次部署会创建本地镜像，随后容器从配置的 Git 分支克隆并编译 NAS 程序。运行 `docker compose logs -f wrs-nas` 可查看编译进度和版本。

- `docker compose up -d` 复用已有镜像和已安装的程序，包括通过网页安装的版本。重启和重建同一镜像的容器也沿用这个版本。
- `docker compose up -d --build` 创建新镜像。新容器启动时重新克隆 `WRS_SOURCE_REPO` 的 `WRS_SOURCE_REF` 并编译，即使更新卷里已有旧分支或网页安装的程序，也会启用这次构建的版本。

已有部署请在原项目替换 Compose 配置，保留项目名、`.env`、`certs/`、`data/` 和 `wrs-update` 卷。首次切换到此配置时会创建项目镜像并构建一次。

本地开发可用 `docker build -f nas/Dockerfile -t wrs-nas:local .` 构建工作区代码，再用 `WRS_NAS_IMAGE=wrs-nas:local docker compose up -d` 启动。

`docker-compose.yml` 中可直接填写的环境变量：

| 变量 | 说明 |
|---|---|
| `WRS_ADMIN_USER` / `WRS_ADMIN_PASSWORD` | 前端登录账号；明文密码在容器启动时用 bcrypt 哈希，不落盘 |
| `WRS_ADMIN_PASSWORD_HASH` | 可选，直接提供 bcrypt 哈希（与明文密码二选一） |
| `WRS_SOURCE_REPO` / `WRS_SOURCE_REF` | 初次部署和网页更新的源码来源，默认 `https://github.com/Akizuki329/WindowsRemoteStarter.git` 的 `main` 分支。使用 NAS 可访问的可信 HTTPS Git 仓库 |
| `WRS_UPDATE_PROXY` | 供 Git 克隆、拉取及 NAS 下载 Windows 发布包使用的转发代理。留空直连；代理在 NAS 本机时可填 `http://127.0.0.1:7890` |
| `WRS_GOPROXY` | 首次构建和网页更新使用的 Go 模块代理，默认 `https://goproxy.cn,direct`，可改为 `https://proxy.golang.org,direct` |
| `WRS_NAS_IP` / `WRS_NAS_HOST` | NAS 的局域网 IP / 域名，写入证书 SAN（浏览器与 Windows 主机都用它访问） |
| `WRS_CERT_DIR` | 证书目录（默认 `/certs`，对应 `./certs` 挂载） |
| `WRS_AUTO_CERTS` | 默认 `true`：证书缺失时自动生成，已有有效证书不覆盖 |

浏览器访问 `https://<NAS_IP>:8443`，信任 `certs/ca.crt`（自签证书告警），用配置的账号登录。
容器把生成的 CA/证书写到 `./certs`，**请保留该目录**（删除后主机会因 CA 变更需要重新申请证书）。

### 版本与更新

- **版本号**：NAS 读取根目录 `__version__`，Windows 读取 `windows/__version__`，两者从 `V1.5` 起独立维护。构建时各自追加 7 位提交哈希。
- **NAS 一键更新**：登录管理页，点击页头「一键更新」。服务会从配置的 Git 分支拉取最新提交，重新构建 NAS 程序，切换后检查新版本是否已开始提供服务。拉取或构建失败时旧版本继续运行，新版本启动失败时恢复旧版本。切换会短暂中断网页和正在进行的远程桌面会话。成功安装的版本保存在 `wrs-update` Docker 卷，容器重建后仍会使用它。详细失败原因可运行 `docker compose logs wrs-nas` 查看。
- **容器本身的更新**：Dockerfile、基础镜像、启动脚本和 Compose 配置有变更时，在容器管理器中应用新版 Compose 配置并重新部署。网页一键更新负责 NAS 程序及其网页资源。`GET /api/v1/version` 和网页页头会显示当前运行版本。
- **从网页更新 Windows 客户端**：首次将新版完整签名发布包解压到任意目录，以管理员身份打开管理工具并点击「注册服务」。管理工具会把完整发布包的八个文件安装到 `C:\Program Files\WRS`，其中的签名更新脚本由管理工具内置并释放。Windows 服务固定从该目录运行；原先正在运行的服务会切换到安装副本并重新启动。首次注册后点击「启动服务」。NAS 也需要升级到带有主机更新按钮的版本。
  之后主机开机联网、WRS 服务启动即可。在 NAS 管理页找到目标主机，点击「更新 Windows 客户端」→「开始更新」。**无需登录 Windows、打开管理工具或确认 UAC**。页面会显示更新结果和运行版本，重新打开页面后可点击同一按钮查询。服务账户需能访问 NAS 管理端口；网页更新使用随包签名的 PowerShell 脚本，发布包须包含与本机发布者匹配的签名清单。更新期间 WRS 服务短暂停止，已加载的凭据提供程序会在 Windows 下次加载它时使用新版本。
- **Windows 端自动更新**：管理工具启动时自动核对 NAS 返回的 `windows_version`（比较完整版本号，包括提交哈希），不一致就在标题栏提示；点「立即更新」后自动从 NAS 下载 Windows 包、停止并卸载服务、由管理员权限的更新进程替换文件、重新打开管理工具并恢复服务状态（详见 `docs/windows-build-deploy.md` §3.2）。
- **发布 Windows 包**：运行 `windows\scripts\package.ps1`，将签名 ZIP 原名上传到 GitHub 正式 Release。NAS 启动或一键更新成功时，后台按发布时间选取最近 100 条发布中最新的 Windows 正式包，跳过草稿、预发布和仅含 NAS 的发布。同一进程内相同附件只下载一次，后续客户端从 NAS 内存获取。刷新失败会保留本进程已有缓存。重启后需要重新下载，缓存为空时不会提示客户端安装 NAS 自身版本。

### 端口规划（v0.3 起）

| 端口 | 用途 | 证书/认证 |
|---|---|---|
| `8443` | 管理端口：前端 + 证书申请 + 管理接口 | 自签（默认）或 **Let's Encrypt**（可选，浏览器免告警）；门户会话 Cookie 或 Basic Auth |
| `8444` | 主机端口：报备/心跳 | WRS 自签，**TLS 层强制 mTLS**（无证书握手即断） |
| `9/udp` | WOL 魔术包 | — |

Windows 主机侧需区分两个地址：证书申请走 `8443`，报备/心跳走 `8444`。

### 亮机（WOL）的主机侧设置清单

亮机是**硬件级功能**：主机处于关机状态，靠网卡固件接收魔术包（UDP 9 广播），与 Windows 软件无关。NAS 侧已用 `network_mode: host` 保证广播直接走宿主机物理网卡。主机侧必须逐项确认：

| # | 设置 | 位置 |
|---|---|---|
| 1 | 开启 WOL（各主板叫法：Wake on LAN / Power On By PCI-E / Resume By PCI-E Device） | BIOS/UEFI 电源管理 |
| 2 | **关闭 ErP/深度节能**（开启会给关机状态的网卡断电，WOL 必挂）——最常见坑 | BIOS/UEFI 电源管理 |
| 3 | 网卡勾选「允许此设备唤醒计算机」+「只允许幻数据包唤醒计算机」 | Windows 设备管理器 → 网卡属性 → 电源管理 |
| 3+ | **Intel 网卡（I211/I219/I225/I226 等）必须额外开启「Enable PME」**，并在「高级」选项卡设 Wake on Magic Packet = 启用——不开 PME 的 Intel 网卡 WOL 必挂（实测 I211 踩坑） | Windows 设备管理器 → 网卡属性 → 高级 |
| 4 | **关闭 Windows 快速启动**（快速启动下关机是混合休眠，WOL 不可靠） | 控制面板 → 电源选项 → 选择电源按钮功能 |
| 5 | 有线连接（WOL over Wi-Fi 基本不可用） | 物理 |
| 6 | 验证：关机后网卡指示灯仍亮 = 供电正常，具备 WOL 条件 | 物理 |

主机列表持久化：所有报备过且未删除的主机（含离线）都会显示在列表中，重启 NAS 后记录从 `data/hosts.json` 恢复，亮机直接点卡片按钮即可，无需手动输入 MAC。

### 前端免告警：Let's Encrypt（可选，Docker 内部自动化）

`.env` 中启用（需域名托管在 Cloudflare，并解析到 NAS 内网 IP）：

```bash
WRS_LE_ENABLE=true
WRS_LE_DOMAIN=nas.local
WRS_LE_EMAIL=你的邮箱
WRS_CF_API_TOKEN=你的CF_API_Token   # 最小权限：Edit zone DNS
```

- 容器启动时自动签发；**每天检查一次，剩余 < 5 天自动续签并热重载**（无需重启容器）
- 之后访问 `https://nas.local:8443` 浏览器零告警
- 主机端口 8444 不受影响，仍走 WRS 自签 mTLS
- 宿主机形态备选：`nas/scripts/le-renew.sh`（acme.sh + cron，详见脚本头注释）

> 已有证书时直接放进 `certs/` 即可（例如 `bash nas/scripts/gen-certs.sh certs nas.local <NAS_IP>`）；
> 自动生成只重签本私有 CA 管理的证书，非本 CA 签发的外部证书（如 Let's Encrypt）原样保留。
> 也可以设置 `WRS_AUTO_CERTS=false` 并自行指定 `WRS_TLS_CERT` / `WRS_TLS_KEY` / `WRS_CA_CERT` / `WRS_CA_KEY`。

### 国内网络环境的三个坑（已实测踩过）

**① 拉取基础镜像超时**

Docker 服务需要能拉取 `golang:1.26-bookworm` 和 `guacamole/guacd:1.6.0`。这一步发生在 WRS 启动前，请检查 NAS 容器管理器的镜像源或 Docker 服务代理。

**② Git 拉取或 Go 模块下载超时**

- Git 连不上仓库时，在项目环境变量中设置 `WRS_UPDATE_PROXY`。代理在同一台 NAS 上可用回环地址，代理在另一台设备上则使用它的局域网地址。首次克隆和网页更新都从容器的 host 网络发起。网页拉取遇到错误会重试，连续三次失败会在管理页提示。
- 编译日志显示 Go 模块下载失败时，单独调整 `WRS_GOPROXY`，例如 `https://goproxy.cn,direct` 或 `https://proxy.golang.org,direct`。模块下载直接访问这个地址。Go 依赖缓存保存在更新卷中。
- 调整环境变量后，在原 Compose 项目中应用更改并重新部署。

**③ 容器报 `permission denied` 读不了 `certs/` 里的证书**

compose 配了 `cap_drop: [ALL]`，容器内的 root 没有绕过文件权限的能力。如果 `certs/` 是宿主机普通用户预先生成的（属主非 root、私钥 600），容器就读取失败并循环重启（日志：`读取 CA 私钥 ... permission denied`）。

修复：把属主改为 root，或直接删掉 `certs/` 让容器首次启动自建（docker 自动创建的挂载目录属主即 root，无此问题）：

```bash
sudo chown -R root:root certs
docker compose restart wrs-nas
```

**④ 容器 Up 但端口不通（`lsof -i:8443` 无监听、`docker ps` 的 PORTS 列为空）**

容器进程正常但**没接入任何网络**（`docker inspect` 看到 `NetworkSettings.Networks` 为 `{}`）——通常发生在重启 Docker daemon 之后，compose 的自定义网络与旧容器关联断裂。`docker restart` 无效，必须重建：

```bash
docker compose down && docker compose up -d
```

（`./certs` 是 bind 挂载，down/up 不影响证书；`down` 不带 `-v` 也不会删任何数据卷。）

### 2. 部署 Windows 目标主机

> 完整说明见 [`docs/windows-build-deploy.md`](docs/windows-build-deploy.md)（编译、签名、分发、全新环境部署、验收清单）。

#### 打包 Windows 分发包（开发机）

一次性准备：生成代码签名证书（管理员 PowerShell）。

```powershell
cd windows
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Setup
```

之后每次打包只有一条命令，在仓库根目录运行，**不带任何版本参数**：

```powershell
powershell -ExecutionPolicy Bypass -File windows\scripts\package.ps1
```

Windows 版本号自动读取 `windows/__version__`，脚本没有版本参数。它会依次：

1. 读取 `windows/__version__`，文件缺失、为空或格式不合法时报错退出。
2. 重新配置并干净构建 `WRSHostService.exe`、`WRSHostManager.exe`、`WRSProvider.dll`（构建时自动签名，二进制内嵌的版本号来自 `windows/__version__`）。
3. 校验三个二进制的签名有效且与 `wrs-codesign.cer` 一致，不通过则报错退出。
4. 签署更新脚本 `Update-WRS.ps1` 和包含各文件 SHA-256 的清单 `WRS-release.psd1`，与三个二进制、两个 OpenSSL DLL 和发布者证书一起打成 `dist/WRS-windows-v<版本>.zip`，并输出 SHA-256。例如 `dist/WRS-windows-v1.5-20f3c58.zip`。

`dist/` 不入库。首次切换需重新部署 NAS 启动脚本，并手动安装一次新版 Windows 包（含更新脚本）。后续更新由 NAS 分发。

> 只想本地编译调试、不出包时，直接用 CMake：`cmake -S windows -B windows/build/out -G "Visual Studio 17 2022" -A x64`，再 `cmake --build windows/build/out --config Release`，产物在 `windows/build/out/Release/`。
> 没有签名证书的机器可加 `-AllowUnsigned` 试打包（未签名的二进制只告警）；这样的包不要发布，Win11 会拒绝加载未签名的凭据提供程序。

#### 目标机部署

把 `dist/WRS-windows-v<版本>.zip` 解压到目标机任意一个目录，然后：

1. 以管理员运行 `WRSHostManager.exe`
2. 填 **NAS 地址**（`https://<NAS_IP>:8443`）、**NAS 主机端口**（8444）、**本机监听端口**（15888）。
3. 选择物理网卡并保存。使用自签 NAS HTTPS 证书时，先将 NAS CA 导入 Windows 本地计算机受信任根证书库。
4. 点 **注册服务**（自动导入代码签名证书、配置防火墙并注册凭据提供程序）。
5. 点 **启动服务**，等待主机出现在 NAS 列表中。

## 使用流程

1. **亮机**：网页「亮机」输入目标主机 MAC，NAS 发 WOL 魔术包（UDP 9）。
2. **主机上线**：主机开机后服务自动报备（首次启动时绑定主机公钥并领取证书），列表变 `在线`。
3. **下发密码自动登录**：网页「下发密码」填用户名+密码 → NAS 经 mTLS 反向推送到主机服务 → 服务 DPAPI 加密驻留 → 登录界面凭据提供程序读取并自动提交 → 进入桌面。

普通下发在 NAS 内存暂存，默认有效期 5 分钟。主机卡片的「记住」会将 Windows 账号和密码以明文留在本浏览器的本地存储中。仅在可信设备使用。

### 记住门户登录、定时开关机和执行 Hook

- 在门户登录页勾选「记住这台设备 30 天」。同一浏览器使用相同主机名访问时可恢复登录。未勾选时使用会话 Cookie，最长 12 小时。退出会撤销当前设备的会话。浏览器不再将门户密码写入 Web Storage。
- 要让 NAS 在 Windows 未登录时自动登录，请在 Windows 已注销时勾选「授权 NAS 自动登录」，从主机卡片登录一次。NAS 在下发后最多观察 3 分钟，看到未登录变为已登录才更新保存的凭据。Windows 报告整机状态，无法确认登录的具体账号。已有会话会直接使用当前可用的管理员桌面。改密后请重新授权。可在「定时任务」中清除凭据。
- 进入主机卡片的「定时任务」，选择任务类型，设置北京时间和每周重复日，默认每天。NAS 每分钟检查内存，按主机并发。上一批仍在处理时跳过新一批，停机错过的分钟不补跑。
- **开机**时主机不可达就发送一次 WOL，最多等待 10 分钟确认上线，不下发登录凭据。主机已在线时无需操作。
- **关机**只向可达主机下发关机命令，不唤醒离线主机。Windows 会强制关闭应用，未保存的内容可能丢失。关机不能与同一主机的其他任务安排在同一分钟。「关机命令已送达」只代表收到 Windows 回执。
- **执行 Hook** 时选择或手填 Windows 已配置的脚本名称。必要时唤醒并登录，等待总时限为 10 分钟。登录失败即停止。同一分钟的开机和 Hook 共用唤醒流程。
- 重新打开「定时任务」查看最近结果。「已启动」表示 Windows 接受了启动请求，脚本退出码请在「Hook 脚本」查看。
- 任务、自动登录凭据和会话记录保存在 `WRS_STATE_FILE` 加 `.private` 后缀的 AES-GCM 加密文件。密钥 `wrs-private.key` 首次启动在 NAS TLS 私钥同目录生成，需要写权限。Compose 默认使用 `/data/hosts.json.private` 和 `/certs/wrs-private.key`。备份和迁移时请保护并保留两者，缺失密钥将无法恢复私有状态并导致服务启动失败。

### Hook 脚本（自定义 PowerShell）

在管理工具里点击「导入脚本…」，选择本机任意位置的 `.ps1`。管理工具把脚本复制到托管目录
`%ProgramData%\WRS\HookScripts\<文件名>`，签名并锁定版本；**原文件不会被修改**。
管理器只显示脚本名称和状态（正常 / 文件缺失 / 已被篡改 / 无法读取），不显示也不保存路径。
要更换内容只能删除后重新导入。旧版本按路径登记的条目不再执行，需要重新导入。
导入时脚本若引用了同目录下的其他文件，管理工具会提示；托管目录中只有脚本本身。

- **运行位置**：服务只从托管目录按登记的文件名读取脚本，取出**已登录用户的完整管理员令牌**，
  在用户的交互桌面启动 PowerShell。
  脚本天生提权，`Start-Process -Verb RunAs` 之类的写法不会再弹 UAC，脚本打开的窗口用户可见可操作；
  全程不修改 UAC / 组策略 / 注册表等全局配置。
- **前提**：主机必须有一个已登录的**管理员**桌面用户。没有登录用户时网页 Hook 对话框里的
  「执行」按钮会置灰，触发请求也会被拒绝并返回原因（`no_session`）；登录用户不是管理员时返回 `not_admin`。
- **日志**：每次运行的 stdout/stderr 写入 `%ProgramData%\WRS\logs\<脚本名>.log`，
  GUI 状态栏 / 网页状态里会显示该路径和退出码。

## 文档

| 文档 | 内容 |
|---|---|
| [`docs/design.md`](docs/design.md) | 总体设计、ADR、时序、安全、部署运维 |
| [`docs/remote-desktop-design.md`](docs/remote-desktop-design.md) | 浏览器远程桌面可行性、Go + guacd 集成、家宽与中转验收 |
| [`docs/https-api.md`](docs/https-api.md) | HTTPS 接口协议（v2，自动签发 + mTLS） |
| [`docs/windows-build-deploy.md`](docs/windows-build-deploy.md) | Windows 端编译、签名、分发、全新环境部署、验收清单 |
| [`docs/windows-fix-guide.md`](docs/windows-fix-guide.md) | Windows 登录循环事故修复指南 |
| [`nas/README.md`](nas/README.md) | NAS 服务 + 前端部署与联调 |
| [`windows/README.md`](windows/README.md) | Windows 侧构建、部署、自动登录组件安装 |

## 目录结构

```
├── nas/            # NAS Go 服务 + 网页前端 + 联调脚本（simhost / enroll-demo）
├── windows/        # Windows 目标主机：服务 + GUI + 凭据提供程序
├── docs/           # 设计文档 + 接口文档
├── docker-compose.yml
├── .env.example    # Docker 部署环境变量模板（管理员密码 / NAS IP）
└── certs/          # 私有 CA 与 NAS 证书（容器自动生成或 gen-certs.sh 生成，不提交）
```

## 版本

- **v0.99**：NAS（v0.2）+ 前端 + Windows 主机端（服务 / GUI / 凭据提供程序）全链路可用。已知限制：Win11 需对 `WRSProvider.dll` 与 `WRSHostService.exe` 做代码签名，否则凭据提供程序可能被安全策略拦截。
