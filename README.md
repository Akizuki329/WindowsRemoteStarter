# 远程开机与自动登录系统（WRS）

局域网内的**远程开机 + 免密自动登录**闭环：网页点一下「亮机」，目标 Windows 主机被网络唤醒（WOL）后开机自启的服务自动报备上线，再下发一次密码，登录界面由凭据提供程序自动提交进入桌面。全链路不依赖 RDP、不配置 AutoAdminLogon。

```
浏览器 ──HTTPS──► NAS(Go 服务) ──WOL(UDP 9)──► Windows 主机
                       ▲                            │
                       └──── mTLS 报备/心跳 ────────┘
                            └── mTLS 反向下发密码 ──► 服务 ──命名管道──► 凭据提供程序 ──► 自动登录
```

- 目标平台：NAS（Docker）+ Windows 11（23H2+）目标主机
- 认证：主机证书审批制 + mTLS 双向认证（私有 CA 签发主机证书，CN=主机 MAC）

## 组件总览

| 组件 | 位置 | 技术栈 | 说明 |
|---|---|---|---|
| NAS 中转服务 | `nas/` | Go + Docker | REST API / WOL / 动态主机注册表 / 私有 CA 签发 / mTLS 反向密码下发 |
| 网页前端 | `nas/web/` | 原生 HTML/JS | 登录、主机列表、亮机、密码下发、证书审批 |
| Windows 服务 | `windows/` | C++ | 证书申请→报备→心跳状态机 + mTLS 监听 + 密码驻留 |
| Windows GUI | `windows/` | C++/Win32 | 一键注册服务 + 一键申请密钥 + 状态/日志 |
| 凭据提供程序 | `windows/` | C++/COM | Winlogon 登录界面自动提交凭据（免密登录） |

## 快速部署

### 1. 部署 NAS（Docker）

```bash
# 在仓库根目录
bash nas/scripts/gen-certs.sh certs nas.local 192.168.1.220    # 生成私有 CA + NAS 证书（第三个参数填 NAS 局域网 IP）
cp nas/config.example.yaml nas/config.yaml                     # 填证书路径 + 生成管理员密码哈希
# 管理员密码哈希： go run nas/scripts/hashpw.go admin
docker compose up -d --build
```

浏览器访问 `https://<NAS_IP>:8443`，信任 `certs/ca.crt`（自签证书告警），用配置里的账号登录。

### 2. 部署 Windows 目标主机

```powershell
# 在 windows/ 目录，用 Visual Studio 2022 + CMake 构建
cd windows
cmake -S . -B build/out -G "Visual Studio 17 2022" -A x64
cmake --build build/out --config Release
```

1. 以管理员运行 `build\out\Release\WRSHostManager.exe`
2. 填 **NAS 地址**（`https://<NAS_IP>:8443`）与监听端口，点 **保存配置**
3. 点 **注册服务** → 点 **申请密钥**（生成 CSR 提交申请）
4. 复制 `WRSProvider.dll` 到 `C:\Program Files\WRS\`，注册自动登录组件：
   ```powershell
   regsvr32 "C:\Program Files\WRS\WRSProvider.dll"
   ```
5. 点 **启动服务**（或重启主机）

> 详见 [`windows/README.md`](windows/README.md)；Windows 侧的完整构建/部署/签名说明都在那里。

## 使用流程

1. **亮机**：网页「亮机」输入目标主机 MAC，NAS 发 WOL 魔术包（UDP 9）。
2. **主机上线**：主机开机后服务自动报备（首次开机先在网页「待审批主机」面板点**批准**签发证书），列表变 `在线`。
3. **下发密码自动登录**：网页「下发密码」填用户名+密码 → NAS 经 mTLS 反向推送到主机服务 → 服务 DPAPI 加密驻留 → 登录界面凭据提供程序读取并自动提交 → 进入桌面。

> 密码全程不落盘：NAS 内存暂存（TTL 5 分钟）、服务 DPAPI 仅驻留内存（TTL 120s）、提交后立即销毁。

## 文档

| 文档 | 内容 |
|---|---|
| [`docs/design.md`](docs/design.md) | 总体设计、ADR、时序、安全、部署运维 |
| [`docs/https-api.md`](docs/https-api.md) | HTTPS 接口协议（v2，证书审批 + mTLS） |
| [`nas/README.md`](nas/README.md) | NAS 服务 + 前端部署与联调 |
| [`windows/README.md`](windows/README.md) | Windows 侧构建、部署、自动登录组件安装 |

## 目录结构

```
├── nas/            # NAS Go 服务 + 网页前端 + 联调脚本（simhost / enroll-demo）
├── windows/        # Windows 目标主机：服务 + GUI + 凭据提供程序
├── docs/           # 设计文档 + 接口文档
├── docker-compose.yml
└── certs/          # 私有 CA 与 NAS 证书（gen-certs.sh 生成，不提交）
```

## 版本

- **v0.99**：NAS（v0.2）+ 前端 + Windows 主机端（服务 / GUI / 凭据提供程序）全链路可用。已知限制：Win11 需对 `WRSProvider.dll` 与 `WRSHostService.exe` 做代码签名，否则凭据提供程序可能被安全策略拦截。
