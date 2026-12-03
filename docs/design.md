# 远程开机与自动登录系统 — 设计文档

- 文档版本：v0.2（证书审批 + mTLS 架构）
- 关联文档：README（远程开机与自动登录系统 — 需求文档）
- 状态：已实现 NAS 侧 + 前端（v0.2）
- 目标平台：NAS（Docker，x86_64/aarch64）+ 目标主机 Windows 11（23H2 及以上）

> **v0.2 变更说明**（相对 v0.1 草案）：
> 1. 主机信息改为**完全动态**：主机开机后主动向 NAS 域名报备，NAS 动态建档驻留内存，配置文件不再包含任何主机信息。
> 2. 认证机制改为**审批制 + mTLS**：主机首次开机经 GUI 发起证书申请（CSR），管理员在前端批准后 NAS 用私有 CA 签发主机证书；此后主机与 NAS 的所有通信（报备/心跳/反向密码下发）均走 mTLS 双向证书认证，不再使用预共享令牌。
> 3. 反向下发协议由自定义帧 + AES-GCM 改为标准 **HTTPS + mTLS**（主机侧建议 HTTP.SYS 承载）。
> 4. 前端与 NAS 的通信可选用 Let's Encrypt 证书（需公网域名），或继续使用私有 CA 证书 + 浏览器信任。

## 1. 概述

### 1.1 设计目标

构建一套局域网内的远程开机与登录闭环系统：

1. 前端触发亮机命令，NAS 向目标主机发送 WOL 魔术包。
2. 主机开机后、用户登录前，运行于 Session 0 的 Windows 服务主动向 NAS 报备自身，携带主机与网络信息。
3. 前端下发密码，NAS 反向连接主机监听端口加密下发。
4. Windows 服务将密码加密后经命名管道交给凭据提供程序（Credential Provider），在 Windows 登录界面自动完成认证。
5. 全链路不依赖 RDP，不配置 AutoAdminLogon。

### 1.2 术语表

| 术语 | 含义 |
|---|---|
| NAS | 局域网内运行 Docker 的存储设备，承载中转服务 |
| 目标主机 | 被唤醒并自动登录的 Windows 11 PC |
| Windows 服务 | 目标主机上以 LocalSystem 运行于 Session 0 的开机自启服务 |
| CP | 凭据提供程序（Credential Provider），Winlogon 加载的 COM 组件 |
| WOL | Wake-on-LAN，魔术包唤醒 |
| 报备/注册 | Windows 服务向 NAS 上报自身信息的动作 |
| 反向下发 | NAS 主动连接 Windows 服务监听端口推送密码 |
| DPAPI blob | CryptProtectData 加密后的内存数据块（本设计不落盘） |

### 1.3 非目标

- 不实现 RDP 相关任何功能。
- 不配置 Windows AutoAdminLogon。
- 不依赖第三方远程控制软件。
- 不做跨网段（跨 VLAN/子网）唤醒与发现（依赖局域网广播可达）。

## 2. 总体架构

### 2.1 组件架构

```mermaid
flowchart LR
    FE[前端 Web 页<br/>静态页，NAS 托管] -->|HTTPS + Basic Auth<br/>可换 Let's Encrypt 证书| NAS
    subgraph NAS_Docker [NAS Docker]
        NAS[NAS 服务 Go<br/>API / 动态注册表 / WOL<br/>CA 签发 / mTLS 反向下发]
    end
    NAS -.->|1. WOL 魔术包 UDP 9| SVC
    subgraph PC [目标主机 Windows 11]
        SVC[Windows 服务 C++<br/>Session 0 开机自启<br/>证书申请 / 报备 / 心跳<br/>mTLS 监听端口]
        CP[凭据提供程序 C++ COM<br/>LogonUI 加载]
        SVC <-->|命名管道<br/>ACL + DPAPI 密文| CP
    end
    SVC -->|2. 证书申请→审批→签发| NAS
    SVC <-->|3. 报备 / 4. 心跳<br/>mTLS 双向证书认证| NAS
    NAS -->|5. 反向下发 HTTPS + mTLS| SVC
    CP -->|6. 自动提交凭据| WINLOGON[Winlogon / LSA]
```

### 2.2 部署拓扑

```mermaid
flowchart TD
    U[用户设备浏览器] -->|HTTPS :8443| NAS
    NAS[NAS Docker 容器<br/>nas-server:8443]
    NAS -->|UDP 9 广播| HOST[目标主机]
    HOST -->|HTTPS 注册/心跳| NAS
    NAS -->|TCP 15888 反向下发| HOST
```

### 2.3 数据流总览

| 编号 | 数据流 | 通道 | 保护措施 |
|---|---|---|---|
| D1 | 前端 → NAS：亮机命令 / 密码下发 / 审批操作 | HTTPS | TLS（私有 CA 或 Let's Encrypt 证书）+ Basic Auth |
| D2 | NAS → 主机：WOL 魔术包 | UDP 9 | 无（标准协议，局域网内） |
| D3 | 主机 → NAS：证书申请（首次） | HTTPS | 首次 TOFU（先信任后验证），签发后经链校验 |
| D4 | 主机 ↔ NAS：报备 / 心跳 | HTTPS + mTLS | 双向证书认证（主机证书由 NAS 私有 CA 签发） |
| D5 | NAS → 主机：密码反向下发 | HTTPS + mTLS | 双向证书认证；NAS 验证主机证书链与 IP SAN |
| D6 | 服务 → CP：密码传递 | 命名管道 | 管道 ACL + DPAPI（SYSTEM 范围）密文 |

## 3. 技术选型与决策记录（ADR）

### ADR-001 技术栈：Windows 侧全 C++，NAS 用 Go，前端静态 Web 页

- Windows 服务与 CP 均用 C++17 + MSVC：CP 是原生 COM 组件，C++ 是业界标准做法；服务与服务/CP 共享协议常量（`shared/` 目录）。
- NAS 服务用 Go：单二进制、标准库自带 HTTP/TLS、goroutine 便于实现注册表 TTL 与心跳超时，Docker 镜像体积小（scratch/alpine）。
- 前端为无框架静态页（HTML/CSS/JS，fetch + 轮询），由 NAS 直接托管，避免额外部署。

### ADR-002 密码不落盘：仅驻留内存 + 命名管道加密传输，提交后立即销毁

- 密码在 NAS、Windows 服务、CP 三处均不写入磁盘文件/注册表。
- 服务 → CP 的命名管道传输使用 DPAPI（CRYPTPROTECT_LOCAL_MACHINE，SYSTEM 范围）在内存中加密为 blob；服务与 CP 均运行在 SYSTEM 上下文，可直接互解。
- 所有明文/密文缓冲区在消费确认后使用 `RtlSecureZeroMemory` 清零销毁，并辅以 TTL 兜底（见 §5.6）。

### ADR-003 通信协议：证书审批制 + mTLS 双向认证

- 主机首次开机：生成密钥对与 CSR（CN=主机 MAC），向 NAS 域名发起证书申请（每 3s 重试直至应答）；管理员在前端批准后，NAS 用私有 CA 签发主机证书并下发（含 CA 链）。
- 主机保存证书后，报备/心跳/反向密码下发全部走 **mTLS**：主机验证 NAS 证书（信任锚为下发的 CA），NAS 验证主机证书（信任锚为私有 CA），主机证书 CN 即主机身份。
- 每 60s 心跳确认 NAS 在线；NAS 失联（连续 2 次心跳失败）则关闭监听并回到报备步骤。
- 反向下发为标准 HTTPS（`POST https://<主机IP>:<端口>/api/v1/password`），主机侧建议用 HTTP.SYS 承载（`clientcertnegotiation=enable`），免去自定义帧与手工 schannel。
- 优势：零配置（主机侧无任何预置密钥）、防冒充（无合法证书的设备连 TLS 层都过不去）、协议标准化。
- 安全边界：首次申请为 TOFU（先信任后验证），批准后主机立即校验签发的证书链与 CN 才正式入网。

### ADR-004 前端认证：Basic Auth + HTTPS

- NAS 使用私有 CA 证书或 Let's Encrypt 证书（需公网域名，DNS-01 验证）提供 TLS；API 全部走 Basic Auth（NAS 配置中存储凭据哈希）。
- 局域网内管理界面，接受 Basic Auth 的简单性；预留升级 JWT/会话的空间。

### ADR-005 主机管理：完全动态注册，配置零主机信息

- NAS 配置文件不含任何主机信息；主机开机后主动报备（MAC、主机名、OS、IP、监听端口），NAS 动态建档驻留内存，重启即清空。
- 主机列表仅显示已报备/亮机过的主机；亮机时 MAC 由前端输入（主机未开机时列表为空属正常），曾报备过的 MAC 用其历史 IP 定向发送魔术包，否则广播。
- 密码下发用户名必填（无预配置默认用户）。

### ADR-006 仅兼容 Windows 11（23H2+）

- CP 使用 Credential Provider v1 接口（ICredentialProvider / ICredentialProviderFilter），Win11 23H2 完整支持。
- 构建目标 x64，无需兼容 Win10 旧版本，减少兼容分支。

## 4. NAS Docker 服务设计（Go）

### 4.1 模块划分

```
nas/
├── cmd/server/main.go        # 入口：加载配置、启动 HTTPS、启动后台任务
├── internal/config/          # 配置加载（YAML/JSON + 环境变量覆盖）
├── internal/api/             # HTTP 处理器 + 中间件（Basic Auth、mTLS、长轮询审批）
├── internal/registry/        # 主机注册表：内存动态建档 + TTL 清理
├── internal/ca/              # 私有 CA：加载、CSR 校验、主机证书签发、证书池
├── internal/enrollment/      # 证书申请审批队列（pending/approved/rejected）
├── internal/wol/             # WOL 魔术包构造与发送（UDP）
├── internal/pusher/          # 反向密码下发客户端（mTLS HTTPS）
├── internal/passwordq/       # 密码暂存队列：主机离线时暂存，TTL 过期销毁
├── internal/secure/          # 敏感内存清零工具
├── web/                      # 前端静态页（index.html / app.js / style.css）
├── scripts/                  # gen-certs.sh / hashpw.go / simhost（联调模拟器）
├── Dockerfile                # 多阶段构建（golang → scratch）
└── config.example.yaml
```

### 4.2 主机注册表（registry，纯动态）

- **零预配置**：注册表初始为空；主机报备（mTLS 证书身份）时首次见到该 MAC 即动态建档，之后每次报备更新主机信息（主机名/OS/IP/监听端口）并置在线。
- 数据结构：

```
Entry {
    MAC         string    // 主键（= 客户端证书 CN，规范化小写）
    State       HostState // PendingOnline / Online / Offline
    Hostname    string    // 全部来自主机报备
    OSInfo      string
    IPs         []string  // 报备上报，反向下发与 WOL 定向用
    ListenPort  int
    LastSeen    time.Time // 每次心跳/报备更新
    LastEvent   Event
}
```

- TTL：主机 `host_ttl_s`（默认 120s）内无心跳即标记 Offline（后台 goroutine 每 30s 扫描）。
- 亮机（wake）即使主机从未报备也可标记 PendingOnline 建档，便于前端观察唤醒进度。
- 内存驻留：NAS 重启即清空，主机重新报备自动重建（符合"驻留内存"要求）。

### 4.3 证书审批与签发（ca + enrollment）

- 审批队列（内存）：`Submit`（幂等：同 CSR 复用，CSR 变化重建）、`Approve`（签发并唤醒长连接）、`Reject`、`Sweep`（1 小时后清理已处理记录，pending 保留）。
- 签发：`SignHostCSR`——校验 CSR 签名与 CN（=MAC，大小写不敏感）；SAN 沿用 CSR 内容（无 IP SAN 时用申请负载中的 IP 兜底）；证书同时具备客户端/服务端用途；有效期 `host_cert_validity_s`（默认 1 年）。

### 4.4 WOL 模块

- 魔术包：6 × 0xFF + 16 × MAC，UDP 端口 9。
- 发送策略：该 MAC 曾报备过则用其历史 IP 定向发送；未报备过则向 `255.255.255.255` 广播。
- 亮机后主机进入 PendingOnline 状态，等待报备；`wake_timeout_s`（默认 300s）内未报备自动回退 Offline（前端可见）。

### 4.5 密码下发与暂存

- 前端 `POST /api/v1/hosts/{mac}/password`，负载 `{"username":"...","password":"..."}`（username 必填）。
- 主机 Online：立即通过 pusher 以 **mTLS HTTPS** 反向连接下发，成功后 NAS 内存中的密码**立即销毁**，返回 `delivered` + `cmd_id`。
- 主机 Offline 或连接失败：密码存入 passwordq（按 MAC 覆盖旧值，旧值清零），TTL `password_ttl_s`（默认 300s），主机报备/心跳恢复后自动补发；TTL 过期由后台 goroutine 清零销毁。返回 `queued`。
- 下发结果可查询：`GET /api/v1/hosts/{mac}/status?cmd_id=...`。
- NAS 侧密码仅以 `[]byte` 存在于内存，零值化释放。

### 4.6 前端状态推送

- 前端每 2s 轮询 `GET /api/v1/hosts` 与 `GET /api/v1/hosts/enrollments`（主机状态 + 待审批列表），与 Basic Auth 兼容，简单可靠。
- 主机列表采用局部更新策略：状态变化只更新卡片文本，不重建密码输入表单（避免输入焦点丢失）。
- 预留 SSE（`GET /api/v1/events`）升级点。

### 4.7 配置项（config.example.yaml）

```yaml
server:
  listen: ":8443"
  tls_cert: "/certs/nas.crt"   # NAS 服务器证书（私有 CA 或 Let's Encrypt 签发）
  tls_key: "/certs/nas.key"
ca:
  cert: "/certs/ca.crt"        # 私有 CA：审批签发主机证书 + mTLS 信任锚
  key: "/certs/ca.key"
auth:
  users:                       # 前端 Basic Auth（bcrypt 哈希）
    admin: "$2a$10$..."
enroll_timeout_s: 60           # 申请长连接等待审批窗口
host_cert_validity_s: 31536000 # 主机证书有效期（默认 1 年）
wake_timeout_s: 300
password_ttl_s: 300
host_ttl_s: 120
heartbeat_interval_s: 60
```

> **没有任何主机信息**：主机列表完全来自动态报备（见 ADR-005）。

### 4.8 API 一览

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | /api/v1/hosts/enroll | 无（TOFU） | 主机证书申请（长轮询等审批） |
| GET | /api/v1/hosts/enrollments | Basic Auth | 待审批列表 |
| POST | /api/v1/hosts/enrollments/{mac}/approve | Basic Auth | 批准：签发主机证书并下发 |
| POST | /api/v1/hosts/enrollments/{mac}/reject | Basic Auth | 拒绝 |
| POST | /api/v1/hosts/register | mTLS（主机证书） | 主机报备（动态建档） |
| POST | /api/v1/hosts/{mac}/heartbeat | mTLS（主机证书） | 心跳保活 |
| GET | /api/v1/hosts | Basic Auth | 主机列表 + 状态 |
| POST | /api/v1/hosts/{mac}/wake | Basic Auth | 发送 WOL 亮机 |
| POST | /api/v1/hosts/{mac}/password | Basic Auth | 下发密码（用户名必填） |
| DELETE | /api/v1/hosts/{mac} | Basic Auth | 主动删除主机记录 |
| GET | /api/v1/hosts/{mac}/status | Basic Auth | 查询下发结果 |
| GET | /healthz | 无 | 容器健康检查 |

详细消息格式与错误码见 §9 与 `docs/https-api.md`。

## 5. Windows 服务设计（C++，Session 0）

### 5.1 源码结构

```
windows/
├── service/
│   ├── main.cpp            # 入口：ServiceMain / CtrlHandler
│   ├── svc_state.h/.cpp    # 状态机（REGISTERING / REGISTERED）
│   ├── registrar.cpp       # 注册与心跳（WinHTTP，HTTPS POST）
│   ├── listener.cpp        # 监听端口（WinSock）+ AES-GCM 解密（BCrypt）
│   ├── pipe_server.cpp     # 命名管道服务端（ACL + DPAPI blob 推送）
│   ├── crypto_util.cpp     # DPAPI 封装 + SecureZeroMemory 工具
│   └── password_holder.cpp # 密码内存驻留容器（TTL 销毁）
├── credential-provider/    # 见 §6
├── shared/
│   ├── protocol.h          # 帧头常量、Magic、Type、错误码（服务/CP 共用）
│   └── frame.h             # 帧打包/解析
└── CMakeLists.txt
```

### 5.2 服务基本信息

| 项 | 值 |
|---|---|
| 服务名 | `WRSHostService`（示例，可改） |
| 显示名 | Window Remote Starter Host Service |
| 启动类型 | SERVICE_AUTO_START（开机自启，登录前运行） |
| 账户 | LocalSystem（SYSTEM，Session 0） |
| 失败恢复 | 首次失败 10s 后重启，其后 30s（SCM 恢复操作） |
| 依赖 | 无（网络未就绪时由注册重试循环兜底） |

### 5.3 状态机（核心）

```mermaid
stateDiagram-v2
    [*] --> ENROLLING: 服务启动，本地无证书
    ENROLLING --> ENROLLING: CSR 申请 pending<br/>每 3s 重试
    ENROLLING --> REGISTERED: 申请获批，证书已保存<br/>(链校验通过)
    [*] --> REGISTERED: 本地已有有效证书
    REGISTERED --> REGISTERED: mTLS 报备/心跳正常
    REGISTERED --> ENROLLING: 证书失效（被拒/过期）<br/>重新发起申请
    REGISTERED --> REGISTERING: NAS 失联（连续 2 次心跳失败）
    REGISTERING --> REGISTERING: POST /register 失败<br/>每 3s 重试
    REGISTERING --> REGISTERED: 收到正确应答
```

- **ENROLLING**（首次开机）：生成 ECDSA 密钥对 + CSR（CN=MAC，IP SAN=本机 IP），向 NAS 域名 `POST /api/v1/hosts/enroll`（长轮询，TOFU 跳过首次证书验证）；获批后校验签发的证书链与 CN，保存到 Windows 证书库（LocalMachine\My），CA 存入受信任根。
- **REGISTERING**：凭客户端证书以 mTLS `POST /api/v1/hosts/register`，负载含主机各项信息与网络信息（§9.2）。每 3s 固定重试，直至收到 `ok:true` 应答。
- **REGISTERED**：
  - 启动监听：HTTP.SYS 承载 `https://0.0.0.0:15888`（默认，可配置），绑定主机证书并 `clientcertnegotiation=enable`，等待 NAS 反向密码下发。
  - 启动心跳线程：每 60s `POST /api/v1/hosts/{mac}/heartbeat`。
  - 连续 2 次心跳失败（网络断开/NAS 停机）：关闭监听，回到 REGISTERING。重新报备后流程重建。
  - 证书过期/被吊销：回到 ENROLLING 重新申请。

### 5.4 反向下发接收（HTTP.SYS + mTLS）

- 监听地址：`https://0.0.0.0:15888`（默认），由 HTTP.SYS 承载（`HttpInitialize/HttpCreateHttpHandle` 或 `netsh http` 预配置）。
- 安装脚本配置（一次性）：

```powershell
netsh http add urlacl url=https://+:15888/api/v1/password user=SYSTEM
netsh http add sslcert ipport=0.0.0.0:15888 certhash=<主机证书指纹> appid={GUID} clientcertnegotiation=enable
```

- `clientcertnegotiation=enable`：TLS 层强制要求并验证客户端证书（NAS 证书，信任锚为下发的 CA）——即 mTLS，双向认证在传输层完成，应用层零鉴权代码。
- 端点 `POST /api/v1/password`：请求体 `{cmd_id, username, password, ts}`；校验 `ts` 时间窗（±60s，防重放）与 `cmd_id` 幂等（重复丢弃）；解密/转交密码给 password_holder 后回 `{cmd_id, status}`。
- 任何失败路径均 `SecureZeroMemory` 清零明文。

### 5.5 密码驻留与命名管道推送（pipe_server + password_holder）

1. password_holder 收到明文密码后**立即**用 DPAPI 加密：
   - `CryptProtectData`，`CRYPTPROTECT_LOCAL_MACHINE` 标志 + 固定熵 `"WRS-DPAPI-ENTROPY-v1"`，输出 DATA_BLOB **仅存内存**。
   - 明文清零。
2. 命名管道 `\\.\pipe\WRS\Password`（示例名）：
   - 服务端 `CreateNamedPipe`，消息模式（PIPE_TYPE_MESSAGE），实例数上限 1。
   - ACL（SDDL）：`D:P(A;;GA;;;SY)(A;;GR;;;BA)` —— SYSTEM 完全访问、Administrators 只读，其余拒绝。
   - CP 连接后：若有待投递 blob，推送帧（Type 0x01，含 seq + DPAPI blob）。
3. 销毁时机（双保险）：
   - CP 回 ACK 帧（Type 0x02，含 seq）→ 服务立即清零 blob；
   - 或 TTL 120s（自写入起）到期未 ACK → 清零。
4. 新密码到达时覆盖旧密码（旧 blob 先清零），seq 自增。
5. 若当前无密码且 CP 连接，推送 EMPTY 帧（Type 0x00），CP 据此隐藏磁贴。

### 5.6 密码生命周期（服务侧）

```
明文(内存) → [CryptProtectData] → DPAPI blob(内存) → 管道推送 → CP ACK / TTL 120s → SecureZeroMemory
```

任何环节（解密失败、管道写失败、TTL 到期）均走同一清零路径。密码在任何时刻都不写入文件、注册表、事件日志（日志只记事件不记密码）。

### 5.7 配置（HKCU 不可用，使用 HKLM 注册表或配置文件）

- 存储位置：`%ProgramData%\WRS\config.json`（安装时写入，LocalSystem 可读）：

```json
{
  "nas_url": "https://nas.local:8443",
  "listen_port": 15888,
  "register_retry_s": 3,
  "heartbeat_interval_s": 60,
  "password_ttl_s": 120
}
```

- **无任何密钥/令牌配置**：主机身份完全由证书承担（证书存 Windows 证书库 LocalMachine\My，CA 存受信任根），config.json 仅含连接参数。
- `nas_url` 支持域名/IP，对应需求中"向某个域名发送登录信号"；mTLS 验证使用申请时下发的 CA（受信任根）。

## 6. 凭据提供程序设计（C++ COM）

### 6.1 源码结构与接口

```
windows/credential-provider/
├── dllmain.cpp            # DllGetClassObject / DllCanUnloadNow / DllRegisterServer
├── provider.h/.cpp        # ICredentialProvider 实现
├── credential.h/.cpp      # ICredentialProviderCredential 实现
├── filter.h/.cpp          # ICredentialProviderFilter 实现（兜底）
├── pipe_client.h/.cpp     # 命名管道客户端（阻塞读取线程）
├── serialization.cpp      # KERB_INTERACTIVE_UNLOCK_LOGON 构造与提交
└── WRSProvider.def        # 导出函数
```

实现的 COM 接口：

| 接口 | 类 | 职责 |
|---|---|---|
| ICredentialProvider | CProvider | 场景判断（仅 CPUS_LOGON）、创建凭据、控制磁贴数量 |
| ICredentialProviderCredential | CCredential | 磁贴展示、读取管道密码、GetSerialization 自动提交 |
| ICredentialProviderFilter | CFilter | 兜底放行逻辑（见 §6.5） |

### 6.2 COM 注册（安装脚本写入）

```reg
[HKLM\SOFTWARE\Classes\CLSID\{7C2B5E9A-3D41-4F8A-B6C2-1E9D0F5A8B3C}]
@="WRS Credential Provider"
[HKLM\SOFTWARE\Classes\CLSID\{...}\InprocServer32]
@="C:\Program Files\WRS\WRSProvider.dll"
"ThreadingModel"="Apartment"

[HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{...}]
@="WRS Credential Provider"
[HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\{...}]
@="WRS Credential Provider Filter"
```

- CLSID 为示例占位（`{7C2B5E9A-...}`），实现时用 `uuidgen` 重新生成并固化到代码。
- 未签名 DLL 在 Win11 上可能触发安全策略拦截，正式部署需代码签名（§12.5）；测试阶段可用测试签名模式。

### 6.3 磁贴显示逻辑（ICredentialProvider::GetCredentialCount）

- CP 初始化时启动管道客户端线程，阻塞连接 `\\.\pipe\WRS\Password` 并等待服务推送。
- 收到 Type 0x01（密码 blob）：`CryptUnprotectData` 解密（同 SYSTEM 上下文），密码存入凭据对象内存，置 `HasPassword = true`；随后向服务回 ACK（Type 0x02），触发服务侧销毁。
- 收到 Type 0x00（EMPTY）：置 `HasPassword = false`。
- `GetCredentialCount`：
  - `HasPassword == true` → 返回 1 个磁贴（进入自动提交流程）。
  - `HasPassword == false` → 返回 0 个磁贴，Winlogon 回退到系统自带密码框等其它已注册 CP —— **保证系统登录方式始终可用，异常时不影响手动登录**。
- 自动提交失败（如密码错误）后置 `HasPassword = false` 并隐藏磁贴，用户可走系统密码框手动登录。

### 6.4 自动提交实现要点（GetSerialization）

1. 凭据内容：用户名来自下发消息（未填则 NAS 用 `default_user` 填充），密码来自管道解密结果。
2. 构造 `KERB_INTERACTIVE_UNLOCK_LOGON`（Unicode 用户名/密码/域）。
3. 打包为串行化凭据：
   - 推荐 `CredPackAuthenticationBuffer(CRED_PACK_PROTECTED_CREDENTIALS)` + `CredMarshalCredential(CertCredential)` 生成 serialization blob（系统 API，避免手工构造 KERB 结构的兼容问题），传入 `cpcsOut`。
4. 返回 `CPGSR_RETURN_CREDENTIAL_FINISHED`，Winlogon 收到后立即提交认证。
5. 提交后（`ReportResult` 或返回 FINISHED 时）：`RtlSecureZeroMemory` 清零凭据对象内的用户名/密码副本。
6. 不回显密码（`GetStringValue` 的密码字段返回保护状态），日志不记录密码。

> 注意：本设计不使用 AutoAdminLogon 注册表项，也不调用 `LsaLogonUser` 自行登录，全部经由 Winlogon 标准提交流程，与系统安全策略兼容性最好。

### 6.5 Filter 兜底逻辑（ICredentialProviderFilter）

- 最小实现：`Filter` 默认返回 S_OK（放行所有其它 CP），保证系统磁贴可见。
- `UpdateRemoteCredential`：不处理远程场景，返回 E_NOTIMPL。
- 预留扩展点：若后续需要"异常兜底"增强，可在检测到本 CP 连续失败时强制放行系统磁贴（当前版本不做）。
- 注册位置：`HKLM\...\Authentication\Credential Provider Filters`（见 §6.2），Winlogon 在登录前加载。

### 6.6 管道客户端细节

- 连接超时 2s，失败后每 2s 重连（登录界面存活期间）。
- 帧协议见 §9.4；读取线程与 COM 主线程通过临界区 + 事件通信。
- 解密失败（DPAPI 解不开，理论上不发生，因同为 SYSTEM）→ 丢弃并回 ACK（seq 匹配），防止服务端反复投递。

## 7. 密码安全链路设计（不落盘）

### 7.1 全链路视图

```
前端 ──(HTTPS/TLS, Basic Auth)──► NAS 内存暂存(TTL 5min)
                                     │ 反向下发 TCP 15888
                                     │ AES-256-GCM(session_key)
                                     ▼
                           Windows 服务内存(明文短暂存在)
                                     │ CryptProtectData(LOCAL_MACHINE, 熵)
                                     ▼
                            DPAPI blob(仅内存)
                                     │ 命名管道(ACL: SYSTEM/Admins)
                                     ▼
                           CP 内存(CryptUnprotectData 解密)
                                     │ GetSerialization FINISHED
                                     ▼
                              Winlogon/LSA 认证
```

### 7.2 各环节保护与销毁时机

| 环节 | 保护 | 销毁时机 |
|---|---|---|
| 前端 → NAS | TLS（证书校验） | 前端 JS 变量：提交后立即清空 |
| NAS 内存 | 仅 `[]byte` 驻留，无落盘 | 下发成功即清零；离线暂存 TTL 5min 到期清零 |
| NAS → 服务 | AES-256-GCM，密钥=注册应答 session_key | NAS 发完即清零；服务解密后明文短存 |
| 服务内存 | 收到立即 DPAPI 加密，明文清零 | CP ACK 或 TTL 120s 到期，`SecureZeroMemory` |
| 服务 → CP | 管道 ACL（SYSTEM 全权/Admins 只读）+ DPAPI 密文 | CP 解密后回 ACK，服务销毁 |
| CP 内存 | 解密后仅存凭据对象内 | 提交 FINISHED 后立即清零 |
| 日志/文件/注册表 | 全程不写密码 | — |

### 7.3 密钥与证书管理

| 项 | 生成 | 分发 | 生命周期 |
|---|---|---|---|
| 私有 CA（ca.crt/ca.key） | 部署时 `gen-certs.sh` 生成 | 仅存 NAS；ca.crt 随主机证书下发 | 长期；泄露需全部重签 |
| 主机密钥对 + CSR | 主机首次开机生成（ECDSA P-256） | CSR 经申请接口上传 | 私钥仅存主机证书库 |
| 主机证书 | NAS 审批后签发（CN=MAC，SAN=IP） | 申请长连接下发 | 默认 1 年，过期重新申请 |
| NAS 服务器证书 | 私有 CA 或 Let's Encrypt 签发 | 部署配置 | 按证书有效期轮换 |
| Basic Auth 凭据哈希 | 部署时 bcrypt 生成 | NAS 配置 | 长期，可轮换 |
| DPAPI 本地机器密钥 | Windows 系统托管 | 无需分发 | 随系统 |

> 不再有预共享令牌与会话密钥：身份完全由证书体系承载（见 ADR-003）。

## 8. 核心时序

### 8.1 首次开机：证书申请 + 报备

```mermaid
sequenceDiagram
    participant U as 用户/前端
    participant N as NAS 服务
    participant W as Windows 服务(Session 0)

    Note over W: 主机开机，服务自启，本地无证书
    loop 每 3s 重试直至审批
        W->>N: POST /enroll {mac, hostname, csr_pem, ips}（长轮询）
        Note over N: 申请进入待审批队列
        U->>N: 前端点「批准」
        N-->>W: 200 {cert_pem, ca_pem}（签发的主机证书 + CA 链）
    end
    W->>W: 校验证书链与 CN → 保存到 Windows 证书库
    W->>N: POST /register（mTLS 客户端证书）{mac, 主机信息, 网络信息}
    N-->>W: 200 {ok, heartbeat_interval_s}
    Note over W: 开启 HTTP.SYS mTLS 监听 + 心跳线程
    Note over N: 主机动态建档 → Online
```

### 8.2 密码下发 + 自动登录

```mermaid
sequenceDiagram
    participant U as 用户/前端
    participant N as NAS 服务
    participant W as Windows 服务(Session 0)
    participant C as 凭据提供程序
    participant L as Winlogon/LSA

    U->>N: POST /api/v1/hosts/{mac}/password {username, password}
    Note over N: 密码暂存内存
    N->>W: mTLS HTTPS POST https://主机:15888/api/v1/password<br/>{cmd_id, username, password, ts}（双方证书互验）
    W->>W: 幂等/时间窗校验 → CryptProtectData → DPAPI blob(内存) → 明文清零
    W-->>N: 200 {cmd_id, status:0}
    Note over N: 收到 ACK → 立即清零内存密码
    C->>W: 命名管道连接，等待推送
    W-->>C: 帧(0x01, seq, DPAPI blob)
    C->>C: CryptUnprotectData 解密 → HasPassword=true
    C-->>W: ACK 帧(0x02, seq)
    Note over W: 收到 ACK → SecureZeroMemory 销毁
    C->>L: GetSerialization → CPGSR_RETURN_CREDENTIAL_FINISHED
    L->>L: 认证用户名/密码 → 进入桌面
    C->>C: 提交后清零凭据内存
```

### 8.3 心跳与失联恢复

```mermaid
sequenceDiagram
    participant W as Windows 服务
    participant N as NAS 服务
    loop 每 60s
        W->>N: POST /api/v1/hosts/{mac}/heartbeat（mTLS）
        N-->>W: 200 {ok:true}
    end
    Note over N: NAS 停机/网络断开
    W-xN: 心跳超时 ×2
    W->>W: 关闭监听
    W->>N: 回到报备循环，每 3s POST /register（mTLS）
    Note over N: NAS 恢复后应答，流程重建
```

## 9. 接口协议明细

> 完整协议定义见 [docs/https-api.md](https-api.md)（v2，证书审批 + mTLS 架构）。本节仅列与架构强相关的要点。

### 9.1 接口分类

| 分类 | 接口 | 认证 |
|---|---|---|
| 证书申请 | POST /api/v1/hosts/enroll（长轮询） | 无（TOFU） |
| 审批 | GET /enrollments、POST /enrollments/{mac}/approve\|reject | Basic Auth |
| 主机侧 | POST /register、POST /{mac}/heartbeat | mTLS（主机证书，CN=MAC） |
| 管理 | GET /hosts、POST /{mac}/wake、POST /{mac}/password、GET /{mac}/status | Basic Auth |
| 健康 | GET /healthz | 无 |

### 9.2 报备负载（主机 → NAS）

```json
{
  "protocol": 1,
  "mac": "AA:BB:CC:DD:EE:FF",
  "host": {"hostname": "...", "os": "...", "arch": "...", "cpu": "...", "memory_gb": 32},
  "network": {"ips": ["192.168.1.50"], "listen_port": 15888}
}
```

应答：`{"ok": true, "heartbeat_interval_s": 60, "server_time": "..."}`（主机信息全部动态建档，无会话密钥）。

### 9.3 反向下发（NAS → 主机）

- 通道：mTLS HTTPS（双方证书互验）。
- 端点：`POST https://<主机IP>:<listen_port>/api/v1/password`
- 请求：`{"cmd_id":"...","username":"...","password":"...","ts":1796202485}`
- 响应：`{"cmd_id":"...","status":0}`（0 成功；1 解密失败；2 内部错误；3 过期）

### 9.4 错误码

| 码 | 含义 |
|---|---|
| 2001 | 主机未报备 / 申请不存在 |
| 2002 | 主机客户端证书缺失/无效/身份不一致 |
| 2003 | 密码下发失败（主机 ACK 非 0） |
| 2004 | 主机离线，密码已暂存（预留） |
| 2005 | 参数错误 / 认证失败 |
| 2006 | 证书申请未获批准 |

### 9.5 默认常量汇总

| 常量 | 默认值 | 说明 |
|---|---|---|
| NAS HTTPS 端口 | 8443 | docker 映射 |
| 主机监听端口 | 15888 | HTTP.SYS mTLS，报备时上报 |
| 证书申请重试间隔 | 3s | 主机侧 |
| 心跳间隔 / 失败阈值 | 60s / 连续 2 次 | NAS 应答可覆盖 |
| NAS 主机 TTL | 120s | 无心跳标记离线 |
| NAS 密码暂存 TTL | 300s | 离线补发窗口 |
| 服务侧密码 TTL | 120s | 未 ACK 即销毁 |
| 主机证书有效期 | 1 年 | 可配置 |
| 前端轮询间隔 | 2s | 状态刷新 |
| WOL 端口 | UDP 9 | 标准 |

## 10. 安全设计

### 10.1 威胁模型与对策

| # | 威胁 | 场景 | 对策 |
|---|---|---|---|
| T1 | 网络窃听 | 局域网嗅探密码 | 前端→NAS 走 TLS；NAS↔主机全程 mTLS；无明文网络传输 |
| T2 | 冒充主机 | 伪造报备抢占会话 | 主机接口强制 mTLS：无 NAS 私有 CA 签发证书的设备连 TLS 握手都过不去 |
| T3 | 冒充 NAS（反向下发） | 伪造连接下发假密码 | 主机监听端口 `clientcertnegotiation=enable`：NAS 必须出示受信证书；应用层校验 ts 防重放 + cmd_id 幂等 |
| T4 | 冒充 NAS（报备/申请应答） | 伪造应答骗走主机信息 | 主机凭下发的 CA 验证 NAS 证书；首次申请 TOFU 仅在无历史证书时允许 |
| T5 | 审批劫持 | 攻击者抢先提交 CSR | 前端人工核对申请中的 MAC/主机名后再批准；批准即签发绑定该 MAC 的证书 |
| T6 | 管道窥探 | 其他进程读取密码 | 管道 ACL（SYSTEM 全权/Admins 只读）+ 管体内为 DPAPI 密文而非明文 |
| T7 | 内存读取 | 管理员级调试工具抓内存 | 密码明文存活时间最短化 + SecureZeroMemory；DPAPI blob 不解密不可读（尽力而为，已知局限） |
| T8 | NAS 被攻破 | 窃取暂存密码/私钥 | 密码仅内存暂存、TTL 短、下发即销毁；CA 私钥文件权限 600、容器只读挂载 |
| T9 | 前端凭证泄露 | Basic Auth 嗅探/撞库 | 强制 HTTPS；bcrypt 存哈希；建议更换默认端口、密码强口令 |
| T10 | 重放攻击 | 录制反向下发请求重放 | mTLS 会话随机 + ts 时间窗校验 + cmd_id 幂等 |
| T11 | 物理接触降低安全性 | 自动登录等效降级 | 需求已声明：仅限物理安全环境；建议独立低权限账户 + 限制会话权限 |

### 10.2 账户与权限建议

- 自动登录使用独立账户（如 `wrs-auto`），仅授予普通用户权限，不加入管理员组。
- 该账户密码用于自动登录场景；日常手动使用主账户。
- NAS 容器：`read_only` 根文件系统、`cap_drop: ALL`、非 root 运行（证书/配置只读挂载）。
- 主机监听端口建议配置为仅接受 NAS 固定 IP（监听 accept 后校验源地址，配置项提供）。

### 10.3 代码签名

- CP 与 Windows 服务二进制均使用代码签名证书（组织证书或自签测试证书）签名。
- 测试阶段：生成自签代码签名证书 + `signtool sign /fd SHA256`；若系统启用 Secure Boot/驱动策略可临时使用测试签名模式（仅限开发机）。
- 正式部署建议购买/使用组织代码签名证书，避免 Win11 的 SmartScreen/凭据提供程序安全策略拦截。

## 11. 异常与恢复

| # | 异常 | 检测 | 恢复 |
|---|---|---|---|
| E1 | 主机未响应亮机 | NAS：wake 后 300s 未注册 | 前端显示"亮机失败"，状态 pending_online 过期回退 offline |
| E2 | NAS 停机/重启 | 主机：连续 2 次心跳失败 | 主机回到注册循环（3s 重试）；NAS 重启后主机自动重新报备 |
| E3 | 主机网络断开 | NAS：120s 无心跳 | NAS 标记离线；前端不再显示可下发；主机侧自行重连/重报备 |
| E4 | 下发时主机刚离线 | NAS：连接拒绝/超时 | 密码入暂存队列（TTL 300s），主机恢复后心跳触发补发；超时销毁并通知前端 |
| E5 | CP 未取密码 | 服务：TTL 120s 未 ACK | 服务销毁 blob；前端可通过 status 查询"未确认"，需重新下发 |
| E6 | CP 加载失败/异常 | Winlogon 忽略该 CP | 系统密码框仍在（本 CP 返回 0 磁贴），手动登录兜底 |
| E7 | 自动登录密码错误 | Winlogon 认证失败 | CP 隐藏磁贴、清零密码，用户手动登录；前端提示密码错误 |
| E8 | Windows 服务崩溃 | SCM | 失败恢复策略自动重启（10s/30s），重启后回到状态机起点 |
| E9 | 主机证书过期/被拒 | 报备 TLS 握手失败 | 主机回到 ENROLLING 重新申请；NAS 侧无需改动 |
| E10 | 密码下发重复（前端连点） | NAS cmd_id 幂等 | 同一 cmd_id 仅处理一次；新下发覆盖旧密码（旧值清零） |
| E11 | 申请一直无人审批 | 前端待审批列表 | 主机每 3s 重试申请（幂等不重复排队）；管理员随时批准/拒绝 |

### 11.1 状态一致性说明

- 主机状态以 NAS 注册表为唯一权威（Online/Offline/PendingOnline），主机侧不保存状态。
- 密码下发结果以 `cmd_id` 为幂等键，主机 ACK 后 NAS 即视为完成并销毁；主机侧是否最终登录成功由用户观察（前端不依赖登录结果回调，v1 简化；预留：登录成功后 CP 可经服务上报"logged_in"事件，作为 M4 可选增强）。

## 12. 部署与运维

### 12.1 NAS 私有 CA 与服务器证书（一次）

容器首次启动时可以自动生成（默认行为，无需宿主机工具链）：

- `WRS_AUTO_CERTS=true`：CA 或服务器证书缺失时自动生成到 `WRS_CERT_DIR`（默认 `/certs`）。
- SAN 由 `WRS_NAS_IP`（IP，逗号分隔）与 `WRS_NAS_HOST`（DNS，逗号分隔）决定，务必填写浏览器/主机实际使用的 NAS 地址。
- 已有有效证书不会被覆盖；本 CA 签发但 SAN 不覆盖当前地址或与 CA 不匹配时只重新签发服务器证书，CA 保持不变；非本 CA 签发的外部证书（如 Let's Encrypt）原样保留。

也可以手工生成（等价，便于离线保管 CA）：

```bash
# 生成私有 CA + NAS 服务器证书（SAN 含域名与多个 IP）
# 第三个参数为逗号分隔的 IP 列表，务必包含 NAS 局域网 IP
bash scripts/gen-certs.sh ../certs nas.local 192.168.1.100,127.0.0.1
```

- `ca.crt`/`ca.key`：私有 CA——审批签发主机证书 + mTLS 信任锚（NAS 自用，不对外分发；ca.crt 随主机证书一并下发）。
- `nas.crt`/`nas.key`：NAS 服务器证书（SAN 必须覆盖主机/浏览器访问 NAS 时使用的全部地址）。
- 可选：NAS 有公网域名时用 Let's Encrypt 证书替换 `nas.crt`/`nas.key`（DNS-01 验证），浏览器无需信任私有 CA。
- 浏览器访问前端时信任 `ca.crt`（或将 LE 证书换入后直接免告警）。

### 12.2 NAS docker-compose

```yaml
services:
  wrs-nas:
    build: ./nas
    image: wrs-nas:1.0
    restart: unless-stopped
    ports:
      - "8443:8443"
      - "9:9/udp"          # WOL 发送需要
    environment:
      WRS_CERT_DIR: /certs
      WRS_AUTO_CERTS: "true"
      WRS_NAS_IP: "192.168.1.100"
      WRS_NAS_HOST: "nas.local"
      WRS_ADMIN_USER: "admin"
      WRS_ADMIN_PASSWORD: "换成你的密码"   # 启动时 bcrypt 哈希，不落盘
    volumes:
      - ./certs:/certs     # 自动生成的 CA/证书（可写，重启复用）
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

配置文件不再是必需的：`config.yaml` 可挂载覆盖，环境变量优先级最高。密码也可用 `WRS_ADMIN_PASSWORD_FILE`（Docker secret）或 `WRS_ADMIN_PASSWORD_HASH` 提供。完整变量表见 `nas/README.md`。

### 12.3 Windows 侧安装步骤（install.ps1 自动化，要点）

1. 拷贝文件：`WRSHostService.exe`、`WRSProvider.dll` 至 `C:\Program Files\WRS\`；`config.json`、`ca.crt` 至 `%ProgramData%\WRS\`。
2. 导入 CA：`Import-Certificate -FilePath ... -CertStoreLocation Cert:\LocalMachine\Root`（或由服务用 WinHTTP 加载 PEM，二选一）。
3. 安装服务：`sc.exe create WRSHostService binPath= "C:\Program Files\WRS\WRSHostService.exe" start= auto obj= LocalSystem`；`sc.exe failure WRSHostService reset= 86400 actions= restart/10000/restart/30000`。
4. 注册 CP：写入 §6.2 的注册表项（或 `regsvr32 WRSProvider.dll` 并补 Filter 项）。
5. 防火墙放行监听端口（入站规则限制到 NAS IP）：`New-NetFirewallRule ... -LocalPort 15888 -RemoteAddress 192.168.1.10`。
6. 签名验证：`Get-AuthenticodeSignature` 校验服务与 DLL。
7. 重启验证：重启主机，观察服务在登录界面出现前完成报备（NAS 日志/前端主机列表变为 online）。

### 12.4 主机配置核对清单

- BIOS：网卡 WOL 开启（含"PCIe 唤醒/魔术包唤醒"），关闭快速启动（Fast Startup 会导致关机不彻底、WOL 不可靠）。
- 建议主机设 DHCP 保留（IP 稳定，反向下发与 WOL 定向都依赖它）。
- 主机侧**零预配置**：无需任何令牌；首次开机自动发起证书申请，等前端批准即可。

### 12.5 签名流程（测试/正式）

```powershell
# 自签代码签名证书（测试）
New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=WRS Test" `
  -CertStoreLocation Cert:\CurrentUser\My
# 签名
signtool sign /fd SHA256 /a /t http://timestamp.digicert.com WRSHostService.exe
signtool sign /fd SHA256 /a /t http://timestamp.digicert.com WRSProvider.dll
```

正式环境替换为组织代码签名证书；目标主机需信任签名者根证书（企业内域策略可批量分发）。

## 13. 测试方案

### 13.1 NAS 服务单元测试（Go）

- wol：魔术包字节构造正确性（长度 102、6×FF + 16×MAC）。
- registry：注册/心跳更新 LastSeen、TTL 过期转 offline、重复注册刷新 session_key。
- passwordq：离线暂存 → 心跳触发补发 → 补发后销毁；TTL 到期销毁。
- pusher：帧构造/GCM 加解密往返、错误连接超时处理。
- api：Basic Auth 401、mTLS 证书缺失 403、审批流、参数校验 400。

### 13.2 Windows 服务测试（C++，测试模式 + 模拟 NAS）

- 状态机：注册失败重试（模拟 NAS 未启动 → 3s 节奏重试）、心跳失败 ×2 回到注册。
- listener：正确密钥解密成功；错误密钥/伪造帧拒绝；ts 过期拒绝。
- pipe_server：ACL 生效（普通用户进程连接被拒）、blob 推送/ACK 销毁/TTL 销毁。
- crypto_util：Protect/Unprotect 往返、SecureZeroMemory 覆盖验证。

### 13.3 凭据提供程序测试（虚拟机）

- 注册生效：登录界面出现时服务已在线（事件查看器 + NAS 日志）。
- 有密码时磁贴自动提交进入桌面；无密码时磁贴不出现、系统密码框正常可用。
- 错误密码：提交失败后磁贴隐藏、可手动登录。
- 密码内存清零：调试器断点验证提交后凭据对象内存清零。

### 13.4 端到端验收清单

1. 关机状态 → 前端点亮机 → 主机上电 → 登录界面出现前前端显示 online。
2. 前端下发密码（不带用户名，走 default_user）→ 自动进入桌面。
3. 前端下发错误密码 → 手动输入正确密码可登录。
4. 拔掉 NAS 网线 2 分钟 → 主机回到注册重试；恢复网线 → 自动重新报备。
5. 检查主机磁盘（文件搜索工具）确认密码未落盘任何位置。
6. 主机断电重启（模拟异常关机）→ 服务自启恢复全流程。
7. 多主机并发亮机 + 分别下发密码互不干扰。

## 14. 里程碑划分

| 里程碑 | 内容 | 验收标准 |
|---|---|---|
| M1 NAS + 前端 | Go 服务（API/WOL/注册表/暂存）+ Web 页（登录、主机列表、亮机、下发） | 局域网内可亮机并看到主机状态变化 |
| M2 Windows 服务 | 注册/心跳状态机 + 监听端口 + 命名管道 + DPAPI 工具 | 模拟 NAS 下发后管道可读到解密密码 |
| M3 凭据提供程序 | COM 注册 + 管道读取 + 自动提交 + 兜底 | 虚拟机内自动登录成功、手动登录不受影响 |
| M4 安全加固与联调 | TLS 证书链、ACL、签名、防火墙、端到端测试 | §13.4 全部通过 |
| M5 交付 | 安装脚本、部署文档、运维手册 | 全新主机按文档 30 分钟内部署完成 |

## 附录 A：本设计已确认的关键决策

| 决策 | 结论 | 来源 |
|---|---|---|
| 技术栈 | Windows 侧全 C++；NAS Go；前端静态 Web 页 | 需求澄清 |
| 密码存储 | 不落盘：内存驻留 + 管道加密传输，提交后立即销毁 | 需求澄清（含修正） |
| 通信协议 | 主动报备（3s 重试）+ 反向下发 + 60s 心跳 | 需求澄清（含修正） |
| 主机信息 | 完全动态：反向报备建档驻留内存，配置零主机信息 | 需求澄清（评审修正） |
| 主机认证 | 审批制 + mTLS：CSR 申请 → 前端批准 → CA 签发 → 双向证书认证 | 需求澄清（评审方案） |
| 反向下发 | mTLS HTTPS（主机侧 HTTP.SYS + clientcertnegotiation） | 需求澄清（评审方案） |
| 前端认证 | Basic Auth + HTTPS（私有 CA 或 Let's Encrypt 证书） | 需求澄清 |
| 系统兼容 | 仅 Windows 11 23H2+ | 需求澄清 |
| 密码 TTL | NAS 300s / 服务 120s / 主机 TTL 120s / 心跳 60s | 本文默认值，可配置 |
| 主机证书有效期 | 1 年（可配置），过期自动重新申请 | 本文默认值 |






