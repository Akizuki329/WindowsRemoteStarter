# HTTPS 接口文档（NAS 服务）

- 版本：v2（自动签发 + mTLS）
- 默认端口：`8443`（Docker 映射可改）
- 传输：全接口仅 HTTPS/TLS；无 HTTP 明文入口
- 内容类型：请求/响应均为 `application/json; charset=utf-8`
- 统一错误响应：

```json
{"ok": false, "code": 2005, "msg": "错误描述"}
```

## 1. 认证方式

| 接口类别 | 认证方式 |
|---|---|
| 前端管理接口 | HTTP Basic Auth：`Authorization: Basic base64(user:password)`，凭据以 bcrypt 哈希存于 NAS 配置（`config.yaml` 的 `auth.users`，或由 `WRS_ADMIN_PASSWORD` 在启动时生成） |
| 主机侧接口（报备/心跳） | **mTLS 客户端证书**：证书须由 NAS 私有 CA 签发，证书 CN = 主机 MAC，即主机身份 |
| 证书申请接口（enroll） | 经验证的 HTTPS |
| 健康检查 / 版本查询 | 无认证 |

- 管理接口认证失败：`401` + `WWW-Authenticate: Basic realm="WRS"`。
- 主机接口证书缺失/无效：TLS 层或 handler 返回 `403` + 错误码 `2002`。
- NAS 对主机证书的信任锚：`config.yaml` 中 `ca.cert`/`ca.key` 对应的私有 CA（`gen-certs.sh` 或容器首次启动自动生成）。

## 2. 证书申请（主机首次开机）

### 2.1 POST /api/v1/hosts/enroll —— 申请并签发主机证书

主机首次启动或需要更新证书时调用。NAS 校验 MAC、公钥绑定和 CSR，在同一个请求中签发证书。

请求：

```json
{
  "protocol": 1,
  "mac": "AA:BB:CC:DD:EE:FF",
  "hostname": "DESKTOP-ABC",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----",
  "ips": ["192.168.1.50"]
}
```

- `csr_pem`：PKCS#10 证书签名请求，**CN 必须等于主机 MAC**；签发证书的 SAN 由 NAS 按 MAC 生成。
- `ips`：主机当前 IP，签发身份使用 MAC 和公钥。

成功响应 `200`（`approved` 为兼容既有协议的成功值）：

```json
{"ok": true, "state": "approved", "nas_control_key": "<NAS 控制证书 SPKI 的 SHA-256 十六进制摘要>", "cert_pem": "-----BEGIN CERTIFICATE-----\n...", "ca_pem": "-----BEGIN CERTIFICATE-----\n..."}
```

签发失败时，CSR 或 MAC 无效返回 `400`，已绑定其他公钥返回 `409`。

## 3. 主机接口（mTLS，Windows 服务调用）

> 报备与心跳请求必须携带由本 CA 签发的主机客户端证书；证书 CN（=MAC）与请求体/路径 MAC 必须一致。

### 3.1 POST /api/v1/hosts/register —— 报备

主机开机后每 3s 重试直至收到 `200` 应答。

请求：

```json
{
  "protocol": 1,
  "mac": "AA:BB:CC:DD:EE:FF",
  "host": {
    "hostname": "DESKTOP-ABC",
    "os": "Windows 11 Pro 23H2",
    "arch": "x64",
    "cpu": "Intel(R) Core(TM) i7-12700",
    "memory_gb": 32
  },
  "network": {
    "ips": ["192.168.1.50"],
    "listen_port": 15888
  }
}
```

应答 `200`：

```json
{"ok": true, "heartbeat_interval_s": 60, "server_time": "2026-12-02T09:00:29Z"}
```

- 主机信息全部来自本请求，NAS **动态建档驻留内存**（重启即清空），配置文件不含主机信息。
- `network.ips` 须包含 NAS 可反向连接的地址；`listen_port` 为 mTLS HTTPS 监听端口。
- Windows 仅上报所选物理网卡的 IPv4 地址。NAS 支持主机上报多个地址，主动刷新时会优先探测上次可达的地址。
- 报备成功即视为在线；主机应开启监听端口等待密码下发。

### 3.2 POST /api/v1/hosts/{mac}/heartbeat —— 心跳

报备成功后每 `heartbeat_interval_s`（默认 60s）发送一次。

请求：`{"protocol": 1}`（可空）

响应 `200`：`{"ok": true}`

- NAS 以 `host_ttl_s`（默认 120s）无心跳判定主机离线。
- 心跳成功会触发暂存密码的补发。

## 4. 管理接口（Basic Auth，前端调用）

### 4.1 GET /api/v1/hosts —— 主机列表（动态注册的主机）

```json
{
  "ok": true,
  "hosts": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "name": "DESKTOP-ABC",
      "state": "online",
      "hostname": "DESKTOP-ABC",
      "os": "Windows 11 Pro 23H2 x64",
      "ips": ["192.168.1.50"],
      "last_seen": "2026-12-02T17:07:42+08:00",
      "last_event": {"type": "registered", "time": "2026-12-02T17:07:42+08:00"}
    }
  ]
}
```

`state`：`online` / `pending_online`（已发亮机等待报备）/ `offline`。

### 4.2 POST /api/v1/hosts/{mac}/wake —— 亮机

发送 WOL 魔术包（UDP 9）。`{mac}` 由前端输入（主机未开机时列表为空属正常）。

请求：`{}`（可空）

响应 `200`：`{"ok": true, "state": "pending_online"}`

- 在 NAS 启用的 IPv4 广播接口向 UDP 9 广播魔术包，载荷包含目标 MAC。
- `wake_timeout_s`（默认 300s）内未报备自动回退 `offline`。

### 4.3 POST /api/v1/hosts/{mac}/password —— 密码下发

请求：

```json
{
  "username": "wrs-auto",
  "password": "明文密码（仅经 TLS 传输）",
  "ttl_s": 300
}
```

- `username` **必填**（主机动态注册，无默认用户名）。
- `ttl_s` 可选；仅对 `queued` 分支生效，缺省 `password_ttl_s`（默认 300s）。

响应（二选一）：

```json
{"ok": true, "delivery": "delivered", "cmd_id": "550e8400-e29b-41d4-a716-446655440000"}
```

```json
{"ok": true, "delivery": "queued", "cmd_id": "550e8400-e29b-41d4-a716-446655440000", "expire_at": "2026-12-02T18:00:00Z"}
```

| delivery | 含义 |
|---|---|
| `delivered` | 已 mTLS 反向连接主机并收到 ACK（NAS 内存中密码立即销毁） |
| `queued` | 主机离线或连接失败，密码暂存 NAS 内存，主机上线（报备/心跳）后自动补发；超时销毁 |

失败响应：

| HTTP | code | 场景 |
|---|---|---|
| 400 | 2005 | 密码为空 / 用户名为空 / 请求体错误 |
| 404 | 2001 | 主机尚未报备 |
| 502 | 2003 | 主机已收到但处理失败（ACK 状态码非 0） |

### 4.4 GET /api/v1/hosts/{mac}/status?cmd_id=... —— 下发结果

```json
{"ok": true, "cmd_id": "550e8400-...", "result": "ack_ok", "time": "2026-12-02T17:08:05Z"}
```

`result`：`ack_ok` / `failed` / `queued` / `expired` / `not_found`。

### 4.5 DELETE /api/v1/hosts/{mac} —— 主动删除主机

删除该主机的运行时记录（含暂存密码，内存清零销毁）。主机证书不受影响：该主机下次开机报备时会重新出现在列表。

响应 `200`：`{"ok": true}`

- 主机不存在 → `404` + 错误码 `2001`。

## 5. 健康检查与版本

### GET /healthz

无认证。响应 `200`：`{"ok": true}`。

### GET /api/v1/version —— NAS 构建版本

无认证（管理端口）。Windows 管理工具「检查更新」以此为准，网页页头也显示该值。

```json
{"ok": true, "version": "V1.5-20f3c58", "release": "V1.5", "commit": "20f3c58", "windows_version": "V1.5-7f33aff"}
```

- `release`：仓库根目录 `__version__` 的内容（`V1.x`）；`commit`：构建时的 git 短哈希（无法取得时为空字符串，此时 `version` 只含 `release`）。
- `windows_version` 是 NAS 内存中已就绪的 Windows 包版本，空字符串表示暂无可用包。客户端只与该字段比较，包含提交哈希。无需认证即可从管理端口 `GET /api/v1/windows/<windows_version>.zip` 获取对应包，版本不符返回 404。

## 6. 错误码总表

| 码 | 含义 |
|---|---|
| 2001 | 主机未报备 / 申请不存在 |
| 2002 | 主机客户端证书缺失/无效/身份不一致 |
| 2003 | 密码下发失败（主机 ACK 非 0） |
| 2004 | 主机离线，密码已暂存（TTL 内待补发，预留） |
| 2005 | 参数错误 / 认证失败 |
| 2006 | 证书申请未获批准 |

## 7. 反向下发（NAS → 主机，mTLS HTTPS）

主机报备成功后开启 HTTPS 监听端口，**要求客户端证书**（`RequireAndVerifyClientCert`，信任锚为下发的 CA）。NAS 作为客户端携带自己的证书连接，双方互相验证。

主机侧需要实现以下三个端点（`POST https://<主机IP>:<listen_port>/api/v1/...`）：

### 7.1 POST /api/v1/password —— 密码下发

请求体：

```json
{"cmd_id": "550e8400-...", "username": "wrs-auto", "password": "...", "ts": 1796202485}
```

响应 `200`：`{"cmd_id": "550e8400-...", "status": 0}`

- `status`：`0` 成功；`1` 解密失败；`2` 内部错误；`3` 密码过期。
- 幂等：同一 `cmd_id` 仅处理一次；`ts` 供主机做时间窗校验（±60s 防重放，可选）。
- 实现要求：密码仅在内存中处理，经命名管道（DPAPI 加密）交给凭据提供程序，不落盘。

### 7.2 POST /api/v1/shutdown —— 关机/重启

请求体：

```json
{"cmd_id": "550e8400-...", "reboot": false, "ts": 1796202485}
```

- `reboot`：`false` = 关机，`true` = 重启。
- 响应 `200`：`{"cmd_id": "550e8400-...", "status": 0}`
- 实现要求（Windows 服务，LocalSystem 账户，天然具备 SE_SHUTDOWN_NAME 特权）：
  1. 校验 `cmd_id` 幂等与 `ts` 时间窗
  2. **先回 ACK**（避免关机过快导致 ACK 丢失）
  3. 调用 `InitiateSystemShutdownEx(NULL, NULL, 0, TRUE, reboot, SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER)`
- NAS 下发成功后**不自动标记离线**：由前端「刷新探测」确认结果（见 7.3）。

### 7.3 POST /api/v1/stop —— 服务急停

请求体：

```json
{"cmd_id": "550e8400-...", "ts": 1796202485}
```

响应 `200`：`{"cmd_id": "550e8400-...", "status": 0}`

- 实现要求（Windows 服务）：
  1. 校验 `cmd_id` 幂等与 `ts` 时间窗
  2. **先回 ACK**
  3. 经 SCM **正常停止整个进程**：`OpenService(SCM, 服务名, SERVICE_STOP)` + `ControlService(hSvc, SERVICE_CONTROL_STOP, ...)` → ServiceMain 走正常停止流程（报告 SERVICE_STOPPED）
- **正常停止不触发失败重启**（SCM 的 SC_ACTION_RESTART 仅对异常退出生效）——急停后服务保持停止，直到主机重启（SERVICE_AUTO_START）或本机手动 `sc start`
- 停止后监听端口关闭，NAS 探测不可达，主机转离线

### 7.4 POST /api/v1/ping —— 主动探测

请求体：`{"ts": 0}`（任意）

响应 `200`：`{"ok": true, "login_state": "logged_in"}`

- NAS 的 `POST /api/v1/hosts/{mac}/refresh` 将 `login_state` 与在线状态一并返回。
- `logged_out` 表示未登录，`logging_in` 表示远程登录凭据已送达、仍在有效期内，且凭据提供程序尚未报告失败，`logged_in` 表示 Windows 有已登录用户会话。旧服务或查询失败时返回 `unknown`。
- 用途：前端「刷新探测」按钮 → NAS 对每台主机调用本端点。主机有回应 = 在线（更新 LastSeen）；无回应/连接失败 = 离线（如已关机）。

### 7.5 POST /api/v1/hooks —— 列出已注册的 Hook 脚本

请求体：`{}`（任意）

响应 `200`：

```json
{
  "ok": true,
  "available": true,
  "hooks": ["backup.ps1"],
  "hook_status": {
    "backup.ps1": {
      "state": "completed",
      "exit_code": 0,
      "log": "C:\\ProgramData\\WRS\\hooks\\backup.log",
      "session": 1
    }
  }
}
```

- `hooks` 来自主机 `config.json` 的注册列表；`hook_status` 为每个脚本最近一次运行的状态：
  `idle` 未执行、`running` 执行中、`completed` 已完成、`failed` 执行失败、`unavailable` 无法运行。
- `available=false` 表示**当前不能运行任何 Hook**，`reason` 给出分类：
  `no_session`（没有已登录的桌面用户）、`not_admin`（登录用户不是管理员）、
  `token_failed`（拿不到提权令牌）。此时 `msg` 为可直接展示的中文原因。
- `session` 是实际运行脚本的 Windows 会话号；`log` 是脚本 stdout/stderr 的落盘路径。

### 7.6 POST /api/v1/hooks/run —— 执行一个 Hook 脚本

请求体：`{"name": "backup.ps1"}`（文件名，必须在主机的注册列表里）

响应 `200`：`{"ok": true, "available": true, "msg": ""}`；失败也是 `200`，但
`ok=false` 且 `msg` 给出原因（`available=false` + `reason` 表示整机当前不可用）：

```json
{"ok": false, "available": false, "reason": "no_session",
 "msg": "当前没有已登录的桌面用户（Windows 未登录或会话已注销）"}
```

**运行位置**：Hook 不在服务自身的会话 0 里跑，而是由服务取出**已登录用户的完整管理员令牌**，
在用户的交互桌面（`winsta0\default`）上创建 PowerShell。因此：

- 脚本天然是提权的，`Start-Process -Verb RunAs` 这类写法不会再触发 UAC 同意框；
- 脚本启动的窗口对用户可见、可操作；
- **没有任何已登录的桌面用户时直接拒绝执行**（`no_session`），不会退回去在会话 0 里跑。

> 前提：登录用户必须是管理员（UAC 打开时的受限令牌会被换成链接的完整令牌，不需要用户点同意）。
> 普通用户登录时返回 `not_admin`。

## 8. 关机 / 急停与状态确认流程
```
前端「关机」→ NAS POST /api/v1/hosts/{mac}/shutdown（Basic Auth）
  → NAS mTLS 下发 /api/v1/shutdown → 主机 ACK → InitiateSystemShutdownEx 关机
前端「刷新探测」→ NAS 对每台主机 POST /api/v1/ping
  → 有回应：状态 online（说明没关掉）→ 无回应：状态 offline（已关机）

急停：前端「急停」→ NAS POST /api/v1/hosts/{mac}/stop
  → NAS mTLS 下发 /api/v1/stop → 服务 ACK → SCM 正常停止整个进程
  → 监听关闭 → 探测不可达 → offline（恢复：重启主机或本机 sc start）
```

## 9. curl 示例

```bash
# 健康检查 / NAS 版本
curl -k https://nas.local:8443/healthz
curl -k https://nas.local:8443/api/v1/version

# 登录查看主机列表（-k 用于自签证书；生产环境应信任私有 CA 或换 Let's Encrypt 证书）
curl -k -u admin:密码 https://nas.local:8443/api/v1/hosts

# 亮机（MAC 手动输入）
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:FF/wake \
  -H 'Content-Type: application/json' -d '{}'

# 下发密码（用户名必填）
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:01/password \
  -H 'Content-Type: application/json' \
  -d '{"username":"wrs-auto","password":"你的密码"}'

# 查询下发结果
curl -k -u admin:密码 'https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:01/status?cmd_id=...'

# 模拟主机（Windows 服务完成前联调用；自动完成申请→签发→报备→监听）
go run ./scripts/simhost -nas https://127.0.0.1:8443 -mac AA:BB:CC:DD:EE:01 -listen 127.0.0.1:15888
```

