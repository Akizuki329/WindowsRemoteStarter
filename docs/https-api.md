# HTTPS 接口文档（NAS 服务）

- 版本：v2（证书审批 + mTLS 架构）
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
| 主机侧接口（报备/心跳） | **mTLS 客户端证书**：证书须由 NAS 私有 CA 签发（经审批下发），证书 CN = 主机 MAC，即主机身份 |
| 证书申请接口（enroll） | 免认证（首次申请时主机尚无证书，TOFU 场景） |
| 健康检查 | 无认证 |

- 管理接口认证失败：`401` + `WWW-Authenticate: Basic realm="WRS"`。
- 主机接口证书缺失/无效：TLS 层或 handler 返回 `403` + 错误码 `2002`。
- NAS 对主机证书的信任锚：`config.yaml` 中 `ca.cert`/`ca.key` 对应的私有 CA（`gen-certs.sh` 或容器首次启动自动生成）。

## 2. 证书申请（主机首次开机）

### 2.1 POST /api/v1/hosts/enroll —— 发起申请（长轮询）

主机首次开机（本地无证书）时调用；请求挂起等待管理员审批，超时返回 `pending` 由主机重试。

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

- `csr_pem`：PKCS#10 证书签名请求，**CN 必须等于主机 MAC**；建议携带 IP SAN（含监听 IP）。
- `ips`：主机当前 IP（CSR 未携带 IP SAN 时作为签发兜底）。

响应三选一：

```json
{"ok": true, "state": "approved", "cert_pem": "-----BEGIN CERTIFICATE-----\n...", "ca_pem": "-----BEGIN CERTIFICATE-----\n..."}
```

```json
{"ok": true, "state": "pending", "msg": "等待管理员审批，稍后重试"}
```

```json
{"ok": false, "code": 2006, "msg": "证书申请已被拒绝"}
```

- `approved`（200）：签发成功。主机应校验 `cert_pem` 链与 CN 后，将证书+私钥+`ca_pem` 存入本地（Windows 证书库）。
- `pending`（202）：管理员尚未处理；主机 3s 后重试即可（同一 CSR 幂等复用申请记录）。
- 拒绝（403）：需人工介入后重新申请。

### 2.2 GET /api/v1/hosts/enrollments —— 待审批列表（Basic Auth）

```json
{
  "ok": true,
  "enrollments": [
    {"mac": "aa:bb:cc:dd:ee:ff", "hostname": "DESKTOP-ABC",
     "state": "pending", "created_at": "2026-12-02T17:03:22+08:00"}
  ]
}
```

`state`：`pending`（待审批）/ `approved`（已批准，主机可幂等重取证书）/ `rejected`。

### 2.3 POST /api/v1/hosts/enrollments/{mac}/approve —— 批准（Basic Auth）

请求体可为空。NAS 用私有 CA 签发主机证书（有效期 `host_cert_validity_s`，默认 1 年），并唤醒挂起中的申请长连接下发证书。

响应 `200`：`{"ok": true, "state": "approved"}`

- CSR 的 CN 与路径 MAC 不一致 → `400` + 错误码 `2005`。
- 申请不存在 → `404` + 错误码 `2001`。

### 2.4 POST /api/v1/hosts/enrollments/{mac}/reject —— 拒绝（Basic Auth）

响应 `200`：`{"ok": true, "state": "rejected"}`；挂起中的申请长连接返回 403。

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
- **IP 上报建议**：仅上报 NAS 可达的网卡 IP（物理网卡/默认路由网卡），**过滤虚拟网卡**（WSL/Hyper-V/VPN 适配器等 10.x 虚拟网段）。NAS 侧已支持多 IP 容错：反向下发按候选顺序 fallback；前端「刷新探测」会并行探测全部候选 IP 并缓存首个可达 IP 作为后续下发的首选。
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

- 该 MAC 曾报备过：用其历史 IP 定向发送；否则局域网广播。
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

## 5. 健康检查

### GET /healthz

无认证。响应 `200`：`{"ok": true}`。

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

响应 `200`：`{"ok": true}`

- 用途：前端「刷新探测」按钮 → NAS 对每台主机调用本端点。主机有回应 = 在线（更新 LastSeen）；无回应/连接失败 = 离线（如已关机）。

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
# 健康检查
curl -k https://nas.local:8443/healthz

# 登录查看主机列表（-k 用于自签证书；生产环境应信任私有 CA 或换 Let's Encrypt 证书）
curl -k -u admin:密码 https://nas.local:8443/api/v1/hosts

# 查看待审批主机
curl -k -u admin:密码 https://nas.local:8443/api/v1/hosts/enrollments

# 批准主机证书申请
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/enrollments/AA:BB:CC:DD:EE:FF/approve

# 拒绝
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/enrollments/AA:BB:CC:DD:EE:FF/reject

# 亮机（MAC 手动输入）
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:FF/wake \
  -H 'Content-Type: application/json' -d '{}'

# 下发密码（用户名必填）
curl -k -u admin:密码 -X POST https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:01/password \
  -H 'Content-Type: application/json' \
  -d '{"username":"wrs-auto","password":"你的密码"}'

# 查询下发结果
curl -k -u admin:密码 'https://nas.local:8443/api/v1/hosts/AA:BB:CC:DD:EE:01/status?cmd_id=...'

# 模拟主机（Windows 服务完成前联调用；自动完成申请→审批→报备→监听）
go run ./scripts/simhost -nas https://127.0.0.1:8443 -mac AA:BB:CC:DD:EE:01 -listen 127.0.0.1:15888
```

