# 浏览器远程桌面设计

**状态**：设计提案，待 NAS 与 Windows 实机验证。

## 可行性与方案选择

现有 NAS Go 服务可以承担浏览器桌面网关的认证、授权、唤醒、会话管理和 WebSocket 转发。新增一个独立的 `guacd` 容器承担 RDP 协议转换，Windows 端启用系统自带的远程桌面，浏览器用 `guacamole-common-js` 显示画面和传输键鼠。首版无需修改 Windows WRS 服务或凭据提供程序，也无需部署 Guacamole Java Web 应用和数据库。Apache Guacamole 采用 Apache License 2.0，随 WRS 分发浏览器构建产物时保留对应许可证和 NOTICE。 [Guacamole 架构](https://guacamole.apache.org/doc/gug/guacamole-architecture.html) · [上游许可证](https://github.com/apache/guacamole-client/blob/1.6.0/LICENSE)

首版面向单用户编程、终端和日常办公，目标主机为支持 RDP 服务端的 Windows 11 专业版、企业版或教育版。家庭版不能作为原生 RDP 主机。Windows 客户端系统的本地与远程交互受会话策略约束，RDP 接入可能锁定本地控制台。同一账号接管、远程断开后重连、不同账号切换均列入实机验证。若需求是镜像物理屏幕并与本地同步操作，应另做 VNC 方案评估。 [Microsoft 远程桌面启用指南](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access)

| 方案 | 适用条件 | 取舍 |
| --- | --- | --- |
| WRS Go + 独立 guacd | 浏览器访问，在主机列表内统一操作 | 推荐。复用 WRS 权限与界面，需维护协议适配和隧道生命周期 |
| 完整 Guacamole + 外部认证 | 优先缩短浏览器联通验证周期 | 可作验证或备选。官方 Web 应用承担隧道，部署及认证集成由 WRS 对接 |
| Go 与 guacd 同容器 | NAS 强制单容器部署 | 可行，需重做当前 scratch 镜像与双进程管理，升级和回滚耦合 |
| VPN + 原生 RDP | 接受安装客户端，优先验证网络体验 | 可以作为同链路对照或独立访问方式 |
| 纯 Go 实现协议转换 | 必须消除 guacd 运行时依赖 | 需维护 RDP 协议栈与图形、输入转换，首版收益有限 |

## 与 WRS 的集成

```mermaid
flowchart LR
    B[浏览器与 Guacamole JS] -->|同源 HTTPS / WSS| P[入口或公网中转]
    P -->|HTTPS| G[WRS NAS Go]
    G -->|本机 TCP 4822| D[guacd]
    D -->|局域网 RDP TCP 3389 / NLA| W[Windows 远程桌面]
    G -->|WOL UDP 9| W
    S[Windows WRS 服务] -->|mTLS 8444 报备与心跳| G
```

| 现有组件 | 实现落点 |
| --- | --- |
| [管理路由与认证](../nas/internal/api/api.go) | 在 `FrontHandler` 新增桌面路由。普通接口沿用 Basic Auth，桌面升级使用下文的会话凭据 |
| [WOL 与状态接口](../nas/internal/api/handlers.go) | 抽取现有 WOL 业务逻辑供两处共用。桌面连接有单独的就绪状态 |
| [主机注册表](../nas/internal/registry/registry.go) | 以规范化 MAC 和已绑定公钥识别设备。报备地址及首选 IP 继续服务现有控制链路 |
| [浏览器前端](../nas/web/app.js) | 为已启用主机增加「远程桌面」。显示唤醒进度、连接失败原因与断开操作，桌面页加载本地打包的 JS |
| `nas/internal/desktop/` | 新增桌面授权、内存会话、guacd 握手和转发。由 NAS 进程管理生命周期 |

按主机显式配置桌面开关、固定 LAN 地址和 RDP 证书指纹，按用户配置可访问的主机及唤醒权限。首版用 DHCP 保留地址，RDP 端口固定 3389。Go 发起探测或连接前校验规范化地址、允许的 LAN 网段及设备公钥绑定。浏览器参数只选 MAC 和会话，Windows 报备 IP 仅供排查对照。证书指纹通过可信渠道录入，证书换发时由管理员更新。这样即使报备地址变化或 DHCP 地址被其他设备占用，桌面流量也有明确的目标与身份校验。

## 使用流程与 API

1. 用户在主机列表点击「远程桌面」。服务端验证用户的桌面权限，尝试短时 TCP 探测。端口可达表示有服务监听，仍需后续的 RDP 证书校验和 Windows 登录。
2. 主机已知离线且用户有唤醒权限时，Go 复用现有 WOL 逻辑。按 MAC 合并并发唤醒，创建会话后异步等待，按退避间隔探测，默认等待窗口沿用 WRS 的 300 秒。取消会话停止对应等待，已发出的 WOL 继续生效。WRS 心跳用于诊断，桌面就绪以独立探测为准。若 WRS 在线而 RDP 持续不可达，提示检查远程桌面和防火墙。
3. RDP 就绪后提示用户输入 Windows 账号密码。浏览器经同源 HTTPS 将其交给 Go，后者仅保留至当次连接交给 guacd。启用 NLA。WRS 自动登录密码队列和 Credential Provider 走原有链路。RDP 可以在无人本地登录时独立完成身份验证。
4. 浏览器建立 WSS，Go 再次检查授权并原子认领会话，随后发起 RDP。首屏收到后前端显示已连接。`ready` 表示 guacd 握手完成，单独记录首帧时间区分 Windows 登录或渲染卡顿。
5. 用户主动断开或网络中断时，Go 关闭两侧连接并清理会话。Windows 内的程序是否继续运行取决于 RDP 的断开会话策略。重连创建新的 WRS 会话，并由 Windows 决定是否恢复用户此前的桌面。

| 接口 | 行为 |
| --- | --- |
| `POST /api/v1/hosts/{mac}/desktop/sessions` | 创建会话，返回随机公开 ID 和初始状态。接受按用户及主机隔离的幂等键，避免重复点击触发多次唤醒 |
| `GET /api/v1/desktop/sessions/{id}` | 返回自身会话的状态、剩余等待时间和可展示的错误码 |
| `POST /api/v1/desktop/sessions/{id}/connect` | 状态为 `ready` 时接收一次性 Windows 凭据，返回绑定该用户、设备、会话的短期升级 Cookie |
| `GET /api/v1/desktop/sessions/{id}/tunnel` | WSS 升级。验证同源 Origin、Cookie、会话授权及 `guacamole` 子协议 |
| `DELETE /api/v1/desktop/sessions/{id}` | 幂等取消等待、释放未使用凭据或关闭已连接的隧道 |

状态为 `preparing → waking（按需）→ ready → connecting → active → closed`，准备至连接阶段可进入 `failed`。错误码区分 `wake_timeout`、`rdp_unreachable`、`gateway_unavailable`、`rdp_identity_mismatch` 和 `rdp_auth_failed`。设备授权撤销、设备身份变化或桌面功能关闭时，终止相关会话。初始限制每台主机一条活动或正在建立的桌面连接，并使用全局配额保护 NAS。准备阶段可另设短期配额，防止大量等待任务积压。

## 鉴权、协议与资源边界

- 当前前端由 `api()` 写入 `Authorization: Basic …`，浏览器 WebSocket API 无法复用这个自定义请求头。用认证过的 `connect` 请求签发随机、单次、30 秒有效的 `Secure; HttpOnly; SameSite=Strict` Cookie，路径限定到该会话隧道。认证失败、取消或有效期结束后及时释放待交接凭据。会话 ID 可出现在 URL，认证材料留在 Cookie。浏览器跨源升级一律拒绝，变更接口检查同源并要求 JSON。
- Go 验证 guacd 返回的 `args`，按其顺序从服务端配置构造 `connect`，并按协商版本发送 `size`、音频、视频和图像能力，处理 `ready` 或 `error`。先完成握手再转发桌面指令。使用有界解析器处理 TCP 分片、合包、UTF-8 字符长度和握手后同批数据，避免按字节位置截断字符或误按分号切分任意参数值。 [协议与握手](https://guacamole.apache.org/doc/gug/guacamole-protocol.html) · [指令参考](https://guacamole.apache.org/doc/gug/protocol-reference.html)
- WSS 按上游 `WebSocketTunnel` 约定发送内部隧道 ID，处理客户端内部 ping 与响应，区分 WebSocket 控制帧与 Guacamole 指令。浏览器侧使用有效 UTF-8 文本消息，按有界完整指令批量发送。两端各自串行写入，设置读写截止时间和最大消息、队列容量。慢客户端持续阻塞时关闭会话，避免任意丢弃绘图指令。连接取消、异常和进程退出走同一套清理，关停时显式关闭已升级连接。 [WebSocketTunnel 上游实现](https://github.com/apache/guacamole-client/blob/1.6.0/guacamole-common-js/src/main/webapp/modules/Tunnel.js)
- `statusRecorder` 当前只包装了 `WriteHeader`。按升级库要求保留 `http.Hijacker` 或通过 `Unwrap` 暴露底层能力，并用经过 `FrontHandler` 的实测验证。中转须支持同源 WSS 和 HTTP/1.1 Upgrade，验证空闲策略、长会话与关闭帧。
- RDP 账号使用最低所需权限。凭据和协议载荷仅在浏览器、Go 与 guacd 的连接处理中短期驻留。禁止持久化、记录请求体和握手载荷，释放 Go 持有的引用与可擦除缓冲区，避免声称可保证清除运行库内的全部副本。默认关闭双向剪贴板、磁盘或文件传输、打印、音频及录屏。Go 到 guacd 的握手包含 RDP 凭据，按敏感链路管理。 [Guacamole RDP 配置](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#rdp)

## NAS 部署与回滚

现有 [Compose](../docker-compose.yml) 为 `wrs-nas` 使用 `network_mode: host`，以宿主网络发送 WOL 广播。首选在独立 bridge 上运行 guacd，只向 NAS 宿主的回环地址发布 `127.0.0.1:4822:4822`，Go 连接 `127.0.0.1:4822`。使用镜像验证端口绑定，限制 bridge 上其他容器的访问和 guacd 到登记主机 TCP 3389 的出站，实测 Windows 侧看到的源地址后再设防火墙。验收必须从其他 LAN 主机验证 4822 不可达。若目标 Docker 或 NAS 无法保证回环映射隔离，可改用 host 网络并显式让 guacd 只监听回环，再重复监听和外部可达性检查。部署时固定 guacd 镜像与浏览器库的配套版本，确认 NAS 架构、镜像来源与安全更新。 [Docker host 网络](https://docs.docker.com/engine/network/drivers/host/) · [Guacamole Docker 安装](https://guacamole.apache.org/doc/gug/guacamole-docker.html)

公网中转只接入管理 HTTPS/WSS。Windows 3389 仅允许 NAS 实际出站地址访问，NAS 8444 保持主机 mTLS 链路。默认关闭桌面模块，公网开放前采用 VPN 或在管理入口增加 MFA。公网代理与 NAS 之间用校验对端身份的 HTTPS 或受控加密网络。管理员可关闭桌面开关并停止 guacd，运行中的桌面连接随之关闭，WRS 电源与主机状态功能独立运行。

## 家宽上行、中转延迟与验收

按 NAS 和 Windows 同一家庭 LAN 估算，Windows → guacd 的 RDP 流量留在 LAN，家庭公网的主要上行是 NAS → 中转 → 浏览器的 Guacamole 画面流量。下表是讨论中的容量估算，用于安排测试。画面变化、分辨率、编码参数和共享上行会影响实际结果。

| 1080p 单会话 | 估算的家庭上行 |
| --- | --- |
| 静态桌面、终端 | 0.1–0.5 Mbps |
| 编辑代码 | 0.5–2 Mbps |
| 浏览网页、处理文档 | 1–5 Mbps |
| 快速滚动、频繁拖动窗口 | 3–10 Mbps |
| 1080p 视频 | 8–20 Mbps，首版容量目标之外 |

按平均 2 Mbps、每天 4 小时、每月 30 天计算，画面单方向约 `2 × 0.45 × 4 × 30 = 108 GB/月`。中转若按进出方向分别累计，同一份画面的双向计量约 216 GB/月，另加协议开销。客户端到中转 40 ms、中转到 NAS 100 ms、NAS 到 Windows 1 ms 时，约 141 ms 是网络往返预算。键入至画面变化还要加排队、Windows 渲染和协议转换耗时。

将 1080p、10 Mbps 可用家庭上行设为首轮验证档，同时提供 720p 低带宽档，首版用重连切换分辨率，关闭远程音频及可选桌面视觉效果。对 5/10/20 Mbps 上行和 60/150/200 ms RTT 做代表场景测试，再在真实中转链路复测晚高峰及家庭同时上传。记录 NAS 到代理的实际流量、空闲与负载 RTT、丢包、首帧时间、端到端键入反馈、Go 与 guacd 的峰值 CPU/RSS 及中断原因。若满载时延迟显著上升，优先验证 720p 和路由器 SQM。Go 用背压限制内存。

| 验证项 | 通过条件 |
| --- | --- |
| 内网最小链路 | Windows 测试机可在保持 NLA 和证书校验的条件下显示首帧、正常输入。错误证书被拒绝 |
| 开关机联动 | 在线直连，离线点击一次唤醒并进入连接流程。重复点击复用唤醒任务，慢启动、RDP 未开启和取消均有明确结果，原有 WRS 功能通过回归 |
| 隧道与权限 | 真浏览器和中转均能完成升级。跨源、跨用户、过期及重复使用的授权全部拒绝，敏感材料未出现在日志和 URL |
| 生命周期 | guacd 停机、断网、慢客户端、权限撤销及 NAS 关闭均释放连接与配额。恢复后可以重新建立会话 |
| 真实链路性能 | 在 10 Mbps、约 150 ms RTT 的档位持续完成 30 分钟编程和终端操作。建议初始门槛为键入反馈 P95 不超过 300 ms。同步记录 720p 回退结果和 NAS 资源占用 |

## 实施顺序

1. 在实际 NAS 上完成回环隔离和 RDP 单机验证，确认 Windows 版本、RDP 账号权限、证书取得方式及中转类型。
2. 实现 Go 握手、WSS 与单主机会话，使用固定版本的上游客户端和 guacd 联调。测试 Unicode、TCP 分片、连接取消、慢客户端以及错误状态映射。
3. 接入主机列表、授权与 WOL，完成配额和禁用回滚。随后测量家宽晚高峰可用上行、中转分段 RTT 和 NAS 开销，再决定是否开放公网入口。

需求来源为 [Go 实现远程桌面网关讨论](https://chatgpt.com/share/6b129e27-6914-83e8-8893-0cc2140f428f?ogimg=plain)。WRS 基础链路见 [总体设计](design.md)。
