# 浏览器远程桌面设计

**状态**：首版实施要求已确认，待开发及 NAS、Windows 实机验证。

## 首版架构

Linux NAS 上的 WRS Go 服务负责浏览器桌面网关的认证、授权、唤醒、会话管理和 WebSocket 转发。新增一个独立的 `guacd` 容器承担 RDP 协议转换，Windows 端启用系统自带的远程桌面，浏览器用 `guacamole-common-js` 显示画面和传输键鼠。首版无需修改 Windows WRS 服务或凭据提供程序，也无需部署 Guacamole Java Web 应用和数据库。Apache Guacamole 采用 Apache License 2.0，随 WRS 分发浏览器构建产物时保留对应许可证和 NOTICE。 [Guacamole 架构](https://guacamole.apache.org/doc/gug/guacamole-architecture.html) · [上游许可证](https://github.com/apache/guacamole-client/blob/1.6.0/LICENSE)

首版面向单用户编程、终端和日常办公，目标主机为支持 RDP 服务端的 Windows 11 专业版、企业版或教育版。家庭版不能作为原生 RDP 主机。Windows 客户端系统的本地与远程交互受会话策略约束，RDP 接入可能锁定本地控制台。使用日常 Windows 工作账号接续编程环境，实机验证本地锁屏、远程断线重连和回到本地解锁后的桌面状态。 [Microsoft 远程桌面启用指南](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access)

部署前提为浏览器可通过 NAS 域名使用同源 HTTPS/WSS，浏览器 TLS 在 NAS 终止。公网接入由部署者负责。

## 与 WRS 的集成

```mermaid
flowchart LR
    B[浏览器与 Guacamole JS] -->|同源 HTTPS / WSS| G[WRS NAS Go]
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

### 主机配置与权限

管理员在 NAS 配置文件中按已登记主机的规范化 MAC 启用桌面，填写固定 LAN 地址、RDP 证书指纹和允许连接的 WRS 用户。保存后重启 WRS 生效。未配置的主机继续提供原有管理功能。所有 WRS 账号均视为受信管理员，沿用现有 Basic Auth。桌面白名单只控制桌面访问，原有唤醒、关机、钩子等管理权限照旧。首版复用现有登录，不增加 MFA 或桌面专用角色。

使用 DHCP 保留地址，RDP 端口固定为 3389。Go 在探测和连接前校验允许的 LAN 网段及登记设备的公钥绑定。连接目标取自服务端配置，浏览器只选择主机、会话及显示档位。Windows 报备 IP 仅供诊断。

管理员从 Windows 本机核实 RDP 监听器实际使用的证书，将指纹录入配置。WRS 注册公钥与 RDP 证书分别验证。Go 在 RDP 握手参数中向 guacd 提供 `cert-fingerprints`，由 guacd 在实际连接中核验。指纹不符时终止连接，页面提示核实证书。换证后由管理员重新核实、更新配置并重启 WRS。[Guacamole RDP 证书配置](https://guacamole.apache.org/doc/1.6.0/gug/configuring-guacamole.html#rdp)

## 使用流程与 API

1. 用户在主机列表点击「远程桌面」。服务端验证用户的桌面权限，尝试短时 TCP 探测。端口可达表示有服务监听，仍需后续的 RDP 证书校验和 Windows 登录。
2. 主机已知离线且用户拥有该主机的桌面访问权时，Go 复用现有 WOL 逻辑。按 MAC 合并并发唤醒，创建会话后异步等待，按退避间隔探测，默认等待窗口沿用 WRS 的 300 秒。取消会话停止对应等待，已发出的 WOL 继续生效。WRS 心跳用于诊断，桌面就绪以独立探测为准。若 WRS 在线而 RDP 持续不可达，提示检查远程桌面和防火墙。
3. 每次新建连接均在 RDP 端口可达后提示输入 Windows 工作账号凭据。浏览器经同源 HTTPS 将其交给 Go，后者仅保留至当次连接交给 guacd。启用 NLA。WRS 自动登录密码队列和 Credential Provider 走原有链路。RDP 可以在无人本地登录时独立完成身份验证。
4. 浏览器建立 WSS，Go 再次检查授权并原子认领会话，随后发起 RDP。应用状态 `ready` 表示 RDP 端口可达、可以提交凭据。提交后进入 `connecting`，分别记录 guacd 握手完成和浏览器收到首帧的时间。首帧到达后进入 `active`，前端显示「已连接」。
5. 用户主动断开或网络中断时，Go 关闭两侧连接并清理会话。Windows 内的程序是否继续运行取决于 RDP 的断开会话策略。重连创建新的 WRS 会话，并由 Windows 决定是否恢复用户此前的桌面。

| 接口 | 行为 |
| --- | --- |
| `POST /api/v1/hosts/{mac}/desktop/sessions` | 创建会话，返回随机公开 ID 和初始状态。接受按用户及主机隔离的幂等键，避免重复点击触发多次唤醒 |
| `GET /api/v1/desktop/sessions/{id}` | 返回自身会话的状态、剩余等待时间和可展示的错误码 |
| `POST /api/v1/desktop/sessions/{id}/connect` | 状态为 `ready` 时接收一次性 Windows 凭据，返回绑定该用户、设备、会话的短期升级 Cookie |
| `GET /api/v1/desktop/sessions/{id}/tunnel` | WSS 升级。验证同源 Origin、Cookie、会话授权及 `guacamole` 子协议 |
| `DELETE /api/v1/desktop/sessions/{id}` | 幂等取消等待、释放未使用凭据或关闭已连接的隧道 |

状态为 `preparing → waking（按需）→ ready → connecting → active → closed`，准备至连接阶段可进入 `failed`。错误码区分 `wake_timeout`、`rdp_unreachable`、`gateway_unavailable`、`rdp_identity_mismatch` 和 `rdp_auth_failed`。设备授权撤销、设备身份变化或桌面功能关闭时，终止相关会话。每台主机最多一条正在建立或活动的桌面连接。竞争同一主机时原子分配名额，向后来者提示「此主机已有连接」，保留现有连接。各会话独立持有凭据，并在关闭、失败或超时后释放名额。使用全局配额保护 NAS。准备阶段可另设短期配额，防止大量等待任务积压。

## 显示与剪贴板

连接前选择固定分辨率，默认 1920 × 1080，可选 1280 × 720。连接中切换「适应窗口」和「原始大小」只改变浏览器本地缩放，窗口大小变化时维持远程分辨率。更改远程档位需新建连接并重新输入 Windows 凭据。

工具栏支持双向纯文本。用户在「发送文本」中粘贴并主动发送，随后在 Windows 目标窗口粘贴。反向操作时先在 Windows 中复制，再点「复制到本地」写入本地剪贴板。远程复制事件本身不会覆盖本地剪贴板。只接收纯文本载荷，剪贴板内容不写入日志或持久化存储。

## 鉴权、协议与资源边界

- 当前前端由 `api()` 写入 `Authorization: Basic …`，浏览器 WebSocket API 无法复用这个自定义请求头。用认证过的 `connect` 请求签发随机、单次、30 秒有效的 `Secure; HttpOnly; SameSite=Strict` Cookie，路径限定到该会话隧道。认证失败、取消或有效期结束后及时释放待交接凭据。会话 ID 可出现在 URL，认证材料留在 Cookie。浏览器跨源升级一律拒绝，变更接口检查同源并要求 JSON。
- Go 验证 guacd 返回的 `args`，按其顺序从服务端配置构造 `connect`，并按协商版本发送 `size`、音频、视频和图像能力，处理 `ready` 或 `error`。先完成握手再转发桌面指令。使用有界解析器处理 TCP 分片、合包、UTF-8 字符长度和握手后同批数据，避免按字节位置截断字符或误按分号切分任意参数值。 [协议与握手](https://guacamole.apache.org/doc/gug/guacamole-protocol.html) · [指令参考](https://guacamole.apache.org/doc/gug/protocol-reference.html)
- WSS 按上游 `WebSocketTunnel` 约定发送内部隧道 ID，处理客户端内部 ping 与响应，区分 WebSocket 控制帧与 Guacamole 指令。浏览器侧使用有效 UTF-8 文本消息，按有界完整指令批量发送。两端各自串行写入，设置读写截止时间和最大消息、队列容量。慢客户端持续阻塞时关闭会话，避免任意丢弃绘图指令。连接取消、异常和进程退出走同一套清理，关停时显式关闭已升级连接。 [WebSocketTunnel 上游实现](https://github.com/apache/guacamole-client/blob/1.6.0/guacamole-common-js/src/main/webapp/modules/Tunnel.js)
- `statusRecorder` 当前只包装了 `WriteHeader`。按升级库要求保留 `http.Hijacker` 或通过 `Unwrap` 暴露底层能力，并用经过 `FrontHandler` 的实测验证。通过 NAS 域名验证同源 WSS 升级、空闲保活与关闭帧。
- RDP 账号使用最低所需权限。凭据和协议载荷仅在浏览器、Go 与 guacd 的连接处理中短期驻留。禁止持久化、记录请求体和握手载荷，释放 Go 持有的引用与可擦除缓冲区，避免声称可保证清除运行库内的全部副本。默认关闭磁盘或文件传输、打印、音频及录屏。Go 到 guacd 的握手包含 RDP 凭据，按敏感链路管理。 [Guacamole RDP 配置](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#rdp)

## NAS 部署与回滚

现有 [Compose](../docker-compose.yml) 为 `wrs-nas` 使用 `network_mode: host`，以宿主网络发送 WOL 广播。首选在独立 bridge 上运行 guacd，只向 NAS 宿主的回环地址发布 `127.0.0.1:4822:4822`，Go 连接 `127.0.0.1:4822`。使用镜像验证端口绑定，限制 bridge 上其他容器的访问和 guacd 到登记主机 TCP 3389 的出站，实测 Windows 侧看到的源地址后再设防火墙。验收必须从其他 LAN 主机验证 4822 不可达。若目标 Docker 或 NAS 无法保证回环映射隔离，可改用 host 网络并显式让 guacd 只监听回环，再重复监听和外部可达性检查。部署时固定 guacd 镜像与浏览器库的配套版本，确认 NAS 架构、镜像来源与安全更新。 [Docker host 网络](https://docs.docker.com/engine/network/drivers/host/) · [Guacamole Docker 安装](https://guacamole.apache.org/doc/gug/guacamole-docker.html)

桌面模块默认关闭。管理员可在配置中禁用桌面模块，重启 WRS 并停止 guacd。重启时释放桌面连接与配额，WRS 重启后继续提供原有管理功能。

## 家宽上行与实机验收

目标环境为千兆局域网，家庭上行估计为几十 Mbps，实际可用带宽待测。Windows 到 guacd 的 RDP 流量留在 LAN，家庭上行主要承载 NAS 发往浏览器的画面。下表为容量估算。

| 1080p 单会话 | 估算的家庭上行 |
| --- | --- |
| 静态桌面、终端 | 0.1–0.5 Mbps |
| 编辑代码 | 0.5–2 Mbps |
| 浏览网页、处理文档 | 1–5 Mbps |
| 快速滚动、频繁拖动窗口 | 3–10 Mbps |
| 1080p 视频 | 8–20 Mbps，首版容量目标之外 |

首轮以 1080p、10 Mbps 可用上行为测试档，记录家庭上行空闲及同时上传时的 RTT、首帧时间、键入反馈、流量和 Go、guacd 的峰值 CPU/RSS。用相同操作复测 720p，比较代码可读性、滚动和键入体验。

| 验证项 | 通过条件 |
| --- | --- |
| 内网最小链路 | Windows 测试机可在保持 NLA 和证书校验的条件下显示首帧、正常输入。错误证书被拒绝 |
| 工作账号与桌面接续 | 本地打开带未保存标签页的 IDE，远程接入、断开、以同一工作账号重连，再回到本地解锁。记录每次 IDE 和标签页的状态，验证中文输入及终端回显 |
| 显示与剪贴板 | 验证两个分辨率档位、本地缩放和切换档位时的重新登录。双向传递含中文的多行报错，核对文本与换行，确认远程复制后须主动操作才覆盖本地剪贴板 |
| 开关机联动 | 在线直连，离线点击一次唤醒并进入连接流程。重复点击复用唤醒任务，慢启动、RDP 未开启和取消均有明确结果，原有 WRS 功能通过回归 |
| 隧道与权限 | 浏览器通过 NAS 域名完成升级。白名单外用户无法建立桌面会话，原有管理权限照旧。跨源、跨用户、过期及重复使用的授权全部拒绝，敏感材料未出现在日志和 URL |
| 生命周期 | guacd 停机、断网、慢客户端、权限撤销及 NAS 关闭均释放连接与配额。恢复后可以重新建立会话 |
| 真实链路性能 | 在 10 Mbps、约 150 ms RTT 的档位持续完成 30 分钟编程和终端操作。建议初始门槛为键入反馈 P95 不超过 300 ms。同步记录 720p 回退结果和 NAS 资源占用 |

## 实施顺序

1. 在实际 NAS 上完成回环隔离和 RDP 单机验证，确认 Windows 版本、RDP 账号权限、RDP 监听器证书指纹。
2. 实现 Go 握手、WSS 与单主机会话，使用固定版本的上游客户端和 guacd 联调。测试 Unicode、TCP 分片、连接取消、慢客户端以及错误状态映射。
3. 接入主机列表、授权与 WOL，完成显示档位、剪贴板、配额及禁用回滚。按上表执行桌面接续、交互和晚高峰性能验收。

需求来源为 [Go 实现远程桌面网关讨论](https://chatgpt.com/share/6b129e27-6914-83e8-8893-0cc2140f428f?ogimg=plain)。WRS 基础链路见 [总体设计](design.md)。
