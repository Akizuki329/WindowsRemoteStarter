# WRS NAS 服务（Go）+ 网页前端

远程开机与自动登录系统的中转服务：接收前端亮机命令（WOL）、动态维护主机注册表（反向报备驻留内存）、自动签发主机证书（mTLS）、反向推送密码至目标主机。设计文档见 `../docs/design.md`，接口文档见 `../docs/https-api.md`。

## 目录结构

```
nas/
├── cmd/server/          # 服务入口（HTTPS + 后台 TTL 维护）
├── internal/
│   ├── api/             # REST 处理器、Basic Auth、mTLS、证书签发、静态页托管
│   ├── certs/           # 首次启动自动生成私有 CA + NAS 服务器证书
│   ├── config/          # YAML/环境变量配置加载与校验（零主机信息）
│   ├── registry/        # 主机注册表（纯动态建档，内存驻留）
│   ├── ca/              # 私有 CA：CSR 校验、主机证书签发、证书池
│   ├── enrollment/      # 诊断工具使用的证书申请客户端
│   ├── wol/             # WOL 魔术包构造与发送
│   ├── pusher/          # 反向密码下发（mTLS HTTPS 客户端）
│   ├── secure/          # 敏感内存清零工具
│   ├── version/         # 构建版本（ldflags 注入；GET /api/v1/version）
│   └── testutil/        # 测试用临时 CA/证书工具
├── web/                 # 前端静态页（go:embed 打包进二进制）
├── scripts/
│   ├── gen-certs.sh     # 私有 CA + NAS 服务器证书生成（多 IP SAN，可选）
│   ├── hashpw.go        # Basic Auth bcrypt 哈希生成（可选，Docker 部署不再需要）
│   └── simhost/         # 联调模拟器（完整模拟主机侧行为）
├── Dockerfile           # 构建 NAS 程序及容器镜像，保留网页更新所需的 Git 和 Go
└── config.example.yaml  # 配置示例（不含主机信息）
```

## 配置来源（环境变量 > config.yaml > 默认值）

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `WRS_LISTEN` | `:8443` | HTTPS 监听地址 |
| `WRS_CERT_DIR` | `/certs` | 证书目录；下面四个路径为空时按此推导 |
| `WRS_TLS_CERT` / `WRS_TLS_KEY` | `<CERT_DIR>/nas.crt`、`nas.key` | NAS 服务器证书与私钥 |
| `WRS_CA_CERT` / `WRS_CA_KEY` | `<CERT_DIR>/ca.crt`、`ca.key` | 私有 CA（签发/验证主机证书） |
| `WRS_AUTO_CERTS` | `false` | 证书缺失时自动生成（Docker 部署默认开启） |
| `WRS_NAS_IP` | 空 | 证书 IP SAN，逗号分隔；NAS 局域网 IP 必填 |
| `WRS_NAS_HOST` | 空 | 证书 DNS SAN，逗号分隔（如 `nas.local`） |
| `WRS_ADMIN_USER` | `admin` | 前端登录用户名 |
| `WRS_ADMIN_PASSWORD` | 空 | 明文密码，启动时 bcrypt 哈希（推荐） |
| `WRS_ADMIN_PASSWORD_FILE` | 空 | 从文件读取明文密码（Docker secret） |
| `WRS_ADMIN_PASSWORD_HASH` | 空 | 直接提供 bcrypt 哈希（与明文二选一） |
| `WRS_ADMIN_PASSWORD_HASH_FILE` | 空 | 从文件读取 bcrypt 哈希 |

配置文件可以不存在：所有必需项都能由环境变量提供。`auth.users` 中的哈希格式会在启动时校验，避免占位符直接上线导致无法登录。

## 核心流程

```
主机首次启动 ──CSR──► NAS 校验并立即签发主机证书
     └──────────── 主机保存证书（Windows 证书库）
之后所有通信走 mTLS：
  报备(3s 重试) → 心跳(60s) → NAS 反向 HTTPS 下发密码 → 主机监听端点收密
```

## 快速开始（本地）

```bash
# 1. 启动：证书和配置都可以自动生成，无需 config.yaml，也无需 hashpw
WRS_AUTO_CERTS=true WRS_NAS_IP=192.168.1.100 \
WRS_ADMIN_PASSWORD=admin123 \
  go run ./cmd/server -config config.yaml

# 2. 联调：另开终端模拟目标主机（Windows 服务未就绪时）
go run ./scripts/simhost -nas https://192.168.1.100:8443 \
  -mac AA:BB:CC:DD:EE:01 -listen 127.0.0.1:15888
# 系统需信任 NAS 的 HTTPS 证书。
```

也可以继续使用 YAML（可选的旧方式）：

```bash
bash scripts/gen-certs.sh ../certs nas.local 192.168.1.100,127.0.0.1
cp config.example.yaml config.yaml
go run scripts/hashpw.go admin        # 或改用 WRS_ADMIN_PASSWORD 环境变量
go run ./cmd/server -config config.yaml
```

## Docker 部署

默认使用远端构建（`WRS_BUILD_MODE=remote`）。只需将 `docker-compose.yml` 和 `.env.example` 保存到 NAS 部署目录，也可直接在 NAS 容器管理器内粘贴 Compose 配置并填写环境变量。首次启动时容器会克隆配置的分支并编译，宿主机无需安装 Git 或 Go。

```bash
cp .env.example .env                  # 已有 .env 时跳过，填写 WRS_ADMIN_PASSWORD 与 WRS_NAS_IP
docker compose up -d
```

### 本地开发与切换版本

在完整项目根目录的 `.env` 中设置 `WRS_BUILD_MODE=local`。首次部署、切换模式或修改本地源码后执行：

```bash
docker compose up -d --build
docker compose logs -f wrs-nas
```

- `local` 将工作区中的 NAS 源码、内嵌网页和根目录 `__version__` 打包进镜像，包括未提交的修改。容器启动时编译，版本号带 `-local` 后缀。首次编译可能需要通过 `WRS_GOPROXY` 下载 Go 依赖。
- 两种模式下，网页「一键更新」都从 `WRS_SOURCE_REPO` 的 `WRS_SOURCE_REF` 分支更新。即使本地 HEAD 与远端相同，也可以从本地开发版切换到远端版本。
- 普通重启复用当前已安装的版本。网页更新成功后，重启仍使用远端版本。保留 `local` 再次执行 `docker compose up -d --build` 可重新部署工作区代码。
- 要恢复默认构建方式，将 `WRS_BUILD_MODE` 改回 `remote` 或删除该变量，再执行 `docker compose up -d --build`。

### 部署说明

- 首次启动自动生成 `certs/ca.crt`、`ca.key`、`nas.crt`、`nas.key`，并写入 `./certs`（重启复用，请保留）。
- 已有证书直接放进 `certs/`：本 CA 签发的证书在缺失/过期/SAN 不覆盖时会重新签发；非本 CA 签发的外部证书（如 Let's Encrypt）原样保留，不会覆盖。
- 用域名访问时可以同时设置 `WRS_NAS_HOST=nas.local`，证书会包含该 DNS SAN。
- 访问：`https://<NAS_IP>:8443`（自签证书需在浏览器信任 `certs/ca.crt`）。
- 管理页的「一键更新」从 `WRS_SOURCE_REPO` 的 `WRS_SOURCE_REF` 分支拉取最新提交，默认使用项目 GitHub 仓库的 `main`。容器内构建并替换 NAS 程序，更新结果保存在 `wrs-update` 卷。更新 Dockerfile、基础镜像或容器启动脚本时，请应用新版 Compose 配置并重新部署。
- 需要检查容器实际使用的配置时，给启动参数加上 `-write-config /config/config.yaml` 并挂载可写目录：
  ```yaml
  volumes:
    - ./certs:/certs
    - ./config:/config
  command: ["-write-config", "/config/config.yaml"]
  ```

## 测试

```bash
go test ./...
```

首次登记通过受信任的 HTTPS 固定 NAS 控制公钥。NAS 在主机状态文件中保存 MAC 和主机公钥指纹。重装导致主机私钥丢失时，在管理页删除旧主机，再启动新服务登记。删除同时清除登录凭据和定时任务。首次登记采用先到先绑定。

### 主机登录与定时任务

在主机卡片点击「登录」时，NAS 会直接使用已保存的凭据。尚未保存时会弹出账号密码输入框。需要保存时请点击「登录并保存凭据」。NAS 最多观察 3 分钟，确认 Windows 进入已登录状态后才加密保存凭据。Windows 只报告整机登录状态，无法核实具体账号。可在卡片上点击「清除登录凭据」。

NAS 每次发送凭据前都会探测 Windows。仅在未登录或上次登录失败时允许登录。已登录、正在登录、状态未知或不可达时，手动请求会被拒绝，不会暂存或在上线后补发。定时 Hook 仍可唤醒主机或使用现有会话。手动或定时登录使用已保存凭据后，只有 Windows 明确返回本次登录失败，NAS 才会自动清除凭据。连接中断或结果不明确时保留凭据。

打开「更多」→「定时任务」。主机离线或不可达时只可查看，已有计划仍按原规则运行。主机在线时可设置定时开机和关机，无需选择脚本。设置 Hook 任务时，登录 Windows 后编辑器会自动加载主机提供的脚本列表，只能从中选择。保存或重新启用时 NAS 会再次核对脚本是否仍可用。

勾选的任务按北京时间执行，取消勾选立即暂停并保留配置。旧任务默认启用。编辑会保留启停状态和上次执行结果。正在执行的任务需等本次结束后再修改。重新启用时，若与其他已启用的任务冲突，NAS 会拒绝启用并说明原因。

### 浏览器远程桌面

默认 `docker compose up -d` 会同时启动 WRS 和 guacd。所有已完成公钥登记的主机都会显示「远程桌面」，所有已登录的 WRS 管理员均可发起自己的会话。无需逐台编辑 NAS 配置。

Windows 主机需支持并启用原生远程桌面和 NLA，工作账号须有远程登录权限。使用本版 WRSHostService 后，主机会通过已有 mTLS 报备链路发送本机 RDP 监听器证书的 SHA-256 指纹，NAS 使用主机在该报备中提供的所选网卡私有地址。服务在心跳时检查证书和地址变化，必要时自动重新报备。旧版 Windows 服务请升级一次，已有登记和公钥绑定可继续使用。此前显式配置的主机仍使用其原有地址、指纹和用户限制。

在主机卡片的「更多」中点击「远程桌面」，浏览器会打开新页面。离线主机先唤醒，端口就绪后输入 Windows 工作账号和密码。指纹校验失败时连接终止。Windows 防火墙应允许来自 NAS 的 RDP。

浏览器库基于 Apache Guacamole 1.6.0 的 `guacamole-common-js/src/main/webapp/modules/*.js` 按文件名顺序合并并使用 Terser 压缩。库与对应的 LICENSE、NOTICE 随 NAS 二进制本地提供。guacd 与浏览器库应配套升级。
