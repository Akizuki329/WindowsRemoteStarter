# WRS NAS 服务（Go）+ 网页前端

远程开机与自动登录系统的中转服务：接收前端亮机命令（WOL）、动态维护主机注册表（反向报备驻留内存）、审批签发主机证书（mTLS）、反向推送密码至目标主机。设计文档见 `../docs/design.md`，接口文档见 `../docs/https-api.md`。

## 目录结构

```
nas/
├── cmd/server/          # 服务入口（HTTPS + 后台 TTL 维护）
├── internal/
│   ├── api/             # REST 处理器、Basic Auth、mTLS、长轮询审批、静态页托管
│   ├── certs/           # 首次启动自动生成私有 CA + NAS 服务器证书
│   ├── config/          # YAML/环境变量配置加载与校验（零主机信息）
│   ├── registry/        # 主机注册表（纯动态建档，内存驻留）
│   ├── ca/              # 私有 CA：CSR 校验、主机证书签发、证书池
│   ├── enrollment/      # 证书申请审批队列（pending/approved/rejected）
│   ├── wol/             # WOL 魔术包构造与发送
│   ├── pusher/          # 反向密码下发（mTLS HTTPS 客户端）
│   ├── passwordq/       # 离线密码暂存（TTL 销毁，内存清零）
│   ├── secure/          # 敏感内存清零工具
│   └── testutil/        # 测试用临时 CA/证书工具
├── web/                 # 前端静态页（go:embed 打包进二进制）
├── scripts/
│   ├── gen-certs.sh     # 私有 CA + NAS 服务器证书生成（多 IP SAN，可选）
│   ├── hashpw.go        # Basic Auth bcrypt 哈希生成（可选，Docker 部署不再需要）
│   └── simhost/         # 联调模拟器（完整模拟主机侧行为）
├── Dockerfile           # 多阶段构建（golang:alpine → scratch）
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
| `WRS_ENROLL_TIMEOUT_S` 等 | 见 `config.example.yaml` | 各超时/有效期参数 |

配置文件可以不存在：所有必需项都能由环境变量提供。`auth.users` 中的哈希格式会在启动时校验，避免占位符直接上线导致无法登录。

## 核心流程

```
主机首次开机 ──CSR 申请──► NAS 待审批队列 ──前端批准──► CA 签发主机证书下发
     └──────────── 主机保存证书（Windows 证书库）
之后所有通信走 mTLS：
  报备(3s 重试) → 心跳(60s) → NAS 反向 HTTPS 下发密码 → 主机监听端点收密
```

## 快速开始（本地）

```bash
# 1. 启动：证书和配置都可以自动生成，无需 config.yaml，也无需 hashpw
WRS_AUTO_CERTS=true WRS_NAS_IP=192.168.3.201 \
WRS_ADMIN_PASSWORD=admin123 \
  go run ./cmd/server -config config.yaml

# 2. 联调：另开终端模拟目标主机（Windows 服务未就绪时）
go run ./scripts/simhost -nas https://192.168.3.201:8443 \
  -mac AA:BB:CC:DD:EE:01 -listen 127.0.0.1:15888
# 然后浏览器登录前端 → 「待审批主机」面板点批准 → 主机自动上线
```

也可以继续使用 YAML（可选的旧方式）：

```bash
bash scripts/gen-certs.sh ../certs nas.local 192.168.3.201,127.0.0.1
cp config.example.yaml config.yaml
go run scripts/hashpw.go admin        # 或改用 WRS_ADMIN_PASSWORD 环境变量
go run ./cmd/server -config config.yaml
```

## Docker 部署

```bash
# 在仓库根目录（WindowsRemoteStarter/）
cp .env.example .env                  # 填写 WRS_ADMIN_PASSWORD 与 WRS_NAS_IP
docker compose up -d --build
```

- 首次启动自动生成 `certs/ca.crt`、`ca.key`、`nas.crt`、`nas.key`，并写入 `./certs`（重启复用，请保留）。
- 已有证书直接放进 `certs/`：本 CA 签发的证书在缺失/过期/SAN 不覆盖时会重新签发；非本 CA 签发的外部证书（如 Let's Encrypt）原样保留，不会覆盖。
- 用域名访问时可以同时设置 `WRS_NAS_HOST=nas.local`，证书会包含该 DNS SAN。
- 访问：`https://<NAS_IP>:8443`（自签证书需在浏览器信任 `certs/ca.crt`）。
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
