# WRS NAS 服务（Go）+ 网页前端

远程开机与自动登录系统的中转服务：接收前端亮机命令（WOL）、动态维护主机注册表（反向报备驻留内存）、审批签发主机证书（mTLS）、反向推送密码至目标主机。设计文档见 `../docs/design.md`，接口文档见 `../docs/https-api.md`。

## 目录结构

```
nas/
├── cmd/server/          # 服务入口（HTTPS + 后台 TTL 维护）
├── internal/
│   ├── api/             # REST 处理器、Basic Auth、mTLS、长轮询审批、静态页托管
│   ├── config/          # YAML 配置加载与校验（零主机信息）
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
│   ├── gen-certs.sh     # 私有 CA + NAS 服务器证书生成（多 IP SAN）
│   ├── hashpw.go        # Basic Auth bcrypt 哈希生成
│   └── simhost/         # 联调模拟器（完整模拟主机侧行为）
├── Dockerfile           # 多阶段构建（golang:alpine → scratch）
└── config.example.yaml  # 配置示例（不含主机信息）
```

## 核心流程

```
主机首次开机 ──CSR 申请──► NAS 待审批队列 ──前端批准──► CA 签发主机证书下发
     └──────────── 主机保存证书（Windows 证书库）
之后所有通信走 mTLS：
  报备(3s 重试) → 心跳(60s) → NAS 反向 HTTPS 下发密码 → 主机监听端点收密
```

## 快速开始（本地）

```bash
# 1. 生成证书（第三个参数：NAS IP 列表，逗号分隔）
bash scripts/gen-certs.sh ../certs nas.local 192.168.1.220,127.0.0.1

# 2. 生成管理员密码哈希（输出粘贴到 config.yaml）
go run scripts/hashpw.go admin

# 3. 准备配置
cp config.example.yaml config.yaml   # 修改 certs 路径、哈希

# 4. 启动（HTTPS :8443，主机接口要求 mTLS）
go run ./cmd/server -config config.yaml

# 5. 联调：另开终端模拟目标主机（Windows 服务未就绪时）
go run ./scripts/simhost -nas https://127.0.0.1:8443 \
  -mac AA:BB:CC:DD:EE:01 -listen 127.0.0.1:15888
# 然后浏览器登录前端 → 「待审批主机」面板点批准 → 主机自动上线
```

## Docker 部署

```bash
# 在仓库根目录（WindowRemoteStarter/）
bash nas/scripts/gen-certs.sh certs nas.local 192.168.1.220
cp nas/config.example.yaml nas/config.yaml   # 修改后启动
docker compose up -d --build
```

访问：`https://<NAS>:8443`（自签证书需在浏览器信任 `certs/ca.crt`；有公网域名可换 Let's Encrypt 证书）。

## 测试

```bash
go test ./...
```

