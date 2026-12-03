# WRS NAS 服务镜像（多阶段构建，最终 scratch 单二进制）
FROM golang:1.27-alpine AS build
# Go 模块代理：默认国内源；部署环境能直连外网时经 compose build args 覆盖为官方源
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/wrs-nas ./cmd/server

FROM scratch
# scratch 无根证书库：拷贝构建镜像的 CA 包，供出站 HTTPS 验证（LE 签发/续期、Cloudflare API）
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/wrs-nas /wrs-nas
EXPOSE 8443
EXPOSE 9/udp
# -config 指向的文件可以不存在：此时从 WRS_* 环境变量构建配置（见仓库根目录 docker-compose.yml）。
ENTRYPOINT ["/wrs-nas", "-config", "/config/config.yaml"]
