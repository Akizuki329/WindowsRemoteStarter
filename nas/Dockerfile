# WRS NAS 服务镜像（多阶段构建，最终 scratch 单二进制）
# 构建上下文为仓库根目录（见 docker-compose.yml 与根目录 .dockerignore），
# 以便把 __version__ 与 git 提交哈希写入二进制：/api/v1/version 返回 V1.3-20f3c58 这类版本号。
FROM golang:1.27-alpine AS build
# Go 模块代理：默认国内源；部署环境能直连外网时经 compose build args 覆盖为官方源
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
# 提交短哈希：compose 可用 WRS_COMMIT 传入；为空时从上下文里的 .git/HEAD 与 refs 解析
ARG WRS_COMMIT=
WORKDIR /src
COPY nas/go.mod nas/go.sum ./
RUN go mod download
COPY nas/ .
# .git* 用通配符：.git 是目录时其 HEAD/refs/packed-refs 落到 /wrs/ 下；
# 是文件（git worktree）或不存在（源码压缩包）时只缺提交哈希，不影响构建。
COPY __version__ .git* /wrs/
RUN set -e; \
    release=$(tr -d ' \t\r\n' < /wrs/__version__); \
    commit="$WRS_COMMIT"; \
    if [ -z "$commit" ] && [ -f /wrs/HEAD ]; then \
      head=$(cat /wrs/HEAD); \
      case "$head" in \
        ref:*) ref=${head#ref: }; \
               if [ -f "/wrs/$ref" ]; then commit=$(cat "/wrs/$ref"); \
               elif [ -f /wrs/packed-refs ]; then commit=$(grep " $ref\$" /wrs/packed-refs | head -n 1 | cut -d' ' -f1); fi ;; \
        *) commit=$head ;; \
      esac; \
    fi; \
    commit=$(printf '%s' "$commit" | cut -c1-7); \
    echo "WRS NAS 构建版本: ${release}${commit:+-$commit}"; \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X wrs-nas/internal/version.Release=${release} -X wrs-nas/internal/version.Commit=${commit}" \
      -o /out/wrs-nas ./cmd/server

FROM scratch
# scratch 无根证书库：拷贝构建镜像的 CA 包，供出站 HTTPS 验证（LE 签发/续期、Cloudflare API）
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/wrs-nas /wrs-nas
EXPOSE 8443
EXPOSE 9/udp
# -config 指向的文件可以不存在：此时从 WRS_* 环境变量构建配置（见仓库根目录 docker-compose.yml）。
ENTRYPOINT ["/wrs-nas", "-config", "/config/config.yaml"]
