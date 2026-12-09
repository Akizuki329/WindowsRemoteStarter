# syntax=docker/dockerfile:1
FROM golang:1.26-bookworm AS toolchain
COPY --chmod=0755 nas/docker/build.sh nas/docker/entrypoint.sh /usr/local/bin/
RUN sed -i 's/\r$//' /usr/local/bin/build.sh /usr/local/bin/entrypoint.sh

FROM toolchain AS build
ARG GOPROXY=https://goproxy.cn,direct
ARG WRS_COMMIT=
ENV GOPROXY=${GOPROXY}
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    mkdir /out && build.sh /src /out/wrs-nas "$WRS_COMMIT"

FROM toolchain
COPY --from=build /out/wrs-nas /opt/wrs/wrs-nas
RUN cp /usr/local/bin/build.sh /usr/local/bin/entrypoint.sh /opt/wrs/ \
    && ln -s /opt/wrs/wrs-nas /usr/local/bin/wrs-nas
ENV WRS_UPDATE_DIR=/wrs-update/control \
    WRS_SOURCE_REPO=https://github.com/Akizuki329/WindowsRemoteStarter.git \
    WRS_SOURCE_REF=main
EXPOSE 8443 8444 9/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
