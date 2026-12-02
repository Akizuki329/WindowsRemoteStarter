#!/usr/bin/env bash
# 生成私有 CA 与 NAS 服务器证书（SAN 含域名与多个局域网 IP）
# 用法: bash scripts/gen-certs.sh [输出目录] [NAS域名] [NAS IP列表(逗号分隔)]
# 示例: bash scripts/gen-certs.sh ../certs nas.local 192.168.1.220,127.0.0.1
set -euo pipefail

DIR="${1:-certs}"
SERVER_CN="${2:-nas.local}"
SERVER_SAN_IPS="${3:-192.168.1.10}"   # 逗号分隔多个 IP
CA_CN="${CA_CN:-WRS-Private-CA}"

mkdir -p "$DIR"

# 1. 私有 CA（已存在则复用）
if [[ ! -f "$DIR/ca.crt" ]]; then
  openssl req -x509 -newkey rsa:2048 -days 3650 -nodes \
    -keyout "$DIR/ca.key" -out "$DIR/ca.crt" -subj "/CN=${CA_CN}"
  echo "已生成私有 CA: $DIR/ca.crt"
else
  echo "复用已有 CA: $DIR/ca.crt"
fi

# 2. 构造 SAN：DNS:域名 + 每个 IP 一条 IP 记录
SAN="DNS:${SERVER_CN}"
IFS=',' read -ra IPS <<< "$SERVER_SAN_IPS"
for ip in "${IPS[@]}"; do
  SAN="${SAN},IP:${ip}"
done
echo "SAN: $SAN"

# 3. NAS 服务器证书
openssl req -newkey rsa:2048 -nodes -keyout "$DIR/nas.key" -out "$DIR/nas.csr" \
  -subj "/CN=${SERVER_CN}"
openssl x509 -req -in "$DIR/nas.csr" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" \
  -CAcreateserial -days 3650 \
  -extfile <(printf "subjectAltName=%s" "$SAN") \
  -out "$DIR/nas.crt"
rm -f "$DIR/nas.csr"

echo "证书已生成："
ls -l "$DIR"
echo ""
echo "部署提示："
echo "  1. nas.crt / nas.key 挂载到容器 /certs（config.yaml 已引用）"
echo "  2. ca.crt / ca.key 用于审批签发主机证书（config.yaml 的 ca 段）"
echo "  3. 主机经 mTLS 连接 NAS 时，访问地址必须命中上述 SAN（域名或 IP 之一）"
echo "  4. 浏览器访问前端时信任 ca.crt 可消除告警（或用 Let's Encrypt 证书替换 nas.crt）"
