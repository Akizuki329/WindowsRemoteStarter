#!/usr/bin/env bash
# 宿主机形态的 Let's Encrypt 证书维护脚本（acme.sh + Cloudflare DNS-01）
#
# 适用场景：NAS 服务以 Docker 运行，但证书在宿主机用 acme.sh 维护。
# （若希望完全由 Docker 内部自动化，请在 .env 中启用 WRS_LE_* 即可，无需本脚本。）
#
# 用法：
#   1. 安装 acme.sh（一次性）:
#        curl https://get.acme.sh | sh -s email=你的邮箱
#   2. 首次签发:
#        WRS_CF_API_TOKEN=你的CF_Token bash le-renew.sh issue
#   3. 定时检查（每天一次，剩余 <5 天自动续签，续签后自动重启 wrs-nas 容器）:
#        crontab -e
#        0 4 * * * WRS_CF_API_TOKEN=你的CF_Token /bin/bash <仓库路径>/nas/scripts/le-renew.sh renew
set -euo pipefail

DOMAIN="${WRS_LE_DOMAIN:-test.mtsum.us}"
EMAIL="${WRS_LE_EMAIL:-admin@example.com}"
CF_TOKEN="${WRS_CF_API_TOKEN:-}"
CONTAINER="${WRS_CONTAINER:-wrs-nas}"
# 证书输出固定路径：<仓库>/certs/le/（docker-compose 挂载 ./certs:/certs，
# 容器内通过 WRS_LE_CERT_DIR=/certs/le 读取）
CERT_DIR="$(cd "$(dirname "$0")/../../certs/le" 2>/dev/null && pwd || echo "$PWD/certs/le")"
RENEW_BEFORE_DAYS="${WRS_LE_RENEW_BEFORE_DAYS:-5}"

ACME_SH="${ACME_SH:-$HOME/.acme.sh/acme.sh}"

die() { echo "[le-renew] $*" >&2; exit 1; }

[[ -n "$CF_TOKEN" ]] || die "缺少 WRS_CF_API_TOKEN（Cloudflare API Token，需 DNS 区域 Edit 权限）"
mkdir -p "$CERT_DIR"

issue_or_renew() {
  local mode="$1" # issue | renew
  if [[ ! -x "$ACME_SH" ]]; then
    die "未找到 acme.sh（$ACME_SH），请先安装：curl https://get.acme.sh | sh -s email=$EMAIL"
  fi
  export CF_Token="$CF_TOKEN"
  if [[ "$mode" == "issue" ]]; then
    "$ACME_SH" --issue -d "$DOMAIN" --dns dns_cf \
      --cert-home "$CERT_DIR" --keylength ec-256
  else
    "$ACME_SH" --renew -d "$DOMAIN" --dns dns_cf --force
  fi
  # acme.sh 输出目录约定：<cert-home>/<domain>_ecc/ 或 <domain>/
  local out
  out="$CERT_DIR/${DOMAIN}_ecc"
  [[ -d "$out" ]] || out="$CERT_DIR/$DOMAIN"
  [[ -d "$out" ]] || die "未找到 acme.sh 输出目录 $out"
  cp -f "$out/fullchain.cer" "$CERT_DIR/fullchain.pem"
  cp -f "$out/$DOMAIN.key"  "$CERT_DIR/privkey.pem"
  chmod 644 "$CERT_DIR/fullchain.pem"
  chmod 600 "$CERT_DIR/privkey.pem"
  echo "[le-renew] 证书已更新到 $CERT_DIR"
}

days_left() {
  local cert="$1"
  local end now secs
  end=$(openssl x509 -enddate -noout -in "$cert" | cut -d= -f2)
  now=$(date -u +%s)
  secs=$(date -u -d "$end" +%s 2>/dev/null || date -u -j -f "%b %d %H:%M:%S %Y %Z" "$end" +%s)
  echo $(( (secs - now) / 86400 ))
}

case "${1:-renew}" in
  issue)
    issue_or_renew issue
    docker restart "$CONTAINER" 2>/dev/null || true
    echo "[le-renew] 首次签发完成，容器已重启"
    ;;
  renew)
    if [[ -f "$CERT_DIR/fullchain.pem" ]]; then
      left=$(days_left "$CERT_DIR/fullchain.pem")
      echo "[le-renew] 证书剩余 $left 天"
      if (( left > RENEW_BEFORE_DAYS )); then
        echo "[le-renew] 无需续签（阈值 $RENEW_BEFORE_DAYS 天）"
        exit 0
      fi
    fi
    echo "[le-renew] 开始续签…"
    issue_or_renew renew
    docker restart "$CONTAINER" 2>/dev/null || true
    echo "[le-renew] 续签完成，容器已重启"
    ;;
  *)
    die "用法: $0 [issue|renew]"
    ;;
esac
