#!/bin/bash
# 给 Vaultwarden 反向代理开 gzip。可重复执行；已配置过则直接退出。
#
# 背景：Vaultwarden 前端首屏 6.46MB（vendor 2.66M + main 3.26M + styles 0.30M + polyfills 0.23M）。
# nginx.conf 里 `gzip on;` 开着，但 `gzip_types` 整行被注释，导致 JS/CSS 根本不压缩。
# 实测（ubuntu1，公网出方向约 112KB/s）：
#   未压缩 6.46MB → 约 58s
#   gzip   1.91MB → 约 17s
# 单文件对照：main.js 3,259,646 → 807,181（24%）；vendor 2,664,867 → 973,347（36%）。
#
# 只改本站点的 server 块，不动全局配置，避免影响同机其它站点。
#
#   sudo ./deploy/nginx-vault-gzip.sh --apply
#   sudo ./deploy/nginx-vault-gzip.sh --revert [备份文件]
#
# 前置：nginx 已按 conf.d/vault.conf 提供 Vaultwarden 反代。

set -euo pipefail

CONF=${CONF:-/etc/nginx/conf.d/vault.conf}
MARKER='gzip_comp_level'

usage() {
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
}

apply() {
    if [ ! -f "$CONF" ]; then
        echo "找不到 $CONF" >&2
        exit 1
    fi
    if grep -q "$MARKER" "$CONF"; then
        echo "已配置过，跳过（$CONF 含 gzip_comp_level）"
    else
        local backup
        backup="${CONF}.bak-$(date +%Y%m%d-%H%M%S)"
        cp "$CONF" "$backup"
        echo "备份 -> $backup"

        python3 - "$CONF" <<'PY'
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
marker = "    client_max_body_size 20m;"
block = """    # --- 压缩：前端首屏约 6.4MB（vendor+main）。不开 gzip 会把传输量放大 4~5 倍。
    # 只对本站点生效，不动 nginx.conf 的全局设置。
    gzip              on;
    gzip_vary         on;
    gzip_proxied      any;
    gzip_comp_level   6;
    gzip_min_length   1024;
    gzip_types        text/plain text/css text/javascript application/javascript
                      application/json application/manifest+json image/svg+xml;
"""

if marker not in text:
    sys.exit("锚点 client_max_body_size 不存在，拒绝修改")
text = text.replace(marker, block + marker, 1)
open(path, "w", encoding="utf-8").write(text)
print("已插入 gzip 配置")
PY
    fi

    nginx -t
    systemctl reload nginx
    echo "已重载 nginx"
}

revert() {
    local backup=${1:-}
    if [ -z "$backup" ]; then
        backup=$(ls -1t "${CONF}".bak-* 2>/dev/null | head -1 || true)
    fi
    if [ -z "$backup" ] || [ ! -f "$backup" ]; then
        echo "找不到备份文件" >&2
        exit 1
    fi
    cp "$backup" "$CONF"
    nginx -t
    systemctl reload nginx
    echo "已从 $backup 回滚并重载"
}

case "${1:-}" in
    --apply) apply ;;
    --revert) shift; revert "${1:-}" ;;
    -h|--help|"") usage ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
esac
