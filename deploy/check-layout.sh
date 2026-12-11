#!/usr/bin/env bash
# 核对部署目录的权限约定。可在 hub 上直接跑，也可在 CI 里对着临时目录跑：
#
#   ./deploy/check-layout.sh --root /opt/rbw-broker
#
# 只检查、不修改。任何一项不符就退出 1，方便 systemd 前置检查或发布门禁使用。
#
# 约定来源：broker/docs/架构设计.md §8.2 / §8.3。
#   /opt/rbw-broker            0700  broker:broker
#   config.json                0600  broker:broker
#   rbw-broker.db              0600  broker:broker
#   audit.jsonl                0640  broker:broker
#   socket（runtime=unix-socket）0660  broker:broker-client
#   socket 目录                 0755  不可组写

set -uo pipefail

ROOT=""
SOCKET=""

usage() {
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --root) ROOT=${2:-}; shift 2 ;;
        --socket) SOCKET=${2:-}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $1" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$ROOT" ]; then
    echo "缺少 --root" >&2
    usage >&2
    exit 2
fi

failures=0

# 期望的八进制权限；文件不存在时按"未部署"处理，不算失败（可只查目录）。
expect_mode() {
    local path=$1 want=$2 label=$3
    if [ ! -e "$path" ]; then
        echo "skip  $label ($path 不存在)"
        return 0
    fi
    local got
    got=$(stat -c '%a' "$path")
    if [ "$got" = "$want" ]; then
        echo "ok    $label ($path $got)"
    else
        echo "FAIL  $label ($path 是 $got，应为 $want)"
        failures=$((failures + 1))
    fi
}

expect_mode "$ROOT" 700 "根目录"
expect_mode "$ROOT/config.json" 600 "config.json"
expect_mode "$ROOT/rbw-broker.db" 600 "token DB"
expect_mode "$ROOT/audit.jsonl" 640 "audit 日志"

if [ -n "$SOCKET" ]; then
    expect_mode "$SOCKET" 660 "broker socket"
    dir=$(dirname "$SOCKET")
    if [ -d "$dir" ]; then
        mode=$(stat -c '%a' "$dir")
        # 目录只要求可穿越（x）给组，不能有组写/他写位。
        # 必须按八进制解析：`stat` 给的是 "755"，直接 10#$mode 会读成十进制 755。
        if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then
            echo "FAIL  socket 目录不可组写 ($dir $mode)"
            failures=$((failures + 1))
        else
            echo "ok    socket 目录不可组写 ($dir $mode)"
        fi
    fi
fi

if [ "$failures" -ne 0 ]; then
    echo "共 $failures 项不符合约定" >&2
    exit 1
fi
echo "布局检查通过"
