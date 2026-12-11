#!/usr/bin/env bash
# check-layout.sh 的自测：在临时目录里造出"合规 / 不合规"两套布局，
# 断言脚本分别退出 0 与 1。CI 与本地都能直接跑，不需要 root。
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check="$here/check-layout.sh"
failures=0

report() {
    local name=$1 expected=$2 actual=$3
    if [ "$expected" = "$actual" ]; then
        echo "ok    $name"
    else
        echo "FAIL  $name (退出码 $actual，应为 $expected)"
        failures=$((failures + 1))
    fi
}

make_layout() {
    local root=$1 mode=$2
    rm -rf "$root"
    mkdir -p "$root/run"
    printf '{}' > "$root/config.json"
    : > "$root/rbw-broker.db"
    : > "$root/audit.jsonl"
    chmod "$mode" "$root"
    chmod 600 "$root/config.json"
    chmod 600 "$root/rbw-broker.db"
    chmod 640 "$root/audit.jsonl"
    chmod 755 "$root/run"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# 1. 合规布局：应该通过。
good="$work/good"
make_layout "$good" 700
bash "$check" --root "$good" >/dev/null
report "合规布局通过" 0 $?

# 2. 根目录过宽：必须失败。
bad="$work/bad"
make_layout "$bad" 755
bash "$check" --root "$bad" >/dev/null
report "根目录 0755 被拒" 1 $?

# 3. audit 日志可组写会让同组进程改审计：必须失败。
make_layout "$bad" 700
chmod 660 "$bad/audit.jsonl"
bash "$check" --root "$bad" >/dev/null
report "audit 0660 被拒" 1 $?

# 4. 未部署的目录不产生噪声：只有根目录存在时按 skip 处理。
empty="$work/empty"
mkdir -p "$empty"
chmod 700 "$empty"
bash "$check" --root "$empty" >/dev/null
report "只有根目录时通过" 0 $?

# 5. socket 目录可组写必须失败。
make_layout "$good" 700
chmod 775 "$good/run"
bash "$check" --root "$good" --socket "$good/run/broker.sock" >/dev/null
report "socket 目录可组写被拒" 1 $?

# 6. socket 权限 0660 且目录 0755：通过。
make_layout "$good" 700
python3 - "$good/run/broker.sock" <<'PY'
import socket, sys
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.bind(sys.argv[1])
sock.close()
PY
chmod 660 "$good/run/broker.sock"
bash "$check" --root "$good" --socket "$good/run/broker.sock" >/dev/null
report "socket 0660 + 目录 0755 通过" 0 $?

# 7. socket 权限过宽必须失败。
chmod 666 "$good/run/broker.sock"
bash "$check" --root "$good" --socket "$good/run/broker.sock" >/dev/null
report "socket 0666 被拒" 1 $?

if [ "$failures" -ne 0 ]; then
    echo "共 $failures 项失败" >&2
    exit 1
fi
echo "全部通过"
