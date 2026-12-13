#!/usr/bin/env bash
set -euo pipefail

# 启动可执行文件，完成一次真实握手，并确认运行日志中没有注入的主密钥取值。
# 运行前需通过环境变量提供六个 32 位 hex 主密钥；脚本不会打印或持久化它们。

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${1:-$PROJECT_DIR/build/racal-server-cpp}"
PORT="${2:-$((20000 + RANDOM % 20000))}"

for name in HSM_MASTER_KEY_000 HSM_MASTER_KEY_001 HSM_MASTER_KEY_002 HSM_MASTER_KEY_003 HSM_MASTER_KEY_008 HSM_MASTER_KEY_00A; do
    if [[ -z "${!name:-}" ]]; then
        echo "缺少环境变量 ${name}（32 个 hex 字符）" >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
export RACAL_PID_FILE="$TMP_DIR/racal.pid"
export RACAL_LOG_FILE="$TMP_DIR/racal.log"

cleanup() {
    if [[ -f "$RACAL_PID_FILE" ]]; then
        "$SCRIPT_DIR/stop.sh" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

"$SCRIPT_DIR/start.sh" "$BIN" "$PORT"
python3 "$SCRIPT_DIR/handshake.py" 127.0.0.1 "$PORT"

for name in HSM_MASTER_KEY_000 HSM_MASTER_KEY_001 HSM_MASTER_KEY_002 HSM_MASTER_KEY_003 HSM_MASTER_KEY_008 HSM_MASTER_KEY_00A; do
    value="${!name}"
    if grep -R -q -F -- "$value" "$RACAL_LOG_FILE" "$BIN"; then
        echo "检测到 $name 出现在运行日志或可执行文件中" >&2
        exit 1
    fi
done

echo "C++ 可执行文件握手成功；运行日志和产物中未发现注入的主密钥"
