#!/usr/bin/env bash
set -euo pipefail

# 启动可执行 JAR，完成一次真实握手，并确认 JAR 与运行日志中没有注入的主密钥取值。
# 运行前需通过环境变量提供六个 32 位 hex 主密钥；脚本不会打印或持久化它们。

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
JAR="${1:-$PROJECT_DIR/target/racal-server-java-1.0.0-SNAPSHOT.jar}"
PORT="${2:-$((20000 + RANDOM % 20000))}"

for name in HSM_MASTER_KEY_000 HSM_MASTER_KEY_001 HSM_MASTER_KEY_002 HSM_MASTER_KEY_003 HSM_MASTER_KEY_008 HSM_MASTER_KEY_00A; do
    if [[ -z "${!name:-}" ]]; then
        echo "缺少环境变量 ${name}（32 个 hex 字符）" >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
export HSM_PID_FILE="$TMP_DIR/racal.pid"
export HSM_LOG_FILE="$TMP_DIR/racal.log"

cleanup() {
    if [[ -f "$HSM_PID_FILE" ]]; then
        "$SCRIPT_DIR/stop.sh" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

"$SCRIPT_DIR/start.sh" "$JAR" "$PORT"
python3 "$SCRIPT_DIR/handshake.py" 127.0.0.1 "$PORT"

mkdir -p "$TMP_DIR/jar"
unzip -q "$JAR" -d "$TMP_DIR/jar"

for name in HSM_MASTER_KEY_000 HSM_MASTER_KEY_001 HSM_MASTER_KEY_002 HSM_MASTER_KEY_003 HSM_MASTER_KEY_008 HSM_MASTER_KEY_00A; do
    value="${!name}"
    if grep -R -q -F -- "$value" "$TMP_DIR/jar" "$HSM_LOG_FILE"; then
        echo "检测到 $name 出现在产物或日志中" >&2
        exit 1
    fi
done

echo "executable JAR handshake ok; no injected master key found in artifact or log"
