#!/usr/bin/env bash
set -euo pipefail

# 构建并启动 Go 服务，完成真实握手，并检查日志日期格式和主密钥泄露。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TMP_DIR="$(mktemp -d)"
BIN="$TMP_DIR/racal-server-go"
LOG="$TMP_DIR/racal.log"

export RACAL_MASTER_KEY_000=000102030405060708090a0b0c0d0e0f
export RACAL_MASTER_KEY_001=101112131415161718191a1b1c1d1e1f
export RACAL_MASTER_KEY_002=505152535455565758595a5b5c5d5e5f
export RACAL_MASTER_KEY_003=202122232425262728292a2b2c2d2e2f
export RACAL_MASTER_KEY_008=303132333435363738393a3b3c3d3e3f
export RACAL_MASTER_KEY_00A=404142434445464748494a4b4c4d4e4f

pid=""
cleanup() {
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

(
    cd "$PROJECT_DIR"
    go build -o "$BIN" ./cmd/racal-server-go
)

"$BIN" --host=127.0.0.1 --port=0 >"$LOG" 2>&1 &
pid=$!

PORT=""
for _ in $(seq 1 100); do
    PORT="$(sed -n 's/.*Racal listening on 127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p' "$LOG")"
    if [[ -n "$PORT" ]]; then
        break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$LOG" >&2
        exit 1
    fi
    sleep 0.05
done
if [[ -z "$PORT" ]]; then
    cat "$LOG" >&2
    exit 1
fi

python3 "$SCRIPT_DIR/handshake.py" 127.0.0.1 "$PORT"

if ! grep -Eq '"date":"[0-9]{6} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}"' "$LOG"; then
    echo "日志 date 字段不符合 Java 的 yyMMdd HH:mm:ss.SSS 格式" >&2
    cat "$LOG" >&2
    exit 1
fi

for name in RACAL_MASTER_KEY_000 RACAL_MASTER_KEY_001 RACAL_MASTER_KEY_002 RACAL_MASTER_KEY_003 RACAL_MASTER_KEY_008 RACAL_MASTER_KEY_00A; do
    value="${!name}"
    if grep -q -F -- "$value" "$LOG"; then
        echo "检测到 $name 出现在日志中" >&2
        exit 1
    fi
done

echo "go handshake ok; date format ok; no injected master key found in log"
