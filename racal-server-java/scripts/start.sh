#!/usr/bin/env bash
set -euo pipefail

# 启动可执行 JAR。主密钥必须由外部环境注入，本脚本不保存任何密钥取值。
# 用法: scripts/start.sh [jar路径] [端口]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
JAR="${1:-$PROJECT_DIR/target/racal-server-java-1.0.0-SNAPSHOT.jar}"
PORT="${2:-10081}"
HOST="${HSM_HOST:-0.0.0.0}"
PID_FILE="${HSM_PID_FILE:-$PWD/racal.pid}"
LOG_FILE="${HSM_LOG_FILE:-$PWD/racal.log}"

for name in HSM_MASTER_KEY_000 HSM_MASTER_KEY_001 HSM_MASTER_KEY_002 HSM_MASTER_KEY_003 HSM_MASTER_KEY_008 HSM_MASTER_KEY_00A; do
    if [[ -z "${!name:-}" ]]; then
        echo "缺少环境变量 ${name}（32 个 hex 字符）" >&2
        exit 1
    fi
done

if [[ ! -f "$JAR" ]]; then
    echo "未找到 JAR: ${JAR}，请先执行 mvn -f racal-server-java/pom.xml clean package" >&2
    exit 1
fi

mkdir -p "$(dirname "$PID_FILE")" "$(dirname "$LOG_FILE")"
LOCK_DIR="$PID_FILE.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "另一个启停操作正在使用 $PID_FILE" >&2
    exit 1
fi
trap 'rmdir "$LOCK_DIR"' EXIT

if [[ -f "$PID_FILE" ]]; then
    {
        IFS= read -r old_pid || true
        IFS= read -r old_start || true
    } <"$PID_FILE"
    if [[ "$old_pid" =~ ^[1-9][0-9]*$ ]] &&
       [[ -n "$old_start" && "$(LC_ALL=C ps -p "$old_pid" -o lstart= 2>/dev/null)" == "$old_start" ]]; then
        echo "racal-server-java 已启动，PID=$old_pid" >&2
        exit 1
    fi
fi

nohup java ${JAVA_OPTS:-} -jar "$JAR" \
    --netty.server.host="$HOST" --netty.server.port="$PORT" >"$LOG_FILE" 2>&1 &
pid=$!
started="$(LC_ALL=C ps -p "$pid" -o lstart= 2>/dev/null || true)"
if [[ -z "$started" ]]; then
    echo "进程启动失败，请查看 $LOG_FILE" >&2
    exit 1
fi
printf '%s\n%s\n' "$pid" "$started" >"$PID_FILE"

for _ in $(seq 1 50); do
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$PID_FILE"
        echo "进程启动失败，请查看 $LOG_FILE" >&2
        exit 1
    fi
    if grep -q "Netty listener racal bound" "$LOG_FILE" 2>/dev/null; then
        echo "racal-server-java 已启动，PID=${pid}，端口=${PORT}，日志=${LOG_FILE}"
        exit 0
    fi
    sleep 0.1
done

if [[ "$(LC_ALL=C ps -p "$pid" -o lstart= 2>/dev/null)" == "$started" ]]; then
    kill "$pid" 2>/dev/null || true
fi
echo "等待监听端口超时，已请求进程退出，请查看 $LOG_FILE" >&2
exit 1
