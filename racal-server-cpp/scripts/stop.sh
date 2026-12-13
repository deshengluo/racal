#!/usr/bin/env bash
set -euo pipefail

# 停止由 start.sh 启动的 C++ 服务。

PID_FILE="${RACAL_PID_FILE:-$PWD/racal.pid}"
if [[ ! -f "$PID_FILE" ]]; then
    echo "未找到 PID 文件 $PID_FILE" >&2
    exit 1
fi

LOCK_DIR="$PID_FILE.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "另一个启停操作正在使用 $PID_FILE" >&2
    exit 1
fi
trap 'rmdir "$LOCK_DIR"' EXIT

{
    IFS= read -r pid || true
    IFS= read -r started || true
} <"$PID_FILE"
if [[ ! "$pid" =~ ^[1-9][0-9]*$ || -z "$started" ]]; then
    echo "PID 文件缺少有效的进程身份，请核实 $PID_FILE" >&2
    exit 1
fi

owns_process() {
    [[ "$(LC_ALL=C ps -p "$pid" -o lstart= 2>/dev/null)" == "$started" ]] &&
        [[ "$(LC_ALL=C ps -p "$pid" -o state= 2>/dev/null)" != Z* ]]
}

if owns_process; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do
        if ! owns_process; then
            break
        fi
        sleep 0.1
    done
fi

if owns_process; then
    echo "进程 $pid 仍在退出，请检查日志" >&2
    exit 1
fi

rm -f "$PID_FILE"
echo "racal-server-cpp 已停止"
