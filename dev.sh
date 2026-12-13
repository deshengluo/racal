#!/usr/bin/env bash
set -euo pipefail

# 作者：luodesheng 308189510@qq.com
# 日期：2026-12-04
# 从仓库根目录选择 Java、Rust、C++ 或 Go 开发版本启动服务。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

native_path() {
    local path="$1"
    if [[ -n "${MSYSTEM:-}" || -n "${CYGWIN:-}" ]]; then
        if command -v cygpath >/dev/null 2>&1; then
            cygpath -m "$path"
            return
        fi
    fi
    printf '%s\n' "$path"
}

usage() {
    cat <<'USAGE'
用法：./dev.sh <java|rust|cpp|go>

示例：
  ./dev.sh java
  ./dev.sh rust
  ./dev.sh cpp
  ./dev.sh go
USAGE
}

if [[ $# -ne 1 ]]; then
    usage >&2
    exit 2
fi

case "$1" in
    java)
        # Java 开发环境通过 dev profile 打开 DEBUG 日志。
        exec mvn -f "$(native_path "$ROOT_DIR/racal-server-java/pom.xml")" spring-boot:run \
            -Dspring-boot.run.profiles=dev
        ;;
    rust)
        # 使用仓库自带的合成密钥样例，开发启动无需额外配置主密钥，并打开 DEBUG 日志。
        exec cargo run --manifest-path "$(native_path "$ROOT_DIR/racal-server-rust/Cargo.toml")" \
            -- --config "$(native_path "$ROOT_DIR/racal-server-rust/config.sample.toml")" \
            --log-level=debug
        ;;
    cpp)
        # 增量构建 C++ 版本，并通过 C++ 配置项打开 DEBUG 日志。
        if [[ -n "${MSYSTEM:-}" || -n "${CYGWIN:-}" ]]; then
            echo "C++ 版使用 POSIX 套接字，请在 Linux、macOS 或 WSL 中运行 ./dev.sh cpp" >&2
            exit 1
        fi
        if ! command -v cmake >/dev/null 2>&1; then
            echo "未找到 cmake，请先安装 CMake 3.20+" >&2
            exit 1
        fi
        BUILD_DIR="$ROOT_DIR/racal-server-cpp/build"
        cmake -S "$(native_path "$ROOT_DIR/racal-server-cpp")" -B "$(native_path "$BUILD_DIR")" \
            -DCMAKE_BUILD_TYPE=Release >&2
        cmake --build "$(native_path "$BUILD_DIR")" --target racal-server-cpp -j >&2
        exec "$BUILD_DIR/racal-server-cpp" --log-level=debug
        ;;
    go)
        exec go -C "$(native_path "$ROOT_DIR/racal-server-go")" run ./cmd/racal-server-go \
            --profile=dev
        ;;
    *)
        echo "不支持的版本：$1" >&2
        usage >&2
        exit 2
        ;;
esac
