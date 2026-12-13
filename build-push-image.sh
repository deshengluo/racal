#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REGISTRY_REPOSITORY="${REGISTRY_REPOSITORY:?请设置环境变量 REGISTRY_REPOSITORY，例如 registry.example.com/your-org/racal-server}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"

usage() {
    cat <<'USAGE'
用法：./build-push-image.sh <cpp|rust|java|go> <tag>

tag 可以写版本后缀或完整 tag：
  ./build-push-image.sh rust v1        # 推送 :rust-v1
  ./build-push-image.sh java java-v1   # 推送 :java-v1

默认构建 linux/amd64 和 linux/arm64；可通过 PLATFORMS 覆盖。
USAGE
}

if [[ $# -ne 2 ]]; then
    usage >&2
    exit 2
fi

requested_project="$1"
requested_tag="$2"

case "$requested_project" in
    cpp|racal-server-cpp)
        project="cpp"
        project_dir="racal-server-cpp"
        ;;
    rust|racal-server-rust)
        project="rust"
        project_dir="racal-server-rust"
        ;;
    java|racal-server-java)
        project="java"
        project_dir="racal-server-java"
        ;;
    go|racal-server-go)
        project="go"
        project_dir="racal-server-go"
        ;;
    *)
        echo "不支持的项目：$requested_project" >&2
        usage >&2
        exit 2
        ;;
esac

if [[ ! "$requested_tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
    echo "无效的 Docker tag：$requested_tag" >&2
    exit 2
fi

if [[ "$requested_tag" == "$project-"* ]]; then
    image_tag="$requested_tag"
else
    image_tag="${project}-${requested_tag}"
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "未找到 docker，请先安装并启动 Docker。" >&2
    exit 1
fi

if ! docker buildx version >/dev/null 2>&1; then
    echo "未找到 Docker Buildx，请先启用 buildx。" >&2
    exit 1
fi

if [[ "$project" == "java" ]]; then
    if ! command -v mvn >/dev/null 2>&1; then
        echo "Java 镜像需要 Maven 先生成 target/racal-server-java-1.0.0-SNAPSHOT.jar。" >&2
        exit 1
    fi
    mvn -B -f "$ROOT_DIR/racal-server-java/pom.xml" -Dmaven.test.skip=true package
fi

image="${REGISTRY_REPOSITORY}:${image_tag}"
echo "构建并推送 ${image} (${PLATFORMS})"
docker buildx build \
    --platform "$PLATFORMS" \
    --tag "$image" \
    --push \
    "$ROOT_DIR/$project_dir"
