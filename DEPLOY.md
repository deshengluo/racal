# 部署

主密钥每项 16 字节（32 个十六进制字符）。类型为 `000`（ZMK/LMK）、`001`（ZPK）、`002`（TMK/TPK/PVK）、`003`（TAK）、`008`（ZAK）、`00A`（ZEK）。部署时为六个类型逐一设置下表中的环境变量。

| 实现 | 镜像变量 | 主密钥变量 |
| --- | --- | --- |
| Java | `RACAL_JAVA_IMAGE` | `HSM_MASTER_KEY_<类型>` |
| Rust | `RACAL_RUST_IMAGE` | `HSM_MASTER_KEY_<类型>` |
| C++ | `RACAL_CPP_IMAGE` | `HSM_MASTER_KEY_<类型>` |
| Go | `RACAL_GO_IMAGE` | `RACAL_MASTER_KEY_<类型>` |

## 容器

在项目根目录执行。Java 镜像使用根 [README](README.md#验证) 的 Maven 产物。Rust、C++、Go 在镜像内构建。发布后指定带版本标签或摘要的镜像。密钥可放在项目外权限为 `0600` 的 Compose 环境文件中。

```sh
# 以 C++ 为例，也可替换服务目录和对应的镜像变量
docker build -t registry.example.com/racal/cpp:1.0.0 racal-server-cpp

RACAL_CPP_IMAGE=registry.example.com/racal/cpp:1.0.0 \
  docker compose --env-file /path/to/racal.env \
  -f racal-server-cpp/docker-compose.prod.yml up -d --pull always --wait
```

- `RACAL_BIND_IP` 和 `RACAL_PORT` 控制宿主机地址，默认 `127.0.0.1:10081`。容器健康检查探测 TCP 端口。
- 用 `RACAL_FRAME_TIMEOUT_SECONDS`、`RACAL_HEAD_LENGTH`、`RACAL_MAX_CONNECTIONS` 调整服务配置。
- 资源上限由 `RACAL_<JAVA|RUST|CPP|GO>_{CPUS,MEMORY,PIDS_LIMIT}` 控制。Java 可用 `RACAL_JAVA_TOOL_OPTIONS` 覆盖 JVM 参数。默认值见各服务的 `docker-compose.prod.yml`。

## 本机后台进程

先按 [构建命令](README.md#验证) 生成产物并注入主密钥。Java、C++、Go 各有 `scripts/start.sh [产物] [端口]` 和 `scripts/stop.sh`。Java 用 `HSM_PID_FILE`、`HSM_LOG_FILE` 指定文件，C++ 和 Go 用 `RACAL_PID_FILE`、`RACAL_LOG_FILE`。默认写入当前目录的 `racal.pid`、`racal.log`。

Rust 可运行 `racal-server-rust/target/release/racal-server-rust --config <路径>`。Java 和 C++ 注入合成密钥后可分别运行 `racal-server-java/scripts/smoke-jar.sh`、`racal-server-cpp/scripts/smoke.sh` 检查握手和日志。
