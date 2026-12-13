# Racal

支付联调用的 TCP 加密机仿真服务。Java、Rust、C++、Go 各自可运行。镜像和后台进程见 [部署](DEPLOY.md)。

## 开发启动

在根目录运行 `./dev.sh java`、`./dev.sh rust`、`./dev.sh cpp` 或 `./dev.sh go`。默认监听 `0.0.0.0:10081`，同端口择一启动。

| 实现 | 环境 | 配置入口 |
| --- | --- | --- |
| Java | JDK 21、Maven、[LDS 依赖](racal-server-java/pom.xml) | [application.yml](racal-server-java/src/main/resources/application.yml)，开发启动启用 `dev` profile |
| Rust | Rust 1.85+、Cargo | [config.sample.toml](racal-server-rust/config.sample.toml)，由开发脚本传给 `--config` |
| C++ | Linux、macOS 或 WSL，CMake 3.20+、C++20 | [config.sample.ini](racal-server-cpp/config.sample.ini)，用 `--config` 或 `RACAL_CONFIG` 加载；开发脚本增量构建并开启 DEBUG |
| Go | Go 1.23+ | [config.json](racal-server-go/config.json)，默认从当前目录加载，可用 `--config` 或 `RACAL_CONFIG` 指定；开发脚本启用 `dev` profile |

Rust、C++、Go 的配置按默认值、文件、环境变量、命令行依次覆盖。运行对应产物的 `--help` 查看可用参数。默认每轮时限 60 秒，连接上限 4096，原始头 0 字节。

```sh
python3 racal-server-java/scripts/handshake.py 127.0.0.1 10081
python3 racal-client-gui/racal_client_gui.py
```

握手脚本适用于四套服务，要求原始头长度为 0，预期返回 `ND00`。调试器需要 Python 3.10+ 和 Tkinter，默认连接 `127.0.0.1:10081`，自动加长度前缀。原始头长度须与服务一致。[报文样例](racal-client-gui/examples.json)中的工作密钥密文须与服务使用的主密钥匹配。

## 共用协议

```text
请求 [2 字节大端长度][可选原始头][2 字节命令码][指令体]
响应 [2 字节大端长度][原样回显头][2 字节响应码][2 字节 ASCII 状态][结果]
```

- 长度只计负载，范围 1–32767。长度无效、EOF 半帧、命令码不全或响应超长时关闭连接。
- 响应码首字节不变，第二字节加一并按字节回绕。成功返回 `00`。未知指令、字段或算法错误返回 `15`，结果为空，连接保持。
- 单连接支持拆包、粘包和顺序应答。每轮读写共用绝对期限，分片不会续期。Java、C++、Go 使用写队列水位控制背压，Rust 写完当前应答再读取下一帧。

| 类别 | 指令 |
| --- | --- |
| 握手、心跳 | `NC`、`NO`；`00024e43` → `00044e443030` |
| DES/3DES 密钥 | `A0` 生成、`A6` 导入、`A8` 导出到 ZMK、`IA` 生成 ZPK、`FI` 生成 ZEK/ZAK、`HC` TMK 下生成 TPK/TMK、`HA` TMK 下生成 TAK |
| PIN Block | `CA` TPK(`002`) 转 ZPK(`001`)、`CC` ZPK 转 ZPK（均校验 ISO-0/ISO-1 与 12 位 PAN） |
| MAC | `MS` 分块 CBC-MAC/X9.19、`M6` 通用 MAC 生成、`M8` 通用 MAC 分离校验（失败仅返回 `M915`） |
| 数据加解密 | `M0` ZEK(`00A`) ECB/CBC 加密、`M2` ZEK(`00A`) ECB/CBC 解密、`E0` 单步 ECB 加解密扩展 |

POSP 线下收单完整接入规范、主密钥域（`000`–`00A`，共 6 个主密钥类型：`000` ZMK/LMK、`001` ZPK、`002` TMK/TPK/PVK、`003` TAK、`008` ZAK、`00A` ZEK）与联调闭环见 [POSP 加密机接入规范](docs/posp-hsm-integration.md)。

DES 与双长度 3DES 的分组原语使用 ECB/NoPadding，密钥依次为 8、16 字节。字段约束与填充见指令处理器和测试。

## 源码与测试入口

| 实现 | 入口 / TCP | 帧 / 指令 / 密码 | 测试 |
| --- | --- | --- | --- |
| Java | [RacalApplication](racal-server-java/src/main/java/lds/racal/RacalApplication.java)、[netty/](racal-server-java/src/main/java/lds/racal/netty) | [protocol/](racal-server-java/src/main/java/lds/racal/protocol)、[command/](racal-server-java/src/main/java/lds/racal/command)、[crypto/](racal-server-java/src/main/java/lds/racal/crypto) | [src/test/java/lds/racal/](racal-server-java/src/test/java/lds/racal) |
| Rust | [main.rs](racal-server-rust/src/main.rs)、[server.rs](racal-server-rust/src/server.rs) | [protocol.rs](racal-server-rust/src/protocol.rs)、[commands/](racal-server-rust/src/commands)、[crypto.rs](racal-server-rust/src/crypto.rs) | [tests/](racal-server-rust/tests)、模块内联测试 |
| C++ | [main.cpp](racal-server-cpp/src/main.cpp)、[server.cpp](racal-server-cpp/src/server.cpp) | [protocol.cpp](racal-server-cpp/src/protocol.cpp)、[dispatcher.cpp](racal-server-cpp/src/dispatcher.cpp)、[commands/](racal-server-cpp/src/commands)、[crypto.cpp](racal-server-cpp/src/crypto.cpp) | [tests/](racal-server-cpp/tests) |
| Go | [main.go](racal-server-go/cmd/racal-server-go/main.go)、[internal/server/](racal-server-go/internal/server) | [protocol/](racal-server-go/internal/protocol)、[command/](racal-server-go/internal/command)、[crypto/](racal-server-go/internal/crypto) | `internal/` 各包的 `*_test.go` |

修改共用协议时，检查四套服务和 [调试器](racal-client-gui/racal_client_gui.py)的收发解析。

## 验证

```sh
mvn -f racal-server-java/pom.xml verify

(cd racal-server-rust && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked)
(cd racal-server-rust && cargo build --release --locked && python3 scripts/tcp-smoke.py)

cmake -S racal-server-cpp -B racal-server-cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build racal-server-cpp/build -j
ctest --test-dir racal-server-cpp/build --output-on-failure

go -C racal-server-go vet ./...
go -C racal-server-go test -race ./...
go -C racal-server-go build -o bin/racal-server-go ./cmd/racal-server-go
racal-server-go/scripts/smoke.sh

# 使用已构建的 Java JAR 对照 TCP 响应。随机指令比较响应码、状态和长度。
python3 racal-server-cpp/tests/compat_compare.py
python3 racal-server-cpp/tests/compat_compare.py --go-bin racal-server-go/bin/racal-server-go
python3 racal-server-cpp/tests/compat_compare.py --rust-bin racal-server-rust/target/release/racal-server-rust
```
