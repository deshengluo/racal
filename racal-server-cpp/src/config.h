#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace racal {

// 服务级配置。默认值由 racal-server-cpp 公开文档和 config.sample.ini 固定。
struct Config {
    std::string host = "0.0.0.0";
    uint16_t port = 10081;
    std::optional<uint16_t> port_override;
    std::chrono::nanoseconds frame_timeout = std::chrono::seconds(60);
    std::size_t head_length = 0;
    std::size_t max_connections = 4096;
    std::size_t write_buffer_high_bytes = 65536;
    std::map<std::string, std::string> master_keys = {
        {"000", "24b37c90da6b0d5f41ab4ba010c08366"},
        {"001", "0774b1098bc8cc23b3949779d02ecedc"},
        {"002", "8a1f2c3d4e5f60718293a4b5c6d7e8f9"},
        {"003", "b7589672dfbf5ef16eb032ae2a580e27"},
        {"008", "48b6cfd4f9a75497262383990e329ab9"},
        {"00A", "1fb97b970cbc38ba283c1b865ad5ded0"},
    };
    bool server_enabled = true;
    std::size_t backlog = 1024;
    bool reuse_address = true;
    bool tcp_no_delay = true;
    // logging.level；trace/debug/info/warn/error/off，默认 info。
    std::string log_level = "info";
    // server.worker-id，默认 2，合法范围 0–1023。
    int64_t snowflake_worker_id = 2;
    bool debug = false;

    // 优先使用端口覆盖值，否则使用 server.port。
    uint16_t listenerPort() const;
};

enum class Action {
    Run,
    Help,
    Version,
};

struct LoadResult {
    Action action = Action::Run;
    Config config;
};

// 解析命令行、环境变量和 INI 配置文件。优先级：
// 内置默认值 < INI 配置文件 < 环境变量 < 命令行。
// 配置文件由 --config 或 RACAL_CONFIG 显式指定，不自动发现。
LoadResult loadConfig(int argc, char** argv);

std::string helpText();
std::string versionText();

// 供测试直接解析单个配置键，例如 server.host、server.worker-id。
void applyConfigProperty(Config& config, const std::string& key, const std::string& value);
std::chrono::nanoseconds parseDuration(const std::string& text);

}  // namespace racal
