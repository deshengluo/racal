#include "config.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <string_view>
#include <vector>

#include "error.h"
#include "keys.h"
#include "protocol.h"

namespace racal {
namespace {

using RawConfig = std::map<std::string, std::string>;

constexpr const char* kFrameTimeoutKey = "server.frame-timeout";

std::string trim(std::string_view input) {
    std::size_t begin = 0;
    std::size_t end = input.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(input[begin])) != 0) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
        --end;
    }
    return std::string(input.substr(begin, end - begin));
}

bool startsWith(const std::string& value, const std::string& prefix) {
    return value.rfind(prefix, 0) == 0;
}

std::string toLower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

std::string toUpper(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::toupper(character));
    });
    return value;
}

bool parseBool(const std::string& value, const std::string& key) {
    const std::string lowered = toLower(trim(value));
    if (lowered == "true" || lowered == "1" || lowered == "yes" || lowered == "on") {
        return true;
    }
    if (lowered == "false" || lowered == "0" || lowered == "no" || lowered == "off") {
        return false;
    }
    throw ConfigError("配置项 " + key + " 不是有效的布尔值");
}

uint64_t parseUnsigned(const std::string& value, const std::string& key) {
    const std::string text = trim(value);
    if (text.empty()) {
        throw ConfigError("配置项 " + key + " 需要无符号整数");
    }
    std::size_t index = 0;
    if (text[0] == '+') {
        index = 1;
    }
    if (index == text.size()) {
        throw ConfigError("配置项 " + key + " 需要无符号整数");
    }
    uint64_t result = 0;
    const char* begin = text.data() + index;
    const char* end = text.data() + text.size();
    const auto parsed = std::from_chars(begin, end, result);
    if (parsed.ec != std::errc() || parsed.ptr != end) {
        throw ConfigError("配置项 " + key + " 需要无符号整数");
    }
    return result;
}

long double parseDecimal(const std::string& text, const std::string& key) {
    try {
        return std::stold(text);
    } catch (const std::exception&) {
        throw ConfigError("配置项 " + key + " 需要数字");
    }
}

// 解析 ISO-8601 时长子集：
// PnDTnHnMnS，大小写不敏感，秒可带小数（. 或 ,），天/时/分不允许小数。
long double parseIsoDuration(const std::string& body, const std::string& key) {
    long double total_ns = 0;
    std::size_t index = 1;  // 跳过 P/p
    bool in_time = false;
    bool saw_component = false;
    bool saw_time_component = false;
    int last_time_rank = -1;  // H=0, M=1, S=2

    while (index < body.size()) {
        const char marker = body[index];
        if (marker == 'T' || marker == 't') {
            if (in_time) {
                throw ConfigError(key + " is not a valid duration");
            }
            in_time = true;
            ++index;
            continue;
        }

        const std::size_t begin = index;
        bool dot = false;
        while (index < body.size()) {
            const char character = body[index];
            if (std::isdigit(static_cast<unsigned char>(character)) != 0) {
                ++index;
                continue;
            }
            if ((character == '.' || character == ',') && !dot) {
                dot = true;
                ++index;
                continue;
            }
            break;
        }
        if (begin == index || index >= body.size()) {
            throw ConfigError(key + " is not a valid duration");
        }
        std::string number_text = body.substr(begin, index - begin);
        std::replace(number_text.begin(), number_text.end(), ',', '.');
        const long double number = parseDecimal(number_text, key);
        const char unit = static_cast<char>(
            std::tolower(static_cast<unsigned char>(body[index++])));
        if (!in_time) {
            if (unit != 'd' || dot) {
                throw ConfigError(key + " is not a valid duration");
            }
            total_ns += number * 86400.0L * 1000000000.0L;
        } else {
            int rank = -1;
            long double multiplier = 0;
            if (unit == 'h') {
                rank = 0;
                multiplier = 3600.0L * 1000000000.0L;
            } else if (unit == 'm') {
                rank = 1;
                multiplier = 60.0L * 1000000000.0L;
            } else if (unit == 's') {
                rank = 2;
                multiplier = 1000000000.0L;
            }
            if (rank < 0 || (dot && rank != 2) || rank <= last_time_rank) {
                throw ConfigError(key + " is not a valid duration");
            }
            last_time_rank = rank;
            saw_time_component = true;
            total_ns += number * multiplier;
        }
        saw_component = true;
    }

    if (!saw_component || (in_time && !saw_time_component)) {
        throw ConfigError(key + " is not a valid duration");
    }
    return total_ns;
}

std::string stripIniComment(const std::string& value) {
    char quote = '\0';
    for (std::size_t index = 0; index < value.size(); ++index) {
        const char character = value[index];
        if (quote != '\0') {
            if (character == quote) {
                quote = '\0';
            }
            continue;
        }
        if (character == '\'' || character == '"') {
            quote = character;
            continue;
        }
        if ((character == '#' || character == ';') &&
            (index == 0 || std::isspace(static_cast<unsigned char>(value[index - 1])) != 0)) {
            return trim(std::string_view(value).substr(0, index));
        }
    }
    return trim(value);
}

std::string unquote(const std::string& value) {
    const std::string text = trim(value);
    if (text.size() >= 2) {
        const char first = text.front();
        const char last = text.back();
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            return text.substr(1, text.size() - 2);
        }
    }
    return text;
}

std::optional<std::string> getEnv(const std::string& name) {
    const char* value = std::getenv(name.c_str());
    if (value == nullptr) {
        return std::nullopt;
    }
    return std::string(value);
}

bool isDebugLevel(const std::string& value) {
    const std::string level = toLower(trim(value));
    return level == "debug" || level == "trace";
}

void setRaw(RawConfig& raw, const std::string& key, const std::string& value) {
    raw[key] = value;
}

void applyIniLine(RawConfig& raw, std::string& section, const std::string& line) {
    const std::string text = trim(line);
    if (text.empty() || text.front() == '#' || text.front() == ';') {
        return;
    }

    if (text.front() == '[') {
        const std::size_t close = text.find(']');
        if (close == std::string::npos) {
            throw ConfigError("INI 配置节缺少 ']': " + text);
        }
        const std::string rest = trim(std::string_view(text).substr(close + 1));
        if (!rest.empty() && rest.front() != '#' && rest.front() != ';') {
            throw ConfigError("INI 配置节后存在多余内容: " + text);
        }
        section = toLower(trim(std::string_view(text).substr(1, close - 1)));
        if (section.empty()) {
            throw ConfigError("INI 配置节不能为空");
        }
        return;
    }

    if (section.empty()) {
        throw ConfigError("INI 配置项必须位于配置节内: " + text);
    }

    const std::size_t equals = text.find('=');
    if (equals == std::string::npos) {
        throw ConfigError("INI 配置项缺少 '=': " + text);
    }
    std::string key = trim(std::string_view(text).substr(0, equals));
    if (key.empty()) {
        throw ConfigError("INI 配置项名称不能为空");
    }
    const std::string value = unquote(stripIniComment(text.substr(equals + 1)));
    // 主密钥类型保留大写（如 00A），其余配置键统一小写。
    key = section == "master_keys" ? toUpper(key) : toLower(key);
    setRaw(raw, section + "." + key, value);
}

void applyIniFile(RawConfig& raw, const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw ConfigError("无法读取配置文件: " + path);
    }
    std::string content((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (content.size() >= 3 && static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.erase(0, 3);
    }

    std::string section;
    std::string line;
    std::istringstream stream(content);
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        applyIniLine(raw, section, line);
    }
}

std::vector<std::string> collectConfigPaths(const std::vector<std::string>& args) {
    std::vector<std::string> paths;
    if (const auto value = getEnv("RACAL_CONFIG")) {
        const std::string path = trim(*value);
        if (!path.empty()) {
            paths.push_back(path);
        }
    }

    for (std::size_t index = 0; index < args.size(); ++index) {
        const std::string& argument = args[index];
        if (argument == "--config") {
            if (index + 1 >= args.size() || startsWith(args[index + 1], "--")) {
                throw ConfigError("--config 需要配置文件路径");
            }
            paths.push_back(args[++index]);
        } else if (startsWith(argument, "--config=")) {
            const std::string path = trim(argument.substr(std::string("--config=").size()));
            if (path.empty()) {
                throw ConfigError("--config 需要配置文件路径");
            }
            paths.push_back(path);
        }
    }
    return paths;
}

void applyEnvironment(RawConfig& raw) {
    struct Entry {
        const char* key;
        const char* name;
    };
    const Entry entries[] = {
        {"server.host", "RACAL_HOST"},
        {"server.port", "RACAL_PORT"},
        {"server.enabled", "RACAL_ENABLED"},
        {"server.backlog", "RACAL_BACKLOG"},
        {"server.reuse-address", "RACAL_REUSE_ADDRESS"},
        {"server.tcp-no-delay", "RACAL_TCP_NO_DELAY"},
        {"server.port-override", "RACAL_PORT_OVERRIDE"},
        {"server.frame-timeout", "RACAL_FRAME_TIMEOUT"},
        {"server.head-length", "RACAL_HEAD_LENGTH"},
        {"server.max-connections", "RACAL_MAX_CONNECTIONS"},
        {"server.write-buffer-high-bytes", "RACAL_WRITE_BUFFER_HIGH_BYTES"},
        {"server.worker-id", "RACAL_WORKER_ID"},
        {"logging.level", "RACAL_LOG_LEVEL"},
    };
    for (const Entry& entry : entries) {
        if (const auto value = getEnv(entry.name)) {
            setRaw(raw, entry.key, *value);
        }
    }

    // 六项主密钥是各实现共用的部署术语，继续使用 HSM_MASTER_KEY_<类型>。
    for (const std::string_view type : MASTER_KEY_TYPES) {
        const std::string name = "HSM_MASTER_KEY_" + std::string(type);
        if (const auto value = getEnv(name)) {
            setRaw(raw, "master_keys." + std::string(type), *value);
        }
    }
}

const std::string* cliConfigKey(const std::string& name) {
    static const std::map<std::string, std::string> keys = {
        {"host", "server.host"},
        {"port", "server.port"},
        {"enabled", "server.enabled"},
        {"backlog", "server.backlog"},
        {"reuse-address", "server.reuse-address"},
        {"tcp-no-delay", "server.tcp-no-delay"},
        {"port-override", "server.port-override"},
        {"frame-timeout", "server.frame-timeout"},
        {"head-length", "server.head-length"},
        {"max-connections", "server.max-connections"},
        {"write-buffer-high-bytes", "server.write-buffer-high-bytes"},
        {"worker-id", "server.worker-id"},
        {"log-level", "logging.level"},
    };
    const auto found = keys.find(name);
    return found == keys.end() ? nullptr : &found->second;
}

void applyMasterKeyOption(RawConfig& raw, const std::string& value) {
    const std::size_t separator = value.find('=');
    if (separator == std::string::npos || separator == 0 || separator + 1 >= value.size()) {
        throw ConfigError("--master-key 需要 <类型>=<十六进制>，例如 000=0123...");
    }
    const std::string type = toUpper(trim(std::string_view(value).substr(0, separator)));
    const std::string key = trim(value.substr(separator + 1));
    if (std::find(MASTER_KEY_TYPES.begin(), MASTER_KEY_TYPES.end(), type) ==
        MASTER_KEY_TYPES.end()) {
        throw ConfigError("未知主密钥类型: " + type);
    }
    setRaw(raw, "master_keys." + type, key);
}

void applyCommandLine(RawConfig& raw, const std::vector<std::string>& args) {
    std::size_t index = 0;
    while (index < args.size()) {
        const std::string& argument = args[index];
        if (argument == "--config") {
            ++index;
            if (index < args.size()) {
                ++index;
            }
            continue;
        }
        if (startsWith(argument, "--config=")) {
            ++index;
            continue;
        }
        if (argument == "--help" || argument == "-h" || argument == "--version" ||
            argument == "-V") {
            ++index;
            continue;
        }
        if (argument == "--debug") {
            setRaw(raw, "logging.level", "DEBUG");
            ++index;
            continue;
        }
        if (!startsWith(argument, "--")) {
            throw ConfigError("无法识别的参数: " + argument);
        }

        std::string name;
        std::string value;
        const std::size_t equals = argument.find('=');
        if (equals != std::string::npos) {
            name = argument.substr(2, equals - 2);
            value = argument.substr(equals + 1);
        } else {
            name = argument.substr(2);
            if (index + 1 < args.size() && !startsWith(args[index + 1], "--")) {
                value = args[++index];
            } else {
                value = "true";
            }
        }

        if (name == "debug") {
            if (parseBool(value, name)) {
                setRaw(raw, "logging.level", "DEBUG");
            }
        } else if (name == "master-key") {
            applyMasterKeyOption(raw, value);
        } else if (const std::string* key = cliConfigKey(name)) {
            setRaw(raw, *key, value);
        } else {
            throw ConfigError("未知选项: --" + name);
        }
        ++index;
    }
}

void validateConfig(Config& config) {
    if (config.host.empty()) {
        throw ConfigError("server.host must be set");
    }
    if (config.frame_timeout <= std::chrono::nanoseconds::zero()) {
        throw ConfigError("server.frame-timeout must be positive");
    }
    if (config.head_length > MAX_HEAD_LENGTH) {
        throw ConfigError("server.head-length is outside the supported frame range");
    }
    if (config.max_connections == 0) {
        throw ConfigError("server.max-connections must be positive");
    }
    if (config.write_buffer_high_bytes < 1024) {
        throw ConfigError("server.write-buffer-high-bytes must be at least 1024");
    }
    if (config.snowflake_worker_id < 0 || config.snowflake_worker_id > 1023) {
        throw ConfigError("server.worker-id must be between 0 and 1023");
    }

    config.log_level = toLower(trim(config.log_level));
    if (config.log_level.empty()) {
        config.log_level = "info";
    }
    if (config.log_level != "trace" && config.log_level != "debug" &&
        config.log_level != "info" && config.log_level != "warn" &&
        config.log_level != "error" && config.log_level != "off") {
        throw ConfigError("logging.level must be one of trace, debug, info, warn, error, off");
    }
    config.debug = isDebugLevel(config.log_level);

    // 通过构造提供器完成六个主密钥的长度与十六进制校验。
    ConfiguredMasterKeyProvider validation(config.master_keys);
    (void)validation;
}

}  // namespace

uint16_t Config::listenerPort() const {
    return port_override.value_or(port);
}

std::chrono::nanoseconds parseDuration(const std::string& text) {
    const std::string body = trim(text);
    if (body.empty()) {
        throw ConfigError(std::string(kFrameTimeoutKey) + " must be positive");
    }
    bool negative = false;
    std::string value = body;
    if (value.front() == '+' || value.front() == '-') {
        negative = value.front() == '-';
        value.erase(0, 1);
    }
    if (value.empty()) {
        throw ConfigError(std::string(kFrameTimeoutKey) + " is not a valid duration");
    }

    long double total_ns = 0;
    if (value.front() == 'P' || value.front() == 'p') {
        total_ns = parseIsoDuration(value, kFrameTimeoutKey);
    } else {
        // 简单格式：整数 + 可选单位（ns/us/ms/s/m/h/d），不带单位按毫秒。
        std::size_t index = 0;
        while (index < value.size() &&
               std::isdigit(static_cast<unsigned char>(value[index])) != 0) {
            ++index;
        }
        if (index == 0) {
            throw ConfigError(std::string(kFrameTimeoutKey) + " is not a valid duration");
        }
        const long double number = parseDecimal(value.substr(0, index), kFrameTimeoutKey);
        const std::string unit = toLower(value.substr(index));
        if (!unit.empty() && (unit.size() > 2 ||
                              !std::all_of(unit.begin(), unit.end(), [](unsigned char character) {
                                  return std::isalpha(character) != 0;
                              }))) {
            throw ConfigError(std::string(kFrameTimeoutKey) + " is not a valid duration");
        }
        long double multiplier = 0;
        if (unit.empty() || unit == "ms") {
            multiplier = 1000000.0L;
        } else if (unit == "ns") {
            multiplier = 1.0L;
        } else if (unit == "us") {
            multiplier = 1000.0L;
        } else if (unit == "s") {
            multiplier = 1000000000.0L;
        } else if (unit == "m") {
            multiplier = 60.0L * 1000000000.0L;
        } else if (unit == "h") {
            multiplier = 3600.0L * 1000000000.0L;
        } else if (unit == "d") {
            multiplier = 86400.0L * 1000000000.0L;
        } else {
            throw ConfigError(std::string(kFrameTimeoutKey) + " is not a valid duration");
        }
        total_ns = number * multiplier;
    }

    if (negative) {
        total_ns = -total_ns;
    }
    if (total_ns <= 0) {
        throw ConfigError(std::string(kFrameTimeoutKey) + " must be positive");
    }
    const long double maximum = static_cast<long double>(std::numeric_limits<int64_t>::max());
    if (total_ns > maximum) {
        throw ConfigError(std::string(kFrameTimeoutKey) + " is outside the supported range");
    }
    return std::chrono::nanoseconds(static_cast<int64_t>(total_ns));
}

void applyConfigProperty(Config& config, const std::string& key, const std::string& value) {
    if (key == "server.host") {
        config.host = trim(value);
    } else if (key == "server.port") {
        const uint64_t port = parseUnsigned(value, key);
        if (port > 65535) {
            throw ConfigError("server.port must be between 0 and 65535");
        }
        config.port = static_cast<uint16_t>(port);
    } else if (key == "server.port-override") {
        const uint64_t port = parseUnsigned(value, key);
        if (port > 65535) {
            throw ConfigError(key + " must be between 0 and 65535");
        }
        config.port_override = static_cast<uint16_t>(port);
    } else if (key == "server.enabled") {
        config.server_enabled = parseBool(value, key);
    } else if (key == "server.backlog") {
        const uint64_t backlog = parseUnsigned(value, key);
        if (backlog > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            throw ConfigError("server.backlog is outside the supported range");
        }
        config.backlog = static_cast<std::size_t>(backlog);
    } else if (key == "server.reuse-address") {
        config.reuse_address = parseBool(value, key);
    } else if (key == "server.tcp-no-delay") {
        config.tcp_no_delay = parseBool(value, key);
    } else if (key == "server.frame-timeout") {
        config.frame_timeout = parseDuration(value);
    } else if (key == "server.head-length") {
        const uint64_t length = parseUnsigned(value, key);
        if (length > MAX_HEAD_LENGTH) {
            throw ConfigError("server.head-length is outside the supported frame range");
        }
        config.head_length = static_cast<std::size_t>(length);
    } else if (key == "server.max-connections") {
        const uint64_t count = parseUnsigned(value, key);
        if (count == 0) {
            throw ConfigError("server.max-connections must be positive");
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            throw ConfigError("server.max-connections is outside the supported range");
        }
        config.max_connections = static_cast<std::size_t>(count);
    } else if (key == "server.write-buffer-high-bytes") {
        const uint64_t size = parseUnsigned(value, key);
        if (size < 1024) {
            throw ConfigError("server.write-buffer-high-bytes must be at least 1024");
        }
        if (size > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            throw ConfigError("server.write-buffer-high-bytes is outside the supported range");
        }
        config.write_buffer_high_bytes = static_cast<std::size_t>(size);
    } else if (key == "logging.level") {
        config.log_level = toLower(trim(value));
    } else if (key == "server.worker-id") {
        const uint64_t worker = parseUnsigned(value, key);
        if (worker > 1023) {
            throw ConfigError("server.worker-id must be between 0 and 1023");
        }
        config.snowflake_worker_id = static_cast<int64_t>(worker);
    } else if (startsWith(key, "master_keys.")) {
        std::string type = key.substr(std::string("master_keys.").size());
        type = toUpper(type);
        for (const std::string_view required : MASTER_KEY_TYPES) {
            if (type == required) {
                config.master_keys[type] = trim(value);
                return;
            }
        }
        throw ConfigError("未知主密钥类型: " + type);
    } else {
        throw ConfigError("未知配置项: " + key);
    }
}

LoadResult loadConfig(int argc, char** argv) {
    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc > 0 ? argc - 1 : 0));
    for (int index = 1; index < argc; ++index) {
        args.emplace_back(argv[index]);
    }

    for (const std::string& argument : args) {
        if (argument == "--help" || argument == "-h") {
            return {Action::Help, Config{}};
        }
        if (argument == "--version" || argument == "-V") {
            return {Action::Version, Config{}};
        }
    }

    RawConfig raw;
    for (const std::string& path : collectConfigPaths(args)) {
        applyIniFile(raw, path);
    }
    applyEnvironment(raw);
    applyCommandLine(raw, args);

    Config config;
    for (const auto& [key, value] : raw) {
        applyConfigProperty(config, key, value);
    }
    validateConfig(config);
    return {Action::Run, config};
}

std::string versionText() {
    return "racal-server-cpp " RACAL_CPP_VERSION;
}

std::string helpText() {
    return
        "racal-server-cpp " RACAL_CPP_VERSION "\n"
        "\n"
        "用法: racal-server-cpp [选项]\n"
        "\n"
        "选项:\n"
        "  --config <路径>                  读取 INI 配置文件，可重复\n"
        "  --host <地址>                    监听地址（默认 0.0.0.0）\n"
        "  --port <端口>                    监听端口（默认 10081）\n"
        "  --enabled <布尔>                 是否打开 TCP 监听（默认 true）\n"
        "  --backlog <数量>                 监听 backlog（默认 1024）\n"
        "  --reuse-address <布尔>           SO_REUSEADDR（默认 true）\n"
        "  --tcp-no-delay <布尔>            已接入连接的 TCP_NODELAY（默认 true）\n"
        "  --port-override <端口>           racal 监听器端口覆盖\n"
        "  --frame-timeout <时长>           每轮读写绝对期限（默认 60s）\n"
        "  --head-length <字节数>           原始报文头长度（默认 0）\n"
        "  --max-connections <数量>         活动连接上限（默认 4096）\n"
        "  --write-buffer-high-bytes <字节> 写队列高水位（默认 65536）\n"
        "  --worker-id <0-1023>             Snowflake worker（默认 2）\n"
        "  --log-level <级别>               日志级别：trace/debug/info/warn/error/off（默认 info）\n"
        "  --master-key <类型>=<十六进制>   覆盖主密钥，例如 000=0123...\n"
        "  --debug                          打开 DEBUG 日志\n"
        "  -h, --help                       显示帮助\n"
        "  -V, --version                    显示版本\n"
        "\n"
        "环境变量:\n"
        "  RACAL_CONFIG、RACAL_HOST、RACAL_PORT、RACAL_ENABLED、RACAL_BACKLOG、\n"
        "  RACAL_REUSE_ADDRESS、RACAL_TCP_NO_DELAY、RACAL_PORT_OVERRIDE、\n"
        "  RACAL_FRAME_TIMEOUT、RACAL_HEAD_LENGTH、RACAL_MAX_CONNECTIONS、\n"
        "  RACAL_WRITE_BUFFER_HIGH_BYTES、RACAL_WORKER_ID、RACAL_LOG_LEVEL、\n"
        "  HSM_MASTER_KEY_000、HSM_MASTER_KEY_001、HSM_MASTER_KEY_002、\n"
        "  HSM_MASTER_KEY_003、HSM_MASTER_KEY_008、HSM_MASTER_KEY_00A。\n"
        "\n"
        "配置优先级：内置默认值 < INI 配置文件 < 环境变量 < 命令行。\n"
        "INI 分节为 [server]、[logging] 和 [master_keys]，示例见 config.sample.ini。\n";
}

}  // namespace racal
