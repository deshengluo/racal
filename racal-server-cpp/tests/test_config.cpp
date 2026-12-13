#include "config.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "error.h"
#include "keys.h"
#include "test_framework.h"

namespace {

racal::LoadResult load(const std::vector<std::string>& arguments) {
    std::vector<std::string> storage = arguments;
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>("racal-server-cpp"));
    for (std::string& argument : storage) {
        argv.push_back(argument.data());
    }
    return racal::loadConfig(static_cast<int>(argv.size()), argv.data());
}

struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& name) {
#if defined(_WIN32)
        const std::string suffix = "0";
#else
        const std::string suffix = std::to_string(::getpid());
#endif
        path = std::filesystem::temp_directory_path() /
               ("racal-cpp-" + name + "-" + suffix);
        std::filesystem::remove_all(path);
        std::filesystem::create_directories(path);
    }

    ~TempDir() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }

    std::filesystem::path file(const std::string& name) const { return path / name; }

    void write(const std::string& name, const std::string& content) const {
        std::ofstream output(file(name), std::ios::binary | std::ios::trunc);
        output << content;
    }
};

class EnvGuard {
public:
    EnvGuard() = default;
    ~EnvGuard() {
        for (const auto& [name, value] : saved_) {
#if defined(_WIN32)
            _putenv_s(name.c_str(), value ? value->c_str() : "");
#else
            if (value) {
                ::setenv(name.c_str(), value->c_str(), 1);
            } else {
                ::unsetenv(name.c_str());
            }
#endif
        }
    }

    void set(const std::string& name, const std::string& value) {
        remember(name);
#if defined(_WIN32)
        _putenv_s(name.c_str(), value.c_str());
#else
        ::setenv(name.c_str(), value.c_str(), 1);
#endif
    }

    void unset(const std::string& name) {
        remember(name);
#if defined(_WIN32)
        _putenv_s(name.c_str(), "");
#else
        ::unsetenv(name.c_str());
#endif
    }

private:
    void remember(const std::string& name) {
        for (const auto& entry : saved_) {
            if (entry.first == name) {
                return;
            }
        }
#if defined(_WIN32)
        saved_.push_back({name, std::nullopt});
#else
        const char* value = std::getenv(name.c_str());
        saved_.push_back({name, value ? std::optional<std::string>(value) : std::nullopt});
#endif
    }

    std::vector<std::pair<std::string, std::optional<std::string>>> saved_;
};

void clearRuntimeEnvironment(EnvGuard& environment) {
    const char* names[] = {
        "RACAL_CONFIG",      "RACAL_HOST",        "RACAL_PORT",
        "RACAL_ENABLED",     "RACAL_BACKLOG",     "RACAL_REUSE_ADDRESS",
        "RACAL_TCP_NO_DELAY", "RACAL_PORT_OVERRIDE", "RACAL_FRAME_TIMEOUT",
        "RACAL_HEAD_LENGTH", "RACAL_MAX_CONNECTIONS", "RACAL_WRITE_BUFFER_HIGH_BYTES",
        "RACAL_WORKER_ID",   "RACAL_LOG_LEVEL",
        "HSM_MASTER_KEY_000", "HSM_MASTER_KEY_001", "HSM_MASTER_KEY_002",
        "HSM_MASTER_KEY_003", "HSM_MASTER_KEY_008", "HSM_MASTER_KEY_00A",
        "NETTY_SERVER_HOST", "NETTY_SERVER_PORT", "NETTY_SERVER_BACKLOG",
        "HSM_HEAD_LENGTH",   "SPRING_PROFILES_ACTIVE",
    };
    for (const char* name : names) {
        environment.unset(name);
    }
}

}  // namespace

TEST(defaults_match_documented_configuration) {
    racal::Config config;
    REQUIRE_EQ(config.host, std::string("0.0.0.0"));
    REQUIRE_EQ(config.port, uint16_t(10081));
    REQUIRE_EQ(config.frame_timeout, std::chrono::seconds(60));
    REQUIRE_EQ(config.head_length, std::size_t(0));
    REQUIRE_EQ(config.max_connections, std::size_t(4096));
    REQUIRE_EQ(config.write_buffer_high_bytes, std::size_t(65536));
    REQUIRE_EQ(config.backlog, std::size_t(1024));
    REQUIRE(config.server_enabled);
    REQUIRE(config.reuse_address);
    REQUIRE(config.tcp_no_delay);
    REQUIRE_EQ(config.log_level, std::string("info"));
    REQUIRE_EQ(config.snowflake_worker_id, int64_t(2));
    REQUIRE_EQ(config.master_keys.at("000"),
               std::string("24b37c90da6b0d5f41ab4ba010c08366"));
    REQUIRE_EQ(config.master_keys.at("00A"),
               std::string("1fb97b970cbc38ba283c1b865ad5ded0"));
    REQUIRE(!config.debug);
}

TEST(duration_parsing_supports_simple_and_iso_values) {
    REQUIRE_EQ(racal::parseDuration("60s"), std::chrono::seconds(60));
    REQUIRE_EQ(racal::parseDuration("800ms"), std::chrono::milliseconds(800));
    REQUIRE_EQ(racal::parseDuration("5s"), std::chrono::seconds(5));
    REQUIRE_EQ(racal::parseDuration("1m"), std::chrono::minutes(1));
    REQUIRE_EQ(racal::parseDuration("PT1M"), std::chrono::minutes(1));
    REQUIRE_EQ(racal::parseDuration("PT0.8S"), std::chrono::milliseconds(800));
    REQUIRE_EQ(racal::parseDuration("1500"), std::chrono::milliseconds(1500));
    REQUIRE_EQ(racal::parseDuration("60S"), std::chrono::seconds(60));
    REQUIRE_EQ(racal::parseDuration("60MS"), std::chrono::milliseconds(60));
    REQUIRE_EQ(racal::parseDuration("1H"), std::chrono::hours(1));
    REQUIRE_EQ(racal::parseDuration("1D"), std::chrono::hours(24));
    REQUIRE_EQ(racal::parseDuration("1US"), std::chrono::microseconds(1));
    REQUIRE_EQ(racal::parseDuration("1NS"), std::chrono::nanoseconds(1));
    REQUIRE_EQ(racal::parseDuration("PT1,5S"), std::chrono::milliseconds(1500));
    REQUIRE_EQ(racal::parseDuration("pt1h30m"), std::chrono::minutes(90));
    REQUIRE_EQ(racal::parseDuration("P2D"), std::chrono::hours(48));
    REQUIRE_EQ(racal::parseDuration("PT1.S"), std::chrono::seconds(1));

    bool failed = false;
    try {
        racal::parseDuration("abc");
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);

    failed = false;
    try {
        racal::parseDuration("0s");
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);

    // 简单格式只接受整数，ISO 小数只允许秒。
    for (const char* invalid : {"1.5s", "P1.5D", "PT1.5H", "PT", "P", "PT1DT", "1sec"}) {
        failed = false;
        try {
            racal::parseDuration(invalid);
        } catch (const racal::ConfigError&) {
            failed = true;
        }
        REQUIRE(failed);
    }
}

TEST(configuration_properties_apply_and_validate) {
    racal::Config config;
    racal::applyConfigProperty(config, "server.host", "127.0.0.1");
    racal::applyConfigProperty(config, "server.port", "12345");
    racal::applyConfigProperty(config, "server.enabled", "false");
    racal::applyConfigProperty(config, "server.backlog", "64");
    racal::applyConfigProperty(config, "server.reuse-address", "false");
    racal::applyConfigProperty(config, "server.tcp-no-delay", "false");
    racal::applyConfigProperty(config, "server.port-override", "12081");
    racal::applyConfigProperty(config, "server.frame-timeout", "800ms");
    racal::applyConfigProperty(config, "server.head-length", "4");
    racal::applyConfigProperty(config, "server.max-connections", "2");
    racal::applyConfigProperty(config, "server.write-buffer-high-bytes", "1024");
    racal::applyConfigProperty(config, "logging.level", "DEBUG");
    racal::applyConfigProperty(config, "server.worker-id", "765");

    REQUIRE_EQ(config.host, std::string("127.0.0.1"));
    REQUIRE_EQ(config.port, uint16_t(12345));
    REQUIRE_EQ(config.listenerPort(), uint16_t(12081));
    REQUIRE(!config.server_enabled);
    REQUIRE_EQ(config.backlog, std::size_t(64));
    REQUIRE(!config.reuse_address);
    REQUIRE(!config.tcp_no_delay);
    REQUIRE_EQ(config.frame_timeout, std::chrono::milliseconds(800));
    REQUIRE_EQ(config.head_length, std::size_t(4));
    REQUIRE_EQ(config.max_connections, std::size_t(2));
    REQUIRE_EQ(config.write_buffer_high_bytes, std::size_t(1024));
    REQUIRE_EQ(config.log_level, std::string("debug"));
    REQUIRE_EQ(config.snowflake_worker_id, int64_t(765));

    for (const auto& [key, value] :
         std::vector<std::pair<std::string, std::string>>{
             {"server.max-connections", "0"},
             {"server.head-length", "32764"},
             {"server.write-buffer-high-bytes", "1023"},
             {"server.port", "65536"},
             {"server.worker-id", "1024"}}) {
        bool failed = false;
        try {
            racal::applyConfigProperty(config, key, value);
        } catch (const racal::ConfigError&) {
            failed = true;
        }
        REQUIRE(failed);
    }
}

TEST(loads_ini_file_with_sections_and_cli_override) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    TempDir directory("ini");
    directory.write("racal.ini",
                    "[server]\n"
                    "host = 127.0.0.1\n"
                    "port = 19999\n"
                    "port-override = 19998\n"
                    "frame-timeout = 2s\n"
                    "head-length = 4\n"
                    "worker-id = 7\n"
                    "[logging]\n"
                    "level = info\n"
                    "[master_keys]\n"
                    "000 = 000102030405060708090a0b0c0d0e0f\n"
                    "001 = 101112131415161718191a1b1c1d1e1f\n"
                    "002 = 505152535455565758595a5b5c5d5e5f\n"
                    "003 = 202122232425262728292a2b2c2d2e2f\n"
                    "008 = 303132333435363738393a3b3c3d3e3f\n"
                    "00A = 404142434445464748494a4b4c4d4e4f\n");

    const racal::LoadResult loaded =
        load({"--config", directory.file("racal.ini").string(), "--port=20000",
              "--frame-timeout=1500ms", "--log-level=debug"});

    REQUIRE_EQ(loaded.action, racal::Action::Run);
    REQUIRE_EQ(loaded.config.host, std::string("127.0.0.1"));
    REQUIRE_EQ(loaded.config.port, uint16_t(20000));
    REQUIRE_EQ(loaded.config.listenerPort(), uint16_t(19998));
    REQUIRE_EQ(loaded.config.frame_timeout, std::chrono::milliseconds(1500));
    REQUIRE_EQ(loaded.config.head_length, std::size_t(4));
    REQUIRE_EQ(loaded.config.snowflake_worker_id, int64_t(7));
    REQUIRE_EQ(loaded.config.master_keys.at("000"),
               std::string("000102030405060708090a0b0c0d0e0f"));
    REQUIRE(loaded.config.debug);

    const racal::LoadResult overridden =
        load({"--config=" + directory.file("racal.ini").string(),
              "--master-key", "000=ffffffffffffffffffffffffffffffff"});
    REQUIRE_EQ(overridden.config.master_keys.at("000"),
               std::string("ffffffffffffffffffffffffffffffff"));
}

TEST(environment_overrides_file_and_cli_overrides_environment) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    TempDir directory("precedence");
    directory.write("racal.ini",
                    "[server]\n"
                    "host = 127.0.0.1\n"
                    "port = 19999\n"
                    "head-length = 4\n"
                    "[logging]\n"
                    "level = info\n");
    environment.set("RACAL_CONFIG", directory.file("racal.ini").string());
    environment.set("RACAL_PORT", "20001");
    environment.set("RACAL_HEAD_LENGTH", "6");
    environment.set("RACAL_LOG_LEVEL", "debug");
    environment.set("HSM_MASTER_KEY_000", "000102030405060708090a0b0c0d0e0f");

    const racal::LoadResult from_file_and_env = load({});
    REQUIRE_EQ(from_file_and_env.config.host, std::string("127.0.0.1"));
    REQUIRE_EQ(from_file_and_env.config.port, uint16_t(20001));
    REQUIRE_EQ(from_file_and_env.config.head_length, std::size_t(6));
    REQUIRE(from_file_and_env.config.debug);
    REQUIRE_EQ(from_file_and_env.config.master_keys.at("000"),
               std::string("000102030405060708090a0b0c0d0e0f"));

    const racal::LoadResult from_cli =
        load({"--port=20002", "--head-length=7", "--log-level=info", "--worker-id=9"});
    REQUIRE_EQ(from_cli.config.port, uint16_t(20002));
    REQUIRE_EQ(from_cli.config.head_length, std::size_t(7));
    REQUIRE(!from_cli.config.debug);
    REQUIRE_EQ(from_cli.config.snowflake_worker_id, int64_t(9));
}

TEST(canonical_environment_names_apply) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    environment.set("RACAL_HOST", "127.0.0.1");
    environment.set("RACAL_PORT", "20001");
    environment.set("RACAL_ENABLED", "false");
    environment.set("RACAL_BACKLOG", "32");
    environment.set("RACAL_REUSE_ADDRESS", "false");
    environment.set("RACAL_TCP_NO_DELAY", "false");
    environment.set("RACAL_PORT_OVERRIDE", "13081");
    environment.set("RACAL_FRAME_TIMEOUT", "2s");
    environment.set("RACAL_HEAD_LENGTH", "8");
    environment.set("RACAL_MAX_CONNECTIONS", "5");
    environment.set("RACAL_WRITE_BUFFER_HIGH_BYTES", "2048");
    environment.set("RACAL_LOG_LEVEL", "debug");
    environment.set("RACAL_WORKER_ID", "765");

    const racal::Config config = load({}).config;
    REQUIRE_EQ(config.host, std::string("127.0.0.1"));
    REQUIRE_EQ(config.port, uint16_t(20001));
    REQUIRE(!config.server_enabled);
    REQUIRE_EQ(config.backlog, std::size_t(32));
    REQUIRE(!config.reuse_address);
    REQUIRE(!config.tcp_no_delay);
    REQUIRE_EQ(config.listenerPort(), uint16_t(13081));
    REQUIRE_EQ(config.frame_timeout, std::chrono::seconds(2));
    REQUIRE_EQ(config.head_length, std::size_t(8));
    REQUIRE_EQ(config.max_connections, std::size_t(5));
    REQUIRE_EQ(config.write_buffer_high_bytes, std::size_t(2048));
    REQUIRE(config.debug);
    REQUIRE_EQ(config.snowflake_worker_id, int64_t(765));
}

TEST(legacy_java_names_are_not_aliases) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    environment.set("NETTY_SERVER_PORT", "13081");
    environment.set("NETTY_SERVER_HOST", "127.0.0.1");
    environment.set("HSM_HEAD_LENGTH", "8");
    environment.set("SPRING_PROFILES_ACTIVE", "dev");

    const racal::Config config = load({}).config;
    REQUIRE_EQ(config.host, std::string("0.0.0.0"));
    REQUIRE_EQ(config.port, uint16_t(10081));
    REQUIRE_EQ(config.head_length, std::size_t(0));
    REQUIRE(!config.debug);

    bool failed = false;
    try {
        (void)load({"--netty.server.port=13081"});
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);

    TempDir directory("legacy");
    directory.write("legacy.ini", "[netty.server]\nhost = 127.0.0.1\n");
    failed = false;
    try {
        (void)load({"--config", directory.file("legacy.ini").string()});
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);

    directory.write("application.yml", "netty:\n  server:\n    port: 13081\n");
    failed = false;
    try {
        (void)load({"--config", directory.file("application.yml").string()});
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(command_line_debug_and_log_level) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    REQUIRE(load({"--debug"}).config.debug);
    REQUIRE(load({"--log-level=debug"}).config.debug);
    REQUIRE(load({"--log-level=trace"}).config.debug);
    REQUIRE(!load({"--log-level=info"}).config.debug);
    REQUIRE(!load({"--log-level=warn"}).config.debug);
    REQUIRE_EQ(load({"--log-level=warn"}).config.log_level, std::string("warn"));
    REQUIRE_EQ(load({"--log-level=error"}).config.log_level, std::string("error"));
    REQUIRE_EQ(load({"--log-level=off"}).config.log_level, std::string("off"));
    REQUIRE(!load({"--debug", "--log-level=info"}).config.debug);

    bool failed = false;
    try {
        (void)load({"--log-level=verbose"});
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(master_keys_are_validated_at_startup) {
    auto keys = racal::Config{}.master_keys;
    keys["000"] = "0011";
    bool failed = false;
    try {
        racal::ConfiguredMasterKeyProvider provider(keys);
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);

    keys = racal::Config{}.master_keys;
    keys["001"] = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    failed = false;
    try {
        racal::ConfiguredMasterKeyProvider provider(keys);
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(help_and_version_actions) {
    const racal::LoadResult help = load({"--help"});
    REQUIRE_EQ(help.action, racal::Action::Help);
    REQUIRE_EQ(load({"--version"}).action, racal::Action::Version);
    REQUIRE(racal::versionText().find("racal-server-cpp") == 0);
    REQUIRE(racal::helpText().find("--frame-timeout") != std::string::npos);
    REQUIRE(racal::helpText().find("--config") != std::string::npos);
    REQUIRE(racal::helpText().find("RACAL_HOST") != std::string::npos);
    REQUIRE(racal::helpText().find("netty") == std::string::npos);
    REQUIRE(racal::helpText().find("Spring") == std::string::npos);
}

TEST(config_sample_file_is_valid) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
#ifdef RACAL_CPP_SOURCE_DIR
    const std::filesystem::path sample =
        std::filesystem::path(RACAL_CPP_SOURCE_DIR) / "config.sample.ini";
    REQUIRE(std::filesystem::exists(sample));
    const racal::LoadResult loaded = load({"--config", sample.string()});
    REQUIRE_EQ(loaded.action, racal::Action::Run);
    REQUIRE_EQ(loaded.config.host, std::string("0.0.0.0"));
    REQUIRE_EQ(loaded.config.port, uint16_t(10081));
    REQUIRE_EQ(loaded.config.frame_timeout, std::chrono::seconds(60));
    REQUIRE_EQ(loaded.config.snowflake_worker_id, int64_t(2));
    REQUIRE(!loaded.config.debug);
#endif
}

TEST(validation_uses_only_the_merged_effective_value) {
    EnvGuard environment;
    clearRuntimeEnvironment(environment);
    TempDir directory("merge");
    directory.write("racal.ini",
                    "[server]\n"
                    "head-length = 99999\n"
                    "max-connections = 0\n");
    // 低优先级来源非法，但 CLI 有效值最终生效；只校验合并后的最终值。
    const racal::LoadResult loaded =
        load({"--config", directory.file("racal.ini").string(),
              "--head-length=4", "--max-connections=2"});
    REQUIRE_EQ(loaded.config.head_length, std::size_t(4));
    REQUIRE_EQ(loaded.config.max_connections, std::size_t(2));

    bool failed = false;
    try {
        (void)load({"--config", directory.file("racal.ini").string()});
    } catch (const racal::ConfigError&) {
        failed = true;
    }
    REQUIRE(failed);
}
