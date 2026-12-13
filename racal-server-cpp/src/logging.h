#pragma once

#include <cstdint>
#include <string>

#if __has_include(<source_location>)
#include <source_location>
#endif

namespace racal::logging {

#if defined(__cpp_lib_source_location) && __cpp_lib_source_location >= 201907L
using SourceLocation = std::source_location;
#define RACAL_CURRENT_SOURCE_LOCATION std::source_location::current()
#else
struct SourceLocation {
    static constexpr SourceLocation current() noexcept { return {}; }
    constexpr std::uint_least32_t line() const noexcept { return 0; }
};
#define RACAL_CURRENT_SOURCE_LOCATION SourceLocation::current()
#endif

enum class Level {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
};

// logging.level；支持 trace/debug/info/warn/error/off，默认 info。
void setLevel(Level level);
Level level();
Level parseLevel(const std::string& text);
bool levelEnabled(Level level);

// 兼容接口：debug/trace 打开逐请求诊断日志。
void setDebug(bool enabled);
bool debugEnabled();

// server.worker-id；默认 2，合法范围 0–1023。
// 必须在服务开始处理请求前调用。
void setWorkerId(int64_t worker_id);
int64_t workerId();

// 生成下一个 Snowflake 请求 ID。generator 异常时抛 racal::SnowflakeError。
std::string nextRequestId();

// 一次解码帧的日志上下文：设置 requestId 和逻辑线程名。
// 析构后恢复之前的上下文，保证 received/outcome 两行使用同一个 ID。
class RequestScope {
public:
    RequestScope();
    ~RequestScope();

    RequestScope(const RequestScope&) = delete;
    RequestScope& operator=(const RequestScope&) = delete;

    const std::string& requestId() const noexcept { return request_id_; }

private:
    std::string request_id_;
    std::string previous_request_id_;
    std::string previous_thread_name_;
    bool had_previous_request_ = false;
    bool had_previous_thread_ = false;
};

void trace(const std::string& message, SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void debug(const std::string& message, SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void info(const std::string& message, SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void warn(const std::string& message, SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void error(const std::string& message, SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);

// 带 logger 名的重载，用于 racal.* 来源标签。
void trace(const std::string& logger, const std::string& message,
           SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void debug(const std::string& logger, const std::string& message,
           SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void info(const std::string& logger, const std::string& message,
          SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void warn(const std::string& logger, const std::string& message,
          SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);
void error(const std::string& logger, const std::string& message,
           SourceLocation loc = RACAL_CURRENT_SOURCE_LOCATION);

// 控制台格式：yyMMdd HH:mm:ss.SSS %5level [requestId thread] logger:line - message
// 时间使用本地时区，行号来自 C++20 std::source_location（不支持时回退为 0）。
std::string formatLine(Level level, const std::string& logger, const std::string& message,
                       const std::string& request_id, const std::string& thread_name,
                       std::uint_least32_t line = 0);

// 兼容既有整数级别调用（0=DEBUG, 1=INFO, 2=WARN, 3=ERROR）。
std::string formatLine(int level, const std::string& logger, const std::string& message,
                       const std::string& request_id, const std::string& thread_name,
                       std::uint_least32_t line = 0);

}  // namespace racal::logging
