#include "logging.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>

#include "error.h"
#include "snowflake.h"

namespace racal::logging {
namespace {

std::atomic<int> g_level{static_cast<int>(Level::Info)};
std::mutex g_mutex;
std::mutex g_snowflake_mutex;
std::unique_ptr<SnowflakeId> g_snowflake;
std::atomic<int64_t> g_worker_id{2};

thread_local std::string t_request_id;
thread_local std::string t_thread_name = "main";
thread_local bool t_has_thread_name = false;

const char* levelText(Level level) {
    switch (level) {
        case Level::Trace:
            return "TRACE";
        case Level::Debug:
            return "DEBUG";
        case Level::Info:
            return " INFO";
        case Level::Warn:
            return " WARN";
        case Level::Error:
        case Level::Off:
        default:
            return "ERROR";
    }
}

Level legacyIntToLevel(int level) {
    switch (level) {
        case -1:
            return Level::Trace;
        case 0:
            return Level::Debug;
        case 1:
            return Level::Info;
        case 2:
            return Level::Warn;
        default:
            return Level::Error;
    }
}

std::string timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto millis =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - seconds).count();
    const std::time_t value = std::chrono::system_clock::to_time_t(now);
    std::tm local{};
#if defined(_WIN32)
    localtime_s(&local, &value);
#else
    localtime_r(&value, &local);
#endif
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%02d%02d%02d %02d:%02d:%02d.%03lld",
                  (local.tm_year + 1900) % 100, local.tm_mon + 1, local.tm_mday,
                  local.tm_hour, local.tm_min, local.tm_sec, static_cast<long long>(millis));
    return buffer;
}

std::string currentThreadName() {
    return t_has_thread_name ? t_thread_name : "main";
}

void write(Level level, const std::string& logger, const std::string& message,
           std::uint_least32_t line) {
    const std::string request_id = t_request_id;
    const std::string thread_name = currentThreadName();
    const std::string formatted = formatLine(level, logger, message, request_id, thread_name, line);
    std::lock_guard<std::mutex> lock(g_mutex);
    std::fwrite(formatted.data(), 1, formatted.size(), stdout);
    std::fflush(stdout);
}

}  // namespace

void setLevel(Level level) {
    const int value = static_cast<int>(level);
    if (value < static_cast<int>(Level::Trace) || value > static_cast<int>(Level::Off)) {
        g_level.store(static_cast<int>(Level::Info), std::memory_order_relaxed);
        return;
    }
    g_level.store(value, std::memory_order_relaxed);
}

Level level() {
    return static_cast<Level>(g_level.load(std::memory_order_relaxed));
}

Level parseLevel(const std::string& text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) {
        --end;
    }
    std::string normalized = text.substr(begin, end - begin);
    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (normalized.empty() || normalized == "info") {
        return Level::Info;
    }
    if (normalized == "trace") {
        return Level::Trace;
    }
    if (normalized == "debug") {
        return Level::Debug;
    }
    if (normalized == "warn") {
        return Level::Warn;
    }
    if (normalized == "error") {
        return Level::Error;
    }
    if (normalized == "off") {
        return Level::Off;
    }
    throw ConfigError("logging.level must be one of trace, debug, info, warn, error, off");
}

bool levelEnabled(Level msg_level) {
    if (msg_level == Level::Off) {
        return false;
    }
    return g_level.load(std::memory_order_relaxed) <= static_cast<int>(msg_level);
}

void setDebug(bool enabled) {
    setLevel(enabled ? Level::Debug : Level::Info);
}

bool debugEnabled() {
    return levelEnabled(Level::Debug);
}

void setWorkerId(int64_t worker_id) {
    auto generator = std::make_unique<SnowflakeId>(worker_id);
    std::lock_guard<std::mutex> guard(g_snowflake_mutex);
    g_snowflake = std::move(generator);
    g_worker_id.store(worker_id, std::memory_order_relaxed);
}

int64_t workerId() {
    return g_worker_id.load(std::memory_order_relaxed);
}

std::string nextRequestId() {
    std::lock_guard<std::mutex> guard(g_snowflake_mutex);
    if (!g_snowflake) {
        g_snowflake = std::make_unique<SnowflakeId>(g_worker_id.load(std::memory_order_relaxed));
    }
    return std::to_string(g_snowflake->nextId());
}

RequestScope::RequestScope() : request_id_(nextRequestId()) {
    had_previous_request_ = !t_request_id.empty();
    previous_request_id_ = t_request_id;
    t_request_id = request_id_;
    // C++ 单线程 poll 循环使用稳定的逻辑线程名。
    had_previous_thread_ = t_has_thread_name;
    previous_thread_name_ = t_thread_name;
    t_thread_name = "poll-loop";
    t_has_thread_name = true;
}

RequestScope::~RequestScope() {
    t_request_id = had_previous_request_ ? previous_request_id_ : std::string{};
    t_thread_name = had_previous_thread_ ? previous_thread_name_ : std::string{};
    t_has_thread_name = had_previous_thread_;
}

std::string formatLine(Level level, const std::string& logger, const std::string& message,
                       const std::string& request_id, const std::string& thread_name,
                       std::uint_least32_t line) {
    const std::string stamp = timestamp();
    const char* lvl = levelText(level);
    const std::string line_str = std::to_string(line);
    std::string out;
    out.reserve(stamp.size() + 1 + 5 + 2 + request_id.size() + 1 + thread_name.size() + 2 +
                logger.size() + 1 + line_str.size() + 3 + message.size() + 1);
    out.append(stamp);
    out.push_back(' ');
    out.append(lvl);
    out.append(" [");
    out.append(request_id);
    out.push_back(' ');
    out.append(thread_name);
    out.append("] ");
    out.append(logger);
    out.push_back(':');
    out.append(line_str);
    out.append(" - ");
    out.append(message);
    out.push_back('\n');
    return out;
}

std::string formatLine(int level, const std::string& logger, const std::string& message,
                       const std::string& request_id, const std::string& thread_name,
                       std::uint_least32_t line) {
    return formatLine(legacyIntToLevel(level), logger, message, request_id, thread_name, line);
}

void trace(const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Trace)) {
        write(Level::Trace, "racal.server", message, loc.line());
    }
}

void debug(const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Debug)) {
        write(Level::Debug, "racal.server", message, loc.line());
    }
}

void info(const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Info)) {
        write(Level::Info, "racal.server", message, loc.line());
    }
}

void warn(const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Warn)) {
        write(Level::Warn, "racal.server", message, loc.line());
    }
}

void error(const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Error)) {
        write(Level::Error, "racal.server", message, loc.line());
    }
}

void trace(const std::string& logger, const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Trace)) {
        write(Level::Trace, logger, message, loc.line());
    }
}

void debug(const std::string& logger, const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Debug)) {
        write(Level::Debug, logger, message, loc.line());
    }
}

void info(const std::string& logger, const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Info)) {
        write(Level::Info, logger, message, loc.line());
    }
}

void warn(const std::string& logger, const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Warn)) {
        write(Level::Warn, logger, message, loc.line());
    }
}

void error(const std::string& logger, const std::string& message, SourceLocation loc) {
    if (levelEnabled(Level::Error)) {
        write(Level::Error, logger, message, loc.line());
    }
}

}  // namespace racal::logging
