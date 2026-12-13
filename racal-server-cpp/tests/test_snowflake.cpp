#include <cctype>
#include <memory>
#include <string>

#include "logging.h"
#include "snowflake.h"
#include "test_framework.h"

TEST(snowflake_layout_matches_lds_core) {
    racal::SnowflakeId generator(765);
    const int64_t id = generator.nextId();
    REQUIRE(id > 0);
    REQUIRE_EQ((id >> 12) & 1023, int64_t(765));
    const int64_t millis = racal::SnowflakeId::timestampMillis(id);
    REQUIRE(millis >= racal::SnowflakeId::kDefaultEpochMillis);
    REQUIRE(millis <= racal::SnowflakeId::kDefaultEpochMillis +
                           racal::SnowflakeId::kMaxElapsedMillis);
}

TEST(snowflake_is_strictly_increasing_within_one_millisecond) {
    auto clock = std::make_shared<int64_t>(racal::SnowflakeId::kDefaultEpochMillis + 1000);
    racal::SnowflakeId generator(2, [clock]() { return *clock; });
    int64_t previous = generator.nextId();
    for (int index = 0; index < 100; ++index) {
        const int64_t current = generator.nextId();
        REQUIRE(current > previous);
        ++previous;
        REQUIRE_EQ(current, previous);
    }
}

TEST(snowflake_rejects_clock_rollback_and_sequence_exhaustion) {
    auto clock = std::make_shared<int64_t>(racal::SnowflakeId::kDefaultEpochMillis + 10);
    racal::SnowflakeId generator(2, [clock]() { return *clock; });
    (void)generator.nextId();
    *clock -= 1;
    bool failed = false;
    try {
        (void)generator.nextId();
    } catch (const racal::SnowflakeError&) {
        failed = true;
    }
    REQUIRE(failed);

    *clock = racal::SnowflakeId::kDefaultEpochMillis + 10;
    racal::SnowflakeId exhausted(2, [clock]() { return *clock; });
    for (int index = 0; index < 4096; ++index) {
        (void)exhausted.nextId();
    }
    failed = false;
    try {
        (void)exhausted.nextId();
    } catch (const racal::SnowflakeError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(snowflake_rejects_worker_outside_ten_bits) {
    bool failed = false;
    try {
        racal::SnowflakeId invalid(1024);
    } catch (const racal::SnowflakeError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(log_line_uses_cpp_source_label_and_local_timestamp) {
    const std::string line = racal::logging::formatLine(
        0, "racal.protocol",
        "racal request connection=conn-1 code=NC length=2 event=received",
        "387079597889429504", "poll-loop");

    // 日期与时间使用本地时区，格式为 yyMMdd HH:mm:ss.SSS。
    REQUIRE(line.size() > 19);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[0])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[1])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[2])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[3])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[4])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[5])) != 0);
    REQUIRE_EQ(line[6], ' ');
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[7])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[8])) != 0);
    REQUIRE_EQ(line[9], ':');
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[10])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[11])) != 0);
    REQUIRE_EQ(line[12], ':');
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[13])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[14])) != 0);
    REQUIRE_EQ(line[15], '.');
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[16])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[17])) != 0);
    REQUIRE(std::isdigit(static_cast<unsigned char>(line[18])) != 0);

    REQUIRE(line.find(" DEBUG [387079597889429504 poll-loop] "
                      "racal.protocol:0 - racal request") != std::string::npos);
    REQUIRE(line.find("code=NC") != std::string::npos);
    REQUIRE(line.find("event=received") != std::string::npos);
    REQUIRE(line.back() == '\n');
    // 日志行不能包含报文内容。
    REQUIRE(line.find("bytes:") == std::string::npos);
    REQUIRE(line.find("lds.") == std::string::npos);
    REQUIRE(line.find("netty") == std::string::npos);
}

TEST(logging_levels_and_source_location) {
    using racal::logging::Level;
    struct Guard {
        Level previous;
        ~Guard() { racal::logging::setLevel(previous); }
    } guard{racal::logging::level()};

    racal::logging::setLevel(Level::Trace);
    REQUIRE(racal::logging::levelEnabled(Level::Trace));
    REQUIRE(racal::logging::levelEnabled(Level::Debug));
    REQUIRE(racal::logging::debugEnabled());

    racal::logging::setLevel(Level::Warn);
    REQUIRE(!racal::logging::levelEnabled(Level::Info));
    REQUIRE(!racal::logging::debugEnabled());
    REQUIRE(racal::logging::levelEnabled(Level::Warn));
    REQUIRE(racal::logging::levelEnabled(Level::Error));

    racal::logging::setLevel(Level::Error);
    REQUIRE(!racal::logging::levelEnabled(Level::Warn));
    REQUIRE(racal::logging::levelEnabled(Level::Error));

    racal::logging::setLevel(Level::Off);
    REQUIRE(!racal::logging::levelEnabled(Level::Error));
    REQUIRE(!racal::logging::levelEnabled(Level::Trace));

    const auto loc = RACAL_CURRENT_SOURCE_LOCATION;
    const std::string line = racal::logging::formatLine(
        Level::Warn, "racal.server", "msg", "", "main", loc.line());
    REQUIRE(line.find(" WARN [ main] racal.server:" + std::to_string(loc.line()) + " - msg\n") !=
            std::string::npos);
#if defined(__cpp_lib_source_location) && __cpp_lib_source_location >= 201907L
    REQUIRE(loc.line() > 0);
#endif
}
