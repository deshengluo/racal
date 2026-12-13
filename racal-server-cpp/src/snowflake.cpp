#include "snowflake.h"

#include <algorithm>
#include <chrono>
#include <thread>

namespace racal {
namespace {

int64_t systemMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

}  // namespace

SnowflakeId::SnowflakeId(int64_t worker_id) : SnowflakeId(worker_id, Clock{}) {}

SnowflakeId::SnowflakeId(int64_t worker_id, Clock clock)
    : worker_id_(worker_id), clock_(std::move(clock)) {
    if (worker_id_ < 0 || worker_id_ > kMaxWorkerId) {
        throw SnowflakeError("workerId must be between 0 and 1023");
    }
}

int64_t SnowflakeId::nextId() {
    std::lock_guard<std::mutex> guard(lock_);
    int64_t now = currentMillis();
    if (now == last_millis_ && sequence_ >= kMaxSequence) {
        now = awaitNextMillis();
    }
    sequence_ = now == last_millis_ ? sequence_ + 1 : 0;
    last_millis_ = now;
    return ((now - kDefaultEpochMillis) << kTimestampShift) |
           (worker_id_ << kSequenceBits) | sequence_;
}

int64_t SnowflakeId::currentMillis() {
    const int64_t now = clock_ ? clock_() : systemMillis();
    if (now < kDefaultEpochMillis || now > kDefaultEpochMillis + kMaxElapsedMillis) {
        throw SnowflakeError("Clock is outside the Snowflake timestamp range");
    }
    if (now < last_millis_) {
        throw SnowflakeError("Clock moved backwards while generating a Snowflake ID");
    }
    return now;
}

int64_t SnowflakeId::awaitNextMillis() {
    // 与 Java 相同：最多等待 10ms，每轮最多阻塞 100us，期间持续检查时钟。
    const auto start = std::chrono::steady_clock::now();
    constexpr auto kMaxWait = std::chrono::milliseconds(10);
    while (true) {
        const int64_t now = currentMillis();
        if (now > last_millis_) {
            return now;
        }
        const auto elapsed = std::chrono::steady_clock::now() - start;
        const auto remaining = kMaxWait - elapsed;
        if (remaining <= std::chrono::steady_clock::duration::zero()) {
            throw SnowflakeError("Snowflake sequence exhausted and clock did not advance");
        }
        std::this_thread::sleep_for(std::min(
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::microseconds(100)),
            remaining));
    }
}

int64_t SnowflakeId::timestampMillis(int64_t id) {
    if (id < 0) {
        throw SnowflakeError("Snowflake ID must be non-negative");
    }
    return kDefaultEpochMillis + (id >> kTimestampShift);
}

}  // namespace racal
