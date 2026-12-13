#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>

namespace racal {

// SnowflakeId 生成/校验失败。对应 Java 的 IllegalStateException 路径：
// 时钟回拨、时间超出 41 位范围、序列耗尽且时钟未推进。
class SnowflakeError : public std::runtime_error {
public:
    explicit SnowflakeError(const std::string& message) : std::runtime_error(message) {}
};

// 与 lds-core 的 SnowflakeId 相同的位布局：
// 41 位毫秒时间（UTC 2024-01-01 纪元）、10 位 worker、12 位序列。
class SnowflakeId {
public:
    static constexpr int64_t kDefaultEpochMillis = 1704067200000LL;  // 2024-01-01T00:00:00Z
    static constexpr int kWorkerBits = 10;
    static constexpr int kSequenceBits = 12;
    static constexpr int kTimestampShift = kWorkerBits + kSequenceBits;
    static constexpr int64_t kMaxWorkerId = (int64_t{1} << kWorkerBits) - 1;
    static constexpr int64_t kMaxSequence = (int64_t{1} << kSequenceBits) - 1;
    static constexpr int64_t kMaxElapsedMillis = (int64_t{1} << 41) - 1;

    using Clock = std::function<int64_t()>;

    explicit SnowflakeId(int64_t worker_id);
    // 测试可注入毫秒时钟；为空时使用系统 UTC 时间。
    SnowflakeId(int64_t worker_id, Clock clock);

    int64_t workerId() const noexcept { return worker_id_; }
    int64_t nextId();
    static int64_t timestampMillis(int64_t id);

private:
    int64_t currentMillis();
    int64_t awaitNextMillis();

    const int64_t worker_id_;
    const Clock clock_;
    std::mutex lock_;
    int64_t last_millis_ = -1;
    int64_t sequence_ = 0;
};

}  // namespace racal
