#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>

#include "bytes.h"

namespace racal {

// 新密钥生成源。生产实现使用操作系统 CSPRNG；测试可注入确定性序列。
class KeySource {
public:
    virtual ~KeySource() = default;
    virtual Bytes bytes(std::size_t size) = 0;
};

// 生产环境的随机密钥源。
class SecureRandomKeySource : public KeySource {
public:
    SecureRandomKeySource();
    ~SecureRandomKeySource() override;

    Bytes bytes(std::size_t size) override;

private:
    int fd_ = -1;
};

// 测试用可复现序列：第 n 个字节为 (n * 73 + 41) % 256，n 从 0 开始。
class DeterministicKeySource : public KeySource {
public:
    Bytes bytes(std::size_t size) override;

private:
    std::mutex mutex_;
    uint64_t state_ = 0;
};

}  // namespace racal
