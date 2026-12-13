#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "bytes.h"

namespace racal {

// 顺序字段读取器，越界、非法模式位和非法十六进制都抛 CommandError。
// 定长文本字段与原始字节字段分开处理；hexBytes 的参数是 ASCII 十六进制字符数。
class FieldReader {
public:
    static constexpr uint8_t CHAR_ZERO = '0';
    static constexpr uint8_t CHAR_ONE = '1';

    explicit FieldReader(const Bytes& body);

    std::size_t offset() const noexcept { return offset_; }
    std::size_t remainingSize() const noexcept { return body_.size() - offset_; }
    Bytes remaining() const;
    std::string remainingText() const;

    // 读取定长原始字节。
    Bytes bytes(std::size_t size, const std::string& field);

    // 读取定长 ASCII 文本。
    std::string text(std::size_t size, const std::string& field);

    // 读取 size 个 ASCII 十六进制字符并解码。
    Bytes hexBytes(std::size_t size, const std::string& field);

    uint8_t readByte(const std::string& field);
    uint8_t peek() const;
    uint8_t peekAt(std::size_t n) const;

    // 仅当下一个字节等于 marker 时消费它。
    bool optionalMarker(uint8_t marker);

    // 读取并校验 '0'/'1' 模式位。
    uint8_t mode(const std::string& field);
    bool modeEnabled(const std::string& field);

    // 读取一个字节并要求等于 expected。
    void expect(uint8_t expected, const std::string& field);

    // 读取固定位数的 ASCII 十六进制长度字段，值域为 0 至 32767。
    long lengthHex(std::size_t digits, const std::string& field);

    // 按输入进制读取 length 字节：hex 时读 2*length 个字符，否则读原始字节。
    Bytes data(std::size_t length, bool hex_encoded, const std::string& field);

    // 把剩余全部内容当作 ASCII 十六进制解码。
    Bytes remainingHexBytes(const std::string& field);

private:
    Bytes slice(std::size_t size, const std::string& field);

    // 保存一份副本，避免调用方传入临时对象时出现悬空引用。
    Bytes body_;
    std::size_t offset_ = 0;
};

}  // namespace racal
