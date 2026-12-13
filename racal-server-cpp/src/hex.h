#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "bytes.h"

namespace racal {

// 小写十六进制编码，等价于 Java Hex.encode。
std::string encodeHex(const Bytes& data);

// 大写十六进制编码，等价于 Java Hex.encodeUpper。
std::string encodeHexUpper(const Bytes& data);

// 按 UTF-8 渲染字节为调试日志文本，非法字节序列替换为 U+FFFD。
std::string encodeText(const uint8_t* data, std::size_t size);
std::string encodeText(const Bytes& data);

// 判断字节序列是否为无控制字符的合法 UTF-8 文本。
bool isPrintableText(const uint8_t* data, std::size_t size);
bool isPrintableText(const Bytes& data);

// 若可无损按文本打印则输出 text="..."，否则回退为 hex=...。
std::string formatDataField(const Bytes& data);

// 按给定字段名解码 ASCII 十六进制。奇数长度或非法字符抛 CommandError，
// 错误消息不包含原始字段值。
Bytes decodeHex(const std::string& text, const std::string& field);

// 解码配置中的主密钥等调用方已确认长度的十六进制。
Bytes decodeHex(const std::string& text);

// 解析固定位数的 ASCII 十六进制长度字段，语义与 Java Long.parseLong(text, 16)
// 后限制到 0 至 32767 一致。允许可选正负号，负的非零值拒绝。
long parseHexLength(const std::string& text, const std::string& field);

// 以小写、左侧补零的十六进制输出长度。
std::string formatHexLength(std::size_t value, std::size_t digits);

}  // namespace racal
