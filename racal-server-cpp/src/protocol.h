#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "bytes.h"

namespace racal {

constexpr std::size_t FRAME_HEADER_LENGTH = 2;
constexpr std::size_t COMMAND_CODE_SIZE = 2;
constexpr std::size_t MAX_PAYLOAD_LENGTH = 32767;
constexpr std::size_t MAX_HEAD_LENGTH = MAX_PAYLOAD_LENGTH - 4;

// 一条已解析的请求。body 不含两字节命令码，head 会原样回显到响应。
struct RequestFrame {
    std::array<uint8_t, COMMAND_CODE_SIZE> code{};
    std::array<uint8_t, COMMAND_CODE_SIZE> response_code{};
    Bytes head;
    Bytes body;

    std::string codeText() const { return std::string(code.begin(), code.end()); }
};

// 拆分 [head][2 字节命令码][请求体] 并生成响应码：第二字节加一按字节回绕。
RequestFrame parseRequest(const Bytes& payload, std::size_t head_length);

// 统一组装 [head][响应码][状态码][结果]。成功补 00，错误补 15 且不带结果。
Bytes buildResponse(const RequestFrame& request, const Bytes* result, bool error);

// 给响应负载补上两字节大端长度；超长时抛 ParseError。
Bytes encodeFrame(const Bytes& payload);

// 解析长度前缀。大于 32767 的值拒绝。
std::size_t decodeLength(const std::array<uint8_t, 2>& header);

}  // namespace racal
