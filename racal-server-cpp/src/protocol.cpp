#include "protocol.h"

#include "error.h"

namespace racal {

RequestFrame parseRequest(const Bytes& payload, std::size_t head_length) {
    if (payload.size() < COMMAND_CODE_SIZE ||
        head_length > payload.size() - COMMAND_CODE_SIZE) {
        throw ParseError("payload-shorter-than-head-and-command");
    }

    const std::size_t minimum = head_length + COMMAND_CODE_SIZE;
    RequestFrame request;
    request.head.assign(payload.begin(),
                        payload.begin() + static_cast<std::ptrdiff_t>(head_length));
    request.code[0] = payload[head_length];
    request.code[1] = payload[head_length + 1];
    request.response_code[0] = request.code[0];
    request.response_code[1] = static_cast<uint8_t>(request.code[1] + 1);
    request.body.assign(payload.begin() + static_cast<std::ptrdiff_t>(minimum), payload.end());
    return request;
}

Bytes buildResponse(const RequestFrame& request, const Bytes* result, bool error) {
    const std::size_t head_length = request.head.size();
    const std::size_t result_length = (error || result == nullptr) ? 0 : result->size();
    Bytes response;
    response.reserve(head_length + 4 + result_length);
    response.insert(response.end(), request.head.begin(), request.head.end());
    response.push_back(request.response_code[0]);
    response.push_back(request.response_code[1]);
    if (error) {
        response.push_back('1');
        response.push_back('5');
    } else {
        response.push_back('0');
        response.push_back('0');
    }
    if (result_length != 0) {
        response.insert(response.end(), result->begin(), result->end());
    }
    return response;
}

Bytes encodeFrame(const Bytes& payload) {
    if (payload.size() > MAX_PAYLOAD_LENGTH) {
        throw ParseError("response-too-long");
    }
    Bytes frame;
    frame.reserve(FRAME_HEADER_LENGTH + payload.size());
    frame.push_back(static_cast<uint8_t>((payload.size() >> 8) & 0xFF));
    frame.push_back(static_cast<uint8_t>(payload.size() & 0xFF));
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

std::size_t decodeLength(const std::array<uint8_t, 2>& header) {
    const std::size_t length = (static_cast<std::size_t>(header[0]) << 8) | header[1];
    if (length > MAX_PAYLOAD_LENGTH) {
        throw ParseError("invalid-frame-length");
    }
    return length;
}

}  // namespace racal
