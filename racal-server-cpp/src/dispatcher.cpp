#include "dispatcher.h"

#include <exception>

#include "error.h"
#include "hex.h"
#include "logging.h"
#include "protocol.h"

namespace racal {
namespace {

std::string classify(const std::exception& failure) {
    const auto* command_error = dynamic_cast<const CommandError*>(&failure);
    if (command_error != nullptr) {
        const std::string message = failure.what();
        if (message.rfind("field ", 0) == 0) {
            return "field-or-algorithm";
        }
        return "command-error";
    }
    return "runtime-error";
}

std::string safeBytes(const uint8_t* data, std::size_t size) {
    std::string text;
    text.reserve(size);
    for (std::size_t index = 0; index < size; ++index) {
        const uint8_t value = data[index];
        text.push_back(value >= 0x20 && value <= 0x7E ? static_cast<char>(value) : '.');
    }
    return text;
}

}  // namespace

CommandDispatcher::CommandDispatcher(std::size_t head_length,
                                     std::map<std::string, Command> commands)
    : head_length_(head_length), commands_(std::move(commands)) {}

std::string CommandDispatcher::safeCode(const Bytes& payload) const {
    if (payload.size() < head_length_ + COMMAND_CODE_SIZE) {
        return "";
    }
    return safeBytes(payload.data() + head_length_, COMMAND_CODE_SIZE);
}

Bytes CommandDispatcher::dispatch(const Bytes& payload, const std::string& connection_id) const {
    // DEBUG 轨迹包含完整报文、密钥和明文，只能在隔离联调环境启用。
    const bool debug_enabled = logging::debugEnabled();
    const std::string code = debug_enabled ? safeCode(payload) : "";

    RequestFrame request;
    try {
        request = parseRequest(payload, head_length_);
    } catch (const ParseError& error) {
        if (debug_enabled) {
            logging::debug("racal.protocol", "racal request connection=" + connection_id + " code=" + code +
                           " length=" + std::to_string(payload.size()) +
                           " outcome=close category=" + error.category() + " " +
                           formatDataField(payload));
        }
        throw;
    }
    if (debug_enabled) {
        logging::debug("racal.protocol", "racal request connection=" + connection_id + " code=" + code +
                       " length=" + std::to_string(payload.size()) + " " +
                       formatDataField(payload));
    }

    const auto found = commands_.find(request.codeText());
    Bytes result;
    bool has_result = false;
    std::string error_category = "unsupported-command";
    if (found != commands_.end()) {
        try {
            result = found->second(request);
            has_result = true;
            error_category.clear();
        } catch (const std::exception& failure) {
            error_category = classify(failure);
        } catch (...) {
            error_category = "unknown-error";
        }
    }

    const bool error = !error_category.empty();
    Bytes response = buildResponse(request, has_result && !error ? &result : nullptr, error);
    if (response.size() > MAX_PAYLOAD_LENGTH) {
        if (debug_enabled) {
            logging::debug("racal.protocol", "racal request connection=" + connection_id + " code=" + code +
                           " length=" + std::to_string(payload.size()) +
                           " outcome=close category=response-too-long");
        }
        throw ParseError("response-too-long");
    }

    if (debug_enabled) {
        const std::string resp_code = safeBytes(request.response_code.data(), request.response_code.size());
        const std::string response_field = formatDataField(response);
        if (error) {
            logging::debug("racal.protocol", "racal response connection=" + connection_id +
                           " code=" + resp_code + " status=15 outcome=error category=" +
                           error_category + " length=" + std::to_string(response.size()) + " " +
                           response_field);
        } else {
            logging::debug("racal.protocol", "racal response connection=" + connection_id +
                           " code=" + resp_code + " status=00 outcome=ok length=" +
                           std::to_string(response.size()) + " " + response_field);
        }
    }
    return response;
}

}  // namespace racal
