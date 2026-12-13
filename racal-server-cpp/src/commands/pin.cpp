#include "commands/internal.h"

#include <array>
#include <vector>

#include "crypto.h"
#include "error.h"
#include "hex.h"
#include "logging.h"

namespace racal::commands {
namespace {

constexpr const char* FORMAT_ISO_0 = "01";
constexpr const char* FORMAT_ISO_1 = "05";

std::array<uint8_t, 8> parseDecimalPanBlock(const std::string& pan_text) {
    if (pan_text.size() != 12) {
        throw CommandError("account number must be 12 digits");
    }
    for (char ch : pan_text) {
        if (ch < '0' || ch > '9') {
            throw CommandError("account number must contain only decimal digits");
        }
    }
    const Bytes decoded = decodeHex("0000" + pan_text, "PAN block");
    std::array<uint8_t, 8> block{};
    for (std::size_t i = 0; i < 8; ++i) {
        block[i] = decoded[i];
    }
    return block;
}

std::size_t parseMaxPinLength(const std::string& text) {
    if (text.size() != 2 || text[0] < '0' || text[0] > '9' || text[1] < '0' || text[1] > '9') {
        throw CommandError("maximum PIN length must be 2 digits");
    }
    const std::size_t value =
        static_cast<std::size_t>((text[0] - '0') * 10 + (text[1] - '0'));
    if (value < 4 || value > 12) {
        throw CommandError("maximum PIN length must be between 04 and 12");
    }
    return value;
}

std::string requirePinFormat(const std::string& format, const char* field) {
    if (format != FORMAT_ISO_0 && format != FORMAT_ISO_1) {
        throw CommandError(std::string("unsupported ") + field + ": expected '01' or '05'");
    }
    return format;
}

uint8_t getNibble(const std::array<uint8_t, 8>& block, std::size_t index) {
    const uint8_t b = block[index / 2];
    return (index % 2 == 0) ? static_cast<uint8_t>(b >> 4) : static_cast<uint8_t>(b & 0x0F);
}

uint8_t getNibbleVec(const Bytes& block, std::size_t index) {
    const uint8_t b = block[index / 2];
    return (index % 2 == 0) ? static_cast<uint8_t>(b >> 4) : static_cast<uint8_t>(b & 0x0F);
}

void setNibble(std::array<uint8_t, 8>& block, std::size_t index, uint8_t value) {
    const std::size_t byte_index = index / 2;
    if (index % 2 == 0) {
        block[byte_index] = static_cast<uint8_t>((block[byte_index] & 0x0F) | ((value & 0x0F) << 4));
    } else {
        block[byte_index] = static_cast<uint8_t>((block[byte_index] & 0xF0) | (value & 0x0F));
    }
}

std::vector<uint8_t> extractAndValidatePin(const Bytes& clear_block, const std::string& format,
                                           std::size_t max_pin_len,
                                           const std::array<uint8_t, 8>& pan_block) {
    std::array<uint8_t, 8> unmasked{};
    uint8_t expected_format = 0;
    bool require_pad_f = false;
    if (format == FORMAT_ISO_0) {
        for (std::size_t i = 0; i < 8; ++i) {
            unmasked[i] = static_cast<uint8_t>(clear_block[i] ^ pan_block[i]);
        }
        expected_format = 0;
        require_pad_f = true;
    } else {
        for (std::size_t i = 0; i < 8; ++i) {
            unmasked[i] = clear_block[i];
        }
        expected_format = 1;
        require_pad_f = false;
    }

    if (getNibble(unmasked, 0) != expected_format) {
        throw CommandError("source PIN block format nibble mismatch");
    }
    const std::size_t pin_len = getNibble(unmasked, 1);
    if (pin_len < 4 || pin_len > max_pin_len || pin_len > 12) {
        throw CommandError("PIN length is out of allowed range");
    }

    std::vector<uint8_t> digits;
    digits.reserve(pin_len);
    for (std::size_t i = 0; i < pin_len; ++i) {
        const uint8_t digit = getNibble(unmasked, 2 + i);
        if (digit > 9) {
            throw CommandError("source PIN block contains non-BCD PIN digit");
        }
        digits.push_back(digit);
    }

    if (require_pad_f) {
        for (std::size_t i = 2 + pin_len; i < 16; ++i) {
            if (getNibble(unmasked, i) != 0x0F) {
                throw CommandError("source ISO-0 PIN block has invalid padding");
            }
        }
    }
    return digits;
}

Bytes buildPinBlock(const std::vector<uint8_t>& digits, const std::string& format,
                    const std::array<uint8_t, 8>& pan_block, const CommandDeps& deps) {
    std::array<uint8_t, 8> block{};
    if (format == FORMAT_ISO_0) {
        setNibble(block, 0, 0);
        setNibble(block, 1, static_cast<uint8_t>(digits.size()));
        for (std::size_t i = 0; i < digits.size(); ++i) {
            setNibble(block, 2 + i, digits[i]);
        }
        for (std::size_t i = 2 + digits.size(); i < 16; ++i) {
            setNibble(block, i, 0x0F);
        }
        for (std::size_t i = 0; i < 8; ++i) {
            block[i] = static_cast<uint8_t>(block[i] ^ pan_block[i]);
        }
    } else {
        const Bytes random = deps.random->bytes(8);
        setNibble(block, 0, 1);
        setNibble(block, 1, static_cast<uint8_t>(digits.size()));
        for (std::size_t i = 0; i < digits.size(); ++i) {
            setNibble(block, 2 + i, digits[i]);
        }
        for (std::size_t i = 2 + digits.size(); i < 16; ++i) {
            setNibble(block, i, getNibbleVec(random, i));
        }
    }
    return Bytes(block.begin(), block.end());
}

Bytes translateIsoPin(const RequestFrame& request, const CommandDeps& deps,
                      const char* source_lmk_type, const char* cmd_name) {
    FieldReader reader(request.body);
    const TypedKey source_typed = readTypedKeyCipher(reader, "source key cipher");
    const TypedKey target_typed = readTypedKeyCipher(reader, "destination ZPK cipher");
    const std::size_t max_pin_len = parseMaxPinLength(reader.text(2, "maximum PIN length"));
    const Bytes block_cipher = reader.hexBytes(2 * 8, "source PIN block");
    const std::string source_format =
        requirePinFormat(reader.text(2, "source PIN block format"), "source PIN block format");
    const std::string target_format = requirePinFormat(
        reader.text(2, "destination PIN block format"), "destination PIN block format");
    const auto pan_block = parseDecimalPanBlock(reader.text(12, "account number"));
    requireNoTrailing(reader, cmd_name);

    const Bytes source_lmk = deps.keys->keyByType(source_lmk_type);
    const Bytes zpk_lmk = deps.keys->keyByType(KEY_ZPK);
    const Bytes source_key = tripleDesDecrypt(source_lmk, source_typed.cipher);
    const Bytes target_key = tripleDesDecrypt(zpk_lmk, target_typed.cipher);

    const Bytes clear_block = desCrypt(source_key, block_cipher, false);
    const std::vector<uint8_t> digits =
        extractAndValidatePin(clear_block, source_format, max_pin_len, pan_block);
    const Bytes out_clear = buildPinBlock(digits, target_format, pan_block, deps);
    const Bytes new_block = desCrypt(target_key, out_clear, true);
    logging::debug("racal.pin",
                   std::string("racal pin command=") + cmd_name +
                       " source_lmk=" + source_lmk_type + " target_lmk=" + KEY_ZPK +
                       " source_format=" + source_format + " target_format=" + target_format +
                       " pin_length=" + std::to_string(digits.size()) +
                       " source_key_hex=" + encodeHex(source_key) +
                       " target_key_hex=" + encodeHex(target_key));

    const Bytes pin_len_ascii{
        static_cast<uint8_t>('0' + digits.size() / 10),
        static_cast<uint8_t>('0' + digits.size() % 10),
    };
    const Bytes target_format_bytes(target_format.begin(), target_format.end());
    return join({pin_len_ascii, hex(new_block), target_format_bytes});
}

}  // namespace

Bytes translateTpkToZpkPin(const RequestFrame& request, const CommandDeps& deps) {
    return translateIsoPin(request, deps, KEY_TMK, "CA");
}

Bytes translateDesPin(const RequestFrame& request, const CommandDeps& deps) {
    return translateIsoPin(request, deps, KEY_ZPK, "CC");
}

}  // namespace racal::commands
