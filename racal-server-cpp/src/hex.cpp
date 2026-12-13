#include "hex.h"

#include <limits>

#include "error.h"

namespace racal {
namespace {

int hexDigit(char value) {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

std::string encodeWithDigits(const Bytes& data, const char* digits) {
    std::string text;
    text.reserve(data.size() * 2);
    for (uint8_t value : data) {
        text.push_back(digits[(value >> 4) & 0x0F]);
        text.push_back(digits[value & 0x0F]);
    }
    return text;
}

bool isContinuation(uint8_t byte) {
    return (byte & 0xC0) == 0x80;
}

}  // namespace

std::string encodeHex(const Bytes& data) {
    return encodeWithDigits(data, "0123456789abcdef");
}

std::string encodeHexUpper(const Bytes& data) {
    return encodeWithDigits(data, "0123456789ABCDEF");
}

std::string encodeText(const uint8_t* data, std::size_t size) {
    static constexpr const char kReplacement[] = "\xEF\xBF\xBD";
    std::string out;
    out.reserve(size);
    std::size_t i = 0;
    while (i < size) {
        const uint8_t b0 = data[i];
        if (b0 < 0x80) {
            out.push_back(static_cast<char>(b0));
            ++i;
            continue;
        }
        std::size_t expected = 0;
        uint8_t b1_min = 0x80;
        uint8_t b1_max = 0xBF;
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            expected = 2;
        } else if (b0 == 0xE0) {
            expected = 3;
            b1_min = 0xA0;
        } else if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
            expected = 3;
        } else if (b0 == 0xED) {
            expected = 3;
            b1_max = 0x9F;
        } else if (b0 == 0xF0) {
            expected = 4;
            b1_min = 0x90;
        } else if (b0 >= 0xF1 && b0 <= 0xF3) {
            expected = 4;
        } else if (b0 == 0xF4) {
            expected = 4;
            b1_max = 0x8F;
        }

        if (expected == 0 || i + 1 >= size || data[i + 1] < b1_min || data[i + 1] > b1_max) {
            out.append(kReplacement, 3);
            ++i;
            continue;
        }
        std::size_t matched = 2;
        while (matched < expected && i + matched < size && isContinuation(data[i + matched])) {
            ++matched;
        }
        if (matched == expected) {
            out.append(reinterpret_cast<const char*>(data + i), expected);
            i += expected;
        } else {
            out.append(kReplacement, 3);
            i += matched;
        }
    }
    return out;
}

std::string encodeText(const Bytes& data) {
    return encodeText(data.data(), data.size());
}

bool isPrintableText(const uint8_t* data, std::size_t size) {
    std::size_t i = 0;
    while (i < size) {
        const uint8_t b0 = data[i];
        if (b0 < 0x80) {
            if (b0 < 0x20 || b0 == 0x7F) {
                return false;
            }
            ++i;
            continue;
        }
        std::size_t expected = 0;
        uint8_t b1_min = 0x80;
        uint8_t b1_max = 0xBF;
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            expected = 2;
        } else if (b0 == 0xE0) {
            expected = 3;
            b1_min = 0xA0;
        } else if ((b0 >= 0xE1 && b0 <= 0xEC) || (b0 >= 0xEE && b0 <= 0xEF)) {
            expected = 3;
        } else if (b0 == 0xED) {
            expected = 3;
            b1_max = 0x9F;
        } else if (b0 == 0xF0) {
            expected = 4;
            b1_min = 0x90;
        } else if (b0 >= 0xF1 && b0 <= 0xF3) {
            expected = 4;
        } else if (b0 == 0xF4) {
            expected = 4;
            b1_max = 0x8F;
        }

        if (expected == 0 || i + expected > size || data[i + 1] < b1_min || data[i + 1] > b1_max) {
            return false;
        }
        for (std::size_t k = 2; k < expected; ++k) {
            if (!isContinuation(data[i + k])) {
                return false;
            }
        }
        // Reject C1 control characters U+0080..U+009F (UTF-8: 0xC2 0x80..0x9F).
        if (b0 == 0xC2 && data[i + 1] <= 0x9F) {
            return false;
        }
        i += expected;
    }
    return true;
}

bool isPrintableText(const Bytes& data) {
    return isPrintableText(data.data(), data.size());
}

std::string formatDataField(const Bytes& data) {
    if (isPrintableText(data)) {
        std::string out;
        out.reserve(7 + data.size());
        out.append("text=\"");
        out.append(reinterpret_cast<const char*>(data.data()), data.size());
        out.push_back('"');
        return out;
    }
    return "hex=" + encodeHex(data);
}

Bytes decodeHex(const std::string& text, const std::string& field) {
    if (text.size() % 2 != 0) {
        throw CommandError("field " + field + " is not valid hexadecimal");
    }
    Bytes out;
    out.reserve(text.size() / 2);
    for (std::size_t index = 0; index < text.size(); index += 2) {
        const int high = hexDigit(text[index]);
        const int low = hexDigit(text[index + 1]);
        if (high < 0 || low < 0) {
            throw CommandError("field " + field + " is not valid hexadecimal");
        }
        out.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return out;
}

Bytes decodeHex(const std::string& text) {
    return decodeHex(text, "hex");
}

long parseHexLength(const std::string& text, const std::string& field) {
    if (text.empty()) {
        throw CommandError("field " + field + " is not a valid hexadecimal length");
    }

    std::size_t index = 0;
    bool negative = false;
    if (text[0] == '+' || text[0] == '-') {
        negative = text[0] == '-';
        index = 1;
    }
    if (index == text.size()) {
        throw CommandError("field " + field + " is not a valid hexadecimal length");
    }

    uint64_t value = 0;
    for (; index < text.size(); ++index) {
        const int digit = hexDigit(text[index]);
        if (digit < 0) {
            throw CommandError("field " + field + " is not a valid hexadecimal length");
        }
        if (value > (std::numeric_limits<uint64_t>::max() - static_cast<uint64_t>(digit)) / 16) {
            throw CommandError("field " + field + " is not a valid hexadecimal length");
        }
        value = value * 16 + static_cast<uint64_t>(digit);
    }

    if (negative && value != 0) {
        throw CommandError("field " + field + " is outside the supported length range");
    }
    if (value > 32767) {
        throw CommandError("field " + field + " is outside the supported length range");
    }
    return static_cast<long>(value);
}

std::string formatHexLength(std::size_t value, std::size_t digits) {
    static const char* kDigits = "0123456789abcdef";
    std::string reversed;
    do {
        reversed.push_back(kDigits[value % 16]);
        value /= 16;
    } while (value != 0);
    while (reversed.size() < digits) {
        reversed.push_back('0');
    }
    return std::string(reversed.rbegin(), reversed.rend());
}

}  // namespace racal
