#include "field_reader.h"

#include "error.h"
#include "hex.h"

namespace racal {

FieldReader::FieldReader(const Bytes& body) : body_(body) {}

Bytes FieldReader::remaining() const {
    return Bytes(body_.begin() + static_cast<std::ptrdiff_t>(offset_), body_.end());
}

std::string FieldReader::remainingText() const {
    return std::string(body_.begin() + static_cast<std::ptrdiff_t>(offset_), body_.end());
}

Bytes FieldReader::slice(std::size_t size, const std::string& field) {
    if (remainingSize() < size) {
        throw CommandError("field " + field + " needs " + std::to_string(size) + " bytes but only " +
                           std::to_string(remainingSize()) + " remain");
    }
    Bytes out(body_.begin() + static_cast<std::ptrdiff_t>(offset_),
              body_.begin() + static_cast<std::ptrdiff_t>(offset_ + size));
    offset_ += size;
    return out;
}

Bytes FieldReader::bytes(std::size_t size, const std::string& field) {
    return slice(size, field);
}

std::string FieldReader::text(std::size_t size, const std::string& field) {
    const Bytes value = slice(size, field);
    return std::string(value.begin(), value.end());
}

Bytes FieldReader::hexBytes(std::size_t size, const std::string& field) {
    return decodeHex(text(size, field), field);
}

uint8_t FieldReader::readByte(const std::string& field) {
    const Bytes value = slice(1, field);
    return value[0];
}

uint8_t FieldReader::peek() const {
    if (remainingSize() == 0) {
        throw CommandError("request body ended before a required field");
    }
    return body_[offset_];
}

uint8_t FieldReader::peekAt(std::size_t n) const {
    if (n >= remainingSize()) {
        throw CommandError("request body has no byte at offset " + std::to_string(n));
    }
    return body_[offset_ + n];
}

bool FieldReader::optionalMarker(uint8_t marker) {
    if (remainingSize() > 0 && body_[offset_] == marker) {
        ++offset_;
        return true;
    }
    return false;
}

uint8_t FieldReader::mode(const std::string& field) {
    const uint8_t value = readByte(field);
    if (value != CHAR_ZERO && value != CHAR_ONE) {
        throw CommandError("field " + field + " must be '0' or '1'");
    }
    return value;
}

bool FieldReader::modeEnabled(const std::string& field) {
    return mode(field) == CHAR_ONE;
}

void FieldReader::expect(uint8_t expected, const std::string& field) {
    const uint8_t value = readByte(field);
    if (value != expected) {
        throw CommandError("field " + field + " has an unexpected value");
    }
}

long FieldReader::lengthHex(std::size_t digits, const std::string& field) {
    return parseHexLength(text(digits, field), field);
}

Bytes FieldReader::data(std::size_t length, bool hex_encoded, const std::string& field) {
    if (!hex_encoded) {
        return bytes(length, field);
    }
    return hexBytes(length * 2, field);
}

Bytes FieldReader::remainingHexBytes(const std::string& field) {
    const std::string text = remainingText();
    const Bytes decoded = decodeHex(text, field);
    offset_ = body_.size();
    return decoded;
}

}  // namespace racal
