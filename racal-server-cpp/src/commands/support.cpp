#include "commands/internal.h"

#include "error.h"
#include "hex.h"

namespace racal::commands {

Bytes hex(const Bytes& data) {
    const std::string text = encodeHex(data);
    return Bytes(text.begin(), text.end());
}

Bytes upperHex(const Bytes& data) {
    const std::string text = encodeHexUpper(data);
    return Bytes(text.begin(), text.end());
}

Bytes join(std::initializer_list<Bytes> parts) {
    std::size_t total = 0;
    for (const Bytes& part : parts) {
        total += part.size();
    }
    Bytes out;
    out.reserve(total);
    for (const Bytes& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

bool isDoubleScheme(uint8_t scheme) {
    return scheme == MARKER_VARIANT_DOUBLE || scheme == MARKER_DOUBLE_LENGTH;
}

uint8_t requireKeyScheme(uint8_t scheme, const char* field) {
    if (scheme != MARKER_SINGLE_LENGTH && !isDoubleScheme(scheme)) {
        throw CommandError(std::string("unsupported ") + field + ": expected 'Z', 'U', or 'X'");
    }
    return scheme;
}

Bytes schemePrefix(uint8_t scheme) {
    if (isDoubleScheme(scheme)) {
        return Bytes{scheme};
    }
    return {};
}

std::size_t keySizeFor(uint8_t scheme) {
    return isDoubleScheme(scheme) ? 16 : 8;
}

void requireNoTrailing(FieldReader& reader, const char* command) {
    if (reader.remainingSize() != 0) {
        throw CommandError(std::string(command) + " request has trailing bytes");
    }
}

TypedKey readTypedKeyCipher(FieldReader& reader, const char* field) {
    const uint8_t first = reader.peek();
    if (isDoubleScheme(first)) {
        reader.readByte("key scheme");
        return TypedKey{first, reader.hexBytes(DOUBLE_KEY_HEX_CHARS, field)};
    }
    return TypedKey{MARKER_SINGLE_LENGTH, reader.hexBytes(SINGLE_KEY_HEX_CHARS, field)};
}

Bytes readWrapKeyCipher(FieldReader& reader, const char* field) {
    const uint8_t first = reader.peek();
    if (isDoubleScheme(first)) {
        reader.readByte("wrap key scheme");
        return reader.hexBytes(DOUBLE_KEY_HEX_CHARS, field);
    }
    if (reader.remainingSize() > SINGLE_KEY_HEX_CHARS &&
        reader.peekAt(SINGLE_KEY_HEX_CHARS) != ';') {
        return reader.hexBytes(DOUBLE_KEY_HEX_CHARS, field);
    }
    return reader.hexBytes(SINGLE_KEY_HEX_CHARS, field);
}

KeySuffix readKeySuffix(FieldReader& reader) {
    if (reader.remainingSize() == 0) {
        return KeySuffix{MARKER_SINGLE_LENGTH, MARKER_SINGLE_LENGTH, KCV_LONG_BYTES};
    }
    reader.expect(';', "parameter suffix separator");
    const uint8_t wrap_scheme = requireKeyScheme(reader.readByte("wrap key scheme"), "wrap key scheme");
    const uint8_t lmk_scheme = requireKeyScheme(reader.readByte("LMK key scheme"), "LMK key scheme");
    if (keySizeFor(wrap_scheme) != keySizeFor(lmk_scheme)) {
        throw CommandError("wrap key scheme and LMK key scheme lengths must match");
    }
    const uint8_t kcv_mode = reader.readByte("KCV length mode");
    std::size_t kcv_bytes = 0;
    if (kcv_mode == '0') {
        kcv_bytes = KCV_LONG_BYTES;
    } else if (kcv_mode == '1') {
        kcv_bytes = KCV_SHORT_BYTES;
    } else {
        throw CommandError("KCV length mode must be '0' or '1'");
    }
    requireNoTrailing(reader, "key generation");
    return KeySuffix{wrap_scheme, lmk_scheme, kcv_bytes};
}

}  // namespace racal::commands
