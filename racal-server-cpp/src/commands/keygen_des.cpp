#include "commands/internal.h"

#include "crypto.h"
#include "error.h"
#include "hex.h"
#include "logging.h"

namespace racal::commands {
namespace {

Bytes generateAndWrapUnderParent(const CommandDeps& deps, const char* command,
                                 const char* parent_lmk_type, const char* target_lmk_type,
                                 const Bytes& parent_cipher, const KeySuffix& suffix) {
    const Bytes parent_lmk = deps.keys->keyByType(parent_lmk_type);
    const Bytes target_lmk = deps.keys->keyByType(target_lmk_type);
    const Bytes parent_key = tripleDesDecrypt(parent_lmk, parent_cipher);

    const Bytes key = deps.random->bytes(keySizeFor(suffix.lmk_scheme));
    const Bytes key_under_parent = desCrypt(parent_key, key, true);
    const Bytes key_under_target_lmk = tripleDesEncrypt(target_lmk, key);
    const Bytes kcv = checkValue(key, suffix.kcv_bytes);
    logging::debug("racal.keygen",
                   std::string("racal keygen command=") + command + " parent=" + parent_lmk_type +
                       " target=" + target_lmk_type +
                       " scheme=" + std::string(1, static_cast<char>(suffix.lmk_scheme)) +
                       " key_length=" + std::to_string(key.size()) +
                       " key_hex=" + encodeHex(key) + " kcv_hex=" + encodeHex(kcv));

    return join({schemePrefix(suffix.wrap_scheme), hex(key_under_parent),
                 schemePrefix(suffix.lmk_scheme), hex(key_under_target_lmk), hex(kcv)});
}

}  // namespace

Bytes generateDesKey(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const bool with_wrap = reader.modeEnabled("whether to output ZMK/TMK cipher");
    const std::string key_type = reader.text(3, "key type");
    const Bytes target_lmk = deps.keys->keyByType(key_type);
    const uint8_t lmk_scheme =
        requireKeyScheme(reader.readByte("key scheme (LMK)"), "key scheme (LMK)");
    const std::size_t key_size = keySizeFor(lmk_scheme);

    Bytes wrap_lmk;
    Bytes wrap_cipher;
    uint8_t wrap_scheme = lmk_scheme;
    if (with_wrap) {
        if (reader.peek() == ';') {
            reader.expect(';', "delimiter");
            const uint8_t wrap_flag = reader.readByte("ZMK/TMK flag");
            const char* wrap_type = nullptr;
            if (wrap_flag == '0') {
                wrap_type = KEY_ZMK;
            } else if (wrap_flag == '1') {
                wrap_type = KEY_TMK;
            } else {
                throw CommandError("ZMK/TMK flag must be '0' or '1'");
            }
            wrap_lmk = deps.keys->keyByType(wrap_type);
            const uint8_t first = reader.peek();
            if (isDoubleScheme(first)) {
                reader.readByte("wrap key scheme");
                wrap_cipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK cipher");
            } else if (reader.remainingSize() == DOUBLE_KEY_HEX_CHARS + 1) {
                wrap_cipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK cipher");
            } else {
                wrap_cipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK/TMK cipher");
            }
            wrap_scheme =
                requireKeyScheme(reader.readByte("key scheme (ZMK/TMK)"), "key scheme (ZMK/TMK)");
            if (keySizeFor(wrap_scheme) != key_size) {
                throw CommandError("key scheme (ZMK/TMK) length must match LMK scheme");
            }
        } else {
            wrap_lmk = deps.keys->keyByType(KEY_ZMK);
            const uint8_t first = reader.peek();
            if (isDoubleScheme(first)) {
                reader.readByte("ZMK scheme");
                wrap_cipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK cipher");
            } else if (reader.remainingSize() == DOUBLE_KEY_HEX_CHARS) {
                wrap_cipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK cipher");
            } else {
                wrap_cipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK cipher");
            }
        }
    }
    requireNoTrailing(reader, "A0");

    const Bytes key = deps.random->bytes(key_size);
    const Bytes key_under_lmk = tripleDesEncrypt(target_lmk, key);
    const Bytes kcv = checkValue(key, KCV_SHORT_BYTES);
    logging::debug("racal.keygen",
                   "racal keygen command=A0 target=" + key_type +
                       " scheme=" + std::string(1, static_cast<char>(lmk_scheme)) +
                       " key_length=" + std::to_string(key.size()) +
                       " key_hex=" + encodeHex(key) + " kcv_hex=" + encodeHex(kcv));

    if (!with_wrap) {
        return join({schemePrefix(lmk_scheme), hex(key_under_lmk), hex(kcv)});
    }
    const Bytes wrap_key = tripleDesDecrypt(wrap_lmk, wrap_cipher);
    const Bytes key_under_wrap = desCrypt(wrap_key, key, true);
    return join({schemePrefix(lmk_scheme), hex(key_under_lmk), schemePrefix(wrap_scheme),
                 hex(key_under_wrap), hex(kcv)});
}

Bytes importKeyUnderZmk(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const std::string key_type = reader.text(3, "target LMK type");
    const Bytes target_lmk = deps.keys->keyByType(key_type);
    const Bytes lmk = deps.keys->keyByType(KEY_ZMK);

    const TypedKey zmk_typed = readTypedKeyCipher(reader, "ZMK cipher");
    const TypedKey work_typed = readTypedKeyCipher(reader, "working key cipher");
    const uint8_t lmk_scheme =
        requireKeyScheme(reader.readByte("key scheme (LMK)"), "key scheme (LMK)");
    if (keySizeFor(lmk_scheme) != work_typed.cipher.size()) {
        throw CommandError("key scheme (LMK) does not match imported key length");
    }
    requireNoTrailing(reader, "A6");

    const Bytes zmk = tripleDesDecrypt(lmk, zmk_typed.cipher);
    const Bytes work_key = desCrypt(zmk, work_typed.cipher, false);
    const Bytes encrypted = tripleDesEncrypt(target_lmk, work_key);
    const Bytes kcv = checkValue(work_key, KCV_SHORT_BYTES);
    logging::debug("racal.keygen",
                   "racal keygen command=A6 target=" + key_type +
                       " key_length=" + std::to_string(work_key.size()) +
                       " key_hex=" + encodeHex(work_key) + " kcv_hex=" + encodeHex(kcv));

    return join({schemePrefix(lmk_scheme), hex(encrypted), hex(kcv)});
}

Bytes exportKeyUnderZmk(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const std::string key_type = reader.text(3, "source LMK type");
    const Bytes source_lmk = deps.keys->keyByType(key_type);
    const Bytes lmk = deps.keys->keyByType(KEY_ZMK);

    const TypedKey zmk_typed = readTypedKeyCipher(reader, "ZMK cipher");
    const TypedKey work_typed = readTypedKeyCipher(reader, "working key cipher");
    const uint8_t zmk_scheme =
        requireKeyScheme(reader.readByte("key scheme (ZMK)"), "key scheme (ZMK)");
    if (keySizeFor(zmk_scheme) != work_typed.cipher.size()) {
        throw CommandError("key scheme (ZMK) does not match exported key length");
    }
    requireNoTrailing(reader, "A8");

    const Bytes zmk = tripleDesDecrypt(lmk, zmk_typed.cipher);
    const Bytes work_key = tripleDesDecrypt(source_lmk, work_typed.cipher);
    const Bytes exported = desCrypt(zmk, work_key, true);
    const Bytes kcv = checkValue(work_key, KCV_SHORT_BYTES);
    logging::debug("racal.keygen",
                   "racal keygen command=A8 source=" + key_type +
                       " key_length=" + std::to_string(work_key.size()) +
                       " key_hex=" + encodeHex(work_key) + " kcv_hex=" + encodeHex(kcv));

    return join({schemePrefix(zmk_scheme), hex(exported), hex(kcv)});
}

Bytes generateZpk(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const Bytes zmk_cipher = readWrapKeyCipher(reader, "ZMK cipher");
    const KeySuffix suffix = readKeySuffix(reader);
    return generateAndWrapUnderParent(deps, "IA", KEY_ZMK, KEY_ZPK, zmk_cipher, suffix);
}

Bytes generateZekZak(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const bool usage = reader.modeEnabled("key usage");
    const Bytes zmk_cipher = readWrapKeyCipher(reader, "ZMK cipher");
    const KeySuffix suffix = readKeySuffix(reader);
    const char* usage_code = usage ? KEY_ZAK : KEY_ZEK;
    return generateAndWrapUnderParent(deps, "FI", KEY_ZMK, usage_code, zmk_cipher, suffix);
}

Bytes generateTmkTpkPvk(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const Bytes tmk_cipher = readWrapKeyCipher(reader, "TMK cipher");
    const KeySuffix suffix = readKeySuffix(reader);
    return generateAndWrapUnderParent(deps, "HC", KEY_TMK, KEY_TMK, tmk_cipher, suffix);
}

Bytes generateTak(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const Bytes tmk_cipher = readWrapKeyCipher(reader, "TMK cipher");
    const KeySuffix suffix = readKeySuffix(reader);
    return generateAndWrapUnderParent(deps, "HA", KEY_TMK, KEY_TAK, tmk_cipher, suffix);
}

}  // namespace racal::commands
