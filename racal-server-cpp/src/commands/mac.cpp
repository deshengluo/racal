#include "commands/internal.h"

#include "crypto.h"
#include "error.h"
#include "hex.h"
#include "logging.h"

namespace racal::commands {
namespace {

Bytes padZeroTo8(const Bytes& data, bool allow_empty_as_8_bytes) {
    if (data.empty()) {
        return allow_empty_as_8_bytes ? Bytes(8, 0) : Bytes{};
    }
    const std::size_t rem = data.size() % 8;
    if (rem == 0) {
        return data;
    }
    Bytes padded = data;
    padded.resize(data.size() + (8 - rem), 0);
    return padded;
}

Bytes padIsoMethod2(const Bytes& data) {
    const std::size_t total = data.size() + 1;
    const std::size_t rem = total % 8;
    const std::size_t padded_len = rem == 0 ? total : total + (8 - rem);
    Bytes padded = data;
    padded.push_back(0x80);
    padded.resize(padded_len, 0);
    return padded;
}

Bytes computeStandardMac(uint8_t mode_flag, uint8_t mac_alg, uint8_t padding_method,
                         const Bytes& key, const Bytes& iv, const Bytes& message) {
    if ((mode_flag == '1' || mode_flag == '2') && padding_method != '0') {
        throw CommandError("intermediate MAC blocks must use padding method '0'");
    }
    if (mac_alg == '3' && key.size() != 16) {
        throw CommandError("MAC algorithm '3' requires a double-length key");
    }

    Bytes padded;
    if (padding_method == '0') {
        if (message.empty() || message.size() % 8 != 0) {
            throw CommandError("MAC message length must be a positive multiple of 8");
        }
        padded = message;
    } else if (padding_method == '1') {
        padded = padZeroTo8(message, true);
    } else if (padding_method == '2') {
        padded = padIsoMethod2(message);
    } else {
        throw CommandError("unsupported MAC padding method");
    }

    if (mac_alg == '1') {
        if (key.size() == 8) {
            return desCbcMacWithIv(key, iv, padded);
        }
        return tripleDesCbcMacWithIv(key, iv, padded);
    }
    if (mac_alg == '3') {
        const Bytes k1(key.begin(), key.begin() + 8);
        const Bytes k2(key.begin() + 8, key.begin() + 16);
        Bytes state = desCbcMacWithIv(k1, iv, padded);
        if (mode_flag == '0' || mode_flag == '3') {
            const Bytes intermediate = desDecrypt(k2, state);
            state = desEncrypt(k1, intermediate);
        }
        return state;
    }
    throw CommandError("unsupported MAC algorithm");
}

}  // namespace

Bytes generateDesMac(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const uint8_t block_num = reader.readByte("message block number");
    if (block_num < '0' || block_num > '3') {
        throw CommandError("message block number must be '0', '1', '2', or '3'");
    }
    const bool master_type = reader.modeEnabled("master key type");
    const bool key_length = reader.modeEnabled("working key length");
    const bool data_encoding = reader.modeEnabled("input encoding");

    Bytes key_cipher;
    if (key_length) {
        const uint8_t first = reader.peek();
        if (isDoubleScheme(first)) {
            reader.readByte("working key scheme");
        }
        key_cipher = reader.hexBytes(DOUBLE_KEY_HEX_CHARS, "double-length working key cipher");
    } else {
        key_cipher = reader.hexBytes(SINGLE_KEY_HEX_CHARS, "single-length working key cipher");
    }

    const Bytes iv =
        (block_num == '2' || block_num == '3') ? reader.hexBytes(16, "IV") : Bytes(8, 0);

    const long data_length = reader.lengthHex(4, "data length");
    const Bytes data = reader.data(static_cast<std::size_t>(data_length), data_encoding, "MAC data");
    requireNoTrailing(reader, "MS");

    Bytes padded;
    if (block_num == '1' || block_num == '2') {
        if (data.empty() || data.size() % 8 != 0) {
            throw CommandError("MAC block length must be a positive multiple of 8");
        }
        padded = data;
    } else {
        if (data.empty()) {
            throw CommandError("MAC data cannot be empty");
        }
        padded = padZeroTo8(data, false);
    }

    const std::string code = master_type ? KEY_ZAK : KEY_TAK;
    const Bytes master = deps.keys->keyByType(code);
    const Bytes key = tripleDesDecrypt(master, key_cipher);
    if (key_length && key.size() < 16) {
        throw CommandError("double-length MAC requires a 16-byte working key");
    }

    Bytes mac;
    if (key_length) {
        const Bytes k1(key.begin(), key.begin() + 8);
        const Bytes k2(key.begin() + 8, key.begin() + 16);
        mac = desCbcMacWithIv(k1, iv, padded);
        if (block_num == '0' || block_num == '3') {
            const Bytes intermediate = desDecrypt(k2, mac);
            mac = desEncrypt(k1, intermediate);
        }
    } else {
        mac = desCbcMacWithIv(key, iv, padded);
    }
    logging::debug("racal.mac",
                   std::string("racal mac command=MS block=") +
                       static_cast<char>(block_num) +
                       " master_type=" + (master_type ? "ZAK" : "TAK") +
                       " key_length=" + (key_length ? "double" : "single") +
                       " alg=" + (key_length ? "ANSI-X9.19" : "DES-CBC-MAC") +
                       " input_length=" + std::to_string(padded.size()) +
                       " mac_hex=" + encodeHexUpper(mac));
    return upperHex(mac);
}

Bytes generateMac(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const uint8_t mode_flag = reader.readByte("mode flag");
    if (mode_flag < '0' || mode_flag > '3') {
        throw CommandError("mode flag must be '0', '1', '2', or '3'");
    }
    const bool input_hex = reader.modeEnabled("input format flag");
    const bool half_mac = reader.modeEnabled("MAC size");
    const uint8_t mac_alg = reader.readByte("MAC algorithm");
    const uint8_t padding_method = reader.readByte("padding method");
    const std::string key_type = reader.text(3, "key type");
    if (key_type != KEY_TAK && key_type != KEY_ZAK) {
        throw CommandError("MAC key type must be '003' or '008'");
    }
    const TypedKey typed_key = readTypedKeyCipher(reader, "MAC key cipher");
    const Bytes iv =
        (mode_flag == '2' || mode_flag == '3') ? reader.hexBytes(16, "IV") : Bytes(8, 0);
    const long msg_len = reader.lengthHex(4, "message length");
    const Bytes msg = reader.data(static_cast<std::size_t>(msg_len), input_hex, "message");
    requireNoTrailing(reader, "M6");

    const Bytes master = deps.keys->keyByType(key_type);
    const Bytes key = tripleDesDecrypt(master, typed_key.cipher);
    const Bytes full_mac = computeStandardMac(mode_flag, mac_alg, padding_method, key, iv, msg);
    logging::debug("racal.mac",
                   std::string("racal mac command=M6 mode=") + static_cast<char>(mode_flag) +
                       " alg=" + (mac_alg == '3' ? "ANSI-X9.19" : "DES-CBC-MAC") +
                       " padding=" + static_cast<char>(padding_method) +
                       " key_type=" + key_type +
                       " input_length=" + std::to_string(msg.size()) +
                       " mac_hex=" + encodeHexUpper(full_mac));

    if (mode_flag == '1' || mode_flag == '2') {
        return upperHex(full_mac);
    }
    const std::size_t out_size = half_mac ? 4 : 8;
    return upperHex(Bytes(full_mac.begin(), full_mac.begin() + static_cast<std::ptrdiff_t>(out_size)));
}

Bytes verifyMac(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    const uint8_t mode_flag = reader.readByte("mode flag");
    if (mode_flag != '0' && mode_flag != '3') {
        throw CommandError("M8 verify MAC mode flag must be '0' or '3'");
    }
    const bool input_hex = reader.modeEnabled("input format flag");
    const bool half_mac = reader.modeEnabled("MAC size");
    const uint8_t mac_alg = reader.readByte("MAC algorithm");
    const uint8_t padding_method = reader.readByte("padding method");
    const std::string key_type = reader.text(3, "key type");
    if (key_type != KEY_TAK && key_type != KEY_ZAK) {
        throw CommandError("MAC key type must be '003' or '008'");
    }
    const TypedKey typed_key = readTypedKeyCipher(reader, "MAC key cipher");
    const Bytes iv = (mode_flag == '3') ? reader.hexBytes(16, "IV") : Bytes(8, 0);
    const long msg_len = reader.lengthHex(4, "message length");
    const Bytes msg = reader.data(static_cast<std::size_t>(msg_len), input_hex, "message");
    const std::size_t mac_bytes = half_mac ? 4 : 8;
    const Bytes expected_mac = reader.hexBytes(mac_bytes * 2, "MAC");
    requireNoTrailing(reader, "M8");

    const Bytes master = deps.keys->keyByType(key_type);
    const Bytes key = tripleDesDecrypt(master, typed_key.cipher);
    const Bytes full_mac = computeStandardMac(mode_flag, mac_alg, padding_method, key, iv, msg);
    const Bytes actual_mac(full_mac.begin(),
                           full_mac.begin() + static_cast<std::ptrdiff_t>(mac_bytes));
    const bool matches = constantTimeEquals(actual_mac, expected_mac);
    logging::debug("racal.mac",
                   std::string("racal mac command=M8 mode=") + static_cast<char>(mode_flag) +
                       " alg=" + (mac_alg == '3' ? "ANSI-X9.19" : "DES-CBC-MAC") +
                       " padding=" + static_cast<char>(padding_method) +
                       " key_type=" + key_type +
                       " input_length=" + std::to_string(msg.size()) +
                       " mac_hex=" + encodeHexUpper(actual_mac) +
                       " expected_hex=" + encodeHexUpper(expected_mac) +
                       " result=" + (matches ? "ok" : "fail"));

    if (!matches) {
        throw CommandError("MAC verification failed");
    }
    return {};
}

}  // namespace racal::commands
