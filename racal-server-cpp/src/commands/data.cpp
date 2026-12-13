#include "commands/internal.h"

#include "crypto.h"
#include "error.h"
#include "hex.h"
#include "logging.h"

namespace racal::commands {
namespace {

Bytes encryptDes(const Bytes& key, const Bytes& data, std::size_t data_length,
                 bool force_padding, const std::string& fill_text, bool append_padding_size) {
    Bytes payload = data;
    std::size_t padding_size = 0;

    if (data_length % 8 != 0 || force_padding) {
        padding_size = 8 - data_length % 8;
        const Bytes fill_bytes = decodeHex(fill_text, "fill content");
        if (fill_bytes.size() < 2) {
            throw CommandError("fill content must contain 2 bytes");
        }
        payload.push_back(fill_bytes[0]);
        for (std::size_t index = 1; index < padding_size; ++index) {
            payload.push_back(fill_bytes[1]);
        }
    }

    Bytes encrypted = desCrypt(key, payload, true);
    if (append_padding_size && padding_size > 0) {
        encrypted.push_back(static_cast<uint8_t>(padding_size));
    }
    return encrypted;
}

Bytes decryptDes(const Bytes& key, const Bytes& data, bool has_padding_size) {
    Bytes payload = data;
    std::size_t fill_size = 0;
    if (has_padding_size) {
        if (payload.empty()) {
            throw CommandError("padding marker requires a trailing length byte");
        }
        fill_size = payload.back();
        payload.pop_back();
    }

    const Bytes decrypted = desCrypt(key, payload, false);
    if (fill_size > decrypted.size()) {
        throw CommandError("fill length exceeds decrypted data");
    }
    return Bytes(decrypted.begin(),
                 decrypted.end() - static_cast<std::ptrdiff_t>(fill_size));
}

Bytes handleBlockCrypt(const RequestFrame& request, const CommandDeps& deps, bool encrypt,
                       const char* cmd_name) {
    FieldReader reader(request.body);
    const std::string mode_flag = reader.text(2, "mode flag");
    if (mode_flag != "00" && mode_flag != "01") {
        throw CommandError("mode flag must be '00' (ECB) or '01' (CBC)");
    }
    const bool is_cbc = mode_flag == "01";
    const bool input_hex = reader.modeEnabled("input format flag");
    const bool output_hex = reader.modeEnabled("output format flag");
    const std::string key_type = reader.text(3, "key type");
    if (key_type != KEY_ZEK) {
        throw CommandError("data block command only permits ZEK ('00A')");
    }
    const TypedKey typed_key = readTypedKeyCipher(reader, "ZEK cipher");
    const Bytes iv = is_cbc ? reader.hexBytes(16, "IV") : Bytes{};
    const long msg_len = reader.lengthHex(4, "message length");
    const Bytes data = reader.data(static_cast<std::size_t>(msg_len), input_hex, "message");
    requireNoTrailing(reader, cmd_name);

    if (data.empty() || data.size() % 8 != 0) {
        throw CommandError("data block length must be a positive multiple of 8");
    }

    const Bytes zek_lmk = deps.keys->keyByType(KEY_ZEK);
    const Bytes key = tripleDesDecrypt(zek_lmk, typed_key.cipher);

    Bytes out_data;
    Bytes out_iv;
    if (is_cbc) {
        const CbcResult cbc = desCryptCbc(key, iv, data, encrypt);
        out_data = cbc.data;
        out_iv = cbc.out_iv;
    } else {
        out_data = desCrypt(key, data, encrypt);
    }
    logging::debug("racal.data",
                   std::string("racal data command=") + cmd_name +
                       " mode=" + (is_cbc ? "CBC" : "ECB") +
                       " direction=" + (encrypt ? "encrypt" : "decrypt") +
                       " key_type=ZEK input_length=" + std::to_string(data.size()) +
                       " output_length=" + std::to_string(out_data.size()));

    const std::string len_text = formatHexLength(out_data.size(), 4);
    const Bytes len_bytes(len_text.begin(), len_text.end());
    const Bytes encoded = output_hex ? hex(out_data) : out_data;
    if (is_cbc) {
        return join({hex(out_iv), len_bytes, encoded});
    }
    return join({len_bytes, encoded});
}

}  // namespace

Bytes cryptDataDes(const RequestFrame& request, const CommandDeps& deps) {
    FieldReader reader(request.body);
    reader.expect('0', "reserved flag");
    const bool direction = reader.modeEnabled("encryption direction");
    reader.expect('1', "reserved flag");
    reader.expect('0', "key type (ZEK only)");

    const TypedKey typed_key = readTypedKeyCipher(reader, "ZEK cipher");
    const bool input_encoding = reader.modeEnabled("input encoding");
    const bool output_encoding = reader.modeEnabled("output encoding");
    const bool padding_mode = reader.modeEnabled("padding mode");
    const std::string fill_text = reader.text(4, "fill content");
    const bool fill_marker = reader.modeEnabled("fill length marker");
    const long data_length = reader.lengthHex(3, "data length");
    const Bytes data = reader.data(static_cast<std::size_t>(data_length), input_encoding, "data");
    if (data.size() != static_cast<std::size_t>(data_length)) {
        throw CommandError("data length does not match the declared length");
    }
    requireNoTrailing(reader, "E0");

    const Bytes zek_lmk = deps.keys->keyByType(KEY_ZEK);
    const Bytes key = tripleDesDecrypt(zek_lmk, typed_key.cipher);

    const Bytes result =
        direction ? decryptDes(key, data, fill_marker)
                  : encryptDes(key, data, static_cast<std::size_t>(data_length), padding_mode,
                               fill_text, fill_marker);
    logging::debug("racal.data",
                   std::string("racal data command=E0 direction=") +
                       (direction ? "decrypt" : "encrypt") +
                       " key_type=ZEK input_length=" + std::to_string(data.size()) +
                       " output_length=" + std::to_string(result.size()) +
                       " padding=" + (padding_mode ? "on" : "off"));

    const Bytes output_flag{static_cast<uint8_t>(output_encoding ? '1' : '0')};
    const std::string length_text = formatHexLength(result.size(), 3);
    const Bytes length(length_text.begin(), length_text.end());
    const Bytes encoded = output_encoding ? hex(result) : result;
    return join({output_flag, length, encoded});
}

Bytes encryptDataBlock(const RequestFrame& request, const CommandDeps& deps) {
    return handleBlockCrypt(request, deps, true, "M0");
}

Bytes decryptDataBlock(const RequestFrame& request, const CommandDeps& deps) {
    return handleBlockCrypt(request, deps, false, "M2");
}

}  // namespace racal::commands
