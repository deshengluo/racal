#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>

#include "bytes.h"
#include "commands/commands.h"
#include "field_reader.h"
#include "protocol.h"

namespace racal::commands {

// 主密钥类型码。
inline constexpr const char* KEY_ZMK = "000";
inline constexpr const char* KEY_ZPK = "001";
inline constexpr const char* KEY_TMK = "002";
inline constexpr const char* KEY_TAK = "003";
inline constexpr const char* KEY_ZAK = "008";
inline constexpr const char* KEY_ZEK = "00A";

inline constexpr uint8_t MARKER_VARIANT_DOUBLE = 'U';
inline constexpr uint8_t MARKER_DOUBLE_LENGTH = 'X';
inline constexpr uint8_t MARKER_SINGLE_LENGTH = 'Z';

inline constexpr std::size_t SINGLE_KEY_HEX_CHARS = 16;
inline constexpr std::size_t DOUBLE_KEY_HEX_CHARS = 32;

inline constexpr std::size_t KCV_SHORT_BYTES = 3;
inline constexpr std::size_t KCV_LONG_BYTES = 8;

struct TypedKey {
    uint8_t scheme = MARKER_SINGLE_LENGTH;
    Bytes cipher;
};

struct KeySuffix {
    uint8_t wrap_scheme = MARKER_SINGLE_LENGTH;
    uint8_t lmk_scheme = MARKER_SINGLE_LENGTH;
    std::size_t kcv_bytes = KCV_LONG_BYTES;
};

Bytes hex(const Bytes& data);
Bytes upperHex(const Bytes& data);
Bytes join(std::initializer_list<Bytes> parts);

bool isDoubleScheme(uint8_t scheme);
uint8_t requireKeyScheme(uint8_t scheme, const char* field);
Bytes schemePrefix(uint8_t scheme);
std::size_t keySizeFor(uint8_t scheme);
void requireNoTrailing(FieldReader& reader, const char* command);

TypedKey readTypedKeyCipher(FieldReader& reader, const char* field);
Bytes readWrapKeyCipher(FieldReader& reader, const char* field);
KeySuffix readKeySuffix(FieldReader& reader);

// 各命令处理函数。
Bytes handleHandshake(const RequestFrame& request);

Bytes generateDesKey(const RequestFrame& request, const CommandDeps& deps);
Bytes importKeyUnderZmk(const RequestFrame& request, const CommandDeps& deps);
Bytes exportKeyUnderZmk(const RequestFrame& request, const CommandDeps& deps);
Bytes generateZpk(const RequestFrame& request, const CommandDeps& deps);
Bytes generateZekZak(const RequestFrame& request, const CommandDeps& deps);
Bytes generateTmkTpkPvk(const RequestFrame& request, const CommandDeps& deps);
Bytes generateTak(const RequestFrame& request, const CommandDeps& deps);

Bytes translateTpkToZpkPin(const RequestFrame& request, const CommandDeps& deps);
Bytes translateDesPin(const RequestFrame& request, const CommandDeps& deps);

Bytes generateDesMac(const RequestFrame& request, const CommandDeps& deps);
Bytes generateMac(const RequestFrame& request, const CommandDeps& deps);
Bytes verifyMac(const RequestFrame& request, const CommandDeps& deps);

Bytes cryptDataDes(const RequestFrame& request, const CommandDeps& deps);
Bytes encryptDataBlock(const RequestFrame& request, const CommandDeps& deps);
Bytes decryptDataBlock(const RequestFrame& request, const CommandDeps& deps);

}  // namespace racal::commands
