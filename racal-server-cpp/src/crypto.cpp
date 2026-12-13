#include "crypto.h"

#include <array>
#include <cstring>
#include <string>

#include "error.h"
#include "hex.h"
#include "logging.h"

namespace racal {
namespace {

// DES 标准置换表，位置均从 1 开始，最高位记为 1。
constexpr int IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
};
constexpr int FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
};
constexpr int E[48] = {
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
};
constexpr int P[32] = {
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
};
constexpr int PC1[56] = {
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
};
constexpr int PC2[48] = {
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
};
constexpr int SHIFTS[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

constexpr uint8_t SBOX[8][64] = {
    {14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13},
    {15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9},
    {10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12},
    {7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14},
    {2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3},
    {12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13},
    {4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12},
    {13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11},
};

uint64_t permute(uint64_t input, int input_bits, const int* table, int output_bits) {
    uint64_t output = 0;
    for (int index = 0; index < output_bits; ++index) {
        const int position = table[index];
        output = (output << 1) | ((input >> (input_bits - position)) & 1ULL);
    }
    return output;
}

uint32_t feistel(uint32_t right, uint64_t subkey) {
    const uint64_t expanded = permute(right, 32, E, 48);
    const uint64_t mixed = expanded ^ subkey;
    uint32_t substituted = 0;
    for (int box = 0; box < 8; ++box) {
        const int shift = 42 - box * 6;
        const uint8_t six = static_cast<uint8_t>((mixed >> shift) & 0x3F);
        const int row = ((six & 0x20) >> 4) | (six & 0x01);
        const int column = (six >> 1) & 0x0F;
        substituted = (substituted << 4) | SBOX[box][row * 16 + column];
    }
    return static_cast<uint32_t>(permute(substituted, 32, P, 32));
}

struct DesKeySchedule {
    std::array<uint64_t, 16> subkeys{};
};

DesKeySchedule makeDesKeySchedule(const std::array<uint8_t, 8>& key) {
    uint64_t value = 0;
    for (uint8_t byte : key) {
        value = (value << 8) | byte;
    }
    const uint64_t permuted = permute(value, 64, PC1, 56);
    uint32_t left = static_cast<uint32_t>((permuted >> 28) & 0x0FFFFFFF);
    uint32_t right = static_cast<uint32_t>(permuted & 0x0FFFFFFF);

    DesKeySchedule schedule;
    for (int round = 0; round < 16; ++round) {
        for (int step = 0; step < SHIFTS[round]; ++step) {
            left = ((left << 1) | ((left >> 27) & 1U)) & 0x0FFFFFFF;
            right = ((right << 1) | ((right >> 27) & 1U)) & 0x0FFFFFFF;
        }
        const uint64_t combined = (static_cast<uint64_t>(left) << 28) | right;
        schedule.subkeys[round] = permute(combined, 56, PC2, 48);
    }
    return schedule;
}

uint64_t desBlock(uint64_t block, const DesKeySchedule& schedule, bool encrypt) {
    const uint64_t permuted = permute(block, 64, IP, 64);
    uint32_t left = static_cast<uint32_t>(permuted >> 32);
    uint32_t right = static_cast<uint32_t>(permuted & 0xFFFFFFFFULL);
    for (int round = 0; round < 16; ++round) {
        const int key_index = encrypt ? round : 15 - round;
        const uint32_t next = left ^ feistel(right, schedule.subkeys[key_index]);
        left = right;
        right = next;
    }
    const uint64_t preoutput = (static_cast<uint64_t>(right) << 32) | left;
    return permute(preoutput, 64, FP, 64);
}

std::array<uint8_t, 8> toBlock(const uint8_t* data) {
    return {data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]};
}

uint64_t blockToValue(const std::array<uint8_t, 8>& block) {
    uint64_t value = 0;
    for (uint8_t byte : block) {
        value = (value << 8) | byte;
    }
    return value;
}

std::array<uint8_t, 8> valueToBlock(uint64_t value) {
    std::array<uint8_t, 8> block{};
    for (int index = 7; index >= 0; --index) {
        block[static_cast<std::size_t>(index)] = static_cast<uint8_t>(value & 0xFF);
        value >>= 8;
    }
    return block;
}

std::array<uint8_t, 8> desEncryptBlock(const std::array<uint8_t, 8>& block,
                                       const std::array<uint8_t, 8>& key) {
    return valueToBlock(desBlock(blockToValue(block), makeDesKeySchedule(key), true));
}

std::array<uint8_t, 8> desDecryptBlock(const std::array<uint8_t, 8>& block,
                                       const std::array<uint8_t, 8>& key) {
    return valueToBlock(desBlock(blockToValue(block), makeDesKeySchedule(key), false));
}

using Key8 = std::array<uint8_t, 8>;

Key8 makeKey8(const Bytes& key) {
    Key8 out{};
    for (std::size_t index = 0; index < 8; ++index) {
        out[index] = key[index];
    }
    return out;
}

void requireKey(const Bytes& key, std::size_t size, const char* algorithm) {
    if (key.size() != size) {
        throw CommandError(std::string(algorithm) + " key must be " + std::to_string(size) +
                           " bytes");
    }
}

Bytes tripleDesProcess(const Bytes& key, const Bytes& data, bool encrypt) {
    requireKey(key, 16, "3DES");
    if (data.size() % 8 != 0) {
        throw CommandError("data length is not a multiple of the block size");
    }
    const Bytes first_half(key.begin(), key.begin() + 8);
    const Bytes second_half(key.begin() + 8, key.begin() + 16);
    const Key8 key1 = makeKey8(first_half);
    const Key8 key2 = makeKey8(second_half);
    Bytes out(data.size());
    for (std::size_t offset = 0; offset < data.size(); offset += 8) {
        auto block = toBlock(data.data() + offset);
        if (encrypt) {
            // E_K1(D_K2(E_K3(P)))，其中 K3 = K1。
            block = desEncryptBlock(block, key1);
            block = desDecryptBlock(block, key2);
            block = desEncryptBlock(block, key1);
        } else {
            block = desDecryptBlock(block, key1);
            block = desEncryptBlock(block, key2);
            block = desDecryptBlock(block, key1);
        }
        std::memcpy(out.data() + offset, block.data(), 8);
    }
    return out;
}

Bytes desProcess(const Bytes& key, const Bytes& data, bool encrypt) {
    requireKey(key, 8, "DES");
    if (data.size() % 8 != 0) {
        throw CommandError("data length is not a multiple of the block size");
    }
    const Key8 des_key = makeKey8(key);
    Bytes out(data.size());
    for (std::size_t offset = 0; offset < data.size(); offset += 8) {
        const auto block = encrypt ? desEncryptBlock(toBlock(data.data() + offset), des_key)
                                   : desDecryptBlock(toBlock(data.data() + offset), des_key);
        std::memcpy(out.data() + offset, block.data(), 8);
    }
    return out;
}

Bytes cryptRaw(const Bytes& key, const Bytes& data, bool encrypt) {
    if (key.size() == 8) {
        return desProcess(key, data, encrypt);
    }
    if (key.size() == 16) {
        return tripleDesProcess(key, data, encrypt);
    }
    throw CommandError("working key must be 8 or 16 bytes");
}

void traceCrypto(const char* algorithm, const char* operation, const Bytes& key,
                 const Bytes& input, const Bytes& output, const Bytes* iv = nullptr,
                 const Bytes* next_iv = nullptr) {
    if (!logging::levelEnabled(logging::Level::Trace)) {
        return;
    }
    std::string message = "racal crypto alg=" + std::string(algorithm) + " op=" + operation +
                          " key_hex=" + encodeHex(key);
    if (iv != nullptr) {
        message += " iv_hex=" + encodeHex(*iv);
    }
    if (next_iv != nullptr) {
        message += " next_iv_hex=" + encodeHex(*next_iv);
    }
    message += " input_hex=" + encodeHex(input) + " output_hex=" + encodeHex(output);
    logging::trace("racal.crypto", message);
}

Bytes truncate(const Bytes& value, std::size_t size) {
    if (size > value.size()) {
        throw CommandError("KCV length is outside the available range");
    }
    return Bytes(value.begin(), value.begin() + static_cast<std::ptrdiff_t>(size));
}

}  // namespace

Bytes desEncrypt(const Bytes& key, const Bytes& data) {
    const Bytes out = desProcess(key, data, true);
    traceCrypto("DES", "encrypt", key, data, out);
    return out;
}

Bytes desDecrypt(const Bytes& key, const Bytes& data) {
    const Bytes out = desProcess(key, data, false);
    traceCrypto("DES", "decrypt", key, data, out);
    return out;
}

Bytes tripleDesEncrypt(const Bytes& key, const Bytes& data) {
    const Bytes out = tripleDesProcess(key, data, true);
    traceCrypto("3DES", "encrypt", key, data, out);
    return out;
}

Bytes tripleDesDecrypt(const Bytes& key, const Bytes& data) {
    const Bytes out = tripleDesProcess(key, data, false);
    traceCrypto("3DES", "decrypt", key, data, out);
    return out;
}

Bytes desCbcMac(const Bytes& key, const Bytes& data) {
    return desCbcMacWithIv(key, Bytes(8, 0), data);
}

Bytes desCbcMacWithIv(const Bytes& key, const Bytes& iv, const Bytes& data) {
    requireKey(key, 8, "DES");
    requireKey(iv, 8, "DES IV");
    if (data.empty()) {
        traceCrypto("DES-CBC-MAC", "mac", key, data, iv, &iv);
        return iv;
    }
    if (data.size() % 8 != 0) {
        throw CommandError("MAC data must contain whole blocks");
    }
    const Key8 des_key = makeKey8(key);
    std::array<uint8_t, 8> mac{};
    std::memcpy(mac.data(), iv.data(), 8);
    for (std::size_t offset = 0; offset < data.size(); offset += 8) {
        for (std::size_t index = 0; index < 8; ++index) {
            mac[index] ^= data[offset + index];
        }
        mac = desEncryptBlock(mac, des_key);
    }
    const Bytes out(mac.begin(), mac.end());
    traceCrypto("DES-CBC-MAC", "mac", key, data, out, &iv);
    return out;
}

Bytes tripleDesCbcMac(const Bytes& key, const Bytes& data) {
    return tripleDesCbcMacWithIv(key, Bytes(8, 0), data);
}

Bytes tripleDesCbcMacWithIv(const Bytes& key, const Bytes& iv, const Bytes& data) {
    requireKey(key, 16, "3DES");
    requireKey(iv, 8, "3DES IV");
    if (data.empty()) {
        traceCrypto("3DES-CBC-MAC", "mac", key, data, iv, &iv);
        return iv;
    }
    if (data.size() % 8 != 0) {
        throw CommandError("MAC data must contain whole blocks");
    }
    const Bytes first_half(key.begin(), key.begin() + 8);
    const Bytes second_half(key.begin() + 8, key.begin() + 16);
    const Key8 key1 = makeKey8(first_half);
    const Key8 key2 = makeKey8(second_half);
    std::array<uint8_t, 8> mac{};
    std::memcpy(mac.data(), iv.data(), 8);
    for (std::size_t offset = 0; offset < data.size(); offset += 8) {
        for (std::size_t index = 0; index < 8; ++index) {
            mac[index] ^= data[offset + index];
        }
        mac = desEncryptBlock(mac, key1);
        mac = desDecryptBlock(mac, key2);
        mac = desEncryptBlock(mac, key1);
    }
    const Bytes out(mac.begin(), mac.end());
    traceCrypto("3DES-CBC-MAC", "mac", key, data, out, &iv);
    return out;
}

Bytes desCrypt(const Bytes& key, const Bytes& data, bool encrypt) {
    if (key.size() == 8) {
        return encrypt ? desEncrypt(key, data) : desDecrypt(key, data);
    }
    if (key.size() == 16) {
        return encrypt ? tripleDesEncrypt(key, data) : tripleDesDecrypt(key, data);
    }
    throw CommandError("working key must be 8 or 16 bytes");
}

CbcResult desCryptCbc(const Bytes& key, const Bytes& iv, const Bytes& data, bool encrypt) {
    requireKey(iv, 8, "CBC IV");
    if (data.empty() || data.size() % 8 != 0) {
        throw CommandError("CBC data length must be a positive multiple of 8");
    }
    if (key.size() != 8 && key.size() != 16) {
        throw CommandError("working key must be 8 or 16 bytes");
    }
    const bool triple = key.size() == 16;
    Bytes out(data.size());
    Bytes state = iv;
    Bytes block(8);
    for (std::size_t offset = 0; offset < data.size(); offset += 8) {
        if (encrypt) {
            for (std::size_t i = 0; i < 8; ++i) {
                block[i] = static_cast<uint8_t>(data[offset + i] ^ state[i]);
            }
            const Bytes encrypted = cryptRaw(key, block, true);
            std::memcpy(out.data() + offset, encrypted.data(), 8);
            state = encrypted;
        } else {
            std::memcpy(block.data(), data.data() + offset, 8);
            const Bytes decrypted = cryptRaw(key, block, false);
            for (std::size_t i = 0; i < 8; ++i) {
                out[offset + i] = static_cast<uint8_t>(decrypted[i] ^ state[i]);
            }
            state = block;
        }
    }
    traceCrypto(triple ? "3DES-CBC" : "DES-CBC", encrypt ? "encrypt" : "decrypt", key, data, out,
                &iv, &state);
    return CbcResult{std::move(out), std::move(state)};
}

bool constantTimeEquals(const Bytes& left, const Bytes& right) {
    if (left.size() != right.size()) {
        return false;
    }
    uint8_t diff = 0;
    for (std::size_t i = 0; i < left.size(); ++i) {
        diff |= static_cast<uint8_t>(left[i] ^ right[i]);
    }
    return diff == 0;
}

Bytes checkValue(const Bytes& key, std::size_t size) {
    Bytes encrypted;
    if (key.size() == 8) {
        encrypted = desEncrypt(key, Bytes(8, 0));
    } else {
        encrypted = tripleDesEncrypt(key, Bytes(16, 0));
    }
    return truncate(encrypted, size);
}

}  // namespace racal
