#pragma once

#include <cstddef>
#include <cstdint>

#include "bytes.h"

namespace racal {

constexpr std::size_t DES_BLOCK_SIZE = 8;

// ECB/NoPadding：要求 8 字节密钥，空输入返回空结果，非整块输入抛 CommandError。
Bytes desEncrypt(const Bytes& key, const Bytes& data);
Bytes desDecrypt(const Bytes& key, const Bytes& data);

// 双长度 3DES：要求 16 字节密钥，内部扩展为 K1 || K2 || K1。
Bytes tripleDesEncrypt(const Bytes& key, const Bytes& data);
Bytes tripleDesDecrypt(const Bytes& key, const Bytes& data);

// CBC-MAC。DES/3DES 数据必须为整块。
Bytes desCbcMac(const Bytes& key, const Bytes& data);
Bytes desCbcMacWithIv(const Bytes& key, const Bytes& iv, const Bytes& data);
Bytes tripleDesCbcMac(const Bytes& key, const Bytes& data);
Bytes tripleDesCbcMacWithIv(const Bytes& key, const Bytes& iv, const Bytes& data);

// 8 字节走单 DES，16 字节走双长度 3DES，其他长度抛 CommandError。
Bytes desCrypt(const Bytes& key, const Bytes& data, bool encrypt);

struct CbcResult {
    Bytes data;
    Bytes out_iv;
};

// DES/3DES CBC 加解密，返回输出数据与末组链式 IV。
CbcResult desCryptCbc(const Bytes& key, const Bytes& iv, const Bytes& data, bool encrypt);

bool constantTimeEquals(const Bytes& left, const Bytes& right);

// 3DES 体系 KCV：加密全零块后截取前 size 字节。
Bytes checkValue(const Bytes& key, std::size_t size);

}  // namespace racal
