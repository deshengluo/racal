#include "crypto.h"

#include <string>

#include "error.h"
#include "test_helpers.h"
#include "test_framework.h"

using racal::Bytes;

TEST(des_matches_standard_vector) {
    const Bytes key = test::hexToBytes("133457799bbcdff1");
    const Bytes plain = test::hexToBytes("0123456789abcdef");
    const Bytes encrypted = racal::desEncrypt(key, plain);
    REQUIRE_EQ(test::bytesToHex(encrypted), std::string("85e813540f0ab405"));
    REQUIRE_EQ(test::bytesToHex(racal::desDecrypt(key, encrypted)),
               test::bytesToHex(plain));
}

TEST(triple_des_uses_two_key_k1_k2_k1) {
    const Bytes key = test::hexToBytes("0123456789abcdeffedcba9876543210");
    const Bytes data = test::hexToBytes("41424344454647483132333435363738");
    const Bytes encrypted = racal::tripleDesEncrypt(key, data);
    REQUIRE_EQ(test::bytesToHex(racal::tripleDesDecrypt(key, encrypted)),
               test::bytesToHex(data));

    // K1 == K2 时双长度 3DES 退化为单 DES。
    const Bytes repeated = test::hexToBytes("0123456789abcdef0123456789abcdef");
    REQUIRE_EQ(test::bytesToHex(racal::tripleDesEncrypt(repeated, data)),
               test::bytesToHex(racal::desEncrypt(test::hexToBytes("0123456789abcdef"), data)));
}

TEST(empty_input_produces_empty_output) {
    REQUIRE(racal::desEncrypt(test::hexToBytes("0123456789abcdef"), {}).empty());
    REQUIRE(racal::tripleDesEncrypt(
                test::hexToBytes("0123456789abcdeffedcba9876543210"), {})
                .empty());
    REQUIRE_EQ(test::bytesToHex(racal::desCbcMac(test::hexToBytes("0123456789abcdef"), {})),
               std::string("0000000000000000"));
}

TEST(key_and_block_sizes_are_enforced) {
    bool failed = false;
    try {
        racal::desEncrypt(test::hexToBytes("0123456789abcdef00"), Bytes(8, 0));
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);

    failed = false;
    try {
        racal::desEncrypt(test::hexToBytes("0123456789abcdef"), Bytes(7, 0));
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);

    failed = false;
    try {
        racal::desCrypt(Bytes(10, 0), Bytes(8, 0), true);
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(check_values_use_zero_block_prefix) {
    const Bytes key8 = test::hexToBytes("0123456789abcdef");
    const Bytes encrypted8 = racal::desEncrypt(key8, Bytes(8, 0));
    REQUIRE_EQ(test::bytesToHex(racal::checkValue(key8, 4)),
               test::bytesToHex(Bytes(encrypted8.begin(), encrypted8.begin() + 4)));

    const Bytes key16 = test::hexToBytes("0123456789abcdeffedcba9876543210");
    const Bytes encrypted16 = racal::tripleDesEncrypt(key16, Bytes(16, 0));
    REQUIRE_EQ(test::bytesToHex(racal::checkValue(key16, 8)),
               test::bytesToHex(Bytes(encrypted16.begin(), encrypted16.begin() + 8)));

    bool failed = false;
    try {
        racal::checkValue(key8, 9);
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(des_cbc_mac_requires_whole_blocks) {
    bool failed = false;
    try {
        racal::desCbcMac(test::hexToBytes("0123456789abcdef"),
                         test::hexToBytes("001122334455"));
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);
}
