#include "protocol.h"

#include <string>

#include "error.h"
#include "field_reader.h"
#include "hex.h"
#include "test_helpers.h"
#include "test_framework.h"

using racal::Bytes;

TEST(frame_round_trip_and_limits) {
    const Bytes frame = racal::encodeFrame(Bytes{'N', 'D', '0', '0'});
    REQUIRE_EQ(frame, (Bytes{0x00, 0x04, 'N', 'D', '0', '0'}));
    REQUIRE_EQ(racal::decodeLength({frame[0], frame[1]}), std::size_t(4));

    bool failed = false;
    try {
        racal::decodeLength({0xFF, 0xFF});
    } catch (const racal::ParseError&) {
        failed = true;
    }
    REQUIRE(failed);

    failed = false;
    try {
        racal::encodeFrame(Bytes(32768, 0));
    } catch (const racal::ParseError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(parses_request_and_builds_response_code) {
    const racal::RequestFrame request = racal::parseRequest(Bytes{'N', 'C'}, 0);
    REQUIRE_EQ(request.codeText(), std::string("NC"));
    REQUIRE_EQ(std::string(request.response_code.begin(), request.response_code.end()),
               std::string("ND"));
    REQUIRE(request.body.empty());

    const racal::RequestFrame with_head =
        racal::parseRequest(Bytes{'H', 'E', 'A', 'D', 'A', '0', 'h', 'e', 'l', 'l', 'o'}, 4);
    REQUIRE_EQ(std::string(with_head.head.begin(), with_head.head.end()), std::string("HEAD"));
    REQUIRE_EQ(with_head.codeText(), std::string("A0"));
    REQUIRE_EQ(std::string(with_head.body.begin(), with_head.body.end()),
               std::string("hello"));

    bool failed = false;
    try {
        racal::parseRequest(Bytes{'N'}, 0);
    } catch (const racal::ParseError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(response_builds_status_and_head) {
    const racal::RequestFrame request = racal::parseRequest(Bytes{'N', 'C'}, 0);
    REQUIRE_EQ(test::bytesToHex(racal::buildResponse(request, nullptr, false)),
               std::string("4e443030"));
    const Bytes ignored{'i', 'g'};
    REQUIRE_EQ(test::bytesToHex(racal::buildResponse(request, &ignored, true)),
               std::string("4e443135"));
}

TEST(field_reader_reads_sequential_fields) {
    const Bytes body = test::hexToBytes("31303031583031323334353637383961626364656666656463626139383736353433323130303038");
    racal::FieldReader reader(body);
    REQUIRE_EQ(reader.mode("mode"), uint8_t('1'));
    REQUIRE_EQ(reader.text(3, "key type"), std::string("001"));
    REQUIRE(reader.optionalMarker('X'));
    REQUIRE_EQ(test::bytesToHex(reader.hexBytes(32, "working key")),
               std::string("0123456789abcdeffedcba9876543210"));
    REQUIRE_EQ(reader.lengthHex(3, "length"), long(8));
    REQUIRE_EQ(reader.remainingSize(), std::size_t(0));
}

TEST(field_reader_rejects_bad_input) {
    racal::FieldReader mode_reader(Bytes{'2'});
    bool failed = false;
    try {
        mode_reader.mode("mode");
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);

    racal::FieldReader hex_reader(Bytes{'z', 'z'});
    failed = false;
    try {
        hex_reader.hexBytes(2, "key");
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);

    racal::FieldReader length_reader(Bytes{'8', '0', '0', '0'});
    failed = false;
    try {
        length_reader.lengthHex(4, "length");
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);

    const Bytes empty_body;
    racal::FieldReader empty(empty_body);
    REQUIRE(!empty.optionalMarker('X'));
}

TEST(hex_length_formatting_expands_like_java) {
    REQUIRE_EQ(racal::formatHexLength(8, 3), std::string("008"));
    REQUIRE_EQ(racal::formatHexLength(4095, 3), std::string("fff"));
    REQUIRE_EQ(racal::formatHexLength(4096, 3), std::string("1000"));
}

TEST(hex_length_matches_java_semantics) {
    racal::FieldReader positive(Bytes{'+', '0', '8'});
    REQUIRE_EQ(positive.lengthHex(3, "length"), long(8));
    racal::FieldReader negative_zero(Bytes{'-', '0'});
    REQUIRE_EQ(negative_zero.lengthHex(2, "length"), long(0));

    bool failed = false;
    try {
        racal::FieldReader negative(Bytes{'-', '1'});
        negative.lengthHex(2, "length");
    } catch (const racal::CommandError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(field_reader_data_and_remaining_hex) {
    racal::FieldReader raw(Bytes{'A', 'B'});
    REQUIRE_EQ(test::bytesToHex(raw.data(2, false, "raw")), std::string("4142"));

    racal::FieldReader encoded(Bytes{'4', '1', '4', '2'});
    REQUIRE_EQ(test::bytesToHex(encoded.data(2, true, "encoded")), std::string("4142"));

    racal::FieldReader remaining(Bytes{'4', '1', '4', '2'});
    REQUIRE_EQ(test::bytesToHex(remaining.remainingHexBytes("remaining")),
               std::string("4142"));
    REQUIRE_EQ(remaining.remainingSize(), std::size_t(0));
}

TEST(encode_text_sanitizes_invalid_utf8) {
    REQUIRE_EQ(racal::encodeText(Bytes{'N', 'C', '0', '0'}), std::string("NC00"));
    const std::string chinese = "\xE4\xB8\xAD\xE6\x96\x87";
    REQUIRE_EQ(racal::encodeText(Bytes(chinese.begin(), chinese.end())), chinese);
    REQUIRE_EQ(racal::encodeText(Bytes{0xFF, 'A'}), std::string("\xEF\xBF\xBD") + "A");
    REQUIRE_EQ(racal::encodeText(Bytes{0xE4, 0xB8, 'A'}), std::string("\xEF\xBF\xBD") + "A");
}

TEST(format_data_field_prefers_text_over_hex) {
    REQUIRE_EQ(racal::formatDataField(Bytes{'N', 'C', '0', '0'}), std::string("text=\"NC00\""));
    const std::string chinese = "\xE4\xB8\xAD\xE6\x96\x87";
    REQUIRE_EQ(racal::formatDataField(Bytes(chinese.begin(), chinese.end())),
               "text=\"" + chinese + "\"");
    REQUIRE_EQ(racal::formatDataField(Bytes{0xFF, 'A'}), std::string("hex=ff41"));
    REQUIRE_EQ(racal::formatDataField(Bytes{'N', 'C', '\n'}), std::string("hex=4e430a"));
    REQUIRE_EQ(racal::formatDataField(Bytes{'N', 'C', 0xC2, 0x80}), std::string("hex=4e43c280"));
}
