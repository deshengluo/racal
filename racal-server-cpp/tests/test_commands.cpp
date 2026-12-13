#include <string>
#include <vector>

#include "crypto.h"
#include "dispatcher.h"
#include "error.h"
#include "test_helpers.h"
#include "test_framework.h"

using racal::Bytes;

namespace {

struct GoldenCase {
    const char* name;
    const char* request_hex;
    const char* response_hex;
};

// 由 Java 的 TestSupport + 确定性密钥源生成，作为行为兼容基准。
// E0_decrypt 的输入包含大于 0x7F 的二进制密文，TestSupport 的 ASCII 字符串
// 转换会损坏这些字节，因此该项取自真实 Java 服务 socket 响应。
const GoldenCase kGoldenCases[] = {
    {"NC", "4e43", "4e443030"},
    {"NO", "4e4f", "4e503030"},
    {"ZZ", "5a5a", "5a5b3135"},
    {"MU_removed", "4d55", "4d563135"},
    {"SE_removed", "5345", "53463135"},
    {"L0_removed", "4c30", "4c313135"},
    {"L6_removed", "4c36", "4c373135"},
    {"SA_removed", "5341", "53423135"},
    {"CS_removed", "4353", "43543135"},
    {"SS_removed", "5353", "53543135"},
    {"M4_removed", "4d34", "4d353135"},
    {"A0_empty", "4130", "41313135"},
    {"A0_single", "4130303030305a",
     "4131303063346238626337626165656638316436663637373834"},
    {"A0_double", "41303030303058",
     "41313030586334623862633762616565663831643631623730353164326363323235396661366535653232"},
    {"A0_single_with_zmk", "4130313030305a33663030626365366531393137616632",
     "413130306334623862633762616565663831643666366533323362316364366130383364663637373834"},
    {"A0_double_with_zmk",
     "41303130303058583366303062636536653139313761663237393462343063336665636331623661",
     "41313030586334623862633762616565663831643631623730353164326363323235396661583439316237666666356662343532343561623333636434393737363061323033366535653232"},
    {"A0_tmk_with_zmk",
     "413031303032553b3055336630306263653665313931376166323739346234306333666563633162366155",
     "41313030553935336365623761633834343964323336323764633330643436363431343133553439316237666666356662343532343561623333636434393737363061323033366535653232"},
    {"A6_import", "413630303133663030626365366531393137616632353663633039653763666463346365665a",
     "4137303031316264613239363637373039646365353939393432"},
    {"A8_export", "413830303133663030626365366531393137616632643161376162666639373034646665355a",
     "4139303038616564646165396332356562356530326364303362"},
    {"IA_single", "4941336630306263653665313931376166323b5a5a31",
     "494230306636653332336231636436613038336435353961646466643637303862633830663637373834"},
    {"IA_double", "494133663030626365366531393137616632373934623430633366656363316236613b585830",
     "4942303058343931623766666635666234353234356162333363643439373736306132303358353539616464666436373038626338303066633566366637303131376336343936653565323239306561646136306435"},
    {"FI_single", "464930336630306263653665313931376166323b5a5a31",
     "464a30306636653332336231636436613038336438663934623332396538636538666530663637373834"},
    {"FI_double", "464931336630306263653665313931376166323b585830",
     "464a303058663665333233623163643661303833643533396438336138356331333033383958666531393532643737313930356362636137383564336630396665343536623436653565323239306561646136306435"},
    {"HC_tpk", "48435565303636623864323366393666346366393031646462383362313835323765373b555531",
     "48443030553961366235306563633165633738623636616335336230353366636533346361553935336365623761633834343964323336323764633330643436363431343133366535653232"},
    {"HA_tak", "48415565303636623864323366393666346366393031646462383362313835323765373b555531",
     "48423030553961366235306563633165633738623636616335336230353366636533346361556430333334636537663539643531393564336165663762646330303335363134366535653232"},
    {"CA_pin_translate",
     "43415565303636623864323366393666346366393031646462383362313835323765376431613761626666393730346466653531323232633232323638353233633438613430313031333435363738393031323334",
     "434230303036396238303934326134373161353435623031"},
    {"CC_pin_translate",
     "4343643161376162666639373034646665356431613761626666393730346466653531323962383039343261343731613534356230313031333435363738393031323334",
     "434430303036396238303934326134373161353435623031"},
    {"MS_single", "4d533030303035356261376463626534356231356335303030384142434445464748",
     "4d54303034333133454235433244323243314141"},
    {"MS_double",
     "4d5330313131583835326233366436326361643564313133363836313561663533373339313562303031303030303130323033303430353036303730383039306130623063306430653066",
     "4d54303045363844383037383539373546464144"},
    {"M6_x919_generate",
     "4d3630313033313030385838353262333664363263616435643131333638363135616635333733393135623030303834313432343334343435343634373438",
     "4d37303034323544453234383730453634413038"},
    {"M8_x919_verify",
     "4d383031303331303038583835326233366436326361643564313133363836313561663533373339313562303030383431343234333434343534363437343834323544453234383730453634413038",
     "4d393030"},
    {"E0_decrypt", "4530303131303436636533323337376538303635373730303030303030303030388df6a7a3feae6d34",
     "45313030303030384c4c3999520b94d1"},
    {"E0_encrypt", "4530303031303436636533323337376538303635373730313030303030303030384142434445464748",
     "453130303130303831643933326139633964666361616266"},
    {"M0_cbc_encrypt",
     "4d30303131313030413034366365333233373765383036353730313032303330343035303630373038303031303030313132323333343435353636373738383939616162626363646465656666",
     "4d31303035663935646464383864363762643939303031303531646562303631643933633365623235663935646464383864363762643939"},
    {"M2_cbc_decrypt",
     "4d32303131313030413034366365333233373765383036353730313032303330343035303630373038303031303531646562303631643933633365623235663935646464383864363762643939",
     "4d33303035663935646464383864363762643939303031303030313132323333343435353636373738383939616162626363646465656666"},
    {"HEAD4_NC", "484541444e43", "484541444e443030"},
    {"HEAD4_ZZ", "484541445a5a", "484541445a5b3135"},
};

}  // namespace

TEST(request_fixtures_match_java_golden) {
    for (const GoldenCase& test_case : kGoldenCases) {
        const bool head_length_four = std::string(test_case.name).rfind("HEAD4_", 0) == 0;
        const Bytes request = test::hexToBytes(test_case.request_hex);
        const Bytes response = test::processBytes(head_length_four ? 4 : 0, request);
        REQUIRE_EQ(test::bytesToHex(response), std::string(test_case.response_hex));
    }
}

TEST(all_seventeen_command_codes_are_registered_and_removed_return_15) {
    const char* codes[] = {
        "NC", "NO",
        "A0", "A6", "A8", "IA", "FI", "HC", "HA",
        "CA", "CC",
        "MS", "M6", "M8",
        "E0", "M0", "M2",
    };
    for (const char* code : codes) {
        const Bytes payload{static_cast<uint8_t>(code[0]), static_cast<uint8_t>(code[1])};
        const Bytes response = test::processBytes(0, payload);
        REQUIRE(response.size() >= 4);
        REQUIRE_EQ(response[0], static_cast<uint8_t>(code[0]));
        const bool handshake = std::string(code) == "NC" || std::string(code) == "NO";
        REQUIRE_EQ(std::string(response.begin() + 2, response.begin() + 4),
                   handshake ? std::string("00") : std::string("15"));
    }
    const char* removed[][2] = {
        {"MU", "MV15"}, {"SE", "SF15"},
        {"L0", "L115"}, {"L6", "L715"}, {"SA", "SB15"},
        {"CS", "CT15"}, {"SS", "ST15"}, {"M4", "M515"},
    };
    for (const auto& entry : removed) {
        REQUIRE_EQ(test::processText(0, entry[0]), std::string(entry[1]));
    }
}

TEST(parse_failure_is_reported_separately) {
    bool failed = false;
    try {
        test::processBytes(0, Bytes{'N'});
    } catch (const racal::ParseError&) {
        failed = true;
    }
    REQUIRE(failed);
}

TEST(generated_des_key_is_recoverable_under_synthetic_lmk) {
    const Bytes response = test::processBytes(0, Bytes{'A', '0', '0', '0', '0', '0', 'Z'});
    REQUIRE_EQ(response.size(), std::size_t(4 + 16 + 6));
    const std::string body(response.begin() + 4, response.end());
    const Bytes key_under_lmk = test::hexToBytes(body.substr(0, 16));
    const Bytes kcv = test::hexToBytes(body.substr(16));
    const Bytes key = racal::tripleDesDecrypt(test::hexToBytes("000102030405060708090a0b0c0d0e0f"),
                                              key_under_lmk);
    REQUIRE_EQ(test::bytesToHex(key), std::string("2972bb044d96df28"));
    REQUIRE_EQ(test::bytesToHex(racal::checkValue(key, 3)), test::bytesToHex(kcv));
}

TEST(e0_decodes_fill_content_only_when_padding_is_used) {
    std::string request = "E0" "0" "0" "1" "0" "046ce32377e80657" "0" "1" "0" "0000" "0" "008" "ABCDEFGH";
    const std::string expected = test::processText(0, request);

    // 填充内容在不需要填充时不会被解码，因此非法十六进制也不影响结果。
    request.replace(25, 4, "zzzz");
    REQUIRE_EQ(test::processText(0, request), expected);

    // 打开强制填充后，非法填充内容应返回状态 15。
    request[24] = '1';
    const std::string failed = test::processText(0, request);
    REQUIRE_EQ(failed.substr(0, 4), std::string("E115"));
}

TEST(invalid_key_type_and_hex_length_return_error_status) {
    REQUIRE_EQ(test::processText(0, "A6999").substr(0, 4), std::string("A715"));

    std::string invalid_ms = "MS" "0" "0" "0" "0" "556ba7dcbe45b15c" "0008" "zzzz";
    REQUIRE_EQ(test::processText(0, invalid_ms).substr(0, 4), std::string("MT15"));
    REQUIRE_EQ(test::processText(0, "MS000055ba7dcbe45b15c50000").substr(0, 4), std::string("MT15"));
    REQUIRE_EQ(test::processText(0, "MS300055ba7dcbe45b15c511223344556677880000").substr(0, 4),
               std::string("MT15"));
    const std::string ms_block3 =
        test::processText(0, "MS300055ba7dcbe45b15c511223344556677880003ABC");
    REQUIRE_EQ(ms_block3.substr(0, 4), std::string("MT00"));
    REQUIRE_EQ(ms_block3.size(), std::size_t(20));
}

TEST(m8_verifies_4b_8b_and_multiblock_mode3) {
    const std::string zak = "X852b36d62cad5d11368615af5373915b";
    const std::string iv = "1122334455667788";

    REQUIRE_EQ(test::processText(0, "M801131008" + zak + "00084142434445464748" + "425DE248"),
               std::string("M900"));
    REQUIRE_EQ(test::processText(0, "M801131008" + zak + "00084142434445464748" + "00000000"),
               std::string("M915"));
    REQUIRE_EQ(test::processText(0, "M801031008" + zak + "00084142434445464748" + "0000000000000000"),
               std::string("M915"));

    const std::string m6_resp = test::processText(0, "M631032008" + zak + iv + "0003414243");
    REQUIRE_EQ(m6_resp.substr(0, 4), std::string("M700"));
    const std::string mac = m6_resp.substr(4);
    REQUIRE_EQ(test::processText(0, "M831032008" + zak + iv + "0003414243" + mac),
               std::string("M900"));
    REQUIRE_EQ(test::processText(0, "M831032008" + zak + iv + "0003414243" + "0000000000000000"),
               std::string("M915"));
}
