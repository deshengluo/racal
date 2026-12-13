//! Command-level smoke tests using request fixtures and synthetic master keys.

use std::sync::Arc;

use racal_server_rust::codec::decode_hex;
use racal_server_rust::commands::{self, Deps};
use racal_server_rust::keys::{KeyStore, MASTER_KEY_LEN, MASTER_KEY_TYPES};
use racal_server_rust::random::DeterministicSource;

const REQUESTS: &[(&str, &str)] = &[
    ("A0_double", "41303030303058"),
    (
        "A0_double_with_zmk",
        "41303130303058583366303062636536653139313761663237393462343063336665636331623661",
    ),
    ("A0_single", "4130303030305a"),
    (
        "A0_single_with_zmk",
        "4130313030305a33663030626365366531393137616632",
    ),
    (
        "A0_tmk_with_zmk",
        "413031303032553b3055336630306263653665313931376166323739346234306333666563633162366155",
    ),
    (
        "A6_import",
        "413630303133663030626365366531393137616632353663633039653763666463346365665a",
    ),
    (
        "A8_export",
        "413830303133663030626365366531393137616632643161376162666639373034646665355a",
    ),
    (
        "CA_pin_translate",
        "43415565303636623864323366393666346366393031646462383362313835323765376431613761626666393730346466653531323232633232323638353233633438613430313031333435363738393031323334",
    ),
    (
        "CC_pin_translate",
        "4343643161376162666639373034646665356431613761626666393730346466653531323962383039343261343731613534356230313031333435363738393031323334",
    ),
    (
        "E0_decrypt",
        "4530303131303436636533323337376538303635373730303030303030303030388df6a7a3feae6d34",
    ),
    (
        "E0_encrypt",
        "4530303031303436636533323337376538303635373730313030303030303030384142434445464748",
    ),
    ("FI_double", "464931336630306263653665313931376166323b585830"),
    ("FI_single", "464930336630306263653665313931376166323b5a5a31"),
    (
        "HA_tak",
        "48415565303636623864323366393666346366393031646462383362313835323765373b555531",
    ),
    (
        "HC_tpk",
        "48435565303636623864323366393666346366393031646462383362313835323765373b555531",
    ),
    (
        "IA_double",
        "494133663030626365366531393137616632373934623430633366656363316236613b585830",
    ),
    ("IA_single", "4941336630306263653665313931376166323b5a5a31"),
    (
        "M0_cbc_encrypt",
        "4d30303131313030413034366365333233373765383036353730313032303330343035303630373038303031303030313132323333343435353636373738383939616162626363646465656666",
    ),
    (
        "M2_cbc_decrypt",
        "4d32303131313030413034366365333233373765383036353730313032303330343035303630373038303031303531646562303631643933633365623235663935646464383864363762643939",
    ),
    (
        "M6_x919_generate",
        "4d3630313033313030385838353262333664363263616435643131333638363135616635333733393135623030303834313432343334343435343634373438",
    ),
    (
        "M8_x919_verify",
        "4d383031303331303038583835326233366436326361643564313133363836313561663533373339313562303030383431343234333434343534363437343834323544453234383730453634413038",
    ),
    ("MALFORMED_A0", "4130"),
    (
        "MS_double",
        "4d5330313131583835326233366436326361643564313133363836313561663533373339313562303031303030303130323033303430353036303730383039306130623063306430653066",
    ),
    (
        "MS_single",
        "4d533030303035356261376463626534356231356335303030384142434445464748",
    ),
    ("NC", "4e43"),
    ("NO", "4e4f"),
    ("REMOVED_L0", "4c30"),
    ("REMOVED_L6", "4c36"),
    ("REMOVED_SA", "5341"),
    ("REMOVED_CS", "4353"),
    ("REMOVED_SS", "5353"),
    ("REMOVED_M4", "4d34"),
    ("REMOVED_MU", "4d55"),
    ("REMOVED_SE", "5345"),
    ("UNKNOWN", "5a5a"),
];

fn synthetic_store() -> KeyStore {
    let mut store = KeyStore::new();
    for code in MASTER_KEY_TYPES {
        let index: u8 = match code {
            "000" => 0,
            "001" => 1,
            "003" => 2,
            "008" => 3,
            "00A" => 4,
            "002" => 5,
            _ => unreachable!(),
        };
        let mut key = [0u8; MASTER_KEY_LEN];
        for (offset, byte) in key.iter_mut().enumerate() {
            *byte = index.wrapping_mul(16).wrapping_add(offset as u8);
        }
        store.insert_bytes(code, key).unwrap();
    }
    store
}

#[test]
fn request_fixtures_return_expected_status() {
    assert_eq!(REQUESTS.len(), 35);
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );

    for (name, hex) in REQUESTS {
        let request = decode_hex(hex).unwrap_or_else(|_| panic!("{name} fixture is invalid"));
        let processed = commands::process(&request, 0, &deps)
            .unwrap_or_else(|error| panic!("{name} could not be processed: {error}"));

        let frame = &processed.frame;
        assert!(frame.len() >= 6, "{name}: response frame is too short");
        let declared = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        assert_eq!(declared, frame.len() - 2, "{name}: frame length mismatch");

        let body = &frame[2..];
        let status = &body[2..4];
        match *name {
            "MALFORMED_A0" | "REMOVED_L0" | "REMOVED_L6" | "REMOVED_SA" | "REMOVED_CS"
            | "REMOVED_SS" | "REMOVED_M4" | "REMOVED_MU" | "REMOVED_SE" | "UNKNOWN" => {
                assert_eq!(status, b"15", "{name}: expected error status");
                assert!(processed.error.is_some(), "{name}: expected error detail");
                assert_eq!(
                    body.len(),
                    4,
                    "{name}: error response should have empty result"
                );
            }
            _ => {
                assert_eq!(status, b"00", "{name}: expected success status");
                assert!(processed.error.is_none(), "{name}: unexpected error");
            }
        }
    }
}

#[test]
fn all_seventeen_commands_registered_and_removed_return_15() {
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );
    for code in [
        &b"NC"[..],
        b"NO",
        b"A0",
        b"A6",
        b"A8",
        b"IA",
        b"FI",
        b"HC",
        b"HA",
        b"CA",
        b"CC",
        b"MS",
        b"M6",
        b"M8",
        b"E0",
        b"M0",
        b"M2",
    ] {
        let processed = commands::process(code, 0, &deps).unwrap();
        let body = &processed.frame[2..];
        assert_eq!(body[0], code[0]);
        assert_eq!(body[1], code[1].wrapping_add(1));
        if code == b"NC" || code == b"NO" {
            assert_eq!(&body[2..4], b"00");
        } else {
            assert_eq!(
                processed.error.unwrap().category(),
                racal_server_rust::error::Category::Field,
                "expected field error rather than unsupported command for {}",
                std::str::from_utf8(code).unwrap()
            );
        }
    }

    for (code, expected) in [
        (&b"MU"[..], &b"MV15"[..]),
        (b"SE", b"SF15"),
        (b"L0", b"L115"),
        (b"L6", b"L715"),
        (b"SA", b"SB15"),
        (b"CS", b"CT15"),
        (b"SS", b"ST15"),
        (b"M4", b"M515"),
    ] {
        let processed = commands::process(code, 0, &deps).unwrap();
        assert_eq!(&processed.frame[2..], expected);
        assert_eq!(
            processed.error.unwrap().category(),
            racal_server_rust::error::Category::UnsupportedCommand
        );
    }
}

#[test]
fn invalid_key_type_and_hex_length_return_15() {
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );
    let mut invalid_ms_length = b"MS0000".to_vec();
    invalid_ms_length.extend_from_slice(&[b'0'; 16]);
    invalid_ms_length.extend_from_slice(b"zzzz");

    for request in [
        &b"A6999"[..],
        invalid_ms_length.as_slice(),
        b"MS000055ba7dcbe45b15c50000",
        b"MS300055ba7dcbe45b15c511223344556677880000",
    ] {
        let processed = commands::process(request, 0, &deps).unwrap();
        let body = &processed.frame[2..];
        assert_eq!(&body[2..4], b"15");
        assert!(processed.error.is_some());
    }
}

#[test]
fn m8_and_ms_block3_verification() {
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );
    let zak = b"X852b36d62cad5d11368615af5373915b";
    let iv = b"1122334455667788";

    // 4-byte MAC valid and wrong
    let mut m8_4b_ok = b"M801131008".to_vec();
    m8_4b_ok.extend_from_slice(zak);
    m8_4b_ok.extend_from_slice(b"00084142434445464748");
    m8_4b_ok.extend_from_slice(b"425DE248");
    assert_eq!(
        &commands::process(&m8_4b_ok, 0, &deps).unwrap().frame[2..],
        b"M900"
    );

    let mut m8_4b_bad = b"M801131008".to_vec();
    m8_4b_bad.extend_from_slice(zak);
    m8_4b_bad.extend_from_slice(b"00084142434445464748");
    m8_4b_bad.extend_from_slice(b"00000000");
    assert_eq!(
        &commands::process(&m8_4b_bad, 0, &deps).unwrap().frame[2..],
        b"M915"
    );

    // Wrong 8-byte MAC
    let mut m8_8b_bad = b"M801031008".to_vec();
    m8_8b_bad.extend_from_slice(zak);
    m8_8b_bad.extend_from_slice(b"00084142434445464748");
    m8_8b_bad.extend_from_slice(b"0000000000000000");
    assert_eq!(
        &commands::process(&m8_8b_bad, 0, &deps).unwrap().frame[2..],
        b"M915"
    );

    // Multi-block M6 Mode='3' -> M8 Mode='3'
    let mut m6_mode3 = b"M631032008".to_vec();
    m6_mode3.extend_from_slice(zak);
    m6_mode3.extend_from_slice(iv);
    m6_mode3.extend_from_slice(b"0003414243");
    let m6_resp = commands::process(&m6_mode3, 0, &deps).unwrap().frame;
    assert_eq!(&m6_resp[2..6], b"M700");
    let mac = &m6_resp[6..];

    let mut m8_mode3_ok = b"M831032008".to_vec();
    m8_mode3_ok.extend_from_slice(zak);
    m8_mode3_ok.extend_from_slice(iv);
    m8_mode3_ok.extend_from_slice(b"0003414243");
    m8_mode3_ok.extend_from_slice(mac);
    assert_eq!(
        &commands::process(&m8_mode3_ok, 0, &deps).unwrap().frame[2..],
        b"M900"
    );

    let mut m8_mode3_bad = b"M831032008".to_vec();
    m8_mode3_bad.extend_from_slice(zak);
    m8_mode3_bad.extend_from_slice(iv);
    m8_mode3_bad.extend_from_slice(b"0003414243");
    m8_mode3_bad.extend_from_slice(b"0000000000000000");
    assert_eq!(
        &commands::process(&m8_mode3_bad, 0, &deps).unwrap().frame[2..],
        b"M915"
    );

    // MS block '3' non-empty succeeds
    let ms_block3 = commands::process(b"MS300055ba7dcbe45b15c511223344556677880003ABC", 0, &deps)
        .unwrap()
        .frame;
    assert_eq!(&ms_block3[2..6], b"MT00");
    assert_eq!(ms_block3.len(), 22);
}

#[test]
fn e0_validates_fill_bytes_only_when_padding_is_used() {
    let deps = Deps::new(
        Arc::new(synthetic_store()),
        Arc::new(DeterministicSource::new()),
    );
    for (name, hex) in REQUESTS.iter().filter(|(name, _)| name.starts_with("E0_")) {
        let mut request = decode_hex(hex).unwrap();
        let expected = commands::process(&request, 0, &deps).unwrap();
        assert!(expected.error.is_none(), "{name}");

        // The E0 fixtures use the single-length ZEK form.
        let padding_mode = 2 + 4 + 16 + 2;
        request[padding_mode + 1..padding_mode + 5].fill(0xff);
        let actual = commands::process(&request, 0, &deps).unwrap();
        assert_eq!(actual.frame, expected.frame, "{name}");

        if *name == "E0_encrypt" {
            request[padding_mode] = b'1';
            assert!(commands::process(&request, 0, &deps)
                .unwrap()
                .error
                .is_some());
        }
    }
}
