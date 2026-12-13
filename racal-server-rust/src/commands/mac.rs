//! MAC commands: MS, M6, M8.

use crate::codec;
use crate::crypto;
use crate::error::{Error, Result};
use crate::keys::{KEY_TYPE_TAK, KEY_TYPE_ZAK};
use crate::logging;
use crate::protocol::{
    FieldReader, Request, DES_BLOCK_SIZE, DOUBLE_KEY_HEX_CHARS, SINGLE_KEY_HEX_CHARS,
};

use super::helpers::{is_double_scheme, read_typed_key_cipher, require_no_trailing, upper_hex_of};
use super::Deps;

fn pad_zero_to_8(data: &[u8], allow_empty_as_8_bytes: bool) -> Vec<u8> {
    if data.is_empty() {
        return if allow_empty_as_8_bytes {
            vec![0u8; DES_BLOCK_SIZE]
        } else {
            Vec::new()
        };
    }
    let rem = data.len() % DES_BLOCK_SIZE;
    if rem == 0 {
        return data.to_vec();
    }
    let mut padded = Vec::with_capacity(data.len() + DES_BLOCK_SIZE - rem);
    padded.extend_from_slice(data);
    padded.resize(data.len() + DES_BLOCK_SIZE - rem, 0);
    padded
}

fn pad_iso_method2(data: &[u8]) -> Vec<u8> {
    let total = data.len() + 1;
    let rem = total % DES_BLOCK_SIZE;
    let padded_len = if rem == 0 {
        total
    } else {
        total + DES_BLOCK_SIZE - rem
    };
    let mut padded = Vec::with_capacity(padded_len);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded_len, 0);
    padded
}

fn compute_standard_mac(
    mode_flag: u8,
    mac_alg: u8,
    padding_method: u8,
    key: &[u8],
    iv: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    if (mode_flag == b'1' || mode_flag == b'2') && padding_method != b'0' {
        return Err(Error::field(
            "intermediate MAC blocks must use padding method '0'",
        ));
    }
    if mac_alg == b'3' && key.len() != 2 * DES_BLOCK_SIZE {
        return Err(Error::field(
            "MAC algorithm '3' requires a double-length key",
        ));
    }
    let padded = match padding_method {
        b'0' => {
            if message.is_empty() || message.len() % DES_BLOCK_SIZE != 0 {
                return Err(Error::field(
                    "MAC message length must be a positive multiple of 8",
                ));
            }
            message.to_vec()
        }
        b'1' => pad_zero_to_8(message, true),
        b'2' => pad_iso_method2(message),
        _ => return Err(Error::field("unsupported MAC padding method")),
    };

    match mac_alg {
        b'1' => {
            if key.len() == DES_BLOCK_SIZE {
                crypto::des_cbc_mac_with_iv(key, iv, &padded)
            } else {
                crypto::triple_des_cbc_mac_with_iv(key, iv, &padded)
            }
        }
        b'3' => {
            let k1 = &key[..DES_BLOCK_SIZE];
            let k2 = &key[DES_BLOCK_SIZE..2 * DES_BLOCK_SIZE];
            let mut state = crypto::des_cbc_mac_with_iv(k1, iv, &padded)?;
            if mode_flag == b'0' || mode_flag == b'3' {
                let intermediate = crypto::des_decrypt(k2, &state)?;
                state = crypto::des_encrypt(k1, &intermediate)?;
            }
            Ok(state)
        }
        _ => Err(Error::field("unsupported MAC algorithm")),
    }
}

pub fn generate_des_mac(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let block_num = reader.byte("message block number")?;
    if !(b'0'..=b'3').contains(&block_num) {
        return Err(Error::field(
            "message block number must be '0', '1', '2', or '3'",
        ));
    }
    let master_type = reader.mode("master key type")?;
    let key_length = reader.mode("work key length")?;
    let data_encoding = reader.mode("input encoding")?;

    let key_cipher = if key_length.enabled() {
        let first = reader.peek()?;
        if is_double_scheme(first) {
            reader.byte("working key scheme")?;
        }
        reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, "double-length work key ciphertext")?
    } else {
        reader.hex_bytes(SINGLE_KEY_HEX_CHARS, "single-length work key ciphertext")?
    };

    let iv = if block_num == b'2' || block_num == b'3' {
        reader.hex_bytes(2 * DES_BLOCK_SIZE, "IV")?
    } else {
        vec![0u8; DES_BLOCK_SIZE]
    };

    let data_length = reader.length_hex(4, "data length")?;
    let data = reader.data(data_length, data_encoding.enabled(), "MAC data")?;
    require_no_trailing(&reader, "MS")?;

    let padded = if block_num == b'1' || block_num == b'2' {
        if data.is_empty() || data.len() % DES_BLOCK_SIZE != 0 {
            return Err(Error::field(
                "MAC block length must be a positive multiple of 8",
            ));
        }
        data
    } else {
        if data.is_empty() {
            return Err(Error::field("MAC data cannot be empty"));
        }
        pad_zero_to_8(&data, false)
    };

    let code = if master_type.enabled() {
        KEY_TYPE_ZAK
    } else {
        KEY_TYPE_TAK
    };
    let master = deps.key(code)?;
    let key = crypto::triple_des_decrypt(&master, &key_cipher)?;
    if key_length.enabled() && key.len() < 2 * DES_BLOCK_SIZE {
        return Err(Error::crypto(
            "double-length MAC requires a 16-byte work key",
        ));
    }

    let mac = if key_length.enabled() {
        let k1 = &key[..DES_BLOCK_SIZE];
        let k2 = &key[DES_BLOCK_SIZE..2 * DES_BLOCK_SIZE];
        let mut state = crypto::des_cbc_mac_with_iv(k1, &iv, &padded)?;
        if block_num == b'0' || block_num == b'3' {
            let intermediate = crypto::des_decrypt(k2, &state)?;
            state = crypto::des_encrypt(k1, &intermediate)?;
        }
        state
    } else {
        crypto::des_cbc_mac_with_iv(&key, &iv, &padded)?
    };
    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.mac",
            format_args!(
                "racal mac command=MS block={} master_type={} key_length={} alg={} input_length={} mac_hex={}",
                char::from(block_num),
                if master_type.enabled() { "ZAK" } else { "TAK" },
                if key_length.enabled() { "double" } else { "single" },
                if key_length.enabled() { "ANSI-X9.19" } else { "DES-CBC-MAC" },
                padded.len(),
                codec::encode_hex_upper(&mac),
            ),
        );
    }
    Ok(upper_hex_of(&mac))
}

pub fn generate_mac(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let mode_flag = reader.byte("mode flag")?;
    if !(b'0'..=b'3').contains(&mode_flag) {
        return Err(Error::field("mode flag must be '0', '1', '2', or '3'"));
    }
    let input_hex = reader.mode("input format flag")?;
    let half_mac = reader.mode("MAC size")?;
    let mac_alg = reader.byte("MAC algorithm")?;
    let padding_method = reader.byte("padding method")?;
    let key_type = reader.text(3, "key type")?;
    if key_type != KEY_TYPE_TAK && key_type != KEY_TYPE_ZAK {
        return Err(Error::field("MAC key type must be '003' or '008'"));
    }
    let (_, key_cipher) = read_typed_key_cipher(&mut reader, "MAC key ciphertext")?;
    let iv = if mode_flag == b'2' || mode_flag == b'3' {
        reader.hex_bytes(2 * DES_BLOCK_SIZE, "IV")?
    } else {
        vec![0u8; DES_BLOCK_SIZE]
    };
    let msg_len = reader.length_hex(4, "message length")?;
    let msg = reader.data(msg_len, input_hex.enabled(), "message")?;
    require_no_trailing(&reader, "M6")?;

    let master = deps.key(key_type)?;
    let key = crypto::triple_des_decrypt(&master, &key_cipher)?;
    let full_mac = compute_standard_mac(mode_flag, mac_alg, padding_method, &key, &iv, &msg)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.mac",
            format_args!(
                "racal mac command=M6 mode={} alg={} padding={} key_type={key_type} input_length={} mac_hex={}",
                char::from(mode_flag),
                if mac_alg == b'3' { "ANSI-X9.19" } else { "DES-CBC-MAC" },
                char::from(padding_method),
                msg.len(),
                codec::encode_hex_upper(&full_mac),
            ),
        );
    }

    if mode_flag == b'1' || mode_flag == b'2' {
        return Ok(upper_hex_of(&full_mac));
    }
    let out_size = if half_mac.enabled() { 4 } else { 8 };
    Ok(upper_hex_of(&full_mac[..out_size]))
}

pub fn verify_mac(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let mode_flag = reader.byte("mode flag")?;
    if mode_flag != b'0' && mode_flag != b'3' {
        return Err(Error::field("M8 verify MAC mode flag must be '0' or '3'"));
    }
    let input_hex = reader.mode("input format flag")?;
    let half_mac = reader.mode("MAC size")?;
    let mac_alg = reader.byte("MAC algorithm")?;
    let padding_method = reader.byte("padding method")?;
    let key_type = reader.text(3, "key type")?;
    if key_type != KEY_TYPE_TAK && key_type != KEY_TYPE_ZAK {
        return Err(Error::field("MAC key type must be '003' or '008'"));
    }
    let (_, key_cipher) = read_typed_key_cipher(&mut reader, "MAC key ciphertext")?;
    let iv = if mode_flag == b'3' {
        reader.hex_bytes(2 * DES_BLOCK_SIZE, "IV")?
    } else {
        vec![0u8; DES_BLOCK_SIZE]
    };
    let msg_len = reader.length_hex(4, "message length")?;
    let msg = reader.data(msg_len, input_hex.enabled(), "message")?;
    let mac_bytes = if half_mac.enabled() { 4 } else { 8 };
    let expected_mac = reader.hex_bytes(mac_bytes * 2, "MAC")?;
    require_no_trailing(&reader, "M8")?;

    let master = deps.key(key_type)?;
    let key = crypto::triple_des_decrypt(&master, &key_cipher)?;
    let full_mac = compute_standard_mac(mode_flag, mac_alg, padding_method, &key, &iv, &msg)?;

    let matches = crypto::constant_time_equals(&full_mac[..mac_bytes], &expected_mac);
    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.mac",
            format_args!(
                "racal mac command=M8 mode={} alg={} padding={} key_type={key_type} input_length={} mac_hex={} expected_hex={} result={}",
                char::from(mode_flag),
                if mac_alg == b'3' { "ANSI-X9.19" } else { "DES-CBC-MAC" },
                char::from(padding_method),
                msg.len(),
                codec::encode_hex_upper(&full_mac[..mac_bytes]),
                codec::encode_hex_upper(&expected_mac),
                if matches { "ok" } else { "fail" },
            ),
        );
    }
    if !matches {
        return Err(Error::crypto("MAC verification failed"));
    }
    Ok(Vec::new())
}
