//! Data encryption commands: E0, M0, M2 (all restricted to ZEK '00A').

use crate::codec;
use crate::crypto;
use crate::error::{Error, Result};
use crate::keys::KEY_TYPE_ZEK;
use crate::logging;
use crate::protocol::{self, FieldReader, Request, CHAR_ONE, CHAR_ZERO, DES_BLOCK_SIZE};

use super::helpers::{des_crypt, hex_of, join, read_typed_key_cipher, require_no_trailing};
use super::Deps;

pub fn crypt_data_des(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    reader.expect(CHAR_ZERO, "reserved flag")?;
    let direction = reader.mode("encryption direction")?;
    reader.expect(CHAR_ONE, "reserved flag")?;
    reader.expect(CHAR_ZERO, "key type (ZEK only)")?;

    let (_, key_cipher) = read_typed_key_cipher(&mut reader, "ZEK ciphertext")?;
    let input_encoding = reader.mode("input encoding")?;
    let output_encoding = reader.mode_byte("output encoding")?;
    let padding_mode = reader.mode("padding mode")?;
    let fill_field = reader.bytes(4, "fill bytes")?;
    let fill_marker = reader.mode("padding length marker")?;
    let data_length = reader.length_hex(3, "data length")?;
    let data = reader.data(data_length, input_encoding.enabled(), "data")?;
    if data.len() != data_length {
        return Err(Error::field("data length does not match its declaration"));
    }
    require_no_trailing(&reader, "E0")?;

    let zek_lmk = deps.key(KEY_TYPE_ZEK)?;
    let key = crypto::triple_des_decrypt(&zek_lmk, &key_cipher)?;

    let result = if direction.enabled() {
        decrypt_des(&key, &data, fill_marker.enabled())?
    } else {
        encrypt_des(
            &key,
            &data,
            data_length,
            padding_mode.enabled(),
            fill_field,
            fill_marker.enabled(),
        )?
    };

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.data",
            format_args!(
                "racal data command=E0 direction={} key_type={KEY_TYPE_ZEK} input_length={} output_length={} padding={}",
                if direction.enabled() { "decrypt" } else { "encrypt" },
                data.len(),
                result.len(),
                if padding_mode.enabled() { "on" } else { "off" },
            ),
        );
    }

    let mut out = Vec::with_capacity(4 + result.len());
    out.push(output_encoding);
    out.extend_from_slice(codec::format_hex_length(result.len(), 3).as_bytes());
    out.extend_from_slice(&protocol::encode_result(
        &result,
        output_encoding == CHAR_ONE,
    ));
    Ok(out)
}

fn encrypt_des(
    key: &[u8],
    data: &[u8],
    data_length: usize,
    force_padding: bool,
    fill_field: &[u8],
    append_padding_size: bool,
) -> Result<Vec<u8>> {
    let mut payload = data.to_vec();
    let mut padding_size = 0usize;

    if data_length % DES_BLOCK_SIZE != 0 || force_padding {
        padding_size = DES_BLOCK_SIZE - data_length % DES_BLOCK_SIZE;
        let fill_text = std::str::from_utf8(fill_field)
            .map_err(|_| Error::field("fill bytes are not valid hexadecimal"))?;
        let fill_bytes = codec::decode_hex(fill_text)
            .map_err(|_| Error::field("fill bytes are not valid hexadecimal"))?;
        if fill_bytes.len() < 2 {
            return Err(Error::field("fill bytes must contain exactly 2 bytes"));
        }
        payload.push(fill_bytes[0]);
        for _ in 1..padding_size {
            payload.push(fill_bytes[1]);
        }
    }

    let mut encrypted = des_crypt(key, &payload, true)?;
    if append_padding_size && padding_size > 0 {
        encrypted.push(padding_size as u8);
    }
    Ok(encrypted)
}

fn decrypt_des(key: &[u8], data: &[u8], has_padding_size: bool) -> Result<Vec<u8>> {
    let mut payload = data;
    let mut fill_size = 0usize;
    if has_padding_size {
        if payload.is_empty() {
            return Err(Error::field(
                "padding marker requires a trailing length byte but data is empty",
            ));
        }
        fill_size = usize::from(payload[payload.len() - 1]);
        payload = &payload[..payload.len() - 1];
    }

    let decrypted = des_crypt(key, payload, false)?;
    if fill_size > decrypted.len() {
        return Err(Error::field(
            "padding length exceeds the decrypted data length",
        ));
    }
    Ok(decrypted[..decrypted.len() - fill_size].to_vec())
}

fn handle_block_crypt(
    request: &Request,
    deps: &Deps,
    encrypt: bool,
    cmd_name: &str,
) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let mode_flag = reader.text(2, "mode flag")?;
    if mode_flag != "00" && mode_flag != "01" {
        return Err(Error::field("mode flag must be '00' (ECB) or '01' (CBC)"));
    }
    let is_cbc = mode_flag == "01";
    let input_hex = reader.mode("input format flag")?;
    let output_hex = reader.mode("output format flag")?;
    let key_type = reader.text(3, "key type")?;
    if key_type != KEY_TYPE_ZEK {
        return Err(Error::field("data block command only permits ZEK ('00A')"));
    }
    let (_, key_cipher) = read_typed_key_cipher(&mut reader, "ZEK ciphertext")?;
    let iv = if is_cbc {
        Some(reader.hex_bytes(2 * DES_BLOCK_SIZE, "IV")?)
    } else {
        None
    };
    let msg_len = reader.length_hex(4, "message length")?;
    let data = reader.data(msg_len, input_hex.enabled(), "message")?;
    require_no_trailing(&reader, cmd_name)?;

    if data.is_empty() || data.len() % DES_BLOCK_SIZE != 0 {
        return Err(Error::field(
            "data block length must be a positive multiple of 8",
        ));
    }

    let zek_lmk = deps.key(KEY_TYPE_ZEK)?;
    let key = crypto::triple_des_decrypt(&zek_lmk, &key_cipher)?;

    let (out_data, out_iv) = if let Some(iv_bytes) = iv {
        let (out, next_iv) = crypto::des_crypt_cbc(&key, &iv_bytes, &data, encrypt)?;
        (out, Some(next_iv))
    } else {
        (des_crypt(&key, &data, encrypt)?, None)
    };

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.data",
            format_args!(
                "racal data command={cmd_name} mode={} direction={} key_type={KEY_TYPE_ZEK} input_length={} output_length={}",
                if is_cbc { "CBC" } else { "ECB" },
                if encrypt { "encrypt" } else { "decrypt" },
                data.len(),
                out_data.len(),
            ),
        );
    }

    let len_hex = codec::format_hex_length(out_data.len(), 4).into_bytes();
    let encoded = protocol::encode_result(&out_data, output_hex.enabled());
    if let Some(next_iv) = out_iv {
        let iv_hex = hex_of(&next_iv);
        Ok(join(&[&iv_hex, &len_hex, &encoded]))
    } else {
        Ok(join(&[&len_hex, &encoded]))
    }
}

pub fn encrypt_data_block(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    handle_block_crypt(request, deps, true, "M0")
}

pub fn decrypt_data_block(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    handle_block_crypt(request, deps, false, "M2")
}
