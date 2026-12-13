//! PIN block commands: CA, CC.

use crate::codec;
use crate::crypto;
use crate::error::{Error, Result};
use crate::keys::{KEY_TYPE_TMK, KEY_TYPE_ZPK};
use crate::logging;
use crate::protocol::{FieldReader, Request, DES_BLOCK_SIZE};

use super::helpers::{des_crypt, hex_of, join, read_typed_key_cipher, require_no_trailing};
use super::Deps;

const FORMAT_ISO_0: &str = "01";
const FORMAT_ISO_1: &str = "05";

fn parse_decimal_pan_block(pan_text: &str) -> Result<[u8; DES_BLOCK_SIZE]> {
    if pan_text.len() != 12 || !pan_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::field("account number must be 12 decimal digits"));
    }
    let decoded = codec::decode_hex(&format!("0000{pan_text}"))
        .map_err(|_| Error::field("account number is not valid decimal"))?;
    let mut block = [0u8; DES_BLOCK_SIZE];
    block.copy_from_slice(&decoded);
    Ok(block)
}

fn parse_max_pin_length(text: &str) -> Result<usize> {
    if text.len() != 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::field("maximum PIN length must be 2 digits"));
    }
    let value: usize = text
        .parse()
        .map_err(|_| Error::field("maximum PIN length is invalid"))?;
    if !(4..=12).contains(&value) {
        return Err(Error::field("maximum PIN length must be between 04 and 12"));
    }
    Ok(value)
}

fn require_pin_format<'a>(format: &'a str, field: &str) -> Result<&'a str> {
    if format != FORMAT_ISO_0 && format != FORMAT_ISO_1 {
        return Err(Error::field(format!(
            "unsupported {field}: expected '01' or '05'"
        )));
    }
    Ok(format)
}

fn get_nibble(block: &[u8], index: usize) -> u8 {
    let b = block[index / 2];
    if index % 2 == 0 {
        b >> 4
    } else {
        b & 0x0f
    }
}

fn set_nibble(block: &mut [u8], index: usize, value: u8) {
    let byte_index = index / 2;
    if index % 2 == 0 {
        block[byte_index] = (block[byte_index] & 0x0f) | ((value & 0x0f) << 4);
    } else {
        block[byte_index] = (block[byte_index] & 0xf0) | (value & 0x0f);
    }
}

fn extract_and_validate_pin(
    clear_block: &[u8],
    format: &str,
    max_pin_len: usize,
    pan_block: &[u8; DES_BLOCK_SIZE],
) -> Result<Vec<u8>> {
    let mut unmasked = [0u8; DES_BLOCK_SIZE];
    let (expected_format, require_pad_f) = if format == FORMAT_ISO_0 {
        for i in 0..DES_BLOCK_SIZE {
            unmasked[i] = clear_block[i] ^ pan_block[i];
        }
        (0u8, true)
    } else {
        unmasked.copy_from_slice(clear_block);
        (1u8, false)
    };

    if get_nibble(&unmasked, 0) != expected_format {
        return Err(Error::field("source PIN block format nibble mismatch"));
    }
    let pin_len = usize::from(get_nibble(&unmasked, 1));
    if pin_len < 4 || pin_len > max_pin_len || pin_len > 12 {
        return Err(Error::field("PIN length is out of allowed range"));
    }

    let mut digits = Vec::with_capacity(pin_len);
    for i in 0..pin_len {
        let digit = get_nibble(&unmasked, 2 + i);
        if digit > 9 {
            return Err(Error::field("source PIN block contains non-BCD PIN digit"));
        }
        digits.push(digit);
    }

    if require_pad_f {
        for i in (2 + pin_len)..16 {
            if get_nibble(&unmasked, i) != 0x0f {
                return Err(Error::field("source ISO-0 PIN block has invalid padding"));
            }
        }
    }
    Ok(digits)
}

fn build_pin_block(
    digits: &[u8],
    format: &str,
    pan_block: &[u8; DES_BLOCK_SIZE],
    deps: &Deps,
) -> Result<[u8; DES_BLOCK_SIZE]> {
    let mut block = [0u8; DES_BLOCK_SIZE];
    if format == FORMAT_ISO_0 {
        set_nibble(&mut block, 0, 0);
        set_nibble(&mut block, 1, digits.len() as u8);
        for (i, &digit) in digits.iter().enumerate() {
            set_nibble(&mut block, 2 + i, digit);
        }
        for i in (2 + digits.len())..16 {
            set_nibble(&mut block, i, 0x0f);
        }
        for i in 0..DES_BLOCK_SIZE {
            block[i] ^= pan_block[i];
        }
    } else {
        let random = deps.random_bytes(DES_BLOCK_SIZE)?;
        set_nibble(&mut block, 0, 1);
        set_nibble(&mut block, 1, digits.len() as u8);
        for (i, &digit) in digits.iter().enumerate() {
            set_nibble(&mut block, 2 + i, digit);
        }
        for i in (2 + digits.len())..16 {
            set_nibble(&mut block, i, get_nibble(&random, i));
        }
    }
    Ok(block)
}

fn translate_iso_pin(
    request: &Request,
    deps: &Deps,
    source_lmk_type: &str,
    cmd_name: &str,
) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let (_, source_cipher) = read_typed_key_cipher(&mut reader, "source key ciphertext")?;
    let (_, target_cipher) = read_typed_key_cipher(&mut reader, "destination ZPK ciphertext")?;
    let max_pin_len = parse_max_pin_length(reader.text(2, "maximum PIN length")?)?;
    let block_cipher = reader.hex_bytes(2 * DES_BLOCK_SIZE, "source PIN block")?;
    let source_format = require_pin_format(
        reader.text(2, "source PIN block format")?,
        "source PIN block format",
    )?
    .to_owned();
    let target_format = require_pin_format(
        reader.text(2, "destination PIN block format")?,
        "destination PIN block format",
    )?
    .to_owned();
    let pan_block = parse_decimal_pan_block(reader.text(12, "account number")?)?;
    require_no_trailing(&reader, cmd_name)?;

    let source_lmk = deps.key(source_lmk_type)?;
    let zpk_lmk = deps.key(KEY_TYPE_ZPK)?;
    let source_key = crypto::triple_des_decrypt(&source_lmk, &source_cipher)?;
    let target_key = crypto::triple_des_decrypt(&zpk_lmk, &target_cipher)?;

    let clear_block = des_crypt(&source_key, &block_cipher, false)?;
    let digits = extract_and_validate_pin(&clear_block, &source_format, max_pin_len, &pan_block)?;
    let out_clear = build_pin_block(&digits, &target_format, &pan_block, deps)?;
    let new_block = des_crypt(&target_key, &out_clear, true)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.pin",
            format_args!(
                "racal pin command={cmd_name} source_lmk={source_lmk_type} target_lmk={} source_format={source_format} target_format={target_format} pin_length={} source_key_hex={} target_key_hex={}",
                KEY_TYPE_ZPK,
                digits.len(),
                codec::encode_hex(&source_key),
                codec::encode_hex(&target_key),
            ),
        );
    }

    let pin_len_ascii = format!("{:02}", digits.len()).into_bytes();
    let block_hex = hex_of(&new_block);
    Ok(join(&[
        &pin_len_ascii,
        &block_hex,
        target_format.as_bytes(),
    ]))
}

pub fn translate_tpk_to_zpk_pin(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    translate_iso_pin(request, deps, KEY_TYPE_TMK, "CA")
}

pub fn translate_des_pin(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    translate_iso_pin(request, deps, KEY_TYPE_ZPK, "CC")
}
