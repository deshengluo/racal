//! DES / 3DES key management commands: A0, A6, A8, IA, FI, HC, HA.

use crate::codec;
use crate::crypto;
use crate::error::{Error, Result};
use crate::keys::{
    KEY_TYPE_TAK, KEY_TYPE_TMK, KEY_TYPE_ZAK, KEY_TYPE_ZEK, KEY_TYPE_ZMK, KEY_TYPE_ZPK,
};
use crate::logging;
use crate::protocol::{FieldReader, Request, DOUBLE_KEY_HEX_CHARS, SINGLE_KEY_HEX_CHARS};

use super::helpers::{
    check_value, des_crypt, hex_of, is_double_scheme, join, key_size_for, read_key_suffix,
    read_typed_key_cipher, read_wrap_key_cipher, require_key_scheme, require_no_trailing,
    scheme_prefix, KeySuffix, KCV_SHORT_BYTES,
};
use super::Deps;

fn generate_and_wrap_under_parent(
    deps: &Deps,
    command: &str,
    parent_lmk_type: &str,
    target_lmk_type: &str,
    parent_cipher: &[u8],
    suffix: KeySuffix,
) -> Result<Vec<u8>> {
    let parent_lmk = deps.key(parent_lmk_type)?;
    let target_lmk = deps.key(target_lmk_type)?;
    let parent_key = crypto::triple_des_decrypt(&parent_lmk, parent_cipher)?;

    let key = deps.random_bytes(key_size_for(suffix.lmk_scheme))?;
    let key_under_parent = des_crypt(&parent_key, &key, true)?;
    let key_under_target_lmk = crypto::triple_des_encrypt(&target_lmk, &key)?;
    let kcv = check_value(&key, suffix.kcv_bytes)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.keygen",
            format_args!(
                "racal keygen command={command} parent={parent_lmk_type} target={target_lmk_type} scheme={} key_length={} key_hex={} kcv_hex={}",
                char::from(suffix.lmk_scheme),
                key.len(),
                codec::encode_hex(&key),
                codec::encode_hex(&kcv),
            ),
        );
    }

    let parent_hex = hex_of(&key_under_parent);
    let lmk_hex = hex_of(&key_under_target_lmk);
    let kcv_hex = hex_of(&kcv);
    Ok(join(&[
        scheme_prefix(suffix.wrap_scheme),
        &parent_hex,
        scheme_prefix(suffix.lmk_scheme),
        &lmk_hex,
        &kcv_hex,
    ]))
}

pub fn generate_des_key(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let with_wrap = reader.mode("output ZMK/TMK ciphertext")?;
    let key_type = reader.text(3, "key type")?;
    let target_lmk = deps.key(key_type)?;
    let lmk_scheme = require_key_scheme(reader.byte("key scheme (LMK)")?, "key scheme (LMK)")?;
    let key_size = key_size_for(lmk_scheme);

    let mut wrap_lmk = None;
    let mut wrap_cipher = Vec::new();
    let mut wrap_scheme = lmk_scheme;
    if with_wrap.enabled() {
        if reader.peek()? == b';' {
            reader.expect(b';', "delimiter")?;
            let wrap_type = match reader.byte("ZMK/TMK flag")? {
                b'0' => KEY_TYPE_ZMK,
                b'1' => KEY_TYPE_TMK,
                _ => return Err(Error::field("ZMK/TMK flag must be '0' or '1'")),
            };
            wrap_lmk = Some(deps.key(wrap_type)?);
            let first = reader.peek()?;
            wrap_cipher = if is_double_scheme(first) {
                reader.byte("wrap key scheme")?;
                reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK ciphertext")?
            } else if reader.remaining_size() == DOUBLE_KEY_HEX_CHARS + 1 {
                reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK/TMK ciphertext")?
            } else {
                reader.hex_bytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK/TMK ciphertext")?
            };
            wrap_scheme =
                require_key_scheme(reader.byte("key scheme (ZMK/TMK)")?, "key scheme (ZMK/TMK)")?;
            if key_size_for(wrap_scheme) != key_size {
                return Err(Error::field(
                    "key scheme (ZMK/TMK) length must match LMK scheme",
                ));
            }
        } else {
            wrap_lmk = Some(deps.key(KEY_TYPE_ZMK)?);
            let first = reader.peek()?;
            wrap_cipher = if is_double_scheme(first) {
                reader.byte("ZMK scheme")?;
                reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK ciphertext")?
            } else if reader.remaining_size() == DOUBLE_KEY_HEX_CHARS {
                reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, "double-length ZMK ciphertext")?
            } else {
                reader.hex_bytes(SINGLE_KEY_HEX_CHARS, "single-length ZMK ciphertext")?
            };
        }
    }
    require_no_trailing(&reader, "A0")?;

    let key = deps.random_bytes(key_size)?;
    let key_under_lmk = crypto::triple_des_encrypt(&target_lmk, &key)?;
    let kcv = check_value(&key, KCV_SHORT_BYTES)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.keygen",
            format_args!(
                "racal keygen command=A0 target={key_type} scheme={} key_length={} key_hex={} kcv_hex={}",
                char::from(lmk_scheme),
                key.len(),
                codec::encode_hex(&key),
                codec::encode_hex(&kcv),
            ),
        );
    }

    let lmk_hex = hex_of(&key_under_lmk);
    let kcv_hex = hex_of(&kcv);
    if let Some(wrap_lmk_bytes) = wrap_lmk {
        let wrap_key = crypto::triple_des_decrypt(&wrap_lmk_bytes, &wrap_cipher)?;
        let key_under_wrap = des_crypt(&wrap_key, &key, true)?;
        let wrap_hex = hex_of(&key_under_wrap);
        Ok(join(&[
            scheme_prefix(lmk_scheme),
            &lmk_hex,
            scheme_prefix(wrap_scheme),
            &wrap_hex,
            &kcv_hex,
        ]))
    } else {
        Ok(join(&[scheme_prefix(lmk_scheme), &lmk_hex, &kcv_hex]))
    }
}

pub fn import_key_under_zmk(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let key_type = reader.text(3, "target LMK type")?;
    let target_lmk = deps.key(key_type)?;
    let lmk = deps.key(KEY_TYPE_ZMK)?;

    let (_, zmk_cipher) = read_typed_key_cipher(&mut reader, "ZMK ciphertext")?;
    let (_, work_key_cipher) = read_typed_key_cipher(&mut reader, "working key ciphertext")?;
    let lmk_scheme = require_key_scheme(reader.byte("key scheme (LMK)")?, "key scheme (LMK)")?;
    if key_size_for(lmk_scheme) != work_key_cipher.len() {
        return Err(Error::field(
            "key scheme (LMK) does not match imported key length",
        ));
    }
    require_no_trailing(&reader, "A6")?;

    let zmk = crypto::triple_des_decrypt(&lmk, &zmk_cipher)?;
    let work_key = des_crypt(&zmk, &work_key_cipher, false)?;
    let encrypted = crypto::triple_des_encrypt(&target_lmk, &work_key)?;
    let kcv = check_value(&work_key, KCV_SHORT_BYTES)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.keygen",
            format_args!(
                "racal keygen command=A6 target={key_type} key_length={} key_hex={} kcv_hex={}",
                work_key.len(),
                codec::encode_hex(&work_key),
                codec::encode_hex(&kcv),
            ),
        );
    }

    let enc_hex = hex_of(&encrypted);
    let kcv_hex = hex_of(&kcv);
    Ok(join(&[scheme_prefix(lmk_scheme), &enc_hex, &kcv_hex]))
}

pub fn export_key_under_zmk(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let key_type = reader.text(3, "source LMK type")?;
    let source_lmk = deps.key(key_type)?;
    let lmk = deps.key(KEY_TYPE_ZMK)?;

    let (_, zmk_cipher) = read_typed_key_cipher(&mut reader, "ZMK ciphertext")?;
    let (_, work_key_cipher) = read_typed_key_cipher(&mut reader, "working key ciphertext")?;
    let zmk_scheme = require_key_scheme(reader.byte("key scheme (ZMK)")?, "key scheme (ZMK)")?;
    if key_size_for(zmk_scheme) != work_key_cipher.len() {
        return Err(Error::field(
            "key scheme (ZMK) does not match exported key length",
        ));
    }
    require_no_trailing(&reader, "A8")?;

    let zmk = crypto::triple_des_decrypt(&lmk, &zmk_cipher)?;
    let work_key = crypto::triple_des_decrypt(&source_lmk, &work_key_cipher)?;
    let exported = des_crypt(&zmk, &work_key, true)?;
    let kcv = check_value(&work_key, KCV_SHORT_BYTES)?;

    if logging::debug_enabled() {
        logging::debug_trace(
            "racal.keygen",
            format_args!(
                "racal keygen command=A8 source={key_type} key_length={} key_hex={} kcv_hex={}",
                work_key.len(),
                codec::encode_hex(&work_key),
                codec::encode_hex(&kcv),
            ),
        );
    }

    let exp_hex = hex_of(&exported);
    let kcv_hex = hex_of(&kcv);
    Ok(join(&[scheme_prefix(zmk_scheme), &exp_hex, &kcv_hex]))
}

pub fn generate_zpk(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let zmk_cipher = read_wrap_key_cipher(&mut reader, "ZMK ciphertext")?;
    let suffix = read_key_suffix(&mut reader)?;
    generate_and_wrap_under_parent(deps, "IA", KEY_TYPE_ZMK, KEY_TYPE_ZPK, &zmk_cipher, suffix)
}

pub fn generate_zek_zak(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let usage = reader.mode("key usage")?;
    let zmk_cipher = read_wrap_key_cipher(&mut reader, "ZMK ciphertext")?;
    let suffix = read_key_suffix(&mut reader)?;
    let usage_code = if usage.enabled() {
        KEY_TYPE_ZAK
    } else {
        KEY_TYPE_ZEK
    };
    generate_and_wrap_under_parent(deps, "FI", KEY_TYPE_ZMK, usage_code, &zmk_cipher, suffix)
}

pub fn generate_tmk_tpk_pvk(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let tmk_cipher = read_wrap_key_cipher(&mut reader, "TMK ciphertext")?;
    let suffix = read_key_suffix(&mut reader)?;
    generate_and_wrap_under_parent(deps, "HC", KEY_TYPE_TMK, KEY_TYPE_TMK, &tmk_cipher, suffix)
}

pub fn generate_tak(request: &Request, deps: &Deps) -> Result<Vec<u8>> {
    let mut reader = FieldReader::new(&request.body);
    let tmk_cipher = read_wrap_key_cipher(&mut reader, "TMK ciphertext")?;
    let suffix = read_key_suffix(&mut reader)?;
    generate_and_wrap_under_parent(deps, "HA", KEY_TYPE_TMK, KEY_TYPE_TAK, &tmk_cipher, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_cipher_inference() {
        let single = b"3f00bce6e1917af2";
        let mut reader = FieldReader::new(single);
        assert_eq!(read_wrap_key_cipher(&mut reader, "ZMK").unwrap().len(), 8);

        let with_x = b"X3f00bce6e1917af25ccc09e7cfdc4cef";
        let mut reader = FieldReader::new(with_x);
        assert_eq!(read_wrap_key_cipher(&mut reader, "ZMK").unwrap().len(), 16);

        let with_u = b"U3f00bce6e1917af25ccc09e7cfdc4cef";
        let mut reader = FieldReader::new(with_u);
        assert_eq!(read_wrap_key_cipher(&mut reader, "ZMK").unwrap().len(), 16);

        let implicit_double = b"3f00bce6e1917af25ccc09e7cfdc4cef";
        let mut reader = FieldReader::new(implicit_double);
        assert_eq!(read_wrap_key_cipher(&mut reader, "ZMK").unwrap().len(), 16);

        let followed_by_suffix = b"3f00bce6e1917af2;XX0";
        let mut reader = FieldReader::new(followed_by_suffix);
        assert_eq!(read_wrap_key_cipher(&mut reader, "ZMK").unwrap().len(), 8);
    }
}
