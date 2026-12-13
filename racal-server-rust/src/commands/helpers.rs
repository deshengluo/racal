//! Helpers shared by the command handlers.

use crate::codec;
use crate::crypto;
use crate::error::{Error, Result};
use crate::protocol::{
    FieldReader, DES_BLOCK_SIZE, DOUBLE_KEY_HEX_CHARS, MARKER_DOUBLE_LENGTH, MARKER_SINGLE_LENGTH,
    SINGLE_KEY_HEX_CHARS,
};

pub const MARKER_VARIANT_DOUBLE: u8 = b'U';
pub const KCV_SHORT_BYTES: usize = 3;
pub const KCV_LONG_BYTES: usize = 8;

pub fn hex_of(data: &[u8]) -> Vec<u8> {
    codec::encode_hex(data).into_bytes()
}

pub fn upper_hex_of(data: &[u8]) -> Vec<u8> {
    codec::encode_hex_upper(data).into_bytes()
}

pub fn join(parts: &[&[u8]]) -> Vec<u8> {
    let total = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

pub fn is_double_scheme(scheme: u8) -> bool {
    scheme == MARKER_VARIANT_DOUBLE || scheme == MARKER_DOUBLE_LENGTH
}

pub fn require_key_scheme(scheme: u8, field: &str) -> Result<u8> {
    if scheme != MARKER_SINGLE_LENGTH && !is_double_scheme(scheme) {
        return Err(Error::field(format!(
            "unsupported {field}: expected 'Z', 'U', or 'X'"
        )));
    }
    Ok(scheme)
}

pub fn scheme_prefix(scheme: u8) -> &'static [u8] {
    match scheme {
        MARKER_VARIANT_DOUBLE => b"U",
        MARKER_DOUBLE_LENGTH => b"X",
        _ => b"",
    }
}

pub fn key_size_for(scheme: u8) -> usize {
    if is_double_scheme(scheme) {
        2 * DES_BLOCK_SIZE
    } else {
        DES_BLOCK_SIZE
    }
}

pub fn require_no_trailing(reader: &FieldReader<'_>, command: &str) -> Result<()> {
    if reader.remaining_size() != 0 {
        return Err(Error::field(format!(
            "{command} request has trailing bytes"
        )));
    }
    Ok(())
}

pub fn read_typed_key_cipher(reader: &mut FieldReader<'_>, field: &str) -> Result<(u8, Vec<u8>)> {
    let first = reader.peek()?;
    if is_double_scheme(first) {
        reader.byte("key scheme")?;
        let cipher = reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, field)?;
        Ok((first, cipher))
    } else {
        let cipher = reader.hex_bytes(SINGLE_KEY_HEX_CHARS, field)?;
        Ok((MARKER_SINGLE_LENGTH, cipher))
    }
}

/// Parse a ZMK/TMK field of key generation commands (`IA`, `FI`, `HC`, `HA`).
pub fn read_wrap_key_cipher(reader: &mut FieldReader<'_>, field: &str) -> Result<Vec<u8>> {
    let first = reader.peek()?;
    if is_double_scheme(first) {
        reader.byte("wrap key scheme")?;
        return reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, field);
    }
    let remaining = reader.remaining();
    if remaining.len() > SINGLE_KEY_HEX_CHARS && remaining[SINGLE_KEY_HEX_CHARS] != b';' {
        return reader.hex_bytes(DOUBLE_KEY_HEX_CHARS, field);
    }
    reader.hex_bytes(SINGLE_KEY_HEX_CHARS, field)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySuffix {
    pub wrap_scheme: u8,
    pub lmk_scheme: u8,
    pub kcv_bytes: usize,
}

/// Parse `;<WrapScheme><LmkScheme><KcvType>`. Empty remainder defaults to
/// single-length `'Z'` and 16-hex (8-byte) KCV. Explicit suffix accepts `'0'`
/// (8 bytes / 16 hex) or `'1'` (3 bytes / 6 hex).
pub fn read_key_suffix(reader: &mut FieldReader<'_>) -> Result<KeySuffix> {
    if reader.remaining_size() == 0 {
        return Ok(KeySuffix {
            wrap_scheme: MARKER_SINGLE_LENGTH,
            lmk_scheme: MARKER_SINGLE_LENGTH,
            kcv_bytes: KCV_LONG_BYTES,
        });
    }

    reader.expect(b';', "key suffix separator")?;
    let wrap_scheme = require_key_scheme(reader.byte("wrap key scheme")?, "wrap key scheme")?;
    let lmk_scheme = require_key_scheme(reader.byte("LMK key scheme")?, "LMK key scheme")?;
    if key_size_for(wrap_scheme) != key_size_for(lmk_scheme) {
        return Err(Error::field(
            "wrap key scheme and LMK key scheme lengths must match",
        ));
    }
    let kcv_bytes = match reader.byte("KCV length mode")? {
        b'0' => KCV_LONG_BYTES,
        b'1' => KCV_SHORT_BYTES,
        _ => return Err(Error::field("KCV length mode must be '0' or '1'")),
    };
    require_no_trailing(reader, "key generation")?;
    Ok(KeySuffix {
        wrap_scheme,
        lmk_scheme,
        kcv_bytes,
    })
}

/// Use single DES for an 8-byte key or 2-key 3DES for a 16-byte key.
pub fn des_crypt(key: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    if key.len() == DES_BLOCK_SIZE {
        if encrypt {
            crypto::des_encrypt(key, data)
        } else {
            crypto::des_decrypt(key, data)
        }
    } else if encrypt {
        crypto::triple_des_encrypt(key, data)
    } else {
        crypto::triple_des_decrypt(key, data)
    }
}

/// KCV: encrypt an all-zero block and keep the first `size` bytes.
pub fn check_value(key: &[u8], size: usize) -> Result<Vec<u8>> {
    let encrypted = if key.len() == DES_BLOCK_SIZE {
        crypto::des_encrypt(key, &[0u8; DES_BLOCK_SIZE])?
    } else {
        crypto::triple_des_encrypt(key, &[0u8; 2 * DES_BLOCK_SIZE])?
    };
    truncate_check_value(&encrypted, size)
}

fn truncate_check_value(encrypted: &[u8], size: usize) -> Result<Vec<u8>> {
    if size > encrypted.len() {
        return Err(Error::crypto(
            "requested KCV length exceeds the encrypted block",
        ));
    }
    Ok(encrypted[..size].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::decode_hex;

    #[test]
    fn kcv_uses_zero_block() {
        let key = decode_hex("0123456789abcdeffedcba9876543210").unwrap();
        assert_eq!(check_value(&key, 8).unwrap().len(), 8);
        assert_eq!(check_value(&key, 3).unwrap().len(), 3);
        assert_eq!(check_value(&key[..8], 3).unwrap().len(), 3);
        assert!(check_value(&key, 17).is_err());
    }

    #[test]
    fn key_suffix_defaults_and_validation() {
        let mut empty = FieldReader::new(b"");
        assert_eq!(
            read_key_suffix(&mut empty).unwrap(),
            KeySuffix {
                wrap_scheme: MARKER_SINGLE_LENGTH,
                lmk_scheme: MARKER_SINGLE_LENGTH,
                kcv_bytes: KCV_LONG_BYTES,
            }
        );

        let mut double = FieldReader::new(b";XX0");
        assert_eq!(
            read_key_suffix(&mut double).unwrap(),
            KeySuffix {
                wrap_scheme: MARKER_DOUBLE_LENGTH,
                lmk_scheme: MARKER_DOUBLE_LENGTH,
                kcv_bytes: KCV_LONG_BYTES,
            }
        );

        let mut short_u = FieldReader::new(b";UU1");
        assert_eq!(
            read_key_suffix(&mut short_u).unwrap(),
            KeySuffix {
                wrap_scheme: MARKER_VARIANT_DOUBLE,
                lmk_scheme: MARKER_VARIANT_DOUBLE,
                kcv_bytes: KCV_SHORT_BYTES,
            }
        );

        let mut mismatch = FieldReader::new(b";XZ0");
        assert!(read_key_suffix(&mut mismatch).is_err());
        let mut bad = FieldReader::new(b";YY0");
        assert!(read_key_suffix(&mut bad).is_err());
        let mut bad_kcv = FieldReader::new(b";UU2");
        assert!(read_key_suffix(&mut bad_kcv).is_err());
    }
}
