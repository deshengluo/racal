//! Block cipher primitives used by the command handlers.
//!
//! ECB/NoPadding operations enforce these key lengths.
//! * single DES: exactly 8 bytes
//! * 2-key 3DES: exactly 16 bytes, expanded to K1 || K2 || K1
//!
//! Empty input yields empty output. Non-block-aligned input is an error.

use cipher::{BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use des::{Des, TdesEde3};

use crate::codec;
use crate::error::{Error, Result};
use crate::logging::{self, LogLevel};
use crate::protocol::DES_BLOCK_SIZE;

fn ecb_encrypt<C>(cipher: &C, data: &[u8]) -> Result<Vec<u8>>
where
    C: BlockEncrypt + BlockSizeUser,
{
    let block_size = C::block_size();
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() % block_size != 0 {
        return Err(Error::crypto(format!(
            "data length {} is not a multiple of block size {block_size}",
            data.len()
        )));
    }
    let mut out = vec![0u8; data.len()];
    for (chunk, dst) in data
        .chunks_exact(block_size)
        .zip(out.chunks_exact_mut(block_size))
    {
        let mut block = cipher::Block::<C>::default();
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        dst.copy_from_slice(&block);
    }
    Ok(out)
}

fn ecb_decrypt<C>(cipher: &C, data: &[u8]) -> Result<Vec<u8>>
where
    C: BlockDecrypt + BlockSizeUser,
{
    let block_size = C::block_size();
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() % block_size != 0 {
        return Err(Error::crypto(format!(
            "data length {} is not a multiple of block size {block_size}",
            data.len()
        )));
    }
    let mut out = vec![0u8; data.len()];
    for (chunk, dst) in data
        .chunks_exact(block_size)
        .zip(out.chunks_exact_mut(block_size))
    {
        let mut block = cipher::Block::<C>::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        dst.copy_from_slice(&block);
    }
    Ok(out)
}

fn des_cipher(key: &[u8]) -> Result<Des> {
    if key.len() != DES_BLOCK_SIZE {
        return Err(Error::crypto("DES key must be 8 bytes"));
    }
    Des::new_from_slice(key).map_err(|_| Error::crypto("invalid DES key"))
}

/// Emit one TRACE line per cipher operation.
///
/// Keys, IVs, plaintext and ciphertext are printed as lowercase hex so the
/// trace can be replayed with any DES/3DES implementation.
fn trace_op(
    alg: &str,
    op: &str,
    key: &[u8],
    iv: Option<&[u8]>,
    next_iv: Option<&[u8]>,
    input: &[u8],
    output: &[u8],
) {
    if !logging::is_enabled(LogLevel::Trace) {
        return;
    }
    let key_hex = codec::encode_hex(key);
    let input_hex = codec::encode_hex(input);
    let output_hex = codec::encode_hex(output);
    match (iv, next_iv) {
        (Some(iv), Some(next_iv)) => logging::trace_trace(
            "racal.crypto",
            format_args!(
                "racal crypto alg={alg} op={op} key_hex={key_hex} iv_hex={} next_iv_hex={} input_hex={input_hex} output_hex={output_hex}",
                codec::encode_hex(iv),
                codec::encode_hex(next_iv),
            ),
        ),
        (Some(iv), None) => logging::trace_trace(
            "racal.crypto",
            format_args!(
                "racal crypto alg={alg} op={op} key_hex={key_hex} iv_hex={} input_hex={input_hex} output_hex={output_hex}",
                codec::encode_hex(iv),
            ),
        ),
        _ => logging::trace_trace(
            "racal.crypto",
            format_args!(
                "racal crypto alg={alg} op={op} key_hex={key_hex} input_hex={input_hex} output_hex={output_hex}"
            ),
        ),
    }
}

fn des_encrypt_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ecb_encrypt(&des_cipher(key)?, data)
}

fn des_decrypt_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ecb_decrypt(&des_cipher(key)?, data)
}

fn triple_des_encrypt_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ecb_encrypt(&triple_des_cipher(key)?, data)
}

fn triple_des_decrypt_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ecb_decrypt(&triple_des_cipher(key)?, data)
}

pub fn des_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let out = des_encrypt_raw(key, data)?;
    trace_op("DES-ECB", "encrypt", key, None, None, data, &out);
    Ok(out)
}

pub fn des_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let out = des_decrypt_raw(key, data)?;
    trace_op("DES-ECB", "decrypt", key, None, None, data, &out);
    Ok(out)
}

pub fn triple_des_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let out = triple_des_encrypt_raw(key, data)?;
    trace_op("3DES-ECB", "encrypt", key, None, None, data, &out);
    Ok(out)
}

pub fn triple_des_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let out = triple_des_decrypt_raw(key, data)?;
    trace_op("3DES-ECB", "decrypt", key, None, None, data, &out);
    Ok(out)
}

fn triple_des_cipher(key: &[u8]) -> Result<TdesEde3> {
    if key.len() != 2 * DES_BLOCK_SIZE {
        return Err(Error::crypto("2-key 3DES key must be 16 bytes"));
    }
    let mut material = [0u8; 3 * DES_BLOCK_SIZE];
    material[..2 * DES_BLOCK_SIZE].copy_from_slice(key);
    material[2 * DES_BLOCK_SIZE..].copy_from_slice(&key[..DES_BLOCK_SIZE]);
    TdesEde3::new_from_slice(&material).map_err(|_| Error::crypto("invalid 3DES key"))
}

#[cfg(test)]
pub(crate) fn des_cbc_mac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    des_cbc_mac_with_iv(key, &[0u8; DES_BLOCK_SIZE], data)
}

pub(crate) fn des_cbc_mac_with_iv(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mac = cbc_mac_with_iv(&des_cipher(key)?, iv, data)?;
    trace_op("DES-CBC-MAC", "mac", key, Some(iv), None, data, &mac);
    Ok(mac)
}

pub(crate) fn triple_des_cbc_mac_with_iv(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mac = cbc_mac_with_iv(&triple_des_cipher(key)?, iv, data)?;
    trace_op("3DES-CBC-MAC", "mac", key, Some(iv), None, data, &mac);
    Ok(mac)
}

fn cbc_mac_with_iv<C: BlockEncrypt>(cipher: &C, iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let block_size = C::block_size();
    if iv.len() != block_size {
        return Err(Error::crypto("MAC IV length does not match block size"));
    }
    if data.is_empty() {
        return Ok(iv.to_vec());
    }
    let blocks = data.chunks_exact(block_size);
    if !blocks.remainder().is_empty() {
        return Err(Error::crypto("MAC data must contain whole blocks"));
    }
    let mut mac = cipher::Block::<C>::default();
    mac.copy_from_slice(iv);
    for block in blocks {
        for (state, byte) in mac.iter_mut().zip(block) {
            *state ^= byte;
        }
        cipher.encrypt_block(&mut mac);
    }
    Ok(mac.to_vec())
}

pub(crate) fn des_crypt_cbc(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
    encrypt: bool,
) -> Result<(Vec<u8>, [u8; DES_BLOCK_SIZE])> {
    if iv.len() != DES_BLOCK_SIZE {
        return Err(Error::crypto("CBC IV must be 8 bytes"));
    }
    if data.is_empty() || data.len() % DES_BLOCK_SIZE != 0 {
        return Err(Error::crypto(
            "CBC data length must be a positive multiple of 8",
        ));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut state = [0u8; DES_BLOCK_SIZE];
    state.copy_from_slice(iv);
    for chunk in data.chunks_exact(DES_BLOCK_SIZE) {
        if encrypt {
            let mut block = [0u8; DES_BLOCK_SIZE];
            for i in 0..DES_BLOCK_SIZE {
                block[i] = chunk[i] ^ state[i];
            }
            let encrypted = if key.len() == DES_BLOCK_SIZE {
                des_encrypt_raw(key, &block)?
            } else {
                triple_des_encrypt_raw(key, &block)?
            };
            out.extend_from_slice(&encrypted);
            state.copy_from_slice(&encrypted);
        } else {
            let decrypted = if key.len() == DES_BLOCK_SIZE {
                des_decrypt_raw(key, chunk)?
            } else {
                triple_des_decrypt_raw(key, chunk)?
            };
            for i in 0..DES_BLOCK_SIZE {
                out.push(decrypted[i] ^ state[i]);
            }
            state.copy_from_slice(chunk);
        }
    }
    let alg = if key.len() == DES_BLOCK_SIZE {
        "DES-CBC"
    } else {
        "3DES-CBC"
    };
    let op = if encrypt { "encrypt" } else { "decrypt" };
    trace_op(alg, op, key, Some(iv), Some(&state), data, &out);
    Ok((out, state))
}

pub(crate) fn constant_time_equals(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::decode_hex;

    #[test]
    fn des_standard_vector() {
        let key = decode_hex("133457799bbcdff1").unwrap();
        let plain = decode_hex("0123456789abcdef").unwrap();
        let want = decode_hex("85e813540f0ab405").unwrap();

        let encrypted = des_encrypt(&key, &plain).unwrap();
        assert_eq!(encrypted, want);
        assert_eq!(des_decrypt(&key, &encrypted).unwrap(), plain);
    }

    #[test]
    fn triple_des_round_trip() {
        let key = decode_hex("0123456789abcdeffedcba9876543210").unwrap();
        let data = b"ABCDEFGH12345678";
        let encrypted = triple_des_encrypt(&key, data).unwrap();
        assert_eq!(triple_des_decrypt(&key, &encrypted).unwrap(), data);
    }

    #[test]
    fn enforces_key_and_block_sizes() {
        let key8 = decode_hex("0123456789abcdef").unwrap();
        let key16 = decode_hex("0123456789abcdeffedcba9876543210").unwrap();

        assert!(des_encrypt(&key8, b"short").is_err());
        assert!(des_encrypt(&key16, &[0u8; 8]).is_err());
        assert!(triple_des_encrypt(&key8, &[0u8; 8]).is_err());
        assert!(des_encrypt(&[0u8; 8], &[]).unwrap().is_empty());
        assert_eq!(des_cbc_mac(&key8, &[]).unwrap(), vec![0u8; 8]);
    }
}
