//! Master key lookup.
//!
//! Master keys arrive from external configuration only (TOML file or
//! `HSM_MASTER_KEY_*` environment variables). They are never compiled into the
//! binary and are not logged at INFO or above; DEBUG crypto traces print them
//! for isolated protocol debugging.

use std::collections::BTreeMap;
use std::fmt;

use crate::codec::decode_hex;
use crate::error::{Error, Result};

pub const KEY_TYPE_ZMK: &str = "000";
pub const KEY_TYPE_ZPK: &str = "001";
pub const KEY_TYPE_TMK: &str = "002";
pub const KEY_TYPE_TAK: &str = "003";
pub const KEY_TYPE_ZAK: &str = "008";
pub const KEY_TYPE_ZEK: &str = "00A";

pub const MASTER_KEY_TYPES: [&str; 6] = [
    KEY_TYPE_ZMK,
    KEY_TYPE_ZPK,
    KEY_TYPE_TMK,
    KEY_TYPE_TAK,
    KEY_TYPE_ZAK,
    KEY_TYPE_ZEK,
];

pub const MASTER_KEY_LEN: usize = 16;

/// Independent lookup interface so tests and the service entry can inject
/// different key sources.
pub trait KeyLookup: Send + Sync {
    fn key_by_type(&self, code: &str) -> Result<[u8; MASTER_KEY_LEN]>;
}

#[derive(Default, Clone)]
pub struct KeyStore {
    keys: BTreeMap<String, [u8; MASTER_KEY_LEN]>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never expose key bytes through Debug formatting.
        f.debug_struct("KeyStore")
            .field("types", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl KeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a 32-hex-character master key. Returns a category-safe error
    /// without echoing the value.
    pub fn insert_hex(&mut self, code: &str, value: &str) -> Result<()> {
        if !MASTER_KEY_TYPES.contains(&code) {
            return Err(Error::config(format!(
                "unsupported master key type {code:?}"
            )));
        }
        let decoded = decode_hex(value.trim()).map_err(|_| {
            Error::config(format!(
                "master key {code:?} must contain exactly 32 hexadecimal characters"
            ))
        })?;
        if decoded.len() != MASTER_KEY_LEN {
            return Err(Error::config(format!(
                "master key {code:?} must contain exactly 32 hexadecimal characters"
            )));
        }
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(&decoded);
        self.keys.insert(code.to_owned(), key);
        Ok(())
    }

    pub fn insert_bytes(&mut self, code: &str, value: [u8; MASTER_KEY_LEN]) -> Result<()> {
        if !MASTER_KEY_TYPES.contains(&code) {
            return Err(Error::config(format!(
                "unsupported master key type {code:?}"
            )));
        }
        self.keys.insert(code.to_owned(), value);
        Ok(())
    }

    pub fn missing_types(&self) -> Vec<&'static str> {
        MASTER_KEY_TYPES
            .iter()
            .filter(|code| !self.keys.contains_key(**code))
            .copied()
            .collect()
    }

    pub fn ensure_complete(&self) -> Result<()> {
        let missing = self.missing_types();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(Error::config(format!(
                "missing master key types: {}",
                missing.join(", ")
            )))
        }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[cfg(test)]
    pub fn synthetic_store() -> Self {
        let mut store = Self::new();
        let offsets = [
            (KEY_TYPE_ZMK, 0u8),
            (KEY_TYPE_ZPK, 1u8),
            (KEY_TYPE_TMK, 5u8),
            (KEY_TYPE_TAK, 2u8),
            (KEY_TYPE_ZAK, 3u8),
            (KEY_TYPE_ZEK, 4u8),
        ];
        for (code, index) in offsets {
            let mut key = [0u8; MASTER_KEY_LEN];
            for (offset, byte) in key.iter_mut().enumerate() {
                *byte = index.wrapping_mul(16).wrapping_add(offset as u8);
            }
            store.insert_bytes(code, key).unwrap();
        }
        store
    }
}

impl KeyLookup for KeyStore {
    fn key_by_type(&self, code: &str) -> Result<[u8; MASTER_KEY_LEN]> {
        self.keys
            .get(code)
            .copied()
            .ok_or_else(|| Error::config(format!("unsupported master key type {code:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_key_material() {
        let mut store = KeyStore::new();
        assert!(store.insert_hex("000", "0011").is_err());
        assert!(store
            .insert_hex("999", "00112233445566778899aabbccddeeff")
            .is_err());
        assert!(store
            .insert_hex("000", "00112233445566778899aabbccddeeff")
            .is_ok());
        assert!(store.key_by_type("000").is_ok());
        assert!(store.key_by_type("001").is_err());
        assert_eq!(store.missing_types().len(), 5);
    }

    #[test]
    fn synthetic_store_is_complete() {
        let store = KeyStore::synthetic_store();
        assert!(store.ensure_complete().is_ok());
        for code in MASTER_KEY_TYPES {
            assert_eq!(store.key_by_type(code).unwrap().len(), 16);
        }
        let debug = format!("{store:?}");
        assert!(!debug.contains("000102"));
        assert!(debug.contains("000"));
    }
}
