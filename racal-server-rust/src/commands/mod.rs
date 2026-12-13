//! Command dispatch and shared dependencies.

mod data;
mod handshake;
mod helpers;
mod keygen_des;
mod mac;
mod pin;

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::keys::KeyLookup;
use crate::protocol::{self, Request};
use crate::random::KeySource;

pub type Handler = fn(&Request, &Deps) -> Result<Vec<u8>>;

/// Every supported command code. `NC`/`NO` share one handler, making 17 entries.
pub const COMMANDS: [(&[u8; 2], Handler); 17] = [
    (b"NC", handshake::handle),
    (b"NO", handshake::handle),
    (b"A0", keygen_des::generate_des_key),
    (b"A6", keygen_des::import_key_under_zmk),
    (b"A8", keygen_des::export_key_under_zmk),
    (b"IA", keygen_des::generate_zpk),
    (b"FI", keygen_des::generate_zek_zak),
    (b"HC", keygen_des::generate_tmk_tpk_pvk),
    (b"HA", keygen_des::generate_tak),
    (b"CA", pin::translate_tpk_to_zpk_pin),
    (b"CC", pin::translate_des_pin),
    (b"MS", mac::generate_des_mac),
    (b"M6", mac::generate_mac),
    (b"M8", mac::verify_mac),
    (b"E0", data::crypt_data_des),
    (b"M0", data::encrypt_data_block),
    (b"M2", data::decrypt_data_block),
];

#[derive(Clone)]
pub struct Deps {
    key_lookup: Arc<dyn KeyLookup>,
    random: Arc<dyn KeySource>,
}

impl Deps {
    pub fn new(key_lookup: Arc<dyn KeyLookup>, random: Arc<dyn KeySource>) -> Self {
        Self { key_lookup, random }
    }

    pub fn key(&self, code: &str) -> Result<[u8; crate::keys::MASTER_KEY_LEN]> {
        self.key_lookup.key_by_type(code)
    }

    pub fn random_bytes(&self, size: usize) -> Result<Vec<u8>> {
        self.random.bytes(size)
    }
}

pub fn lookup(code: &[u8]) -> Option<Handler> {
    COMMANDS
        .iter()
        .find(|(registered, _)| registered.as_slice() == code)
        .map(|(_, handler)| *handler)
}

pub struct Processed {
    /// Complete response frame including the 2-byte length prefix.
    pub frame: Vec<u8>,
    /// Handler failure that was converted into a `"15"` response, for logging.
    pub error: Option<Error>,
}

/// Process one request payload. An `Err` here means no response can be built
/// (for example the payload does not even contain a command code), so the
/// transport must close the connection.
pub fn process(payload: &[u8], head_length: usize, deps: &Deps) -> Result<Processed> {
    let request = protocol::parse_request(payload, head_length)?;

    let (result, error) = match lookup(request.code_bytes()) {
        Some(handler) => match handler(&request, deps) {
            Ok(result) => (Some(result), None),
            Err(error) => (None, Some(error)),
        },
        None => (None, Some(Error::unsupported_command())),
    };

    let response = protocol::build_response(&request, result.as_deref());
    let frame = protocol::encode_frame(&response)?;
    Ok(Processed { frame, error })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyStore;
    use crate::random::DeterministicSource;

    fn deps() -> Deps {
        Deps::new(
            Arc::new(KeyStore::synthetic_store()),
            Arc::new(DeterministicSource::new()),
        )
    }

    #[test]
    fn registry_covers_all_commands() {
        assert_eq!(COMMANDS.len(), 17);
        for (code, _) in COMMANDS {
            assert!(lookup(code.as_slice()).is_some(), "missing {code:?}");
        }
        for removed in [
            b"ZZ", b"SE", b"MU", b"L0", b"L6", b"SA", b"CS", b"SS", b"M4",
        ] {
            assert!(lookup(removed).is_none(), "should be removed: {removed:?}");
        }
    }

    #[test]
    fn unknown_and_malformed_requests() {
        let processed = process(b"ZZ", 0, &deps()).unwrap();
        assert_eq!(processed.frame, vec![0x00, 0x04, b'Z', b'[', b'1', b'5']);
        assert_eq!(
            processed.error.unwrap().category(),
            crate::error::Category::UnsupportedCommand
        );

        assert!(process(b"N", 0, &deps()).is_err());
    }

    #[test]
    fn head_is_echoed() {
        let processed = process(b"HEADNC", 4, &deps()).unwrap();
        assert_eq!(
            processed.frame,
            vec![0x00, 0x08, b'H', b'E', b'A', b'D', b'N', b'D', b'0', b'0']
        );
    }
}
