//! Random key generation sources.

use std::sync::Mutex;

use crate::error::{Error, Result};

pub trait KeySource: Send + Sync {
    fn bytes(&self, size: usize) -> Result<Vec<u8>>;
}

/// Production source backed by the operating system CSPRNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct SecureRandom;

impl KeySource for SecureRandom {
    fn bytes(&self, size: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; size];
        getrandom::getrandom(&mut out)
            .map_err(|_| Error::internal("system random source failed"))?;
        Ok(out)
    }
}

/// Reproducible test source yields
/// `(n * 73 + 41) % 256`, starting at `n = 0`.
pub struct DeterministicSource {
    next: Mutex<u64>,
}

impl DeterministicSource {
    pub fn new() -> Self {
        Self {
            next: Mutex::new(0),
        }
    }
}

impl Default for DeterministicSource {
    fn default() -> Self {
        Self::new()
    }
}

impl KeySource for DeterministicSource {
    fn bytes(&self, size: usize) -> Result<Vec<u8>> {
        let mut next = self
            .next
            .lock()
            .map_err(|_| Error::internal("deterministic key source lock poisoned"))?;
        let mut out = Vec::with_capacity(size);
        for _ in 0..size {
            let value = next.wrapping_mul(73).wrapping_add(41) % 256;
            out.push(value as u8);
            *next = next.wrapping_add(1);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_sequence_continues_across_calls() {
        let source = DeterministicSource::new();
        assert_eq!(
            source.bytes(8).unwrap(),
            vec![41, 114, 187, 4, 77, 150, 223, 40]
        );
        assert_eq!(source.bytes(2).unwrap(), vec![113, 186]);
    }

    #[test]
    fn secure_random_fills_requested_length() {
        let source = SecureRandom;
        assert_eq!(source.bytes(16).unwrap().len(), 16);
        assert!(source.bytes(0).unwrap().is_empty());
    }
}
