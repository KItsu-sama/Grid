//! Thin helpers over audited primitives. Nothing here implements a primitive.
//!
//! * randomness always comes from the OS CSPRNG (`getrandom`); there is no
//!   seeded / userland PRNG anywhere in the security path;
//! * [`Transcript`] provides unambiguous, length-prefixed fields for new
//!   signed or hashed structures; legacy formats need a versioned migration;
//! * time is injected through [`Clock`] so expiry logic is testable.

use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Fill an array from the OS CSPRNG. If the OS cannot provide randomness the
/// process must not continue (fail closed), hence the panic.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS CSPRNG unavailable: refusing to continue");
    buf
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Constant-time equality for secrets, tokens, MACs and hashes.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Unambiguous, length-prefixed byte builder used for every signature input,
/// MAC input and key-derivation input in Grid.
#[derive(Clone)]
pub struct Transcript(Vec<u8>);

impl Transcript {
    pub fn new(label: &str) -> Self {
        Transcript(Vec::new()).field(label.as_bytes())
    }
    pub fn field(mut self, data: &[u8]) -> Self {
        let len = u64::try_from(data.len()).expect("transcript field exceeds u64::MAX");
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(data);
        self
    }
    pub fn u64(self, v: u64) -> Self {
        self.field(&v.to_be_bytes())
    }
    pub fn u32(self, v: u32) -> Self {
        self.field(&v.to_be_bytes())
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.0)
    }
}

/// Seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Manually advanced clock for deterministic expiry tests.
#[derive(Debug, Clone)]
pub struct ManualClock(Arc<AtomicU64>);
impl ManualClock {
    pub fn new(start: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start)))
    }
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}
impl Clock for ManualClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// serde adapter: fixed-size byte arrays as lowercase hex strings.
pub mod hex_array {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        if s.len() != N * 2 {
            return Err(serde::de::Error::custom("wrong hex length"));
        }
        let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("wrong length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_is_unambiguous() {
        let a = Transcript::new("t").field(b"ab").field(b"c").into_bytes();
        let b = Transcript::new("t").field(b"a").field(b"bc").into_bytes();
        assert_ne!(a, b);
    }

    #[test]
    fn randomness_is_not_constant() {
        assert_ne!(random_array::<32>(), random_array::<32>());
    }

    #[test]
    fn ct_eq_checks_length() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
