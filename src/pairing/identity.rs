// Device identity: Ed25519 keypair + SHA256-derived DeviceID.
//
// Pattern sources:
//   - Syncthing lib/tlsutil/tlsutil.go:127  (ed25519.GenerateKey for sync)
//   - Syncthing lib/protocol/deviceid.go:46  (DeviceID = SHA256(rawCert))
//   - Tailscale types/key/tl.go:55           (NewTLPrivate -> ed25519.GenerateKey)
//
// Key separation (from Tailscale types/key/):
//   - Identity (this file): Ed25519  -> signing, auth, device identity
//   - Disco keys:           X25519   -> key agreement for discovery (see network/)
//   - Node keys:            Curve25519 -> WireGuard transport (future)

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A device's unique identifier: SHA-256 of its Ed25519 public key.
/// Matches Syncthing's DeviceID (32 bytes, lib/protocol/deviceid.go:21).
pub type DeviceId = [u8; 32];

/// Ed25519 identity for a Grid device.
///
/// The DeviceID is derived as SHA256(verifying_key_bytes), following
/// Syncthing's NewDeviceID pattern (deviceid.go:46-48).
#[derive(Debug, Clone)]
pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    /// Generate a fresh random Ed25519 identity.
    pub fn generate() -> Self {
        let key_bytes: [u8; 32] = rand::rng().random();
        let signing = SigningKey::from_bytes(&key_bytes);
        Self { signing }
    }

    /// Restore an identity from its 32-byte secret seed.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(bytes);
        Self { signing }
    }

    /// The Ed25519 public key used to verify this identity's signatures.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// Derive the DeviceId = SHA256(public_key).
    ///
    /// NOTE: This matches Syncthing's NewDeviceID(rawCert) where rawCert
    /// is the public key material (deviceid.go:46-48).
    pub fn device_id(&self) -> DeviceId {
        let vk = self.signing.verifying_key();
        Sha256::digest(vk.as_bytes()).into()
    }

    /// Sign an arbitrary message (e.g. pairing handshake, manifest).
    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.signing.sign(msg)
    }

    /// Export the 32-byte secret seed for storage.
    ///
    /// NOTE: Persist via storage/ with 0600 permissions (like Syncthing
    /// keyFile in tlsutil.go:190).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// The raw public key bytes (32).
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }
}

/// Verify a signature against a public key.
///
/// NOTE: Uses constant-time verification from ed25519-dalek.
pub fn verify_signature(public_key: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    public_key.verify(msg, sig).is_ok()
}

impl Serialize for Identity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        hex::encode(self.to_bytes()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Identity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            serde::de::Error::custom("identity seed must be 32 bytes")
        })?;
        Ok(Self::from_bytes(&arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_deterministic() {
        let id = Identity::generate();
        assert_eq!(id.device_id(), id.device_id());
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate();
        let msg = b"hello grid";
        let sig = id.sign(msg);
        assert!(verify_signature(&id.verifying_key(), msg, &sig));
        assert!(!verify_signature(&id.verifying_key(), b"tampered", &sig));
    }

    #[test]
    fn roundtrip_bytes() {
        let id = Identity::generate();
        let restored = Identity::from_bytes(&id.to_bytes());
        assert_eq!(id.device_id(), restored.device_id());
    }
}