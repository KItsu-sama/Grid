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

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A device's unique identifier: SHA-256 of its Ed25519 public key.
/// Matches Syncthing's DeviceID (32 bytes, lib/protocol/deviceid.go:21).
pub type DeviceId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GridRole {
    Main,
    Worker,
    Client,
}

/// Ed25519 identity for a Grid device.
///
/// The DeviceID is derived as SHA256(verifying_key_bytes), following
/// Syncthing's NewDeviceID pattern (deviceid.go:46-48).
pub struct Identity {
    signing: SigningKey,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &hex::encode(self.device_id()))
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.device_id()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    pub device_id: String,
    pub public_key_hex: String,
}

impl PublicIdentity {
    pub fn from_identity(identity: &Identity) -> Self {
        Self {
            device_id: hex::encode(identity.device_id()),
            public_key_hex: hex::encode(identity.public_bytes()),
        }
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, IdentityError> {
        let public =
            hex::decode(&self.public_key_hex).map_err(|_| IdentityError::InvalidPublicKey)?;
        if public.len() != 32 {
            return Err(IdentityError::InvalidPublicKey);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&public);
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| IdentityError::InvalidPublicKey)?;
        let expected = hex::encode(Sha256::digest(key.as_bytes()));
        if self.device_id != expected {
            return Err(IdentityError::DeviceIdMismatch);
        }
        Ok(key)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("invalid public identity key")]
    InvalidPublicKey,
    #[error("device identifier does not match public key")]
    DeviceIdMismatch,
}

impl Identity {
    /// Generate a fresh random Ed25519 identity.
    pub fn generate() -> Self {
        let key_bytes = Zeroizing::new(crate::crypto::random_array::<32>());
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

    /// Rotate the signing key. Returns a statement signed by the OLD key so
    /// peers can accept the new key.
    pub fn rotate(&mut self) -> KeyRotation {
        let new_seed = Zeroizing::new(crate::crypto::random_array::<32>());
        let new_signing = SigningKey::from_bytes(&new_seed);
        let new_pub = new_signing.verifying_key().to_bytes();
        let new_pub_hex = hex::encode(new_pub);
        let device_id = hex::encode(self.device_id());
        let statement = rotation_statement(&device_id, &new_pub_hex);
        let sig = self.signing.sign(&statement);
        self.signing = new_signing;
        KeyRotation {
            device_id,
            new_public_key_hex: new_pub_hex,
            signature_hex: hex::encode(sig.to_bytes()),
        }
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

/// Result of an identity key rotation.
#[derive(Debug, Clone)]
pub struct KeyRotation {
    pub device_id: String,
    pub new_public_key_hex: String,
    pub signature_hex: String,
}

/// Build the canonical rotation statement signed by the old key.
pub fn rotation_statement(device_id: &str, new_pubkey_hex: &str) -> Vec<u8> {
    format!("grid-key-rotation:v1:{device_id}:{new_pubkey_hex}").into_bytes()
}

/// Verify a signature against a public key.
///
/// NOTE: Uses constant-time verification from ed25519-dalek.
pub fn verify_signature(public_key: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    public_key.verify_strict(msg, sig).is_ok()
}

impl Serialize for Identity {
    fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom(
            "private identity seed must not be serialized",
        ))
    }
}

impl<'de> Deserialize<'de> for Identity {
    fn deserialize<D: serde::Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Err(serde::de::Error::custom(
            "private identity seed must be loaded through restricted secret storage",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_deterministic() {
        let id = Identity::generate();
        println!("{}", id);
        assert_eq!(id.device_id(), id.device_id());
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate();
        let msg = b"hello grid";
        let sig = id.sign(msg);
        println!("{}", id);
        println!("{:?}", msg);
        println!("{:?}", sig);
        assert!(verify_signature(&id.verifying_key(), msg, &sig));
        assert!(!verify_signature(&id.verifying_key(), b"tampered", &sig));
    }

    #[test]
    fn roundtrip_bytes() {
        let id = Identity::generate();
        let restored = Identity::from_bytes(&id.to_bytes());
        println!("{}", id);
        println!("{}", restored);
        assert_eq!(id.device_id(), restored.device_id());
    }
}
