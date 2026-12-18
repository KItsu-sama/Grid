//! Device identity: Ed25519 signing identity, stable DeviceId, key rotation.
//!
//! Design rules (see docs/PROTOCOL.md §1):
//!
//! * The secret key never leaves this module except through
//!   [`Identity::to_pkcs8_pem`], which is only called by the secret-file
//!   writer. `Identity` is not `Clone`, not `Serialize`, and its `Debug`
//!   output is redacted. The key is wiped on drop (ed25519-dalek `zeroize`).
//! * `DeviceId = SHA-256("grid/device-id/v1" || genesis public key)`. It is
//!   derived from the *first* key and stays stable across rotations; the
//!   current key is tied to it by a verifiable chain of dual-signed
//!   [`RotationStatement`]s.
//! * Every signature is domain-separated by a [`SigContext`]; a signature made
//!   for one purpose can never verify for another.
//! * Public data ([`PublicIdentity`]) lives apart from the secret.

use crate::crypto::{self, Transcript, hex_array};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use zeroize::Zeroizing;

pub const IDENTITY_VERSION: u16 = 1;
pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_ROTATION_CHAIN: usize = 4;

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("invalid public key encoding")]
    InvalidKey,
    #[error("device id does not match the public key")]
    DeviceIdMismatch,
    #[error("invalid device name")]
    InvalidName,
    #[error("unsupported identity version")]
    UnsupportedVersion,
    #[error("rotation chain invalid")]
    BadRotationChain,
    #[error("signature invalid")]
    BadSignature,
    #[error("secret key material could not be parsed")]
    BadSecret,
    #[error("field out of bounds")]
    OutOfBounds,
}

/// Purpose label mixed into every signature. Add a variant for every new use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigContext {
    TlsBinding,
    PairingProof,
    PairingConfirm,
    KeyRotation,
    Delegation,
    Revocation,
    Announcement,
    TrustStoreFile,
    RequestAuth,
}

impl SigContext {
    // NOTE on domain-separation labels: the version segment (e.g. `v1`) is a
    // compile-time constant, NOT a runtime value. Do NOT write something like
    // `format!("grid/{ver}/sig/...")` with a variable `ver`. If `ver` is
    // dynamic or attacker-influenced, a signer could produce a signature under
    // one label and a verifier could accept it under another, defeating the
    // guarantee that a signature for one purpose can never verify for another.
    // Bump the version deliberately in source code when the protocol changes.
    fn label(self) -> &'static str {
        match self {
            SigContext::TlsBinding => "grid/v1/sig/tls-binding",
            SigContext::PairingProof => "grid/v1/sig/pairing-proof",
            SigContext::PairingConfirm => "grid/v1/sig/pairing-confirm",
            SigContext::KeyRotation => "grid/v1/sig/key-rotation",
            SigContext::Delegation => "grid/v1/sig/delegation",
            SigContext::Revocation => "grid/v1/sig/revocation",
            SigContext::Announcement => "grid/v1/sig/announcement",
            SigContext::TrustStoreFile => "grid/v1/sig/trust-store-file",
            SigContext::RequestAuth => "grid/v1/sig/request-auth",
        }
    }
    fn signed_bytes(self, msg: &[u8]) -> Vec<u8> {
        Transcript::new(self.label()).field(msg).into_bytes()
    }
}

/// Verify a domain-separated Ed25519 signature (strict: rejects malleable and
/// small-order encodings).
pub fn verify(public_key: &[u8; 32], ctx: SigContext, msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    vk.verify_strict(&ctx.signed_bytes(msg), &Signature::from_bytes(sig))
        .is_ok()
}

// ---------------------------------------------------------------- DeviceId

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn from_genesis_key(pk: &[u8; 32]) -> Self {
        Self(Transcript::new("grid/v1/device-id").field(pk).hash())
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// 8 hex chars; for logs only, never for comparisons.
    pub fn short(&self) -> String {
        hex::encode(&self.0[..4])
    }
    /// Grouped fingerprint for humans: `ABCD-EF01-...` (first 24 hex chars).
    pub fn fingerprint(&self) -> String {
        hex::encode_upper(&self.0[..12])
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }
}
impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}
impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({}…)", self.short())
    }
}
impl FromStr for DeviceId {
    type Err = IdentityError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 {
            return Err(IdentityError::DeviceIdMismatch);
        }
        let v = hex::decode(s).map_err(|_| IdentityError::DeviceIdMismatch)?;
        Ok(Self(
            v.try_into().map_err(|_| IdentityError::DeviceIdMismatch)?,
        ))
    }
}
impl Serialize for DeviceId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl AsRef<[u8]> for DeviceId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// ----------------------------------------------------------- public record

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    Windows,
    Android,
    Linux,
    Mac,
    Other,
}

/// What a device *claims* about itself. Never authoritative for authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GridRole {
    Main,
    Worker,
    Client,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationStatement {
    pub device_id: DeviceId,
    #[serde(with = "hex_array")]
    pub old_public_key: [u8; 32],
    #[serde(with = "hex_array")]
    pub new_public_key: [u8; 32],
    pub new_key_version: u32,
    pub issued_at: u64,
    #[serde(with = "hex_array")]
    pub sig_old: [u8; 64],
    #[serde(with = "hex_array")]
    pub sig_new: [u8; 64],
}

impl RotationStatement {
    fn message(&self) -> Vec<u8> {
        Transcript::new("rotation")
            .field(self.device_id.as_bytes())
            .field(&self.old_public_key)
            .field(&self.new_public_key)
            .u32(self.new_key_version)
            .u64(self.issued_at)
            .into_bytes()
    }
    /// Both the old and the new key must sign: the old key authorises the
    /// change, the new key proves its holder exists (no rotation to a key
    /// nobody controls).
    pub fn verify(&self) -> bool {
        let m = self.message();
        verify(
            &self.old_public_key,
            SigContext::KeyRotation,
            &m,
            &self.sig_old,
        ) && verify(
            &self.new_public_key,
            SigContext::KeyRotation,
            &m,
            &self.sig_new,
        )
    }
}

/// Verify that `current_pk` at `current_version` legitimately belongs to
/// `device_id`: genesis key hashes to the id and every rotation links.
pub fn verify_chain(
    device_id: &DeviceId,
    current_pk: &[u8; 32],
    current_version: u32,
    chain: &[RotationStatement],
) -> Result<(), IdentityError> {
    if chain.len() > MAX_ROTATION_CHAIN {
        return Err(IdentityError::BadRotationChain);
    }
    VerifyingKey::from_bytes(current_pk).map_err(|_| IdentityError::InvalidKey)?;
    let genesis = chain
        .first()
        .map(|s| &s.old_public_key)
        .unwrap_or(current_pk);
    if DeviceId::from_genesis_key(genesis) != *device_id {
        return Err(IdentityError::DeviceIdMismatch);
    }
    let mut prev = *genesis;
    for (i, st) in chain.iter().enumerate() {
        if st.device_id != *device_id
            || st.old_public_key != prev
            || st.new_key_version != i as u32 + 2
            || !st.verify()
        {
            return Err(IdentityError::BadRotationChain);
        }
        prev = st.new_public_key;
    }
    if prev != *current_pk || current_version != chain.len() as u32 + 1 {
        return Err(IdentityError::BadRotationChain);
    }
    Ok(())
}

/// Public, shareable identity record. Contains no secret material by
/// construction: there is no field that could hold any.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicIdentity {
    pub identity_version: u16,
    pub device_id: DeviceId,
    #[serde(with = "hex_array")]
    pub public_key: [u8; 32],
    pub key_version: u32,
    pub device_name: String,
    pub device_type: DeviceType,
    pub claimed_role: GridRole,
    pub created_at: u64,
    pub protocol_versions: Vec<u16>,
    #[serde(default)]
    pub rotation_chain: Vec<RotationStatement>,
}

impl PublicIdentity {
    /// Structural validation of an *untrusted* record received from a peer.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.identity_version != IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedVersion);
        }
        validate_name(&self.device_name)?;
        if self.protocol_versions.is_empty() || self.protocol_versions.len() > 8 {
            return Err(IdentityError::OutOfBounds);
        }
        verify_chain(
            &self.device_id,
            &self.public_key,
            self.key_version,
            &self.rotation_chain,
        )
    }
    pub fn supports(&self, v: u16) -> bool {
        self.protocol_versions.contains(&v)
    }

    /// Returns the verifying key for this public identity.
    pub fn verifying_key(&self) -> Result<VerifyingKey, IdentityError> {
        VerifyingKey::from_bytes(&self.public_key).map_err(|_| IdentityError::InvalidKey)
    }

    /// Returns the public key as a hex string.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key)
    }

    /// Returns the device ID as a hex string.
    pub fn device_id_hex(&self) -> String {
        self.device_id.to_string()
    }

    /// Creates a PublicIdentity from an Identity.
    pub fn from_identity(identity: &Identity) -> Self {
        identity.public().clone()
    }
}

/// Names are display-only, untrusted input: bound the size and forbid control
/// characters (terminal-escape / log injection).
pub fn validate_name(name: &str) -> Result<(), IdentityError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(|c| c.is_control()) {
        return Err(IdentityError::InvalidName);
    }
    Ok(())
}

// --------------------------------------------------------------- Identity

pub struct Identity {
    signing: SigningKey,
    public: PublicIdentity,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &self.public.device_id)
            .field("key_version", &self.public.key_version)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Identity {
    /// Generate a brand-new identity from the OS CSPRNG. The seed is never
    /// derived from names, clocks, MAC addresses or any other guessable input.
    pub fn generate(
        name: &str,
        device_type: DeviceType,
        role: GridRole,
        now: u64,
    ) -> Result<Self, IdentityError> {
        validate_name(name)?;
        let seed = Zeroizing::new(crypto::random_array::<32>());
        let signing = SigningKey::from_bytes(&seed);
        let pk = signing.verifying_key().to_bytes();
        let public = PublicIdentity {
            identity_version: IDENTITY_VERSION,
            device_id: DeviceId::from_genesis_key(&pk),
            public_key: pk,
            key_version: 1,
            device_name: name.to_owned(),
            device_type,
            claimed_role: role,
            created_at: now,
            protocol_versions: vec![PROTOCOL_VERSION],
            rotation_chain: vec![],
        };
        Ok(Self { signing, public })
    }

    /// Reassemble from persisted parts, verifying that they belong together.
    pub fn from_parts(signing: SigningKey, public: PublicIdentity) -> Result<Self, IdentityError> {
        public.validate()?;
        if signing.verifying_key().to_bytes() != public.public_key {
            return Err(IdentityError::InvalidKey);
        }
        Ok(Self { signing, public })
    }

    pub fn from_pkcs8_pem(pem: &str, public: PublicIdentity) -> Result<Self, IdentityError> {
        let signing = SigningKey::from_pkcs8_pem(pem).map_err(|_| IdentityError::BadSecret)?;
        Self::from_parts(signing, public)
    }

    /// PKCS#8 PEM of the secret. Only for the secret-file writer.
    pub(crate) fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, IdentityError> {
        self.signing
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| IdentityError::BadSecret)
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }
    pub fn device_id(&self) -> DeviceId {
        self.public.device_id
    }
    pub fn device_id_hex(&self) -> String {
        self.public.device_id.to_string()
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public.public_key
    }
    pub fn key_version(&self) -> u32 {
        self.public.key_version
    }

    /// Returns the verifying key for this identity.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// Domain-separated signature.
    pub fn sign(&self, ctx: SigContext, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(&ctx.signed_bytes(msg)).to_bytes()
    }

    /// Compatibility signature without domain separation (for legacy CLI/sync code).
    /// Uses SigContext::RequestAuth as a generic context.
    pub fn sign_simple(&self, msg: &[u8]) -> [u8; 64] {
        self.sign(SigContext::RequestAuth, msg)
    }

    /// Generate a new identity with default parameters (for CLI compatibility).
    pub fn generate_default() -> Result<Self, IdentityError> {
        use crate::crypto::Clock;
        let now = crate::crypto::SystemClock.now();
        Self::generate("grid-device", DeviceType::Other, GridRole::Client, now)
    }

    /// Rotate to a fresh key. Returns the dual-signed statement peers need in
    /// order to accept the new key for the *same* DeviceId. The statement is
    /// the only thing that authorises the change; a key that merely arrives
    /// with a certificate is never silently accepted.
    pub fn rotate(&mut self, now: u64) -> Result<RotationStatement, IdentityError> {
        if self.public.rotation_chain.len() >= MAX_ROTATION_CHAIN {
            return Err(IdentityError::BadRotationChain);
        }
        let seed = Zeroizing::new(crypto::random_array::<32>());
        let new_signing = SigningKey::from_bytes(&seed);
        let mut st = RotationStatement {
            device_id: self.public.device_id,
            old_public_key: self.public.public_key,
            new_public_key: new_signing.verifying_key().to_bytes(),
            new_key_version: self.public.key_version + 1,
            issued_at: now,
            sig_old: [0; 64],
            sig_new: [0; 64],
        };
        let m = st.message();
        st.sig_old = self.sign(SigContext::KeyRotation, &m);
        st.sig_new = new_signing
            .sign(&SigContext::KeyRotation.signed_bytes(&m))
            .to_bytes();
        self.signing = new_signing;
        self.public.public_key = st.new_public_key;
        self.public.key_version = st.new_key_version;
        self.public.rotation_chain.push(st.clone());
        Ok(st)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> Identity {
        Identity::generate(name, DeviceType::Linux, GridRole::Client, 1_000).unwrap()
    }

    #[test]
    fn device_id_derives_from_key_and_is_unique() {
        let a = id("a");
        let b = id("b");
        assert_eq!(a.device_id(), DeviceId::from_genesis_key(&a.public_key()));
        assert_ne!(a.device_id(), b.device_id());
    }

    #[test]
    fn signatures_are_domain_separated() {
        let a = id("a");
        let sig = a.sign(SigContext::PairingProof, b"msg");
        assert!(verify(
            &a.public_key(),
            SigContext::PairingProof,
            b"msg",
            &sig
        ));
        assert!(!verify(
            &a.public_key(),
            SigContext::TlsBinding,
            b"msg",
            &sig
        ));
        assert!(!verify(
            &a.public_key(),
            SigContext::PairingProof,
            b"other",
            &sig
        ));
    }

    #[test]
    fn debug_and_json_never_contain_secret() {
        let a = id("a");
        let pem = a.to_pkcs8_pem().unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!format!("{a:?}").contains(&body));
        let json = serde_json::to_string(a.public()).unwrap();
        assert!(!json.contains(&body));
        assert!(!json.to_lowercase().contains("secret") && !json.contains("private"));
    }

    #[test]
    fn pem_roundtrip_restores_same_identity() {
        let a = id("a");
        let pem = a.to_pkcs8_pem().unwrap();
        let b = Identity::from_pkcs8_pem(&pem, a.public().clone()).unwrap();
        assert_eq!(a.device_id(), b.device_id());
        let sig = b.sign(SigContext::PairingProof, b"x");
        assert!(verify(
            &a.public_key(),
            SigContext::PairingProof,
            b"x",
            &sig
        ));
    }

    #[test]
    fn mismatched_secret_and_public_rejected() {
        let a = id("a");
        let b = id("b");
        let pem = a.to_pkcs8_pem().unwrap();
        assert!(Identity::from_pkcs8_pem(&pem, b.public().clone()).is_err());
    }

    #[test]
    fn rotation_keeps_device_id_and_chain_verifies() {
        let mut a = id("a");
        let original = a.device_id();
        let st = a.rotate(2_000).unwrap();
        assert!(st.verify());
        assert_eq!(a.device_id(), original);
        assert_eq!(a.key_version(), 2);
        a.public().validate().unwrap();
        a.rotate(3_000).unwrap();
        a.public().validate().unwrap();
        assert_eq!(a.key_version(), 3);
    }

    #[test]
    fn forged_rotation_rejected() {
        let mut a = id("a");
        let mut st = a.rotate(2_000).unwrap();
        let evil = id("evil");
        st.new_public_key = evil.public_key(); // swap in attacker key
        assert!(!st.verify());
        let mut p = a.public().clone();
        p.rotation_chain = vec![st];
        p.public_key = evil.public_key();
        assert!(p.validate().is_err());
    }

    #[test]
    fn claiming_someone_elses_device_id_fails() {
        let a = id("a");
        let evil = id("evil");
        let mut p = evil.public().clone();
        p.device_id = a.device_id();
        assert_eq!(p.validate(), Err(IdentityError::DeviceIdMismatch));
    }

    #[test]
    fn names_are_sanitised() {
        assert!(validate_name("ok name").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("bad\u{1b}[31mname").is_err());
        assert!(validate_name(&"x".repeat(65)).is_err());
    }
}

#[cfg(test)]
pub(crate) fn test_identity(name: &str) -> Identity {
    Identity::generate(name, DeviceType::Linux, GridRole::Client, 1_000).unwrap()
}
