//! Transport security: X.509 + rustls (TLS 1.3 only) with a Grid identity binding.
//!
//! # Trust design (one design, documented in docs/PROTOCOL.md §2)
//!
//! * Each device has two unrelated Ed25519 keys: the long-lived **identity key**
//!   (signs pairing proofs, rotations, revocations) and a short-lived
//!   **transport key** that only ever signs TLS handshakes.
//! * The X.509 certificate is self-signed by the transport key and carries a
//!   private extension, the **binding**: an identity-key signature over
//!   `(device_id, identity key, key version, transport public key, validity)`.
//!   A certificate is therefore only meaningful together with a valid binding,
//!   and renewing/rotating the *transport* key never changes who the device is.
//! * Peers are **not** validated against a CA or by "any self-signed cert".
//!   [`GridVerifier`] (a custom rustls verifier, the *only* trust decision
//!   point; verification is never disabled) checks: X.509 structure and
//!   self-signature, Ed25519 only, validity window, binding signature, the
//!   rotation chain from the genesis key to `device_id`, and finally the
//!   **trust store** ([`PeerPolicy`]). Revocation is therefore effective on the
//!   very next handshake.
//! * Two modes, also separated by ALPN so a pairing channel can never be used
//!   as an operational one: `Authenticated` (peer must be Active in the trust
//!   store) and `Pairing` (unknown/revoked peers may connect *only to run the
//!   pairing protocol*, which adds SAS verification and human approval).
//! * TLS session resumption is disabled on both sides: a resumed session would
//!   skip certificate verification and let a since-revoked device back in.

use crate::audit::{AuditEvent, AuditSink, Outcome};
use crate::crypto::{Clock, Transcript, random_array};
use crate::pairing::identity::{
    self, DeviceId, Identity, IdentityError, RotationStatement, SigContext,
};
use crate::pairing::trust::{DomainId, PeerStanding, TrustStore};
use rcgen::{
    Certificate, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName as TlsDn, SignatureScheme,
};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

/// Placeholder OID under the IETF experimental arc (1.3.6.1.3). Register a PEN or use a
/// UUID-derived 2.25 arc before any public release; functionally irrelevant.
pub const BINDING_OID: &[u64] = &[1, 3, 6, 1, 3, 59999, 1];
const ED25519_OID: &str = "1.3.101.112";
pub const ALPN_PAIRING: &[u8] = b"grid-pair/1";
pub const ALPN_OPERATIONAL: &[u8] = b"grid/1";
pub const SERVER_NAME: &str = "grid.local";
pub const DEFAULT_VALIDITY_SECS: u64 = 90 * 24 * 3600;
pub const RENEW_BEFORE_SECS: u64 = 30 * 24 * 3600;
const MAX_VALIDITY_SECS: u64 = 120 * 24 * 3600;
const CLOCK_SKEW: u64 = 300;
const MAX_CERT_LEN: usize = 8 * 1024;
const BINDING_MAGIC: &[u8; 3] = b"GB1";

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("malformed certificate: {0}")]
    Malformed(&'static str),
    #[error("certificate not yet valid")]
    NotYetValid,
    #[error("certificate expired")]
    Expired,
    #[error("identity binding missing or invalid")]
    BadBinding,
    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),
    #[error("peer is not trusted")]
    Untrusted,
    #[error("peer is revoked")]
    Revoked,
    #[error("peer presented an unexpected key for a known device id")]
    KeyMismatch,
    #[error("certificate generation failed: {0}")]
    Generate(String),
    #[error("tls configuration error: {0}")]
    Config(String),
    #[error(transparent)]
    Storage(#[from] crate::storage::StorageError),
}

// ----------------------------------------------------------------- binding

/// Identity-signed statement tying a transport key to a Grid identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub device_id: DeviceId,
    pub identity_key: [u8; 32],
    pub key_version: u32,
    pub tls_key: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub chain: Vec<RotationStatement>,
    pub sig: [u8; 64],
}

impl Binding {
    fn message(&self) -> Vec<u8> {
        Transcript::new("tls-binding")
            .field(self.device_id.as_bytes())
            .field(&self.identity_key)
            .u32(self.key_version)
            .field(&self.tls_key)
            .u64(self.not_before)
            .u64(self.not_after)
            .into_bytes()
    }

    fn sign(id: &Identity, tls_key: [u8; 32], not_before: u64, not_after: u64) -> Self {
        let mut b = Binding {
            device_id: id.device_id(),
            identity_key: id.public_key(),
            key_version: id.key_version(),
            tls_key,
            not_before,
            not_after,
            chain: id.public().rotation_chain.clone(),
            sig: [0; 64],
        };
        b.sig = id.sign(SigContext::TlsBinding, &b.message());
        b
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(256 + self.chain.len() * 260);
        o.extend_from_slice(BINDING_MAGIC);
        o.extend_from_slice(self.device_id.as_bytes());
        o.extend_from_slice(&self.identity_key);
        o.extend_from_slice(&self.key_version.to_be_bytes());
        o.extend_from_slice(&self.tls_key);
        o.extend_from_slice(&self.not_before.to_be_bytes());
        o.extend_from_slice(&self.not_after.to_be_bytes());
        o.push(self.chain.len() as u8);
        for s in &self.chain {
            o.extend_from_slice(s.device_id.as_bytes());
            o.extend_from_slice(&s.old_public_key);
            o.extend_from_slice(&s.new_public_key);
            o.extend_from_slice(&s.new_key_version.to_be_bytes());
            o.extend_from_slice(&s.issued_at.to_be_bytes());
            o.extend_from_slice(&s.sig_old);
            o.extend_from_slice(&s.sig_new);
        }
        o.extend_from_slice(&self.sig);
        o
    }

    /// Strict decoder: exact lengths, bounded chain, no trailing bytes.
    pub fn decode(b: &[u8]) -> Result<Self, PkiError> {
        struct R<'a>(&'a [u8]);
        impl<'a> R<'a> {
            fn take(&mut self, n: usize) -> Result<&'a [u8], PkiError> {
                if self.0.len() < n {
                    return Err(PkiError::BadBinding);
                }
                let (a, b) = self.0.split_at(n);
                self.0 = b;
                Ok(a)
            }
            fn arr<const N: usize>(&mut self) -> Result<[u8; N], PkiError> {
                self.take(N)?.try_into().map_err(|_| PkiError::BadBinding)
            }
        }
        let mut r = R(b);
        if r.take(3)? != BINDING_MAGIC {
            return Err(PkiError::BadBinding);
        }
        let device_id = DeviceId::from_bytes(r.arr()?);
        let identity_key = r.arr()?;
        let key_version = u32::from_be_bytes(r.arr()?);
        let tls_key = r.arr()?;
        let not_before = u64::from_be_bytes(r.arr()?);
        let not_after = u64::from_be_bytes(r.arr()?);
        let n = r.arr::<1>()?[0] as usize;
        if n > identity::MAX_ROTATION_CHAIN {
            return Err(PkiError::BadBinding);
        }
        let mut chain = Vec::with_capacity(n);
        for _ in 0..n {
            chain.push(RotationStatement {
                device_id: DeviceId::from_bytes(r.arr()?),
                old_public_key: r.arr()?,
                new_public_key: r.arr()?,
                new_key_version: u32::from_be_bytes(r.arr()?),
                issued_at: u64::from_be_bytes(r.arr()?),
                sig_old: r.arr()?,
                sig_new: r.arr()?,
            });
        }
        let sig = r.arr()?;
        if !r.0.is_empty() {
            return Err(PkiError::BadBinding);
        }
        Ok(Binding {
            device_id,
            identity_key,
            key_version,
            tls_key,
            not_before,
            not_after,
            chain,
            sig,
        })
    }
}

fn der_octet_string(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x04];
    let n = payload.len();
    if n < 128 {
        v.push(n as u8);
    } else if n < 256 {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(payload);
    v
}

fn parse_der_octet_string(b: &[u8]) -> Result<&[u8], PkiError> {
    let bad = PkiError::BadBinding;
    if b.len() < 2 || b[0] != 0x04 {
        return Err(bad);
    }
    let (len, off) = match b[1] {
        n if n < 128 => (n as usize, 2),
        0x81 if b.len() >= 3 => (b[2] as usize, 3),
        0x82 if b.len() >= 4 => (((b[2] as usize) << 8) | b[3] as usize, 4),
        _ => return Err(bad),
    };
    if b.len() != off + len {
        return Err(PkiError::BadBinding);
    }
    Ok(&b[off..])
}

// -------------------------------------------------------------- generation

pub struct GeneratedCert {
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    /// PKCS#8 DER of the *transport* key (never the identity key).
    pub key_der: Zeroizing<Vec<u8>>,
    pub key_pem: Zeroizing<String>,
    pub not_before: u64,
    pub not_after: u64,
}

impl GeneratedCert {
    pub fn needs_renewal(&self, now: u64) -> bool {
        self.not_after.saturating_sub(now) < RENEW_BEFORE_SECS
    }
    pub fn cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.clone())
    }
    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.to_vec()))
    }
}

fn gen_err(e: impl fmt::Display) -> PkiError {
    PkiError::Generate(e.to_string())
}

/// Create a fresh transport key and an X.509 certificate carrying the
/// identity binding. Calling this again is the renewal path: new transport
/// key, same device identity, nothing to re-approve.
pub fn generate_certificate(
    identity: &Identity,
    now: u64,
    validity_secs: u64,
) -> Result<GeneratedCert, PkiError> {
    let validity = validity_secs.clamp(3600, MAX_VALIDITY_SECS);
    let kp = KeyPair::generate(&PKCS_ED25519).map_err(gen_err)?;
    let tls_key: [u8; 32] = kp
        .public_key_raw()
        .try_into()
        .map_err(|_| gen_err("unexpected key length"))?;
    let (nb, na) = (now.saturating_sub(CLOCK_SKEW), now + validity);
    let binding = Binding::sign(identity, tls_key, nb, na);
    build_cert(kp, nb, na, &identity.device_id(), Some(&binding))
}

fn build_cert(
    kp: KeyPair,
    nb: u64,
    na: u64,
    id: &DeviceId,
    binding: Option<&Binding>,
) -> Result<GeneratedCert, PkiError> {
    let mut params = CertificateParams::new(Vec::<String>::new());
    params.alg = &PKCS_ED25519;
    params.key_pair = Some(kp);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("grid-device-{}", id.short()));
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = ::time::OffsetDateTime::from_unix_timestamp(nb as i64).map_err(gen_err)?;
    params.not_after = ::time::OffsetDateTime::from_unix_timestamp(na as i64).map_err(gen_err)?;
    let mut serial = random_array::<16>();
    serial[0] &= 0x7f; // keep positive
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    if let Some(b) = binding {
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                BINDING_OID,
                der_octet_string(&b.encode()),
            ));
    }
    let cert = Certificate::from_params(params).map_err(gen_err)?;
    Ok(GeneratedCert {
        cert_der: cert.serialize_der().map_err(gen_err)?,
        cert_pem: cert.serialize_pem().map_err(gen_err)?,
        key_der: Zeroizing::new(cert.serialize_private_key_der()),
        key_pem: Zeroizing::new(cert.serialize_private_key_pem()),
        not_before: nb,
        not_after: na,
    })
}

// ------------------------------------------------------------ persistence

pub fn save_certificate(path: &Path, cert: &GeneratedCert) -> Result<(), PkiError> {
    crate::storage::secure_file::atomic_write(path, cert.cert_pem.as_bytes(), false)?;
    Ok(())
}

pub fn save_private_key(path: &Path, cert: &GeneratedCert) -> Result<(), PkiError> {
    crate::storage::secure_file::atomic_write(path, cert.key_pem.as_bytes(), true)?;
    Ok(())
}

pub fn load_certificate(path: &Path) -> Result<CertificateDer<'static>, PkiError> {
    let pem = std::fs::read(path).map_err(crate::storage::StorageError::from)?;
    if pem.len() > MAX_CERT_LEN * 2 {
        return Err(PkiError::Malformed("certificate file too large"));
    }
    CertificateDer::from_pem_slice(&pem).map_err(|_| PkiError::Malformed("bad certificate PEM"))
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, PkiError> {
    let pem = crate::storage::secure_file::read_private(path)?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|_| PkiError::Malformed("bad private key PEM"))
}

// ------------------------------------------------------------- verification

/// What a certificate *proves* (not what it is *allowed* to do).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerClaim {
    pub device_id: DeviceId,
    pub identity_key: [u8; 32],
    pub key_version: u32,
    pub not_after: u64,
}

/// Parse and cryptographically verify a peer certificate. Everything here is
/// authentication only; trust/authorization is decided by the caller.
pub fn extract_claim(cert_der: &[u8], now: u64) -> Result<PeerClaim, PkiError> {
    use PkiError::Malformed as M;
    if cert_der.is_empty() || cert_der.len() > MAX_CERT_LEN {
        return Err(M("bad certificate size"));
    }
    let (rest, cert) = parse_x509_certificate(cert_der).map_err(|_| M("unparseable DER"))?;
    if !rest.is_empty() {
        return Err(M("trailing data after certificate"));
    }
    if cert.version() != X509Version::V3 {
        return Err(M("not an X.509 v3 certificate"));
    }
    if cert.signature_algorithm.algorithm.to_id_string() != ED25519_OID {
        return Err(M("signature algorithm is not Ed25519"));
    }
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != ED25519_OID {
        return Err(M("public key is not Ed25519"));
    }
    let tls_key: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| M("bad key length"))?;
    cert.verify_signature(None)
        .map_err(|_| M("self-signature invalid"))?;
    strict_envelope(cert_der, cert.tbs_certificate.as_ref())?;
    if let Ok(Some(bc)) = cert.basic_constraints() {
        if bc.value.ca {
            return Err(M("CA certificates are not accepted"));
        }
    }
    let (nb, na) = (
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    );
    if nb < 0 || na < nb || (na - nb) as u64 > MAX_VALIDITY_SECS + 2 * CLOCK_SKEW {
        return Err(M("invalid validity period"));
    }
    if now + CLOCK_SKEW < nb as u64 {
        return Err(PkiError::NotYetValid);
    }
    if now > na as u64 {
        return Err(PkiError::Expired);
    }
    let oid = x509_parser::der_parser::oid::Oid::from(BINDING_OID).map_err(|_| M("oid"))?;
    let mut found = cert.extensions().iter().filter(|e| e.oid == oid);
    let ext = found.next().ok_or(PkiError::BadBinding)?;
    if found.next().is_some() {
        return Err(PkiError::BadBinding);
    }
    let b = Binding::decode(parse_der_octet_string(ext.value)?)?;
    if b.tls_key != tls_key {
        return Err(PkiError::BadBinding); // binding was made for a different transport key
    }
    if now + CLOCK_SKEW < b.not_before || now > b.not_after {
        return Err(PkiError::Expired);
    }
    if b.not_after > na as u64 {
        return Err(PkiError::BadBinding);
    }
    identity::verify_chain(&b.device_id, &b.identity_key, b.key_version, &b.chain)?;
    if !identity::verify(
        &b.identity_key,
        SigContext::TlsBinding,
        &b.message(),
        &b.sig,
    ) {
        return Err(PkiError::BadBinding);
    }
    Ok(PeerClaim {
        device_id: b.device_id,
        identity_key: b.identity_key,
        key_version: b.key_version,
        not_after: b.not_after,
    })
}

/// The bytes after the TBS must be exactly `AlgorithmIdentifier{Ed25519}`,
/// `BIT STRING(64-byte signature)` and nothing else. The parser is lenient
/// about some non-canonical encodings of these outer fields; we are not.
fn strict_envelope(der: &[u8], tbs: &[u8]) -> Result<(), PkiError> {
    const ALG: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    const BITSTR: [u8; 3] = [0x03, 0x41, 0x00];
    let start = (tbs.as_ptr() as usize)
        .checked_sub(der.as_ptr() as usize)
        .ok_or(PkiError::Malformed("layout"))?;
    let end = start + tbs.len();
    if der.get(end..end + 7) != Some(&ALG[..])
        || der.get(end + 7..end + 10) != Some(&BITSTR[..])
        || der.len() != end + 10 + 64
    {
        return Err(PkiError::Malformed("non-canonical certificate envelope"));
    }
    Ok(())
}

/// Source of truth for "is this key currently trusted?". Implemented over the
/// live trust store so revocations apply to the next handshake.
pub trait PeerPolicy: Send + Sync + fmt::Debug {
    fn standing(&self, id: &DeviceId, key: &[u8; 32]) -> PeerStanding;
}

pub struct StorePolicy(pub Arc<RwLock<TrustStore>>);
impl fmt::Debug for StorePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StorePolicy")
    }
}
impl PeerPolicy for StorePolicy {
    fn standing(&self, id: &DeviceId, key: &[u8; 32]) -> PeerStanding {
        // A poisoned lock means state may be inconsistent: fail closed.
        match self.0.read() {
            Ok(g) => g.standing(id, key),
            Err(_) => PeerStanding::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Peer must be Active in the trust store.
    Authenticated,
    /// Unknown (and previously revoked) peers may connect, but only to run
    /// the pairing protocol (separate ALPN).
    Pairing,
}

impl Mode {
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Mode::Authenticated => ALPN_OPERATIONAL,
            Mode::Pairing => ALPN_PAIRING,
        }
    }
}

fn decide(mode: Mode, s: &PeerStanding) -> Result<(), PkiError> {
    match (mode, s) {
        (_, PeerStanding::KeyMismatch) => Err(PkiError::KeyMismatch),
        (Mode::Authenticated, PeerStanding::Trusted { .. }) => Ok(()),
        (Mode::Authenticated, PeerStanding::Revoked) => Err(PkiError::Revoked),
        (Mode::Authenticated, PeerStanding::Unknown) => Err(PkiError::Untrusted),
        (Mode::Pairing, _) => Ok(()),
    }
}

/// The single trust decision point for both client and server roles.
pub struct GridVerifier {
    policy: Arc<dyn PeerPolicy>,
    mode: Mode,
    clock: Arc<dyn Clock>,
    audit: Option<Arc<dyn AuditSink>>,
    algs: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for GridVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GridVerifier")
            .field("mode", &self.mode)
            .finish()
    }
}

impl GridVerifier {
    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<PeerClaim, PkiError> {
        let now = self.clock.now();
        let result = (|| {
            if !intermediates.is_empty() {
                return Err(PkiError::Malformed("certificate chains are not accepted"));
            }
            let claim = extract_claim(end_entity.as_ref(), now)?;
            decide(
                self.mode,
                &self.policy.standing(&claim.device_id, &claim.identity_key),
            )?;
            Ok(claim)
        })();
        if let Some(a) = &self.audit {
            let ev = AuditEvent::new(
                now,
                "tls.peer_verify",
                if result.is_ok() {
                    Outcome::Allowed
                } else {
                    Outcome::Denied
                },
            );
            let ev = match &result {
                Ok(c) => ev.actor(c.device_id),
                Err(e) => ev.detail(&e.to_string()),
            };
            a.record(ev);
        }
        result
    }
}

fn reject(e: PkiError) -> rustls::Error {
    tracing::debug!(reason = %e, "peer certificate rejected");
    rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

impl ServerCertVerifier for GridVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>, // names are not identities in Grid
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ServerCertVerified::assertion())
            .map_err(reject)
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for GridVerifier {
    fn root_hint_subjects(&self) -> &[TlsDn] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)
            .map(|_| ClientCertVerified::assertion())
            .map_err(reject)
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

// ----------------------------------------------------------------- configs

pub struct TransportContext {
    pub policy: Arc<dyn PeerPolicy>,
    pub clock: Arc<dyn Clock>,
    pub audit: Option<Arc<dyn AuditSink>>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn verifier(ctx: &TransportContext, mode: Mode, p: &CryptoProvider) -> Arc<GridVerifier> {
    Arc::new(GridVerifier {
        policy: ctx.policy.clone(),
        mode,
        clock: ctx.clock.clone(),
        audit: ctx.audit.clone(),
        algs: p.signature_verification_algorithms,
    })
}

/// TLS 1.3 only, mutual authentication mandatory, no resumption, no 0-RTT.
pub fn build_server_config(
    cert: &GeneratedCert,
    ctx: &TransportContext,
    mode: Mode,
) -> Result<Arc<rustls::ServerConfig>, PkiError> {
    let p = provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::Config(e.to_string()))?
        .with_client_cert_verifier(verifier(ctx, mode, &p))
        .with_single_cert(vec![cert.cert()], cert.key())
        .map_err(|e| PkiError::Config(e.to_string()))?;
    cfg.alpn_protocols = vec![mode.alpn().to_vec()];
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

pub fn build_client_config(
    cert: &GeneratedCert,
    ctx: &TransportContext,
    mode: Mode,
) -> Result<Arc<rustls::ClientConfig>, PkiError> {
    let p = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PkiError::Config(e.to_string()))?
        .dangerous() // rustls' name for "custom verifier"; GridVerifier IS the verification
        .with_custom_certificate_verifier(verifier(ctx, mode, &p))
        .with_client_auth_cert(vec![cert.cert()], cert.key())
        .map_err(|e| PkiError::Config(e.to_string()))?;
    cfg.alpn_protocols = vec![mode.alpn().to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME).expect("static name is valid")
}

/// A peer whose certificate was verified **and** whose identity is Active in
/// the trust store *at the time of construction*. Only this module can create
/// one, so code holding an `AuthenticatedPeer` has a proof of authentication
/// (not of authorization; see `authorization::ops`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    device_id: DeviceId,
    identity_key: [u8; 32],
    key_version: u32,
    domains: Vec<DomainId>,
}

impl AuthenticatedPeer {
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }
    pub fn identity_key(&self) -> [u8; 32] {
        self.identity_key
    }
    pub fn key_version(&self) -> u32 {
        self.key_version
    }
    pub fn domains(&self) -> &[DomainId] {
        &self.domains
    }
    /// Re-derive from the certificate rustls handed back after the handshake.
    pub fn from_peer_certificates(
        certs: Option<&[CertificateDer<'static>]>,
        policy: &dyn PeerPolicy,
        clock: &dyn Clock,
    ) -> Result<Self, PkiError> {
        let certs = certs.ok_or(PkiError::Untrusted)?;
        if certs.len() != 1 {
            return Err(PkiError::Malformed("expected exactly one certificate"));
        }
        let c = extract_claim(certs[0].as_ref(), clock.now())?;
        match policy.standing(&c.device_id, &c.identity_key) {
            PeerStanding::Trusted { domains } => Ok(Self {
                device_id: c.device_id,
                identity_key: c.identity_key,
                key_version: c.key_version,
                domains,
            }),
            PeerStanding::Revoked => Err(PkiError::Revoked),
            PeerStanding::KeyMismatch => Err(PkiError::KeyMismatch),
            PeerStanding::Unknown => Err(PkiError::Untrusted),
        }
    }
    #[cfg(test)]
    pub(crate) fn for_tests(device_id: DeviceId, key: [u8; 32], domains: Vec<DomainId>) -> Self {
        Self {
            device_id,
            identity_key: key,
            key_version: 1,
            domains,
        }
    }
}

/// Claim of a peer in pairing mode (verified cryptographically, *not* trusted).
pub fn peer_claim(
    certs: Option<&[CertificateDer<'static>]>,
    clock: &dyn Clock,
) -> Result<PeerClaim, PkiError> {
    let certs = certs.ok_or(PkiError::Untrusted)?;
    if certs.len() != 1 {
        return Err(PkiError::Malformed("expected exactly one certificate"));
    }
    extract_claim(certs[0].as_ref(), clock.now())
}

#[cfg(test)]
mod tests;
