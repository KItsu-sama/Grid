// TLS setup (rustls) using Ed25519 device certs.
//
// Pattern source: Syncthing lib/tlsutil/tlsutil.go (full file, 300 lines).
//
// Key concepts:
//   - generateCertificate: Ed25519 for sync, ECDSA for browser (tlsutil.go:107-131)
//   - NewCertificate: save PEM cert+key to disk with 0600 (tlsutil.go:173-202)
//   - SecureDefaultWithTLS12: cipher suite config (tlsutil.go:87-105)
//
// NOTE: Full rustls integration is TODO. This file defines the interface
//   and the cert-generation logic adapted from Syncthing.

/// Generate a self-signed certificate body (DER) + key from an Ed25519 key.
///
/// NOTE: Syncthing tlsutil.go:124-128 uses ed25519.GenerateKey + x509.
///   In Rust, we use ed25519-dalek for keys and rcgen (TODO) for x509.
///   For now, return the raw key material; x509 wrapping is TODO.
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation failed")]
    Generation,
    #[error("certificate or private key file is invalid")]
    InvalidMaterial,
    #[error("certificate is not currently valid")]
    InvalidValidity,
    #[error("certificate and Grid identity do not match")]
    IdentityMismatch,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("secure storage error: {0}")]
    Storage(#[from] crate::storage::secure_file::StorageError),
}

pub struct GeneratedCert {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    device_id: crate::pairing::identity::DeviceId,
    public_key: [u8; 32],
}

impl AuthenticatedPeer {
    pub fn new(device_id: crate::pairing::identity::DeviceId, public_key: [u8; 32]) -> Self {
        Self {
            device_id,
            public_key,
        }
    }

    pub fn device_id(&self) -> crate::pairing::identity::DeviceId {
        self.device_id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
}

impl std::fmt::Debug for GeneratedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedCert")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_der_len", &self.key_der.len())
            .finish()
    }
}

/// Generate a short-lived, self-signed Ed25519 TLS certificate.
///
/// The Grid Device ID is bound by the caller and independently verified in
/// the pairing/trust store. This certificate proves possession of the transport key,
/// not by itself authorization to access Grid.
pub fn generate_certificate(common_name: &str) -> Result<GeneratedCert, TlsError> {
    if common_name.is_empty() || common_name.len() > 128 {
        return Err(TlsError::InvalidMaterial);
    }
    let mut params = CertificateParams::new(vec![common_name.to_owned()]);
    params.alg = &PKCS_ED25519;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TlsError::Generation)?;
    params.not_before = time::OffsetDateTime::from_unix_timestamp(now.as_secs() as i64 - 300)
        .map_err(|_| TlsError::Generation)?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(now.as_secs() as i64 + 30 * 86400)
        .map_err(|_| TlsError::Generation)?;
    params.serial_number = Some(SerialNumber::from(now.as_nanos() as u64));

    let key_pair = KeyPair::generate(&PKCS_ED25519).map_err(|_| TlsError::Generation)?;
    params.key_pair = Some(key_pair);
    let cert = Certificate::from_params(params).map_err(|_| TlsError::Generation)?;
    let cert_der = cert.serialize_der().map_err(|_| TlsError::Generation)?;
    let key_der = cert.serialize_private_key_der();
    Ok(GeneratedCert { cert_der, key_der })
}

pub fn load_certificate(path: impl AsRef<Path>) -> Result<Vec<u8>, TlsError> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"-----BEGIN CERTIFICATE-----") {
        let pem = pem::parse(bytes).map_err(|_| TlsError::InvalidMaterial)?;
        Ok(pem.contents().to_vec())
    } else {
        Ok(bytes)
    }
}

pub fn save_certificate(path: impl AsRef<Path>, cert_der: &[u8]) -> Result<(), TlsError> {
    let pem = pem::Pem::new("CERTIFICATE", cert_der);
    let text = pem::encode(&pem);
    crate::storage::secure_file::atomic_write(path.as_ref(), text.as_bytes(), false)?;
    Ok(())
}

pub fn load_private_key(path: impl AsRef<Path>) -> Result<Vec<u8>, TlsError> {
    let bytes = crate::storage::secure_file::read_private(path.as_ref())?;
    if bytes.starts_with(b"-----BEGIN PRIVATE KEY-----") {
        let pem = pem::parse(bytes).map_err(|_| TlsError::InvalidMaterial)?;
        Ok(pem.contents().to_vec())
    } else {
        Ok(bytes.to_vec())
    }
}

pub fn save_private_key(path: impl AsRef<Path>, key_der: &[u8]) -> Result<(), TlsError> {
    let pem = pem::Pem::new("PRIVATE KEY", key_der);
    let text = pem::encode(&pem);
    crate::storage::secure_file::atomic_write(path.as_ref(), text.as_bytes(), true)?;
    Ok(())
}

fn tls13_builder() -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
}

pub fn build_client_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<ClientConfig, TlsError> {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    Ok(tls13_builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)?)
}

pub fn build_server_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    verifier: Arc<dyn ClientCertVerifier>,
) -> Result<ServerConfig, TlsError> {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    Ok(
        ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert], key)?,
    )
}

pub mod tls_config {
    pub const MIN_VERSION: u16 = 0x0304;
    pub const CERTIFICATE_RENEWAL_SECONDS: u64 = 30 * 86400;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_certs() {
        let a = generate_certificate("device-a").unwrap();
        let b = generate_certificate("device-b").unwrap();
        assert_ne!(a.key_der, b.key_der);
    }

    #[test]
    fn private_key_is_saved_and_loaded_through_private_storage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let key = generate_certificate("device-a").unwrap().key_der;

        save_private_key(&path, &key).unwrap();
        assert_eq!(load_private_key(&path).unwrap(), key);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
