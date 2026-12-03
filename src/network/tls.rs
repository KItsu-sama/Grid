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

use ed25519_dalek::SigningKey;
use rand::RngExt;

/// Generate a self-signed certificate body (DER) + key from an Ed25519 key.
///
/// NOTE: Syncthing tlsutil.go:124-128 uses ed25519.GenerateKey + x509.
///   In Rust, we use ed25519-dalek for keys and rcgen (TODO) for x509.
///   For now, return the raw key material; x509 wrapping is TODO.
pub struct GeneratedCert {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

/// Generate a new Ed25519-backed certificate.
///
/// TODO: Use rcgen to produce a proper self-signed x509 cert:
///   let cert = rcgen::generate_simple_self_signed(vec![common_name])?;
///   Serialize cert.cert.der() and cert.key_pair.serialize_der().
pub fn generate_certificate(common_name: &str) -> std::io::Result<GeneratedCert> {
    let key_bytes: [u8; 32] = rand::rng().random();
    let signing = SigningKey::from_bytes(&key_bytes);

    // NOTE: Without rcgen, we return placeholder DER. The real x509
    // wrapping requires the rcgen crate (add to Cargo.toml).
    let _ = common_name;
    Ok(GeneratedCert {
        cert_der: signing.verifying_key().as_bytes().to_vec(),
        key_der: signing.to_bytes().to_vec(),
    })
}

/// Save a certificate + key to PEM files.
///
/// Matches Syncthing NewCertificate (tlsutil.go:173-202):
///   - cert file: default permissions
///   - key file: 0600 (owner-only)
///
/// TODO: PEM-encode via pem crate. For now, write raw bytes.
pub fn save_certificate(
    cert_path: &str,
    key_path: &str,
    cert: &GeneratedCert,
) -> std::io::Result<()> {
    std::fs::write(cert_path, &cert.cert_der)?;
    // NOTE: 0600 on Unix; TODO: set restrictive permissions.
    std::fs::write(key_path, &cert.key_der)?;
    Ok(())
}

/// TLS configuration constants (from Syncthing tlsutil.go:46-72).
///
/// TODO: Build rustls::ClientConfig / ServerConfig with these.
pub mod tls_config {
    /// Minimum TLS version: 1.2 (Syncthing tlsutil.go:94).
    pub const MIN_VERSION: u16 = 0x0303; // TLS 1.2

    /// Preferred cipher suites (Syncthing tlsutil.go:46-72).
    /// NOTE: rustls uses a different API; this is a reference list.
    pub const CIPHER_SUITES: &[&str] = &[
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    ];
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
}