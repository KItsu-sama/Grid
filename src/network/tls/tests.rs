use super::*;
use crate::pairing::identity::Identity;

const TEST_NOW: u64 = 1_800_000_000;

#[test]
fn generated_certificate_proves_its_grid_identity() {
    let identity = Identity::generate_default().unwrap();
    let cert = generate_certificate(&identity, TEST_NOW, DEFAULT_VALIDITY_SECS).unwrap();

    let claim = extract_claim(&cert.cert_der, TEST_NOW).unwrap();
    assert_eq!(claim.device_id, identity.device_id());
    assert_eq!(claim.identity_key, identity.public_key());
    assert_eq!(claim.key_version, identity.key_version());
    assert_eq!(claim.not_after, cert.not_after);
}

#[test]
fn certificate_tampering_is_rejected() {
    let identity = Identity::generate_default().unwrap();
    let cert = generate_certificate(&identity, TEST_NOW, DEFAULT_VALIDITY_SECS).unwrap();
    let mut der = cert.cert_der;
    let last = der.len() - 1;
    der[last] ^= 1;

    assert!(extract_claim(&der, TEST_NOW).is_err());
}

#[test]
fn certificate_expiry_is_enforced() {
    let identity = Identity::generate_default().unwrap();
    let cert = generate_certificate(&identity, TEST_NOW, 3_600).unwrap();

    assert!(matches!(
        extract_claim(&cert.cert_der, cert.not_after + 1),
        Err(PkiError::Expired)
    ));
}
