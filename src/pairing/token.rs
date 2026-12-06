//! Temporary pairing tokens for QR and manual-code enrollment.

use crate::crypto::{self, Transcript};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const QR_TOKEN_LEN: usize = 16;
pub const CODE_TOKEN_LEN: usize = 5;
pub const MAX_TOKEN_TTL: u64 = 600;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed pairing payload")]
    Malformed,
}

#[derive(Clone)]
pub struct PairingToken {
    bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PairingToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PairingToken(id={})", hex::encode(self.id()))
    }
}

impl PairingToken {
    pub fn generate_qr() -> Self {
        Self {
            bytes: Zeroizing::new(crate::crypto::random_array::<QR_TOKEN_LEN>().to_vec()),
        }
    }

    pub fn generate_code() -> Self {
        Self {
            bytes: Zeroizing::new(crate::crypto::random_array::<CODE_TOKEN_LEN>().to_vec()),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() != QR_TOKEN_LEN && bytes.len() != CODE_TOKEN_LEN {
            return Err(TokenError::Malformed);
        }
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub fn id(&self) -> [u8; 8] {
        crypto::sha256(&self.bytes)[..8]
            .try_into()
            .unwrap_or([0; 8])
    }

    pub fn is_short(&self) -> bool {
        self.bytes.len() == CODE_TOKEN_LEN
    }

    pub fn mac(&self, role: u8, transcript_hash: &[u8; 32]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.bytes)
            .expect("HMAC accepts any key length");
        mac.update(
            &Transcript::new("grid/v1/token-proof")
                .field(&[role])
                .field(transcript_hash)
                .into_bytes(),
        );
        mac.finalize().into_bytes().into()
    }

    pub fn verify_mac(&self, role: u8, transcript_hash: &[u8; 32], mac: &[u8; 32]) -> bool {
        crypto::ct_eq(&self.mac(role, transcript_hash), mac)
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(base32_encode(&self.bytes))
    }

    pub fn decode(value: &str) -> Result<Self, TokenError> {
        Self::from_bytes(&base32_decode(value)?)
    }

    pub fn display_code(&self) -> Zeroizing<String> {
        let encoded = self.encode();
        if self.is_short() {
            Zeroizing::new(format!("{}-{}", &encoded[..4], &encoded[4..]))
        } else {
            encoded
        }
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(&self.id()[..4])
    }
}

fn base32_encode(bytes: &[u8]) -> String {
    let (mut out, mut accumulator, mut bits) = (String::new(), 0u32, 0u32);
    for byte in bytes {
        accumulator = (accumulator << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((accumulator >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((accumulator << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(value: &str) -> Result<Vec<u8>, TokenError> {
    if value.len() > 64 {
        return Err(TokenError::Malformed);
    }
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for character in value.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        let character = match character.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let digit = ALPHABET
            .iter()
            .position(|alphabet| *alphabet as char == character)
            .ok_or(TokenError::Malformed)? as u32;
        accumulator = (accumulator << 5) | digit;
        bits += 5;
        if bits >= 8 {
            out.push((accumulator >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_roundtrip() {
        for token in [PairingToken::generate_code(), PairingToken::generate_qr()] {
            let decoded = PairingToken::decode(&token.encode()).unwrap();
            assert_eq!(decoded.id(), token.id());
        }
    }

    #[test]
    fn tokens_are_random_and_debug_hides_value() {
        let (left, right) = (PairingToken::generate_qr(), PairingToken::generate_qr());
        assert_ne!(left.id(), right.id());
        assert!(!format!("{left:?}").contains(left.encode().as_str()));
    }

    #[test]
    fn mac_binds_role_and_transcript() {
        let token = PairingToken::generate_qr();
        let transcript = [7u8; 32];
        let mac = token.mac(0, &transcript);
        assert!(token.verify_mac(0, &transcript, &mac));
        assert!(!token.verify_mac(1, &transcript, &mac));
        assert!(!token.verify_mac(0, &[8u8; 32], &mac));
    }
}
