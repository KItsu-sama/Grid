//! Temporary pairing tokens (QR payloads and short manual codes).
//!
//! A token is a *proof of physical/out-of-band access*, never an identity and
//! never a credential for anything but one pairing attempt:
//!
//! * generated from the OS CSPRNG (QR: 128 bit; manual code: 40 bit, so it is
//!   only ever accepted inside an already-encrypted channel, with a 3-attempt
//!   limit and a short TTL);
//! * never sent: peers exchange a *fingerprint* (`token_id`) to find it and a
//!   keyed MAC over the session transcript to prove they know it;
//! * single use and session-bound; burned on first use, on failure, or expiry;
//! * only a fingerprint is ever logged;
//! * scanning/entering it can never approve a device by itself.

use crate::crypto::{self, Transcript, random_array};
use crate::pairing::identity::DeviceId;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::SocketAddr;
use zeroize::Zeroizing;

pub const QR_TOKEN_LEN: usize = 16;
pub const CODE_TOKEN_LEN: usize = 5;
pub const MAX_TOKEN_TTL: u64 = 600;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford: no I L O U

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed pairing payload")]
    Malformed,
    #[error("pairing payload expired")]
    Expired,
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
            bytes: Zeroizing::new(random_array::<QR_TOKEN_LEN>().to_vec()),
        }
    }
    pub fn generate_code() -> Self {
        Self {
            bytes: Zeroizing::new(random_array::<CODE_TOKEN_LEN>().to_vec()),
        }
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, TokenError> {
        if b.len() != QR_TOKEN_LEN && b.len() != CODE_TOKEN_LEN {
            return Err(TokenError::Malformed);
        }
        Ok(Self {
            bytes: Zeroizing::new(b.to_vec()),
        })
    }
    /// Non-secret lookup handle: first 8 bytes of SHA-256(token).
    pub fn id(&self) -> [u8; 8] {
        let h = crypto::sha256(&self.bytes);
        h[..8].try_into().unwrap_or([0; 8])
    }
    pub fn is_short(&self) -> bool {
        self.bytes.len() == CODE_TOKEN_LEN
    }
    /// HMAC-SHA256 over a transcript hash; `role` prevents reflecting a
    /// peer's MAC back at it.
    pub fn mac(&self, role: u8, transcript_hash: &[u8; 32]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.bytes)
            .expect("hmac accepts any key length");
        m.update(
            &Transcript::new("grid/v1/token-proof")
                .field(&[role])
                .field(transcript_hash)
                .into_bytes(),
        );
        m.finalize().into_bytes().into()
    }
    pub fn verify_mac(&self, role: u8, transcript_hash: &[u8; 32], mac: &[u8; 32]) -> bool {
        crypto::ct_eq(&self.mac(role, transcript_hash), mac)
    }
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(b32_encode(&self.bytes))
    }
    pub fn decode(s: &str) -> Result<Self, TokenError> {
        let b = b32_decode(s)?;
        Self::from_bytes(&b)
    }
    /// `ABCD-EFGH` for the 40-bit manual code.
    pub fn display_code(&self) -> Zeroizing<String> {
        let e = self.encode();
        Zeroizing::new(if self.is_short() {
            format!("{}-{}", &e[..4], &e[4..])
        } else {
            e.to_string()
        })
    }
    /// Safe to log.
    pub fn fingerprint(&self) -> String {
        hex::encode(&self.id()[..4])
    }
}

fn b32_encode(data: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn b32_decode(s: &str) -> Result<Vec<u8>, TokenError> {
    if s.len() > 64 {
        return Err(TokenError::Malformed);
    }
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = ALPHABET
            .iter()
            .position(|a| *a as char == c)
            .ok_or(TokenError::Malformed)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((acc >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- QR payload

/// `grid://pair?v=1&d=<device id>&k=<identity key>&a=<ip:port>&t=<token>&x=<expiry>`
///
/// Carries the responder's *public* identity (so the scanner can pin it
/// before any network contact: a LAN attacker cannot substitute itself) and
/// the temporary token. Never a private key. Never sufficient to approve.
pub struct QrPayload {
    pub device_id: DeviceId,
    pub identity_key: [u8; 32],
    pub addr: SocketAddr,
    pub token: PairingToken,
    pub expires: u64,
}

impl QrPayload {
    pub fn new(
        device_id: DeviceId,
        identity_key: [u8; 32],
        addr: SocketAddr,
        token: PairingToken,
        expires: u64,
    ) -> Self {
        Self {
            device_id,
            identity_key,
            addr,
            token,
            expires,
        }
    }

    pub fn to_uri(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "grid://pair?v=1&d={}&k={}&a={}&t={}&x={}",
            self.device_id,
            hex::encode(self.identity_key),
            self.addr,
            self.token.encode().as_str(),
            self.expires
        ))
    }

    /// Strict parser: exact scheme/host, known keys only, no duplicates,
    /// bounded length, `device_id` must be derived from the key, expiry
    /// enforced and capped.
    pub fn parse(uri: &str, now: u64) -> Result<Self, TokenError> {
        use TokenError::Malformed as M;
        if uri.len() > 400 {
            return Err(M);
        }
        let rest = uri.strip_prefix("grid://pair?").ok_or(M)?;
        let (mut v, mut d, mut k, mut a, mut t, mut x) = (None, None, None, None, None, None);
        for kv in rest.split('&') {
            let (key, val) = kv.split_once('=').ok_or(M)?;
            let slot = match key {
                "v" => &mut v,
                "d" => &mut d,
                "k" => &mut k,
                "a" => &mut a,
                "t" => &mut t,
                "x" => &mut x,
                _ => return Err(M),
            };
            if slot.replace(val).is_some() {
                return Err(M);
            }
        }
        if v != Some("1") {
            return Err(M);
        }
        let device_id: DeviceId = d.ok_or(M)?.parse().map_err(|_| M)?;
        let kb = hex::decode(k.ok_or(M)?).map_err(|_| M)?;
        let identity_key: [u8; 32] = kb.try_into().map_err(|_| M)?;
        if DeviceId::from_genesis_key(&identity_key) != device_id {
            return Err(M);
        }
        let addr: SocketAddr = a.ok_or(M)?.parse().map_err(|_| M)?;
        let token = PairingToken::decode(t.ok_or(M)?)?;
        if token.is_short() {
            return Err(M);
        }
        let expires: u64 = x.ok_or(M)?.parse().map_err(|_| M)?;
        if now >= expires {
            return Err(TokenError::Expired);
        }
        if expires > now + MAX_TOKEN_TTL {
            return Err(M);
        }
        Ok(Self {
            device_id,
            identity_key,
            addr,
            token,
            expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::test_identity;

    #[test]
    fn base32_roundtrip_and_ambiguous_chars() {
        for n in [5usize, 16] {
            let t = PairingToken::from_bytes(&random_array::<16>()[..n]).unwrap();
            assert_eq!(PairingToken::decode(&t.encode()).unwrap().bytes, t.bytes);
            assert_eq!(
                PairingToken::decode(&t.display_code()).unwrap().bytes,
                t.bytes
            );
        }
        let t = PairingToken::from_bytes(&[0, 0, 0, 0, 0]).unwrap();
        assert_eq!(PairingToken::decode("0000-0000").unwrap().bytes, t.bytes);
        assert_eq!(PairingToken::decode("oooo-oooo").unwrap().bytes, t.bytes); // O -> 0
        assert!(PairingToken::decode("UUUU-UUUU").is_err());
        assert!(PairingToken::decode(&"A".repeat(100)).is_err());
    }

    #[test]
    fn tokens_are_random_and_debug_hides_value() {
        let (a, b) = (PairingToken::generate_qr(), PairingToken::generate_qr());
        assert_ne!(a.id(), b.id());
        let enc = a.encode();
        assert!(!format!("{a:?}").contains(enc.as_str()));
    }

    #[test]
    fn mac_binds_role_and_transcript() {
        let t = PairingToken::generate_qr();
        let (h1, h2) = ([1u8; 32], [2u8; 32]);
        let m = t.mac(0, &h1);
        assert!(t.verify_mac(0, &h1, &m));
        assert!(!t.verify_mac(1, &h1, &m), "no reflection across roles");
        assert!(!t.verify_mac(0, &h2, &m), "no replay across sessions");
        assert!(!PairingToken::generate_qr().verify_mac(0, &h1, &m));
    }

    fn payload(now: u64) -> (QrPayload, String) {
        let id = test_identity("a");
        let p = QrPayload::new(
            id.device_id(),
            id.public_key(),
            "192.168.1.5:4000".parse().unwrap(),
            PairingToken::generate_qr(),
            now + 300,
        );
        let uri = p.to_uri().to_string();
        (p, uri)
    }

    #[test]
    fn qr_roundtrip_has_no_secret_and_is_strict() {
        let (p, uri) = payload(1000);
        let back = QrPayload::parse(&uri, 1000).unwrap();
        assert_eq!(back.device_id, p.device_id);
        assert_eq!(back.token.id(), p.token.id());
        assert!(!uri.contains("PRIVATE"));
        // expiry, ttl cap, unknown/duplicate keys, truncation, wrong scheme
        assert_eq!(
            QrPayload::parse(&uri, 1300).err(),
            Some(TokenError::Expired)
        );
        assert!(QrPayload::parse(&uri, 100).is_err()); // expires too far in the future
        assert!(QrPayload::parse(&format!("{uri}&evil=1"), 1000).is_err());
        assert!(QrPayload::parse(&format!("{uri}&v=1"), 1000).is_err());
        assert!(QrPayload::parse(&uri.replace("grid://", "http://"), 1000).is_err());
        assert!(QrPayload::parse(&uri[..uri.len() - 5], 1000).is_err());
        assert!(QrPayload::parse(&"x".repeat(1000), 1000).is_err());
    }

    #[test]
    fn qr_with_mismatched_device_id_rejected() {
        let (_, uri) = payload(1000);
        let other = test_identity("other");
        let bad = uri.replacen(
            &uri[uri.find("d=").unwrap() + 2..uri.find("&k=").unwrap()],
            &other.device_id().to_string(),
            1,
        );
        assert!(QrPayload::parse(&bad, 1000).is_err());
    }

    #[test]
    fn short_codes_are_not_accepted_in_qr() {
        let id = test_identity("a");
        let p = QrPayload::new(
            id.device_id(),
            id.public_key(),
            "10.0.0.1:1".parse().unwrap(),
            PairingToken::generate_code(),
            1300,
        );
        assert!(QrPayload::parse(&p.to_uri(), 1000).is_err());
    }
}
