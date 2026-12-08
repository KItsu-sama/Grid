// Per-peer endpoint: addresses, keys, best-path selection.
//
// Pattern source: Tailscale wgengine/magicsock/endpoint.go:60-108.
//
// Key concepts replicated:
//   - endpoint struct: publicKey, discoKey, bestAddr, derpAddr (endpoint.go:70-90)
//   - setBestAddrLocked: update best path (endpoint.go:139-158)
//   - lastRecv / lastSend timestamps (endpoint.go:62-63)
//
// NOTE: Tailscale separates NodeKey (Curve25519, WireGuard) from DiscoKey
//   (Curve25519, nacl box). We keep both for future transport upgrade.

use std::net::SocketAddr;
use std::time::Instant;

use crate::pairing::identity::DeviceId;

/// A peer's endpoint: how to reach them and their keys.
///
/// Mirrors Tailscale's endpoint struct (endpoint.go:60-108).
#[derive(Debug, Clone)]
pub struct PeerEndpoint {
    /// The peer's Grid DeviceId (derived from their genesis Ed25519 key). Advertised addresses are hints only.
    pub device_id: DeviceId,
    /// The peer's Ed25519 public key (for auth/signature verification).
    pub public_key: [u8; 32],
    /// Optional X25519 disco key for encrypted path discovery.
    ///
    /// NOTE: Tailscale endpoint.disco (endpoint.go:80). Used for
    /// encrypted discovery pings (see disco/disco.go).
    pub disco_key: Option<[u8; 32]>,
    /// Best known direct UDP address.
    ///
    /// NOTE: Tailscale endpoint.bestAddr (endpoint.go:92). Mutate via
    /// set_best_addr only.
    pub best_addr: Option<SocketAddr>,
    /// DERP relay fallback address.
    ///
    /// NOTE: Tailscale endpoint.derpAddr (endpoint.go:90). Used when
    /// no direct path exists.
    pub derp_addr: Option<SocketAddr>,
    /// Last time we received any packet from this peer.
    pub last_recv: Option<Instant>,
    /// Last time we sent any packet to this peer.
    pub last_send: Option<Instant>,
    /// Whether this peer has expired (trust revoked).
    pub expired: bool,
}

impl PeerEndpoint {
    pub fn new(device_id: DeviceId, public_key: [u8; 32]) -> Self {
        Self {
            device_id,
            public_key,
            disco_key: None,
            best_addr: None,
            derp_addr: None,
            last_recv: None,
            last_send: None,
            expired: false,
        }
    }

    /// Set the best known direct address.
    ///
    /// Matches Tailscale setBestAddrLocked (endpoint.go:139-158).
    pub fn set_best_addr(&mut self, addr: SocketAddr) {
        if self.best_addr != Some(addr) {
            tracing::debug!(
                peer = self.device_id.short(),
                "new best addr: {}",
                addr
            );
            self.best_addr = Some(addr);
        }
    }

    /// Record a received packet.
    pub fn note_recv(&mut self) {
        self.last_recv = Some(Instant::now());
    }

    /// Record a sent packet.
    pub fn note_send(&mut self) {
        self.last_send = Some(Instant::now());
    }

    /// The address to send to: best direct, else DERP relay.
    pub fn send_addr(&self) -> Option<SocketAddr> {
        self.best_addr.or(self.derp_addr)
    }

    /// Whether we have a direct (non-relay) path.
    pub fn has_direct_path(&self) -> bool {
        self.best_addr.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::test_identity;

    #[test]
    fn best_addr_selection() {
        let id = test_identity("peer");
        let mut ep = PeerEndpoint::new(id.device_id(), id.public_key());
        assert!(ep.send_addr().is_none());

        let relay: SocketAddr = "1.2.3.4:3478".parse().unwrap();
        ep.derp_addr = Some(relay);
        assert_eq!(ep.send_addr(), Some(relay));
        assert!(!ep.has_direct_path());

        let direct: SocketAddr = "192.168.1.5:51820".parse().unwrap();
        ep.set_best_addr(direct);
        assert_eq!(ep.send_addr(), Some(direct));
        assert!(ep.has_direct_path());
    }
}