// Heartbeat: track peer availability.
//
// Pattern source:
//   - Tailscale wgengine/magicsock/endpoint.go (heartbeat, lastRecv)
//   - Config from temp.rb: [heartbeat] interval=5s, timeout=15s
//
// The HeartbeatTracker monitors which peers are currently reachable.
// Feeds ConnectionState transitions (network/connection.rs).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::network::tls::AuthenticatedPeer;
use crate::pairing::identity::DeviceId;

/// Tracks last-seen time per peer and answers online/offline queries.
pub struct HeartbeatTracker {
    last_seen: HashMap<DeviceId, Instant>,
    interval: Duration,
    timeout: Duration,
}

impl HeartbeatTracker {
    pub fn new(interval: Duration, timeout: Duration) -> Self {
        Self {
            last_seen: HashMap::new(),
            interval,
            timeout,
        }
    }

    /// Record that we heard from a peer. Takes proof of authentication so an
    /// unauthenticated packet (spoofed source, forged id) can never mark a
    /// device "online".
    pub fn record(&mut self, peer: &AuthenticatedPeer) {
        self.last_seen.insert(peer.device_id(), Instant::now());
    }

    /// Whether the peer is currently online.
    pub fn is_online(&self, id: &DeviceId) -> bool {
        self.last_seen
            .get(id)
            .is_some_and(|t| t.elapsed() < self.timeout)
    }

    /// Whether the peer is offline (timed out or unknown).
    pub fn is_offline(&self, id: &DeviceId) -> bool {
        !self.is_online(id)
    }

    /// Seconds since we last heard from the peer, if ever.
    pub fn last_seen_secs(&self, id: &DeviceId) -> Option<u64> {
        self.last_seen.get(id).map(|t| t.elapsed().as_secs())
    }

    /// All currently-online peer IDs.
    pub fn online_peers(&self) -> Vec<DeviceId> {
        self.last_seen
            .iter()
            .filter(|(_, t)| t.elapsed() < self.timeout)
            .map(|(id, _)| *id)
            .collect()
    }

    /// The configured heartbeat interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// The configured heartbeat timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::test_identity;

    #[test]
    fn online_then_offline() {
        let ident = test_identity("p");
        let id = ident.device_id();
        let ap = AuthenticatedPeer::for_tests(id, ident.public_key(), vec![]);
        let mut hb = HeartbeatTracker::new(
            Duration::from_secs(5),
            Duration::from_millis(10),
        );
        assert!(hb.is_offline(&id));

        hb.record(&ap);
        assert!(hb.is_online(&id));
        assert_eq!(hb.online_peers().len(), 1);

        std::thread::sleep(Duration::from_millis(20));
        assert!(hb.is_offline(&id));
    }
}