// Connection management: dial, accept, lifecycle, reconnect.
//
// Pattern sources:
//   - Syncthing lib/connections/service.go (connection lifecycle)
//   - Tailscale wgengine/magicsock/magicsock.go (conn state, ReSTUN)
//
// Key concepts:
//   - ConnectionState state machine (devices/status.rs)
//   - Heartbeat tracking (network/heartbeat.rs)
//   - Reconnect on timeout

use std::time::{Duration, Instant};

use crate::devices::status::ConnectionState;
use crate::network::tls::AuthenticatedPeer;

use super::peer::PeerEndpoint;

/// A live (or pending) connection to a peer.
///
/// Combines the endpoint info with runtime connection state.
/// NOTE: Syncthing connections/service.go manages many of these;
///   Tailscale magicsock.go Conn manages per-peer state similarly.
pub struct Connection {
    pub peer: PeerEndpoint,
    pub state: ConnectionState,
    pub last_heartbeat: Option<Instant>,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub connect_attempts: u32,
}

impl Connection {
    pub fn new(peer: PeerEndpoint) -> Self {
        Self {
            peer,
            state: ConnectionState::Offline,
            last_heartbeat: None,
            heartbeat_interval: Duration::from_secs(5),
            heartbeat_timeout: Duration::from_secs(15),
            connect_attempts: 0,
        }
    }

    /// Create with custom heartbeat config (from config [heartbeat]).
    pub fn with_heartbeat(mut self, interval: Duration, timeout: Duration) -> Self {
        self.heartbeat_interval = interval;
        self.heartbeat_timeout = timeout;
        self
    }

    /// Begin connecting.
    pub fn connect(&mut self) {
        self.state = ConnectionState::Connecting;
        self.connect_attempts += 1;
        tracing::debug!(
            peer = hex::encode(&self.peer.device_id[..4]),
            attempt = self.connect_attempts,
            "connecting"
        );
    }

    /// Connection established.
    pub fn on_connected(&mut self, auth: &AuthenticatedPeer) -> bool {
        if auth.device_id() != self.peer.device_id
            || auth.public_key() != self.peer.public_key
            || self.peer.expired
        {
            self.state = ConnectionState::Offline;
            return false;
        }
        self.state = ConnectionState::Connected;
        self.last_heartbeat = Some(Instant::now());
        self.connect_attempts = 0;
        true
    }

    /// Connection lost; schedule reconnect.
    pub fn on_disconnect(&mut self) {
        self.state = ConnectionState::Reconnecting;
    }

    /// Record a heartbeat received from the peer.
    pub fn heartbeat(&mut self) {
        self.last_heartbeat = Some(Instant::now());
    }

    /// Whether the peer is still alive (heartbeat within timeout).
    pub fn is_alive(&self) -> bool {
        self.last_heartbeat
            .is_some_and(|t| t.elapsed() < self.heartbeat_timeout)
    }

    /// Whether we should attempt a reconnect.
    pub fn should_reconnect(&self) -> bool {
        self.state == ConnectionState::Reconnecting
    }

    /// Whether a heartbeat should be sent now.
    pub fn should_send_heartbeat(&self) -> bool {
        self.state == ConnectionState::Connected
            && self
                .last_heartbeat
                .is_none_or(|t| t.elapsed() >= self.heartbeat_interval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::Identity;

    fn test_conn() -> Connection {
        let id = Identity::generate();
        let ep = PeerEndpoint::new(id.device_id(), id.public_bytes());
        Connection::new(ep)
    }

    #[test]
    fn lifecycle() {
        let mut c = test_conn();
        assert_eq!(c.state, ConnectionState::Offline);

        c.connect();
        assert_eq!(c.state, ConnectionState::Connecting);
        assert_eq!(c.connect_attempts, 1);

        let id = c.peer.device_id;
        let key = c.peer.public_key;
        assert!(c.on_connected(&AuthenticatedPeer::new(id, key)));
        assert_eq!(c.state, ConnectionState::Connected);
        assert!(c.is_alive());

        c.on_disconnect();
        assert_eq!(c.state, ConnectionState::Reconnecting);
        assert!(c.should_reconnect());
    }

    #[test]
    fn heartbeat_timeout() {
        let mut c = test_conn().with_heartbeat(Duration::from_secs(5), Duration::from_millis(10));
        let id = c.peer.device_id;
        let key = c.peer.public_key;
        c.on_connected(&AuthenticatedPeer::new(id, key));
        assert!(c.is_alive());
        std::thread::sleep(Duration::from_millis(20));
        assert!(!c.is_alive());
    }

    #[test]
    fn wrong_authenticated_peer_cannot_connect() {
        let mut c = test_conn();
        let other = Identity::generate();
        assert!(!c.on_connected(&AuthenticatedPeer::new(
            other.device_id(),
            other.public_bytes()
        )));
        assert_eq!(c.state, ConnectionState::Offline);
    }
}
