// network: Live connections to peers (separate from pairing).
pub mod connection;
pub mod heartbeat;
pub mod peer;
pub mod protocol;
pub mod tls;
// pub mod tests;

pub use connection::Connection;
pub use heartbeat::HeartbeatTracker;
pub use peer::PeerEndpoint;

// NOTE: ConnectionState: Offline -> Discovering -> Connecting -> Connected
//   -> Reconnecting -> (loop).
// TODO: connection manager handling state + reconnects.
// NOTE: Study Tailscale wgengine/magicsock/magicsock.go for connection mgmt.
// NOTE: Study Syncthing lib/connections/service.go for dial/accept patterns.