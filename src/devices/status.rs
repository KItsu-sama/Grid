// Device state enums.
//
// Source: temp.rb "Suggested device states" (lines 57-80).
//
// These three enums are independent: PairingState is persistent trust,
// ConnectionState is runtime reachability, SyncState is per-transfer.

use serde::{Deserialize, Serialize};

/// Persistent trust lifecycle for a device.
///
///   Unpaired -> Discovered -> PairingRequest -> PendingApproval -> Paired
///   -> Revoked
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairingState {
    /// Device has no Grid membership.
    Unpaired,
    /// Another Grid device has been found (discovery/discovery.rs).
    Discovered,
    /// Identity exchange and authentication in progress.
    PairingRequest,
    /// Root or authorized administrator reviews request.
    PendingApproval,
    /// Trusted device: persistent identity and permissions registered.
    Paired,
    /// Trust credentials invalidated; future access denied.
    Revoked,
    Expired,
    Rejected,
    Authenticated,
}

/// Runtime connection state (changes independently of pairing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Offline,
    Discovering,
    Connecting,
    Connected,
    Reconnecting,
}

/// Per-file-transfer sync state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncState {
    Idle,
    Checking,
    Downloading,
    Verifying,
    Applying,
    Failed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_serialize() {
        let s = serde_json::to_string(&PairingState::PendingApproval).unwrap();
        assert_eq!(s, "\"PendingApproval\"");
        let c = serde_json::to_string(&ConnectionState::Reconnecting).unwrap();
        assert_eq!(c, "\"Reconnecting\"");
    }
}