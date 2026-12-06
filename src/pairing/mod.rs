// pairing: Establish trust between devices.
pub mod approval;
pub mod code;
pub mod handshake;
pub mod identity;
pub mod manager;
pub mod qr;
pub mod ratelimit;
pub mod revocation;
pub mod state;
pub mod token;
pub mod trust;
pub mod wire;

pub use identity::{DeviceId, Identity, verify_signature};
pub use trust::TrustStore;

// NOTE: PairingState lifecycle:
//   Unpaired -> Discovered -> PairingRequest -> PendingApproval -> Paired
//   -> Revoked
// TODO: implement manager driving this state machine.
// NOTE: Study Syncthing lib/tlsutil/tlsutil.go (Ed25519 cert gen) +
//   lib/protocol/deviceid.go (DeviceID = SHA256 of pubkey).
// NOTE: Study Tailscale types/key/tl.go (Ed25519 TLPrivate/TLPublic).
