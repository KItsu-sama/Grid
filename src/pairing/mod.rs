// pairing: establish and maintain trust between devices.
//
// Layering (each layer is a separate security decision):
//   discovery  -> untrusted hints only
//   network    -> authenticates a *transport peer* (mTLS, Grid identity binding)
//   pairing    -> turns an authenticated-but-unknown peer into a trusted one,
//                 only after a human verified the SAS and approved
//   authorization -> decides what a trusted peer may do, per request
//
// Design diagram and wire protocol: docs/PROTOCOL.md
pub mod approval;
pub mod code;
pub mod handshake;
pub mod identity;
pub mod manager;
pub mod protocol;
pub mod qr;
pub mod ratelimit;
pub mod revocation;
pub mod state;
pub mod token;
pub mod trust;
pub mod wire;

pub use identity::{DeviceId, Identity, PublicIdentity, SigContext, verify};
pub use state::PairingState;
pub use trust::TrustStore;

// NOTE: PairingState lifecycle:
//   Unpaired -> Discovered -> PairingRequest -> PendingApproval -> Paired
//   -> Revoked
// TODO: implement manager driving this state machine.
// NOTE: Study Syncthing lib/tlsutil/tlsutil.go (Ed25519 cert gen) +
//   lib/protocol/deviceid.go (DeviceID = SHA256 of pubkey).
// NOTE: Study Tailscale types/key/tl.go (Ed25519 TLPrivate/TLPublic).