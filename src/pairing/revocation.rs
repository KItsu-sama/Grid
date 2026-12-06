// Revocation: invalidate trust credentials, deny future access.
//
// TODO: Implement revocation:
//   1. Remove device from TrustStore (pairing/trust.rs)
//   2. Set PairingState::Revoked in DeviceRegistry
//   3. Disconnect any active connections (network/connection.rs)
//   4. Optionally: broadcast revocation to other peers
//
// NOTE: Revoked devices cannot re-pair without admin re-approval.
// NOTE: CLI command: `grid peer revoke <device-id>` (cli/peer.rs)
// NOTE: Study Tailscale tka/ (Tailnet Lock) for key revocation patterns.
