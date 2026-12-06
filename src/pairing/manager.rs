// PairingManager: drives PairingState transitions, tracks pending requests.
//
// TODO: Implement the pairing state machine:
//   Unpaired -> Discovered -> PairingRequest -> PendingApproval -> Paired
//   -> Revoked
//
// Responsibilities:
//   - Receive pairing requests from network/ (new peer wants to pair)
//   - Store pending requests (DeviceId + metadata + timestamp)
//   - Notify admin/root for approval (pairing/approval.rs)
//   - On approval: call TrustStore.trust() + update DeviceRegistry
//   - On rejection: update PairingState -> Revoked
//
// NOTE: Study Syncthing lib/connections/service.go for how connections
//   trigger pairing-like flows.
// NOTE: Study Tailscale ipn/ipnlocal/ for how LocalBackend manages
//   peer state transitions.
