// Authorization: Policy + permissions for peers.
pub mod permissions;
pub mod policy;

// TODO: evaluate permissions before sync/network actions.
//
// Flow:
//   1. Incoming request arrives (sync push, file read, etc.)
//   2. Look up peer in DeviceRegistry + TrustStore
//   3. Check PairingState == Paired
//   4. Evaluate policy (authorization/policy.rs)
//   5. Check specific permission (authorization/permissions.rs)
//   6. Allow or deny
//
// NOTE: Study Tailscale tailcfg/ for ACL/policy patterns.
