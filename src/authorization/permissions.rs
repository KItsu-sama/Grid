// Permissions: per-device capability flags (read/write/admin).
//
// TODO: Implement permission model:
//   - Permissions { read: bool, write: bool, admin: bool }
//   - Stored per-device in DeviceRegistry
//   - Checked by policy.rs before allowing actions
//
// Permission levels:
//   - read:  can receive sync updates
//   - write: can push sync updates
//   - admin: can approve/revoke other devices
//
// NOTE: Permissions are set during pairing approval (pairing/approval.rs).