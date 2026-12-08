// Policy model (v1): there is deliberately no separate rule language.
//
//   authorization = (device record in the trust store for this domain)
//                 + (explicit Permission set granted at approval time)
//                 + (FileScope for path-taking operations)
//                 + (per-device rate limit)
//
// Default is deny: an empty permission set allows nothing, and no operation
// in the registry requires an administrative permission, so a paired device
// can never reach administrative behaviour through `ops`. Administrative
// capabilities (approve/revoke devices) exist only as trust-store operations
// gated by Root / Delegation authority (pairing/trust.rs).
