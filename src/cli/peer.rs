// TODO: `grid peer` subcommands: list, add, remove, approve, revoke.
//
// Subcommands:
//   grid peer list              # list all known devices + states
//   grid peer add <device-id>   # manually add a peer
//   grid peer remove <id>       # remove from registry
//   grid peer approve <id>      # approve pending pairing (pairing/approval.rs)
//   grid peer revoke <id>       # revoke trust (pairing/revocation.rs)
//   grid peer show <id>         # show device details
//
// NOTE: Uses DeviceRegistry (devices/registry.rs) + TrustStore (pairing/trust.rs).
