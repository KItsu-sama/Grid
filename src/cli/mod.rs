// CLI entry point. `commands.rs` now dispatches the supported Grid workflows:
// identity setup, mutual-TLS pairing, peer availability, and signed updates.
// The focused peer/device/sync modules remain the home for future command
// groups as those operations become independently configurable.
pub mod commands;
pub mod device;
pub mod peer;
pub mod sync;
pub use commands::run;

// CLI structure (clap derive):
//   grid peer   <subcommand>   # peer.rs
//   grid device <subcommand>   # device.rs
//   grid sync   <subcommand>   # sync.rs
//
// NOTE: Study Syncthing cmd/syncthing/cli/ for CLI patterns.
