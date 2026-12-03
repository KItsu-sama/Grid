// cli: Expose functionality via clap subcommands.
pub mod device;
pub mod peer;
pub mod sync;

// TODO: wire subcommands into main via grid::cli dispatch.
//
// CLI structure (clap derive):
//   grid peer   <subcommand>   # peer.rs
//   grid device <subcommand>   # device.rs
//   grid sync   <subcommand>   # sync.rs
//
// NOTE: Add clap to Cargo.toml.
// NOTE: Study Syncthing cmd/syncthing/cli/ for CLI patterns.