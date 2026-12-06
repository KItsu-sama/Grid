// cli: Expose functionality via clap subcommands.
// devices: Registry of known devices and their metadata.



pub mod device;
pub mod peer;
pub mod sync;
pub mod v001;
pub use v001::run;

// TODO: wire subcommands into main via grid::cli dispatch.
//
// CLI structure (clap derive):
//   grid peer   <subcommand>   # peer.rs
//   grid device <subcommand>   # device.rs
//   grid sync   <subcommand>   # sync.rs
//
// NOTE: Add clap to Cargo.toml.
// NOTE: Study Syncthing cmd/syncthing/cli/ for CLI patterns.