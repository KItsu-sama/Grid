// cli: Expose functionality via clap subcommands.
pub mod device;
pub mod peer;
pub mod sync;
pub mod v001;

pub use v001::run;
