// Runtime bootstrap (tokio).
//
// TODO: Implement async runtime startup:
//   1. #[tokio::main] or tokio::runtime::Runtime::new()
//   2. Load config from app/config.rs
//   3. Init tracing-subscriber
//   4. Spawn background tasks:
//      - discovery broadcast loop (discovery/broadcast.rs send every 30s)
//      - discovery recv loop (discovery/broadcast.rs recv)
//      - heartbeat check loop (network/heartbeat.rs every 5s)
//      - connection reconnect loop (network/connection.rs)
//   5. Start CLI dispatch (cli/mod.rs)
//
// NOTE: Add tokio + tracing-subscriber + anyhow to Cargo.toml.
// NOTE: Study Tailscale cmd/tailscaled/tailscaled.go:477-591 (run/startIPNServer)
//   for daemon startup pattern.

mod config;
use config::Config;
use tracing::{info, instrument};
use tokio;

let cfg = Config::load()?;

