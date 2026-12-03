// app: Controls application lifecycle.
pub mod config;
pub mod runtime;

// NOTE: App::new() -> App::run() lifecycle:
//   1. Load config (app/config.rs)
//   2. Init logging (tracing-subscriber)
//   3. Start tokio runtime (app/runtime.rs)
//   4. Load/generate Identity (pairing/identity.rs)
//   5. Load TrustStore + DeviceRegistry (storage/database.rs)
//   6. Start DiscoveryManager (discovery/mod.rs)
//   7. Start ConnectionManager (network/connection.rs)
//   8. Start HeartbeatTracker (network/heartbeat.rs)
//   9. Dispatch to CLI (cli/mod.rs)
//
// TODO: Wire runtime/config into main when starting.
