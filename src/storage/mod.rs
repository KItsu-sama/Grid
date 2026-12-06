// storage: Persistent metadata + files (separate from runtime state).
pub mod database;
pub mod files;
pub mod secure_file;

// TODO: database (rusqlite/sqlx) for devices/pairing; files for sync staging.
//
// Persistence targets:
//   - Identity (Ed25519 secret seed) -> database or key file (0600)
//   - TrustStore (trusted device keys) -> database
//   - DeviceRegistry (device records) -> database
//   - PairingState / pending requests -> database
//   - Sync staging files -> files.rs (temp dir)
//
// NOTE: Study Syncthing lib/db/ for database patterns.
// NOTE: Study Syncthing lib/config/ for file layout patterns.