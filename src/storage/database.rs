// Database: persist devices, trust, pairing state (rusqlite or sqlx).
//
// TODO: Implement database layer:
//   - Choose: rusqlite (sync, simple) or sqlx (async, tokio)
//   - Tables:
//     - identity (id, secret_seed BLOB)
//     - devices (device_id BLOB, name, platform, version, pairing_state,
//                connection_state, sync_state, last_seen)
//     - trust (device_id BLOB, public_key BLOB)
//     - capabilities (device_id BLOB, capability TEXT)
//   - CRUD operations wrapping DeviceRegistry + TrustStore
//
// NOTE: Add rusqlite or sqlx to Cargo.toml.
// NOTE: Study Syncthing internal/db/ + lib/db/ for schema patterns.
// NOTE: Encrypt sensitive fields (identity seed) at rest.