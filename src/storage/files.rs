// Files: on-disk layout, staging dir, temp download location.
//
// TODO: Implement file storage:
//   - Config dir: ~/.grid/ or %APPDATA%\grid\
//   - Data dir: ~/.local/share/grid/ or %LOCALAPPDATA%\grid\
//   - Identity file: <config>/identity.key (0600)
//   - Staging dir: <data>/staging/ (for sync/apply.rs)
//   - Temp download: <data>/tmp/ (for sync/transfer.rs)
//   - Rollback: <data>/backup/ (for sync/apply.rs)
//
// Directory layout:
//   <config>/
//     identity.key          # Ed25519 secret seed (0600)
//     config.toml           # app/config.rs
//   <data>/
//     grid.db               # storage/database.rs
//     staging/              # sync staging
//     tmp/                  # temp downloads
//     backup/               # rollback
//
// NOTE: Study Syncthing lib/fs/ + lib/locations/ for path patterns.