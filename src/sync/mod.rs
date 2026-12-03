// sync: Project distribution and file sync.
pub mod apply;
pub mod manager;
pub mod manifest;
pub mod transfer;
pub mod verify;

pub use manifest::Manifest;
pub use verify::verify_manifest;

// NOTE: SyncState: Idle -> Checking -> Downloading -> Verifying -> Applying
//   -> Failed.
//
// Pipeline (temp.rb priority 6-9):
//   manager -> manifest -> transfer -> verify -> apply
//
// Safe update process (temp.rb:232-240):
//   1. Download to temporary location (transfer.rs)
//   2. Verify the manifest signature (verify.rs)
//   3. Verify file hashes (verify.rs)
//   4. Check platform compatibility (manifest.rs)
//   5. Stage the update (apply.rs)
//   6. Apply via separate updater/restart (apply.rs)
//   7. Verify new version starts (apply.rs)
//   8. Roll back if activation fails (apply.rs)
//
// NOTE: Study Syncthing lib/discover + lib/connections for transfer patterns.