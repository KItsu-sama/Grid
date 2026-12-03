// Transfer: download files to a temporary/staging location.
//
// TODO: Implement file transfer:
//   1. Connect to peer (network/connection.rs)
//   2. Request files listed in manifest (sync/manifest.rs)
//   3. Stream to temp/staging dir (storage/files.rs)
//   4. Track progress -> update SyncState::Downloading
//
// NOTE: Safer process (temp.rb:232-240):
//   - Download to temp location first
//   - Do NOT write directly to live paths
//   - Verify before staging (sync/verify.rs)
//
// NOTE: Study Syncthing lib/connections/service.go + lib/model/
//   for file transfer patterns.