// SyncManager: orchestrates the sync pipeline (check -> download -> apply).
//
// TODO: Implement SyncManager:
//   1. check: fetch manifest from peer, compare versions
//   2. download: transfer files to staging (sync/transfer.rs)
//   3. verify: verify signature + hashes (sync/verify.rs)
//   4. apply: stage + apply update (sync/apply.rs)
//   5. Update SyncState at each step
//
// NOTE: SyncState transitions: Idle -> Checking -> Downloading
//   -> Verifying -> Applying -> Idle (or Failed).
// NOTE: Study Syncthing lib/model/ for sync orchestration patterns.