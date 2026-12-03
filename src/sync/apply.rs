// Apply: stage + apply update safely, verify new version starts,
//   roll back if activation fails.
//
// TODO: Implement safe apply:
//   1. Stage: move verified files from temp to staging dir
//   2. Check platform compatibility (manifest.targets_platform)
//   3. Apply: swap staging -> live (atomic rename where possible)
//   4. Restart: verify new version starts
//   5. Rollback: restore previous version if activation fails
//
// Safe process (temp.rb:232-240):
//   1. Download to temp (transfer.rs)
//   2. Verify manifest (verify.rs)
//   3. Verify hashes (verify.rs)
//   4. Check platform (manifest.rs)
//   5. Stage update (this file)
//   6. Apply via separate updater/restart (this file)
//   7. Verify new version starts (this file)
//   8. Roll back if activation fails (this file)
//
// NOTE: Android needs a platform-specific update mechanism
//   (temp.rb:241) - cannot replace installed executable directly.