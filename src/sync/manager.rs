// SyncManager: orchestrates received Grid releases through validation and
// explicit installation confirmation.
//
// The v0.0.1 receive path stores a completed transfer in a release directory.
// `verify_received` checks the publisher, platform, signature, and file hashes;
// `apply_confirmed` performs the safe staged activation only after confirmation.
// Wire transfer state is reported by the network protocol and remains separate
// from this local installation lifecycle.

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

use crate::devices::status::SyncState;
use crate::storage::cli_files::load_trusted_peers;
use crate::sync::apply::{apply_release, peer_key};
use crate::sync::manifest::{RELEASE_METADATA_FILE, ReleaseManifest, validate_project_name};
use crate::sync::verify::verify_release;

pub struct SyncManager {
    state: SyncState,
    last_error: Option<String>,
    verified_release: Option<(String, String)>,
}

impl Default for SyncManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncManager {
    pub fn new() -> Self {
        Self {
            state: SyncState::Idle,
            last_error: None,
            verified_release: None,
        }
    }

    pub fn state(&self) -> SyncState {
        self.state
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Validate a completed transfer and leave it waiting for user approval.
    pub fn verify_received(
        &mut self,
        state_dir: &Path,
        project: &str,
        version: &str,
    ) -> Result<ReleaseManifest> {
        self.state = SyncState::Checking;
        self.last_error = None;
        self.verified_release = None;
        let result = self.verify_received_inner(state_dir, project, version);
        match result {
            Ok(manifest) => {
                self.state = SyncState::AwaitingConfirmation;
                self.verified_release = Some((manifest.project.clone(), manifest.version.clone()));
                Ok(manifest)
            }
            Err(error) => {
                self.state = SyncState::Failed;
                self.last_error = Some(format!("{error:#}"));
                Err(error)
            }
        }
    }

    fn verify_received_inner(
        &mut self,
        state_dir: &Path,
        project: &str,
        version: &str,
    ) -> Result<ReleaseManifest> {
        validate_project_name(project)?;
        if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("version must be the numeric version shown by `grid updates`");
        }
        let source = state_dir
            .join("received")
            .join(project)
            .join("releases")
            .join(version);
        let manifest: ReleaseManifest = serde_json::from_slice(
            &fs::read(source.join(RELEASE_METADATA_FILE))
                .context("received release manifest is missing")?,
        )
        .context("received release manifest is invalid")?;
        if manifest.project != project || manifest.version != version {
            bail!("release metadata does not match requested project/version");
        }
        manifest.validate()?;
        manifest.validate_platform(&crate::sync::manifest::current_platform())?;
        let publisher = load_trusted_peers(state_dir)?
            .into_iter()
            .find(|peer| peer.device_id == manifest.publisher_device_id)
            .context("release publisher is not trusted")?;
        if !publisher.can_publish_updates {
            bail!("release publisher is not authorized to publish updates");
        }

        self.state = SyncState::Verifying;
        verify_release(&manifest, &peer_key(&publisher)?, &source)?;
        Ok(manifest)
    }

    /// Install only after a prior successful verification and explicit consent.
    /// A false confirmation cancels cleanly without modifying the destination.
    pub fn apply_confirmed(
        &mut self,
        state_dir: &Path,
        project: &str,
        version: &str,
        destination: &Path,
        confirmed: bool,
    ) -> Result<Option<PathBuf>> {
        if self.state != SyncState::AwaitingConfirmation {
            bail!("release must be verified before installation");
        }
        let target_matches =
            self.verified_release
                .as_ref()
                .is_some_and(|(verified_project, verified_version)| {
                    verified_project == project && verified_version == version
                });
        if !target_matches {
            bail!("installation target does not match the verified release");
        }
        if !confirmed {
            self.state = SyncState::Idle;
            self.verified_release = None;
            return Ok(None);
        }
        self.state = SyncState::Applying;
        match apply_release(state_dir, project, version, destination) {
            Ok(backup) => {
                self.state = SyncState::Idle;
                self.last_error = None;
                self.verified_release = None;
                Ok(Some(backup))
            }
            Err(error) => {
                self.state = SyncState::Failed;
                self.last_error = Some(format!("{error:#}"));
                self.verified_release = None;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::{DeviceType, GridRole, Identity};
    use crate::storage::cli_files::{TRUST_FILE, TrustedPeer, write_json};
    use crate::sync::manifest::{ReleaseFile, sha256_file};

    #[test]
    fn installation_requires_a_verified_release_and_confirmation() {
        let temp = tempfile::tempdir().unwrap();
        let mut manager = SyncManager::new();
        let destination = temp.path().join("install");
        assert!(
            manager
                .apply_confirmed(temp.path(), "grid", "1", &destination, true)
                .is_err()
        );
        assert_eq!(manager.state(), SyncState::Idle);

        manager.state = SyncState::AwaitingConfirmation;
        manager.verified_release = Some(("grid".into(), "1".into()));
        assert_eq!(
            manager
                .apply_confirmed(temp.path(), "grid", "1", &destination, false)
                .unwrap(),
            None
        );
        assert!(!destination.exists());
        assert_eq!(manager.state(), SyncState::Idle);
    }

    #[test]
    fn failed_verification_is_visible_in_manager_state() {
        let temp = tempfile::tempdir().unwrap();
        let mut manager = SyncManager::new();
        assert!(manager.verify_received(temp.path(), "grid", "1").is_err());
        assert_eq!(manager.state(), SyncState::Failed);
        assert!(manager.last_error().is_some());
    }

    #[test]
    fn verification_requires_publisher_permission_and_confirmation_matches_target() {
        let state = tempfile::tempdir().unwrap();
        let source = state.path().join("received/demo/releases/1");
        std::fs::create_dir_all(&source).unwrap();
        let content = b"release data";
        std::fs::write(source.join("app.bin"), content).unwrap();
        let publisher =
            Identity::generate("publisher", DeviceType::Linux, GridRole::Main, 1).unwrap();
        let manifest = ReleaseManifest::sign(
            &publisher,
            "demo".into(),
            "1".into(),
            vec![ReleaseFile {
                path: "app.bin".into(),
                size: content.len() as u64,
                sha256: sha256_file(&source.join("app.bin")).unwrap(),
            }],
        )
        .unwrap();
        std::fs::write(
            source.join(RELEASE_METADATA_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let peer = |can_publish_updates| TrustedPeer {
            device_id: publisher.device_id().to_string(),
            public_key_hex: hex::encode(publisher.public_key()),
            can_publish_updates,
        };
        write_json(&state.path().join(TRUST_FILE), &vec![peer(false)]).unwrap();
        let mut manager = SyncManager::new();
        assert!(manager.verify_received(state.path(), "demo", "1").is_err());
        assert_eq!(manager.state(), SyncState::Failed);

        write_json(&state.path().join(TRUST_FILE), &vec![peer(true)]).unwrap();
        manager.verify_received(state.path(), "demo", "1").unwrap();
        assert_eq!(manager.state(), SyncState::AwaitingConfirmation);
        assert!(
            manager
                .apply_confirmed(state.path(), "demo", "2", state.path(), false)
                .is_err()
        );
        assert_eq!(manager.state(), SyncState::AwaitingConfirmation);
        assert_eq!(
            manager
                .apply_confirmed(state.path(), "demo", "1", state.path(), false)
                .unwrap(),
            None
        );
        assert_eq!(manager.state(), SyncState::Idle);
    }
}
