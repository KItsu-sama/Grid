// Apply: stage + apply update safely, verify new version starts,
//   roll back if activation fails.
//
// Safe apply stages and verifies every file before activation, checks target
// compatibility and publisher authorization, then preserves the prior version
// as a recovery copy. The CLI asks for explicit confirmation before this API.
// Health-check/restart supervision remains platform-specific and is not
// attempted by replacing the currently running executable in place.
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

use anyhow::{Context, Result, bail};
use ed25519_dalek::VerifyingKey;
use std::fs;
use std::path::{Path, PathBuf};

use crate::pairing::identity::PublicIdentity;
use crate::storage::cli_files::{TrustedPeer, load_trusted_peers};
use crate::sync::manifest::{RELEASE_METADATA_FILE, ReleaseManifest, validate_project_name};
use crate::sync::verify::verify_release;

pub fn list_releases(state_dir: &Path) -> Result<Vec<(String, String, PathBuf)>> {
    let root = state_dir.join("received");
    let mut releases = Vec::new();
    if !root.exists() {
        return Ok(releases);
    }
    for project in fs::read_dir(root)? {
        let project = project?;
        if !project.file_type()?.is_dir() {
            continue;
        }
        let releases_dir = project.path().join("releases");
        if !releases_dir.exists() {
            continue;
        }
        for release in fs::read_dir(releases_dir)? {
            let release = release?;
            if release.file_type()?.is_dir() {
                releases.push((
                    project.file_name().to_string_lossy().into_owned(),
                    release.file_name().to_string_lossy().into_owned(),
                    release.path(),
                ));
            }
        }
    }
    releases.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
    Ok(releases)
}

pub fn apply_release(
    state_dir: &Path,
    project: &str,
    version: &str,
    destination: &Path,
) -> Result<PathBuf> {
    validate_project_name(project)?;
    if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("version must be the numeric version shown by `grid updates`");
    }

    let source = state_dir
        .join("received")
        .join(project)
        .join("releases")
        .join(version);
    let manifest: ReleaseManifest =
        serde_json::from_slice(&fs::read(source.join(RELEASE_METADATA_FILE))?)
            .context("received release manifest is missing or invalid")?;
    if manifest.project != project || manifest.version != version {
        bail!("release metadata does not match requested project/version");
    }
    let trusted = load_trusted_peers(state_dir)?
        .into_iter()
        .find(|peer| peer.device_id == manifest.publisher_device_id)
        .context("release publisher is no longer trusted")?;
    if !trusted.can_publish_updates {
        bail!("release publisher is no longer authorized to publish updates");
    }
    manifest.validate_platform(&crate::sync::manifest::current_platform())?;
    let publisher_key = peer_key(&trusted)?;
    verify_release(&manifest, &publisher_key, &source)?;
    enforce_no_release_downgrade(state_dir, project, version)?;

    fs::create_dir_all(destination.parent().unwrap_or_else(|| Path::new(".")))?;
    ensure_outside_state(state_dir, destination)?;
    ensure_not_running_executable(destination)?;
    if destination.exists() {
        let metadata = fs::symlink_metadata(destination)?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            bail!("update destination must be a regular directory, not a file or symlink");
        }
    }

    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let directory_name = destination
        .file_name()
        .context("update destination must have a final path component")?
        .to_string_lossy();
    let temporary = parent.join(format!(".{directory_name}.grid-install-{version}"));
    let backup = parent.join(format!(".{directory_name}.grid-backup-{version}"));
    if temporary.exists() || backup.exists() {
        bail!("temporary install or backup path already exists");
    }
    fs::create_dir(&temporary)?;
    if let Err(error) = copy_manifest_files(&source, &temporary, &manifest) {
        fs::remove_dir_all(&temporary).context("could not clean up failed staged update")?;
        return Err(error);
    }

    let had_previous = destination.exists();
    if had_previous {
        fs::rename(destination, &backup)
            .with_context(|| format!("could not move current project to {}", backup.display()))?;
    }
    if let Err(error) = fs::rename(&temporary, destination) {
        if had_previous {
            if let Err(restore_error) = fs::rename(&backup, destination) {
                bail!(
                    "install failed ({error}); restoring previous project also failed ({restore_error})"
                );
            }
        }
        if temporary.exists() {
            fs::remove_dir_all(&temporary).context("could not clean up failed staged update")?;
        }
        return Err(error).context("could not activate verified release");
    }
    if let Err(error) = record_installed_release(state_dir, project, version) {
        if had_previous {
            fs::remove_dir_all(destination)
                .context("could not remove the failed installation before recovery")?;
            if let Err(restore_error) = fs::rename(&backup, destination) {
                bail!(
                    "installed release but could not record anti-rollback state ({error}); restoring previous project also failed ({restore_error})"
                );
            }
        } else {
            fs::remove_dir_all(destination).context("could not remove the failed installation")?;
        }
        return Err(error).context("could not record installed release");
    }
    Ok(if had_previous {
        backup
    } else {
        destination.to_path_buf()
    })
}

pub(crate) fn peer_key(peer: &TrustedPeer) -> Result<VerifyingKey> {
    let identity = PublicIdentity {
        device_id: peer
            .device_id
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid device ID"))?,
        public_key: hex::decode(&peer.public_key_hex)
            .map_err(|_| anyhow::anyhow!("invalid public key hex"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?,
        identity_version: 1,
        key_version: 1,
        device_name: String::new(),
        device_type: crate::pairing::identity::DeviceType::Other,
        claimed_role: crate::pairing::identity::GridRole::Client,
        created_at: 0,
        protocol_versions: vec![1],
        rotation_chain: vec![],
    };
    identity.verifying_key().context("invalid trusted peer key")
}

const INSTALLED_VERSION_FILE: &str = "installed-version.txt";

fn installed_version_path(state_dir: &Path, project: &str) -> PathBuf {
    state_dir
        .join("received")
        .join(project)
        .join(INSTALLED_VERSION_FILE)
}

fn enforce_no_release_downgrade(state_dir: &Path, project: &str, candidate: &str) -> Result<()> {
    let candidate_number = candidate
        .parse::<u64>()
        .context("release version must fit in an unsigned 64-bit integer")?;
    let path = installed_version_path(state_dir, project);
    if let Some(contents) = crate::storage::secure_file::read_private(&path).ok() {
        let installed = std::str::from_utf8(&contents)
            .context("installed release version is not valid UTF-8")?
            .trim()
            .parse::<u64>()
            .context("installed release version is invalid")?;
        if candidate_number < installed {
            bail!(
                "release downgrade rejected: candidate version {candidate_number} is below installed version {installed}"
            );
        }
    }
    Ok(())
}

fn record_installed_release(state_dir: &Path, project: &str, version: &str) -> Result<()> {
    let directory = state_dir.join("received").join(project);
    crate::storage::secure_file::ensure_private_dir(&directory)
        .context("could not create release state directory")?;
    crate::storage::secure_file::atomic_write(
        &installed_version_path(state_dir, project),
        format!("{version}\n").as_bytes(),
        true,
    )
    .context("could not persist installed release version")
}

fn ensure_outside_state(state_dir: &Path, destination: &Path) -> Result<()> {
    let state_root = state_dir.canonicalize()?;
    let parent = destination
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let destination_abs = parent.join(
        destination
            .file_name()
            .context("update destination must have a final path component")?,
    );
    if destination_abs.starts_with(&state_root) || state_root.starts_with(&destination_abs) {
        bail!("update destination must not overlap Grid's state directory");
    }
    Ok(())
}

fn ensure_not_running_executable(destination: &Path) -> Result<()> {
    let running = std::env::current_exe()
        .context("could not determine the running Grid executable")?
        .canonicalize()
        .context("could not resolve the running Grid executable")?;
    let parent = destination
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .context("could not resolve update destination parent")?;
    let destination = parent.join(
        destination
            .file_name()
            .context("update destination must have a final path component")?,
    );
    if running.starts_with(&destination) {
        bail!(
            "cannot activate over the running Grid executable; use a platform-specific external updater"
        );
    }
    Ok(())
}

fn copy_manifest_files(
    source: &Path,
    destination: &Path,
    manifest: &ReleaseManifest,
) -> Result<()> {
    for entry in &manifest.files {
        let source_file = source.join(Path::new(&entry.path));
        let destination_file = destination.join(Path::new(&entry.path));
        fs::create_dir_all(
            destination_file
                .parent()
                .context("file path has no parent")?,
        )?;
        fs::copy(&source_file, &destination_file)
            .with_context(|| format!("could not stage {}", entry.path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_downgrade_is_rejected_and_recorded() {
        let state = tempfile::tempdir().unwrap();
        record_installed_release(state.path(), "grid", "124").unwrap();
        assert!(enforce_no_release_downgrade(state.path(), "grid", "123").is_err());
        assert!(enforce_no_release_downgrade(state.path(), "grid", "124").is_ok());
        assert!(enforce_no_release_downgrade(state.path(), "grid", "125").is_ok());
    }
}
