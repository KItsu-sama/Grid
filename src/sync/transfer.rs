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

use anyhow::{Context, Result, bail};
use sha2::Digest;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::sync::manifest::{ReleaseManifest, sha256_file, validate_relative_path};

pub fn send_release_files<W: Write>(
    writer: &mut W,
    project_dir: &Path,
    manifest: &ReleaseManifest,
) -> Result<()> {
    manifest.validate()?;
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        let path = project_dir.join(Path::new(&entry.path));
        if fs::metadata(&path)?.len() != entry.size || sha256_file(&path)? != entry.sha256 {
            bail!("file changed after manifest creation: {}", entry.path);
        }
        let mut file = File::open(&path)?;
        let copied = std::io::copy(&mut file, writer)?;
        if copied != entry.size {
            bail!("file changed while publishing: {}", entry.path);
        }
    }
    Ok(())
}

pub fn receive_release_files<R: Read>(
    reader: &mut R,
    staging: &Path,
    manifest: &ReleaseManifest,
) -> Result<()> {
    manifest.validate()?;
    let mut buffer = [0u8; 64 * 1024];
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        let destination = staging.join(Path::new(&entry.path));
        fs::create_dir_all(destination.parent().context("file path has no parent")?)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)?;
        let mut remaining = entry.size;
        let mut hasher = sha2::Sha256::new();
        while remaining > 0 {
            let amount = remaining.min(buffer.len() as u64) as usize;
            reader.read_exact(&mut buffer[..amount])?;
            output.write_all(&buffer[..amount])?;
            hasher.update(&buffer[..amount]);
            remaining -= amount as u64;
        }
        output.sync_all()?;
        if hex::encode(hasher.finalize()) != entry.sha256 {
            bail!("file hash mismatch: {}", entry.path);
        }
    }
    Ok(())
}
