// Manifest: describe project version, platform, files + sha256.
//
// Manifest JSON shape (temp.rb:249-262):
//   {
//     "project": "grid",
//     "version": "0.0.2",
//     "platform": "windows-x86_64",
//     "files": [
//       { "path": "grid.exe", "sha256": "HASH_HERE" },
//       { "path": "config/default.toml", "sha256": "HASH_HERE" }
//     ]
//   }
//
// The manifest tells a receiving device (temp.rb:264-272):
//   - Which project is being updated
//   - Which version it is receiving
//   - Which platform the update targets
//   - Which files are included
//   - What their expected hashes are
//
// The signature establishes authenticity; hashes establish integrity.

use anyhow::{Context, Result, bail};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::pairing::identity::{Identity, SigContext, verify as verify_identity_signature};

pub const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
pub const MAX_RELEASE_SIZE: u64 = 2 * 1024 * 1024 * 1024;
pub const RELEASE_METADATA_FILE: &str = ".grid-release.json";

/// A file entry in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
}

/// A signed update manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub project: String,
    pub version: String,
    pub platform: String,
    pub files: Vec<ManifestFile>,
    /// Hex-encoded Ed25519 signature over the canonical manifest bytes.
    #[serde(default)]
    pub signature: String,
}

impl Manifest {
    /// Check whether this manifest targets the given platform.
    pub fn targets_platform(&self, platform: &str) -> bool {
        self.platform == platform
    }
    /// Get the file entry for a path.
    pub fn file(&self, path: &str) -> Option<&ManifestFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub format: u32,
    pub project: String,
    pub version: String,
    pub platform: String,
    pub publisher_device_id: String,
    pub files: Vec<ReleaseFile>,
    pub signature: String,
}

#[derive(Serialize)]
struct ManifestSigningPayload<'a> {
    format: u32,
    project: &'a str,
    version: &'a str,
    platform: &'a str,
    publisher_device_id: &'a str,
    files: &'a [ReleaseFile],
}

impl ReleaseManifest {
    pub fn sign(
        identity: &Identity,
        project: String,
        version: String,
        files: Vec<ReleaseFile>,
    ) -> Result<Self> {
        let mut manifest = Self {
            format: 1,
            project,
            version,
            platform: current_platform(),
            publisher_device_id: identity.device_id_hex(),
            files,
            signature: String::new(),
        };
        let signature = identity.sign_simple(&manifest.signing_bytes()?);
        manifest.signature = hex::encode(signature.as_ref());
        Ok(manifest)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&ManifestSigningPayload {
            format: self.format,
            project: &self.project,
            version: &self.version,
            platform: &self.platform,
            publisher_device_id: &self.publisher_device_id,
            files: &self.files,
        })?)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != 1 {
            bail!("unsupported update manifest format");
        }
        validate_project_name(&self.project)?;
        if self.version.is_empty() || !self.version.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("invalid release version");
        }
        if self.platform.is_empty()
            || !self.platform.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            })
        {
            bail!("invalid release platform");
        }
        if self.files.is_empty() {
            bail!("release manifest contains no files");
        }
        let mut paths = std::collections::HashSet::new();
        let mut total_size = 0u64;
        for entry in &self.files {
            validate_relative_path(&entry.path)?;
            if entry.path == RELEASE_METADATA_FILE {
                bail!("project may not include the reserved release metadata file");
            }
            if !paths.insert(&entry.path) {
                bail!("duplicate path in manifest: {}", entry.path);
            }
            if entry.sha256.len() != 64
                || !entry.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                bail!("invalid SHA-256 for {}", entry.path);
            }
            if entry.size > MAX_FILE_SIZE {
                bail!("file exceeds the 256 MiB v0.0.1 limit: {}", entry.path);
            }
            total_size = total_size
                .checked_add(entry.size)
                .context("release size overflow")?;
            if total_size > MAX_RELEASE_SIZE {
                bail!("release exceeds the 2 GiB v0.0.1 limit");
            }
        }
        Ok(())
    }

    pub fn validate_platform(&self, platform: &str) -> Result<()> {
        if self.platform != platform {
            bail!(
                "release targets {}, but this device requires {}",
                self.platform,
                platform
            );
        }
        Ok(())
    }
}

pub fn current_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn collect_release_files(root: &Path) -> Result<Vec<ReleaseFile>> {
    let mut paths = Vec::new();
    collect_file_paths(root, root, &mut paths)?;
    paths.sort();
    let mut total_size = 0u64;
    let mut files = Vec::with_capacity(paths.len());
    for relative in paths {
        let path_text = relative
            .to_str()
            .context("project contains a file path that is not valid UTF-8")?
            .replace('\\', "/");
        validate_relative_path(&path_text)?;
        let path = root.join(&relative);
        let size = fs::metadata(&path)?.len();
        if size > MAX_FILE_SIZE {
            bail!("file exceeds the 256 MiB v0.0.1 limit: {}", path.display());
        }
        total_size = total_size
            .checked_add(size)
            .context("project size overflow")?;
        if total_size > MAX_RELEASE_SIZE {
            bail!("project exceeds the 2 GiB v0.0.1 limit");
        }
        files.push(ReleaseFile {
            path: path_text,
            size,
            sha256: sha256_file(&path)?,
        });
    }
    Ok(files)
}

fn collect_file_paths(root: &Path, current: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries = fs::read_dir(current)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry.file_type()?;
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == ".grid-node" {
            continue;
        }
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_file_paths(root, &path, paths)?;
        } else if file_type.is_file() {
            paths.push(path.strip_prefix(root)?.to_path_buf());
        }
    }
    Ok(())
}

pub fn validate_project_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("project name must contain only letters, numbers, '.', '_' or '-'");
    }
    Ok(())
}

pub fn validate_relative_path(path: &str) -> Result<()> {
    let candidate = Path::new(path);
    if path.is_empty()
        || path.contains('\\')
        || path.contains(':')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || candidate.is_absolute()
        || candidate
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("unsafe relative path in update: {path}");
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify the request-auth-context signature. The caller must resolve `key`
/// from the trusted publisher record matching `publisher_device_id`.
pub fn verify_release_signature(manifest: &ReleaseManifest, key: &VerifyingKey) -> Result<()> {
    let signature: [u8; 64] = hex::decode(&manifest.signature)
        .context("invalid release signature encoding")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("release signature must be 64 bytes"))?;
    if !verify_identity_signature(
        key.as_bytes(),
        SigContext::RequestAuth,
        &manifest.signing_bytes()?,
        &signature,
    ) {
        bail!("release signature verification failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip() {
        let m = Manifest {
            project: "grid".into(),
            version: "0.0.2".into(),
            platform: "windows-x86_64".into(),
            files: vec![ManifestFile {
                path: "grid.exe".into(),
                sha256: "abc123".into(),
            }],
            signature: String::new(),
        };
        let json = serde_json::to_string(&m).unwrap();
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(m, back);
        assert!(back.targets_platform("windows-x86_64"));
        assert!(!back.targets_platform("linux-aarch64"));
    }

    #[test]
    fn release_manifest_signature_detects_changes() {
        let identity = Identity::generate_default().unwrap();
        let mut release = ReleaseManifest::sign(
            &identity,
            "demo".into(),
            "123".into(),
            vec![ReleaseFile {
                path: "hello.txt".into(),
                size: 3,
                sha256: "a".repeat(64),
            }],
        )
        .unwrap();
        release.validate().unwrap();
        verify_release_signature(&release, &identity.verifying_key()).unwrap();

        release.version = "124".into();
        assert!(verify_release_signature(&release, &identity.verifying_key()).is_err());

        release.version = "123".into();
        release.publisher_device_id = "00".repeat(32);
        assert!(verify_release_signature(&release, &identity.verifying_key()).is_err());
    }

    #[test]
    fn release_manifest_rejects_unsafe_paths() {
        let identity = Identity::generate_default().unwrap();
        let file = ReleaseFile {
            path: "../outside.txt".into(),
            size: 1,
            sha256: "a".repeat(64),
        };
        let release =
            ReleaseManifest::sign(&identity, "demo".into(), "123".into(), vec![file]).unwrap();
        assert!(release.validate().is_err());

        let duplicate = ReleaseManifest::sign(
            &identity,
            "demo".into(),
            "123".into(),
            vec![
                ReleaseFile {
                    path: "same.txt".into(),
                    size: 1,
                    sha256: "a".repeat(64),
                },
                ReleaseFile {
                    path: "same.txt".into(),
                    size: 1,
                    sha256: "a".repeat(64),
                },
            ],
        )
        .unwrap();
        assert!(duplicate.validate().is_err());
    }

    #[test]
    fn signed_manifest_binds_platform_and_rejects_incompatible_targets() {
        let identity = Identity::generate_default().unwrap();
        let manifest = ReleaseManifest::sign(
            &identity,
            "grid".into(),
            "1".into(),
            vec![ReleaseFile {
                path: "grid.exe".into(),
                size: 1,
                sha256: "a".repeat(64),
            }],
        )
        .unwrap();
        assert!(manifest.validate_platform(&current_platform()).is_ok());
        assert!(manifest.validate_platform("unsupported-platform").is_err());
        let mut changed = manifest;
        changed.platform = "unsupported-platform".into();
        assert!(verify_release_signature(&changed, &identity.verifying_key()).is_err());
    }
}
