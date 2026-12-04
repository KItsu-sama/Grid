// Verify: check manifest signature, then verify each file sha256 (sha2).
//
// TODO: Implement verification:
//   1. Parse signature from manifest (hex -> Signature)
//   2. Get trusted publisher key from TrustStore
//   3. Verify signature over canonical manifest bytes
//   4. For each file: SHA256 hash, compare to manifest.sha256
//   5. Reject update if signature OR any hash mismatches
//
// NOTE: Reject update if signature or any hash mismatches.
// NOTE: Use pairing/identity.rs verify_signature() for step 3.
// NOTE: Use sha2 crate for step 4.

use crate::sync::manifest::Manifest;
use crate::sync::manifest::{ReleaseManifest, sha256_file};
use ed25519_dalek::VerifyingKey;
use std::fs;
use std::path::Path;

/// Verify a manifest's signature and file hashes.
///
/// TODO: Full implementation:
///   - Parse manifest.signature as hex -> ed25519_dalek::Signature
///   - Get publisher VerifyingKey from TrustStore
///   - Re-serialize manifest (without signature) to canonical bytes
///   - verify_signature(&pubkey, &canonical_bytes, &sig)
///   - For each file: sha256(file_bytes) == manifest.files[i].sha256
///
/// Returns Ok(()) if valid, Err(reason) otherwise.
pub fn verify_manifest(
    _manifest: &Manifest,
    _file_hashes: &[(String, [u8; 32])],
) -> Result<(), String> {
    // TODO: implement signature + hash verification
    Err("TODO: verify_manifest not yet implemented".into())
}

pub fn verify_release(
    manifest: &ReleaseManifest,
    publisher_key: &VerifyingKey,
    root: &Path,
) -> anyhow::Result<()> {
    manifest.validate()?;
    crate::sync::manifest::verify_release_signature(manifest, publisher_key)?;
    for entry in &manifest.files {
        let path = root.join(Path::new(&entry.path));
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.len() != entry.size {
            anyhow::bail!("release file is missing or changed: {}", entry.path);
        }
        if sha256_file(&path)? != entry.sha256 {
            anyhow::bail!("release file hash mismatch: {}", entry.path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_fails() {
        let m = Manifest {
            project: "grid".into(),
            version: "0.0.1".into(),
            platform: "test".into(),
            files: vec![],
            signature: String::new(),
        };
        assert!(verify_manifest(&m, &[]).is_err());
    }
}
