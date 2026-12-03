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

use serde::{Deserialize, Serialize};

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
}