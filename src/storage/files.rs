// Files: on-disk layout, staging dir, temp download location.
//
// TODO: Implement file storage:
//   - Config dir: ~/.grid/ or %APPDATA%\grid\
//   - Data dir: ~/.local/share/grid/ or %LOCALAPPDATA%\grid\
//   - Identity file: <config>/identity.key (0600)
//   - Staging dir: <data>/staging/ (for sync/apply.rs)
//   - Temp download: <data>/tmp/ (for sync/transfer.rs)
//   - Rollback: <data>/backup/ (for sync/apply.rs)
//
// Directory layout:
//   <config>/
//     identity.key          # Ed25519 secret seed (0600)
//     config.toml           # app/config.rs
//   <data>/
//     grid.db               # storage/database.rs
//     staging/              # sync staging
//     tmp/                  # temp downloads
//     backup/               # rollback
//
// NOTE: Study Syncthing lib/fs/ + lib/locations/ for path patterns.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::pairing::identity::{Identity, PublicIdentity};
use crate::storage::secure_file as sf;

pub const IDENTITY_FILE: &str = "identity.key";
pub const TRUST_FILE: &str = "trusted.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub device_id: String,
    pub public_key_hex: String,
}

pub fn initialize_identity(state_dir: &Path) -> Result<Identity> {
    sf::ensure_private_dir(state_dir)
        .with_context(|| format!("could not create state directory {}", state_dir.display()))?;
    let path = state_dir.join(IDENTITY_FILE);
    if path.exists() {
        bail!("this Grid node is already initialized");
    }
    let identity = Identity::generate();
    sf::write_new_private(&path, &identity.to_bytes())
        .with_context(|| format!("could not create {}", path.display()))?;
    Ok(identity)
}

pub fn load_identity(state_dir: &Path) -> Result<Identity> {
    let path = state_dir.join(IDENTITY_FILE);
    let bytes = sf::read_private(&path).with_context(|| {
        format!(
            "identity not found at {}; run `grid init --state-dir {}` first",
            path.display(),
            state_dir.display()
        )
    })?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("identity key file must contain exactly 32 bytes"))?;
    Ok(Identity::from_bytes(&seed))
}

pub fn trust_peer(state_dir: &Path, peer: TrustedPeer) -> Result<()> {
    let public = PublicIdentity {
        device_id: peer.device_id.clone(),
        public_key_hex: peer.public_key_hex.clone(),
    };
    public
        .verifying_key()
        .context("the device ID does not match the public key")?;

    sf::ensure_private_dir(state_dir)?;
    let mut peers = load_trusted_peers(state_dir)?;
    if peers.iter().any(|known| known.device_id == peer.device_id) {
        bail!("device is already trusted");
    }
    peers.push(peer);
    write_json(&state_dir.join(TRUST_FILE), &peers)
}

pub fn load_trusted_peers(state_dir: &Path) -> Result<Vec<TrustedPeer>> {
    let path = state_dir.join(TRUST_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&fs::read(&path)?)
        .with_context(|| format!("trusted-peer file is invalid: {}", path.display()))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    sf::atomic_write(path, &bytes, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_uses_private_storage_and_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let first = initialize_identity(dir.path()).unwrap();

        assert!(initialize_identity(dir.path()).is_err());
        let loaded = load_identity(dir.path()).unwrap();
        assert_eq!(loaded.device_id(), first.device_id());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(IDENTITY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
