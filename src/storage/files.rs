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
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::pairing::identity::{Identity, PublicIdentity};

pub const IDENTITY_FILE: &str = "identity.key";
pub const TRUST_FILE: &str = "trusted.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub device_id: String,
    pub public_key_hex: String,
}

pub fn initialize_identity(state_dir: &Path) -> Result<Identity> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("could not create state directory {}", state_dir.display()))?;
    let path = state_dir.join(IDENTITY_FILE);
    if path.exists() {
        bail!("this Grid node is already initialized");
    }

    let identity = Identity::generate();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("could not create {}", path.display()))?;
    file.write_all(&identity.to_bytes())?;
    file.sync_all()?;
    Ok(identity)
}

pub fn load_identity(state_dir: &Path) -> Result<Identity> {
    let path = state_dir.join(IDENTITY_FILE);
    let bytes = fs::read(&path).with_context(|| {
        format!(
            "identity not found at {}; run `grid init --state-dir {}` first",
            path.display(),
            state_dir.display()
        )
    })?;
    let seed: [u8; 32] = bytes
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

    fs::create_dir_all(state_dir)?;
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
    let temporary: PathBuf = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = File::create(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(&temporary, path)?;
    Ok(())
}