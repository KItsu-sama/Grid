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
//     identity.key          # Ed25519 secret seed, PKCS#8 PEM (0600)
//     config.toml           # app/config.rs
//   <data>/
//     grid.db               # storage/database.rs
//     staging/              # sync staging
//     tmp/                  # temp downloads
//     backup/               # rollback
//
// NOTE: Study Syncthing lib/fs/ + lib/locations/ for path patterns.

use crate::crypto::Clock;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::authorization::permissions::Permission;
use crate::pairing::identity::{
    DeviceId, DeviceType, GridRole, Identity, IdentityError, PublicIdentity,
};
use crate::pairing::trust::TrustStatus;
use crate::storage::secure_file as sf;

pub const IDENTITY_FILE: &str = "identity.key";
pub const TRUST_FILE: &str = "trusted.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub device_id: String,
    pub public_key_hex: String,
    #[serde(default)]
    pub can_publish_updates: bool,
}

pub fn initialize_identity(state_dir: &Path) -> Result<Identity> {
    sf::ensure_private_dir(state_dir)
        .with_context(|| format!("could not create state directory {}", state_dir.display()))?;
    let path = state_dir.join(IDENTITY_FILE);
    if path.exists() {
        bail!("this Grid node is already initialized");
    }
    let identity = Identity::generate_default()?;
    let pem = identity.to_pkcs8_pem()?;
    sf::write_new_private(&path, pem.as_bytes())
        .with_context(|| format!("could not create {}", path.display()))?;
    let public_path = state_dir.join("identity.pub.json");
    if let Err(error) = write_json(&public_path, identity.public()) {
        return match fs::remove_file(&path) {
            Ok(()) => {
                Err(error).context("could not save public identity; removed the new secret key")
            }
            Err(cleanup_error) => bail!(
                "could not save public identity ({error:#}); could not remove newly created secret key {} ({cleanup_error})",
                path.display()
            ),
        };
    }
    Ok(identity)
}

pub fn load_identity(state_dir: &Path) -> Result<Identity> {
    let path = state_dir.join(IDENTITY_FILE);
    if !path.exists() {
        let paths = crate::storage::files::GridPaths::under(state_dir);
        if paths.identity_secret().exists() && paths.identity_public().exists() {
            let now = crate::crypto::SystemClock.now();
            let (identity, _) = crate::storage::files::load_or_create_identity(
                &paths,
                "grid-device",
                DeviceType::Other,
                GridRole::Client,
                now,
            )?;
            return Ok(identity);
        }
    }
    let bytes = sf::read_private(&path).with_context(|| {
        format!(
            "identity not found at {}; run `grid init --state-dir {}` first",
            path.display(),
            state_dir.display()
        )
    })?;
    let pem = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow::anyhow!("identity key file is not valid UTF-8"))?;
    // The secret key does not contain the metadata required to reconstruct this record.
    let public_path = state_dir.join("identity.pub.json");
    let public: PublicIdentity = if public_path.exists() {
        let pub_bytes = fs::read(&public_path)
            .map_err(|e| anyhow::anyhow!("failed to read public identity: {}", e))?;
        serde_json::from_slice(&pub_bytes)
            .map_err(|e| anyhow::anyhow!("invalid public identity file: {}", e))?
    } else {
        bail!(
            "public identity not found; restore identity.pub.json from backup or initialize a new state directory"
        )
    };
    Ok(Identity::from_pkcs8_pem(pem, public)?)
}

pub fn persist_cli_identity(state_dir: &Path, identity: &Identity) -> Result<()> {
    sf::ensure_private_dir(state_dir)?;
    let secret_path = state_dir.join(IDENTITY_FILE);
    let public_path = state_dir.join("identity.pub.json");
    match (secret_path.exists(), public_path.exists()) {
        (true, true) => {
            let existing = load_identity(state_dir)?;
            if existing.device_id() != identity.device_id()
                || existing.public_key() != identity.public_key()
            {
                bail!("CLI state directory already contains a different Grid identity");
            }
            Ok(())
        }
        (false, false) => {
            let pem = identity.to_pkcs8_pem()?;
            sf::write_new_private(&secret_path, pem.as_bytes())?;
            if let Err(error) = write_json(&public_path, identity.public()) {
                return match fs::remove_file(&secret_path) {
                    Ok(()) => Err(error)
                        .context("could not save public identity; removed the new secret key"),
                    Err(cleanup_error) => bail!(
                        "could not save public identity ({error:#}); could not remove newly created secret key {} ({cleanup_error})",
                        secret_path.display()
                    ),
                };
            }
            Ok(())
        }
        _ => bail!("CLI identity files are incomplete; refusing to replace them"),
    }
}

pub fn trust_peer(state_dir: &Path, peer: TrustedPeer) -> Result<()> {
    let device_id: DeviceId = peer.device_id.parse()?;
    let public_key: [u8; 32] = hex::decode(&peer.public_key_hex)
        .map_err(|_| IdentityError::InvalidKey)?
        .try_into()
        .map_err(|_| IdentityError::InvalidKey)?;
    let public = PublicIdentity {
        device_id,
        public_key,
        identity_version: 1,
        key_version: 1,
        device_name: String::new(),
        device_type: DeviceType::Other,
        claimed_role: GridRole::Client,
        created_at: 0,
        protocol_versions: vec![1],
        rotation_chain: vec![],
    };
    public.verifying_key()?;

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
    let mut peers: Vec<TrustedPeer> = if path.exists() {
        serde_json::from_slice(&fs::read(&path)?)
            .with_context(|| format!("trusted-peer file is invalid: {}", path.display()))?
    } else {
        Vec::new()
    };

    let modern = crate::storage::files::GridPaths::under(state_dir);
    match (
        modern.identity_secret().exists(),
        modern.identity_public().exists(),
    ) {
        (true, true) => {
            let now = crate::crypto::SystemClock.now();
            let (identity, _) = crate::storage::files::load_or_create_identity(
                &modern,
                "grid-device",
                DeviceType::Other,
                GridRole::Client,
                now,
            )?;
            let trust = crate::storage::files::load_trust_store(&modern, &identity)?;
            for record in trust.records() {
                peers.retain(|peer| peer.device_id != record.device_id.to_string());
                if record.status == TrustStatus::Active {
                    peers.push(TrustedPeer {
                        device_id: record.device_id.to_string(),
                        public_key_hex: hex::encode(record.public_key),
                        can_publish_updates: record
                            .permissions
                            .contains(Permission::PublishUpdates),
                    });
                }
            }
        }
        (false, false) => {}
        _ => bail!("Grid identity files are incomplete; refusing to load peer trust"),
    }
    Ok(peers)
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
