//! On-disk layout and identity / trust-store persistence.
//!
//! ```text
//! <base>/config/identity.key       Ed25519 secret, PKCS#8 PEM, 0600     (secret)
//! <base>/config/identity.pub.json  PublicIdentity                       (public)
//! <base>/config/transport.key      TLS key, PKCS#8 PEM, 0600            (secret)
//! <base>/config/transport.crt.pem  X.509 certificate with Grid binding  (public)
//! <base>/data/trust.store          signed trust store, 0600
//! <base>/data/audit.log            JSONL audit trail, 0600
//! ```
//! Startup rules: an existing identity is loaded and **never** replaced; a
//! half-present identity (secret without public record or vice-versa) is an
//! error that needs a human, not a silent regeneration.

use super::secure_file::{self as sf, StorageError};
use crate::pairing::identity::{DeviceType, GridRole, Identity, IdentityError, PublicIdentity};
use crate::pairing::trust::{TrustError, TrustStore};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum FilesError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(
        "identity files are incomplete (secret and public record must exist together); refusing to regenerate"
    )]
    IncompleteIdentity,
    #[error("trust store belongs to a different device")]
    ForeignTrustStore,
    #[error("malformed public identity file")]
    BadPublicFile,
    #[error("persisted identity does not match the identity being imported")]
    IdentityMismatch,
    #[error(
        "could not persist imported public identity ({save_error}); could not remove new secret ({cleanup_error})"
    )]
    ImportRollbackFailed {
        save_error: String,
        cleanup_error: String,
    },
}

#[derive(Debug, Clone)]
pub struct GridPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl GridPaths {
    pub fn under(base: &Path) -> Self {
        Self {
            config_dir: base.join("config"),
            data_dir: base.join("data"),
        }
    }
    /// `%LOCALAPPDATA%\grid` on Windows, `$XDG_DATA_HOME/grid` or
    /// `~/.local/share/grid` elsewhere. Never relative to the CWD.
    pub fn default_for_user() -> Option<Self> {
        let base = if cfg!(windows) {
            PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("grid")
        } else if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
            PathBuf::from(x).join("grid")
        } else {
            PathBuf::from(std::env::var_os("HOME")?).join(".local/share/grid")
        };
        Some(Self::under(&base))
    }
    pub fn ensure(&self) -> Result<(), FilesError> {
        sf::ensure_private_dir(&self.config_dir)?;
        sf::ensure_private_dir(&self.data_dir)?;
        Ok(())
    }
    pub fn identity_secret(&self) -> PathBuf {
        self.config_dir.join("identity.key")
    }
    pub fn identity_public(&self) -> PathBuf {
        self.config_dir.join("identity.pub.json")
    }
    pub fn transport_key(&self) -> PathBuf {
        self.config_dir.join("transport.key")
    }
    pub fn transport_cert(&self) -> PathBuf {
        self.config_dir.join("transport.crt.pem")
    }
    pub fn trust_store(&self) -> PathBuf {
        self.data_dir.join("trust.store")
    }
    pub fn audit_log(&self) -> PathBuf {
        self.data_dir.join("audit.log")
    }
}

/// Load the persisted identity, or create one on first run. Returns whether
/// it was created.
pub fn load_or_create_identity(
    paths: &GridPaths,
    name: &str,
    device_type: DeviceType,
    role: GridRole,
    now: u64,
) -> Result<(Identity, bool), FilesError> {
    paths.ensure()?;
    let (sec, public) = (paths.identity_secret(), paths.identity_public());
    match (sec.exists(), public.exists()) {
        (true, true) => {
            let pem = sf::read_private(&sec)?;
            let pem = std::str::from_utf8(&pem).map_err(|_| IdentityError::BadSecret)?;
            let pub_bytes = std::fs::read(&public).map_err(StorageError::from)?;
            if pub_bytes.len() > 64 * 1024 {
                return Err(FilesError::BadPublicFile);
            }
            let p: PublicIdentity =
                serde_json::from_slice(&pub_bytes).map_err(|_| FilesError::BadPublicFile)?;
            Ok((Identity::from_pkcs8_pem(pem, p)?, false))
        }
        (false, false) => {
            let id = Identity::generate(name, device_type, role, now)?;
            let pem = id.to_pkcs8_pem()?;
            sf::write_new_private(&sec, pem.as_bytes())?; // create_new: cannot clobber
            persist_public(paths, &id)?;
            Ok((id, true))
        }
        _ => Err(FilesError::IncompleteIdentity),
    }
}

fn persist_public(paths: &GridPaths, id: &Identity) -> Result<(), FilesError> {
    let json = serde_json::to_vec_pretty(id.public()).map_err(|_| FilesError::BadPublicFile)?;
    sf::atomic_write(&paths.identity_public(), &json, false)?;
    Ok(())
}

/// Import an already-established identity without replacing either storage
/// layout. Existing modern files must authenticate to the same identity.
pub fn persist_identity(paths: &GridPaths, id: &Identity) -> Result<(), FilesError> {
    paths.ensure()?;
    let (secret, public) = (paths.identity_secret(), paths.identity_public());
    match (secret.exists(), public.exists()) {
        (true, true) => {
            let existing = load_or_create_identity(
                paths,
                &id.public().device_name,
                id.public().device_type,
                id.public().claimed_role,
                id.public().created_at,
            )?
            .0;
            if existing.device_id() != id.device_id() || existing.public_key() != id.public_key() {
                return Err(FilesError::IdentityMismatch);
            }
            Ok(())
        }
        (false, false) => {
            let pem = id.to_pkcs8_pem()?;
            sf::write_new_private(&secret, pem.as_bytes())?;
            if let Err(error) = persist_public(paths, id) {
                return match std::fs::remove_file(&secret) {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(FilesError::ImportRollbackFailed {
                        save_error: error.to_string(),
                        cleanup_error: cleanup_error.to_string(),
                    }),
                };
            }
            Ok(())
        }
        _ => Err(FilesError::IncompleteIdentity),
    }
}

/// Persist after `Identity::rotate`. The new secret replaces the old one
/// atomically; the public record (with the rotation chain) follows.
pub fn persist_rotated_identity(paths: &GridPaths, id: &Identity) -> Result<(), FilesError> {
    let pem = id.to_pkcs8_pem()?;
    sf::atomic_write(&paths.identity_secret(), pem.as_bytes(), true)?;
    persist_public(paths, id)
}

pub fn load_trust_store(paths: &GridPaths, id: &Identity) -> Result<TrustStore, FilesError> {
    let p = paths.trust_store();
    if !p.exists() {
        return Ok(TrustStore::new(id.device_id()));
    }
    let bytes = sf::read_private(&p)?;
    let ts = TrustStore::from_signed_bytes(&bytes, &id.public_key())?;
    if ts.local_device() != id.device_id() {
        return Err(FilesError::ForeignTrustStore);
    }
    Ok(ts)
}

pub fn save_trust_store(
    paths: &GridPaths,
    id: &Identity,
    ts: &TrustStore,
) -> Result<(), FilesError> {
    let bytes = ts.to_signed_bytes(id)?;
    sf::atomic_write(&paths.trust_store(), &bytes, true)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::permissions::{FileScope, PermissionSet};
    use crate::pairing::trust::{ApprovalRequest, DomainKind, DomainRole};

    fn mk(dir: &Path) -> (GridPaths, Identity) {
        let p = GridPaths::under(dir);
        let (id, created) =
            load_or_create_identity(&p, "laptop", DeviceType::Windows, GridRole::Main, 5).unwrap();
        assert!(created);
        (p, id)
    }

    #[test]
    fn identity_persists_and_is_never_replaced_on_restart() {
        let d = tempfile::tempdir().unwrap();
        let (p, a) = mk(d.path());
        let (b, created) =
            load_or_create_identity(&p, "other-name", DeviceType::Linux, GridRole::Client, 99)
                .unwrap();
        assert!(!created);
        assert_eq!(a.device_id(), b.device_id());
        assert_eq!(b.public().device_name, "laptop"); // new name did not overwrite
    }

    #[test]
    fn half_present_identity_is_an_error_not_a_regeneration() {
        let d = tempfile::tempdir().unwrap();
        let (p, a) = mk(d.path());
        std::fs::remove_file(p.identity_public()).unwrap();
        assert!(matches!(
            load_or_create_identity(&p, "x", DeviceType::Linux, GridRole::Client, 1),
            Err(FilesError::IncompleteIdentity)
        ));
        drop(a);
        std::fs::remove_file(p.identity_secret()).unwrap();
        // now fully empty again -> a *new* identity is allowed (explicit wipe)
        assert!(
            load_or_create_identity(&p, "x", DeviceType::Linux, GridRole::Client, 1)
                .unwrap()
                .1
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_has_no_group_or_world_access_and_public_file_has_no_secret() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (p, a) = mk(d.path());
        let mode = std::fs::metadata(p.identity_secret())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        let pem = std::fs::read_to_string(p.identity_secret()).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let public = std::fs::read_to_string(p.identity_public()).unwrap();
        assert!(!public.contains(&body));
        let _ = a;
    }

    #[test]
    fn trust_store_roundtrip_and_foreign_store_rejected() {
        let d = tempfile::tempdir().unwrap();
        let (p, a) = mk(d.path());
        let mut ts = load_trust_store(&p, &a).unwrap();
        let dom = ts
            .found_domain("home", DomainKind::Personal, a.public())
            .unwrap();
        let peer = Identity::generate("peer", DeviceType::Android, GridRole::Client, 1).unwrap();
        ts.approve(
            ApprovalRequest {
                domain: dom,
                identity: peer.public(),
                role: DomainRole::Device,
                permissions: PermissionSet::empty(),
                file_scope: FileScope::default(),
                reapprove_revoked: false,
            },
            10,
        )
        .unwrap();
        save_trust_store(&p, &a, &ts).unwrap();
        let back = load_trust_store(&p, &a).unwrap();
        assert_eq!(back.len(), 1);
        // a store signed by someone else cannot be loaded by us
        let other = Identity::generate("o", DeviceType::Linux, GridRole::Client, 1).unwrap();
        assert!(load_trust_store(&p, &other).is_err());
    }
}
