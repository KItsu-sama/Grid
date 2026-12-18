//! Permissions are typed, explicit and additive. Nothing is granted by default,
//! pairing grants nothing by itself, and administrative permissions are a
//! separate class that role templates never include.

use crate::pairing::identity::GridRole;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    SystemInfo,
    StorageInfo,
    ServiceStatus,
    FileList,
    SyncStatus,
    /// Publish signed Grid application updates to paired devices.
    PublishUpdates,
    /// Administrative: approve new devices into a domain.
    ApproveDevices,
    /// Administrative: revoke devices in a domain.
    RevokeDevices,
}

impl Permission {
    pub const fn is_admin(self) -> bool {
        matches!(self, Permission::ApproveDevices | Permission::RevokeDevices)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PermissionSet(BTreeSet<Permission>);

impl PermissionSet {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn of(items: &[Permission]) -> Self {
        Self(items.iter().copied().collect())
    }
    pub fn contains(&self, p: Permission) -> bool {
        self.0.contains(&p)
    }
    pub fn is_subset_of(&self, other: &PermissionSet) -> bool {
        self.0.is_subset(&other.0)
    }
    pub fn has_admin(&self) -> bool {
        self.0.iter().any(|p| p.is_admin())
    }
    pub fn iter(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().copied()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Suggested least-privilege starting point per role. **Never admin.**
    /// A human still has to choose to grant these at approval time.
    pub fn template_for(role: GridRole) -> Self {
        match role {
            GridRole::Client => Self::of(&[Permission::SystemInfo, Permission::SyncStatus]),
            GridRole::Worker => Self::of(&[
                Permission::SystemInfo,
                Permission::SyncStatus,
                Permission::StorageInfo,
                Permission::ServiceStatus,
            ]),
            GridRole::Main => Self::of(&[
                Permission::SystemInfo,
                Permission::SyncStatus,
                Permission::StorageInfo,
                Permission::ServiceStatus,
                Permission::FileList,
            ]),
        }
    }
}

/// Directories a device may list. Empty = nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FileScope(Vec<String>);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid path")]
pub struct PathError;

/// Lexically normalise an absolute path: reject NUL, relative paths and any
/// `..` component; unify separators; strip trailing separators.
pub fn normalize_abs(path: &str) -> Result<String, PathError> {
    if path.is_empty() || path.len() > 1024 || path.contains('\0') {
        return Err(PathError);
    }
    let p = path.replace('\\', "/");
    let is_unix_abs = p.starts_with('/');
    let b = p.as_bytes();
    let is_win_abs = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/';
    if !(is_unix_abs || is_win_abs) {
        return Err(PathError);
    }
    let mut parts = Vec::new();
    for comp in p.split('/') {
        match comp {
            "" | "." => {}
            ".." => return Err(PathError),
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    Ok(if is_unix_abs {
        format!("/{joined}")
    } else {
        joined
    })
}

impl FileScope {
    pub fn new(roots: &[&str]) -> Result<Self, PathError> {
        let mut v = Vec::new();
        for r in roots {
            v.push(normalize_abs(r)?);
        }
        Ok(Self(v))
    }
    pub fn roots(&self) -> &[String] {
        &self.0
    }
    /// Lexical containment on component boundaries (`/data` does not allow
    /// `/data-private`). Callers that touch the filesystem must additionally
    /// canonicalise to defeat symlink escapes (see `authorization::ops`).
    pub fn allows(&self, path: &str) -> bool {
        let Ok(p) = normalize_abs(path) else {
            return false;
        };
        let win = p.as_bytes().get(1) == Some(&b':');
        self.0.iter().any(|root| {
            let (p, r) = if win {
                (p.to_lowercase(), root.to_lowercase())
            } else {
                (p.clone(), root.clone())
            };
            p == r || p.starts_with(&format!("{}/", r.trim_end_matches('/')))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_never_contain_admin() {
        for r in [GridRole::Client, GridRole::Worker, GridRole::Main] {
            let template = PermissionSet::template_for(r);
            assert!(!template.has_admin());
            assert!(!template.contains(Permission::PublishUpdates));
        }
    }

    #[test]
    fn scope_blocks_traversal_and_prefix_tricks() {
        let s = FileScope::new(&["/srv/grid/shared"]).unwrap();
        assert!(s.allows("/srv/grid/shared"));
        assert!(s.allows("/srv/grid/shared/docs/a.txt"));
        assert!(!s.allows("/srv/grid/shared-private"));
        assert!(!s.allows("/srv/grid/shared/../secret"));
        assert!(!s.allows("relative/path"));
        assert!(!s.allows("/srv/grid/shared/\0x"));
        assert!(!FileScope::default().allows("/srv/grid/shared"));
    }

    #[test]
    fn windows_paths_are_case_insensitive_and_separator_agnostic() {
        let s = FileScope::new(&["D:\\PersonalGrid\\shared"]).unwrap();
        assert!(s.allows("d:/personalgrid/SHARED/x"));
        assert!(!s.allows("D:\\PersonalGrid\\inbox"));
        assert!(!s.allows("D:\\PersonalGrid\\shared\\..\\inbox"));
    }
}
