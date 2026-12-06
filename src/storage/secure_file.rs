//! Private-file primitives for key material, trust stores and audit logs.
//!
//! Unix: files are created with mode 0600 *at creation time* (never
//! create-then-chmod), with `O_NOFOLLOW` so a planted symlink is refused,
//! `create_new` so an existing secret is never silently replaced, fsync before
//! rename, and loaded files must be regular and not group/world accessible.
//!
//! Windows: the file is created, then its ACL is reduced to the current user
//! with `icacls` (inheritance removed). Failure to restrict is an error, and
//! the secret is not left behind. NOTE: this Windows path compiles only on
//! Windows and has **not** been executed in the audit environment; DPAPI /
//! Credential Manager is the recommended replacement (see docs/SECURITY_AUDIT.md).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const MAX_SECRET_FILE: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("refusing insecure path: {0}")]
    Insecure(&'static str),
    #[error("file already exists; refusing to overwrite")]
    AlreadyExists,
    #[error("file is not a regular file or is a symlink")]
    NotRegular,
    #[error("file too large")]
    TooLarge,
}

fn reject_symlink(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(StorageError::NotRegular),
        _ => Ok(()),
    }
}

#[cfg(unix)]
mod plat {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    pub fn private_opts(create_new: bool, append: bool, mode: u32) -> OpenOptions {
        let mut o = OpenOptions::new();
        if append {
            o.append(true).create(true);
        } else {
            o.write(true);
            if create_new {
                o.create_new(true);
            }
        }
        o.mode(mode).custom_flags(libc::O_NOFOLLOW);
        o
    }
    pub fn after_create(_p: &Path) -> Result<(), StorageError> {
        Ok(())
    }
    pub fn check_private(f: &File) -> Result<(), StorageError> {
        let m = f.metadata()?;
        if !m.is_file() {
            return Err(StorageError::NotRegular);
        }
        if m.permissions().mode() & 0o077 != 0 {
            return Err(StorageError::Insecure("file is accessible by group/others"));
        }
        Ok(())
    }
    pub fn mkdir_private(p: &Path) -> Result<(), StorageError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(p)?;
        let m = fs::symlink_metadata(p)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(StorageError::NotRegular);
        }
        if m.permissions().mode() & 0o077 != 0 {
            return Err(StorageError::Insecure(
                "directory is accessible by group/others",
            ));
        }
        Ok(())
    }
    pub fn open_read(p: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
    }
    pub fn replace(src: &Path, dst: &Path) -> io::Result<()> {
        fs::rename(src, dst)
    }
}

#[cfg(windows)]
mod plat {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    pub fn private_opts(create_new: bool, append: bool, _mode: u32) -> OpenOptions {
        let mut o = OpenOptions::new();
        if append {
            o.append(true).create(true);
        } else {
            o.write(true);
            if create_new {
                o.create_new(true);
            }
        }
        o
    }
    pub fn after_create(p: &Path) -> Result<(), StorageError> {
        let domain =
            std::env::var("USERDOMAIN").map_err(|_| StorageError::Insecure("USERDOMAIN unset"))?;
        let user =
            std::env::var("USERNAME").map_err(|_| StorageError::Insecure("USERNAME unset"))?;
        let ok = std::process::Command::new("icacls")
            .arg(p)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{domain}\\{user}:(F)"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            Ok(())
        } else {
            let _ = fs::remove_file(p);
            Err(StorageError::Insecure(
                "could not restrict ACL to current user",
            ))
        }
    }
    pub fn check_private(f: &File) -> Result<(), StorageError> {
        if !f.metadata()?.is_file() {
            return Err(StorageError::NotRegular);
        }
        Ok(()) // ACL inspection not implemented; see module docs.
    }
    pub fn mkdir_private(p: &Path) -> Result<(), StorageError> {
        fs::create_dir_all(p)?;
        Ok(())
    }
    pub fn open_read(p: &Path) -> io::Result<File> {
        File::open(p)
    }
    pub fn replace(src: &Path, dst: &Path) -> io::Result<()> {
        let mut src: Vec<u16> = src.as_os_str().encode_wide().collect();
        let mut dst: Vec<u16> = dst.as_os_str().encode_wide().collect();
        if src.contains(&0) || dst.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains NUL",
            ));
        }
        src.push(0);
        dst.push(0);
        // SAFETY: Both NUL-terminated path buffers remain alive for the call.
        let replaced = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING
                    | windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH,
            )
        };
        if replaced == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Create (or verify) a private directory (0700 on Unix).
pub fn ensure_private_dir(path: &Path) -> Result<(), StorageError> {
    plat::mkdir_private(path)
}

/// Write a brand-new private file. Fails if the path already exists.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    reject_symlink(path)?;
    let mut f = plat::private_opts(true, false, 0o600)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                StorageError::AlreadyExists
            } else {
                e.into()
            }
        })?;
    plat::after_create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Read a private file (symlink-refusing, permission-checked, size-capped).
pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    reject_symlink(path)?;
    let f = plat::open_read(path)?;
    plat::check_private(&f)?;
    if f.metadata()?.len() > MAX_SECRET_FILE {
        return Err(StorageError::TooLarge);
    }
    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = f.take(MAX_SECRET_FILE + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SECRET_FILE {
        return Err(StorageError::TooLarge);
    }
    Ok(buf)
}

/// Atomically replace `path` (temp file in the same directory, fsync, rename).
/// `private` selects 0600 vs 0644.
pub fn atomic_write(path: &Path, bytes: &[u8], private: bool) -> Result<(), StorageError> {
    reject_symlink(path)?;
    let dir = path
        .parent()
        .ok_or(StorageError::Insecure("no parent directory"))?;
    let name = path
        .file_name()
        .ok_or(StorageError::Insecure("no file name"))?
        .to_string_lossy();
    let tmp = dir.join(format!(
        ".{name}.{}.tmp",
        hex::encode(crate::crypto::random_array::<6>())
    ));
    let mode = if private { 0o600 } else { 0o644 };
    let res = (|| -> Result<(), StorageError> {
        let mut f = plat::private_opts(true, false, mode).open(&tmp)?;
        if private {
            plat::after_create(&tmp)?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        plat::replace(&tmp, path)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn open_append_private(path: &Path) -> Result<File, StorageError> {
    reject_symlink(path)?;
    let f = plat::private_opts(false, true, 0o600).open(path)?;
    plat::after_create(path)?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn new_secret_is_0600_and_not_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        write_new_private(&p, b"secret").unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(matches!(
            write_new_private(&p, b"other"),
            Err(StorageError::AlreadyExists)
        ));
        assert_eq!(&**read_private(&p).unwrap(), b"secret");
    }

    #[cfg(unix)]
    #[test]
    fn loose_permissions_are_refused_on_read() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        write_new_private(&p, b"secret").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(read_private(&p), Err(StorageError::Insecure(_))));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("real");
        write_new_private(&target, b"x").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_private(&link).is_err());
        assert!(write_new_private(&link, b"y").is_err());
        assert!(atomic_write(&link, b"y", true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_created_0700_and_loose_dir_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("grid");
        ensure_private_dir(&p).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_dir(&p).is_err());
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        atomic_write(&p, b"one", true).unwrap();
        atomic_write(&p, b"two", true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn oversize_secret_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("big");
        write_new_private(&p, &vec![0u8; (MAX_SECRET_FILE + 1) as usize]).unwrap();
        let result = read_private(&p);
        assert!(
            matches!(&result, Err(StorageError::TooLarge)),
            "unexpected read result: {}",
            match result {
                Err(error) => error.to_string(),
                Ok(bytes) => format!("read {} bytes", bytes.len()),
            }
        );
    }
}
