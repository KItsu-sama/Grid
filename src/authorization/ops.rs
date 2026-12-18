//! Operation registry + per-request authorization.
//!
//! Authentication (who is this?) is `network::tls::AuthenticatedPeer`.
//! Authorization (may they do *this*, *here*, *now*?) is decided here, on
//! **every** request, against the *current* trust store, not against what was
//! true when the connection opened. So a revocation, a downgrade of
//! permissions, or a key rotation takes effect on the next request even over
//! an already-open connection.
//!
//! There is no shell, no arbitrary command, no "run as admin". Each operation
//! is a typed, argument-validated, size-limited, read-only function.

use super::permissions::{FileScope, Permission};
use crate::audit::{AuditEvent, AuditSink, Outcome};
use crate::crypto::Clock;
use crate::network::tls::AuthenticatedPeer;
use crate::pairing::ratelimit::KeyedLimiter;
use crate::pairing::trust::{DomainId, TrustStatus, TrustStore};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub const MAX_REQUEST_ARGS_BYTES: usize = 2048;
pub const MAX_LIST_ENTRIES: u32 = 1000;
pub const DEFAULT_LIST_ENTRIES: u32 = 100;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    SystemInfo,
    StorageInfo,
    ServiceStatus,
    FileList,
    SyncStatus,
}

impl Operation {
    pub const ALL: [Operation; 5] = [
        Operation::SystemInfo,
        Operation::StorageInfo,
        Operation::ServiceStatus,
        Operation::FileList,
        Operation::SyncStatus,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Operation::SystemInfo => "system.info",
            Operation::StorageInfo => "storage.info",
            Operation::ServiceStatus => "service.status",
            Operation::FileList => "file.list",
            Operation::SyncStatus => "sync.status",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.name() == s)
    }
    pub fn required(self) -> Permission {
        match self {
            Operation::SystemInfo => Permission::SystemInfo,
            Operation::StorageInfo => Permission::StorageInfo,
            Operation::ServiceStatus => Permission::ServiceStatus,
            Operation::FileList => Permission::FileList,
            Operation::SyncStatus => Permission::SyncStatus,
        }
    }
}

/// Untrusted wire request.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub op: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileListArgs {
    path: String,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceArgs {
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Args {
    None,
    FileList { path: String, limit: u32 },
    Service { name: String },
}

/// The only message a peer ever sees on failure. Reasons go to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SafeError {
    #[error("denied")]
    Denied,
    #[error("bad request")]
    BadRequest,
    #[error("rate limited")]
    RateLimited,
    #[error("unavailable")]
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct Authorized {
    pub op: Operation,
    pub args: Args,
    pub scope: FileScope,
    pub max_entries: u32,
    pub max_response_bytes: usize,
}

pub fn validate(req: &Request) -> Result<(Operation, Args), SafeError> {
    if req.op.len() > 32 {
        return Err(SafeError::BadRequest);
    }
    let op = Operation::parse(&req.op).ok_or(SafeError::BadRequest)?;
    let raw = if req.args.is_null() {
        String::new()
    } else {
        req.args.to_string()
    };
    if raw.len() > MAX_REQUEST_ARGS_BYTES {
        return Err(SafeError::BadRequest);
    }
    let args = match op {
        Operation::FileList => {
            let a: FileListArgs =
                serde_json::from_value(req.args.clone()).map_err(|_| SafeError::BadRequest)?;
            let path =
                super::permissions::normalize_abs(&a.path).map_err(|_| SafeError::BadRequest)?;
            Args::FileList {
                path,
                limit: a
                    .limit
                    .unwrap_or(DEFAULT_LIST_ENTRIES)
                    .clamp(1, MAX_LIST_ENTRIES),
            }
        }
        Operation::ServiceStatus => {
            let a: ServiceArgs =
                serde_json::from_value(req.args.clone()).map_err(|_| SafeError::BadRequest)?;
            let ok = !a.name.is_empty()
                && a.name.len() <= 64
                && a.name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'));
            if !ok {
                return Err(SafeError::BadRequest);
            }
            Args::Service { name: a.name }
        }
        _ => {
            if !(req.args.is_null() || req.args.as_object().is_some_and(|o| o.is_empty())) {
                return Err(SafeError::BadRequest);
            }
            Args::None
        }
    };
    Ok((op, args))
}

pub struct Authorizer {
    trust: Arc<RwLock<TrustStore>>,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    limiter: Mutex<KeyedLimiter<crate::pairing::identity::DeviceId>>,
}

impl Authorizer {
    pub fn new(
        trust: Arc<RwLock<TrustStore>>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            trust,
            audit,
            clock,
            limiter: Mutex::new(KeyedLimiter::new(30, 10, 4096)),
        }
    }

    fn deny(&self, peer: &AuthenticatedPeer, op: &str, why: &str, e: SafeError) -> SafeError {
        self.audit.record(
            AuditEvent::new(self.clock.now(), "authz", Outcome::Denied)
                .actor(peer.device_id())
                .detail(&format!("{op}: {why}")),
        );
        e
    }

    /// Check one request. Never trusts anything cached from connection setup.
    pub fn authorize(
        &self,
        peer: &AuthenticatedPeer,
        domain: &DomainId,
        req: &Request,
    ) -> Result<Authorized, SafeError> {
        let now = self.clock.now();
        let name: String = req
            .op
            .chars()
            .filter(|c| c.is_ascii_graphic())
            .take(32)
            .collect();
        let allowed = self
            .limiter
            .lock()
            .map(|mut l| l.allow(&peer.device_id(), now))
            .unwrap_or(false);
        if !allowed {
            return Err(self.deny(peer, &name, "rate limited", SafeError::RateLimited));
        }
        let (op, args) = validate(req).map_err(|e| self.deny(peer, &name, "invalid request", e))?;
        if !peer.domains().contains(domain) {
            return Err(self.deny(
                peer,
                &name,
                "domain not authenticated for peer",
                SafeError::Denied,
            ));
        }
        let t = self
            .trust
            .read()
            .map_err(|_| self.deny(peer, &name, "store unavailable", SafeError::Unavailable))?;
        let rec = t
            .record(domain, &peer.device_id())
            .filter(|r| r.status == TrustStatus::Active)
            .ok_or_else(|| self.deny(peer, &name, "no active trust record", SafeError::Denied))?;
        if rec.public_key != peer.identity_key() || rec.key_version != peer.key_version() {
            return Err(self.deny(peer, &name, "key does not match record", SafeError::Denied));
        }
        if !rec.permissions.contains(op.required()) {
            return Err(self.deny(peer, &name, "permission not granted", SafeError::Denied));
        }
        if let Args::FileList { path, .. } = &args {
            if !rec.file_scope.allows(path) {
                return Err(self.deny(peer, &name, "path outside scope", SafeError::Denied));
            }
        }
        let scope = rec.file_scope.clone();
        drop(t);
        self.audit.record(
            AuditEvent::new(now, "authz", Outcome::Allowed)
                .actor(peer.device_id())
                .detail(op.name()),
        );
        Ok(Authorized {
            op,
            args,
            scope,
            max_entries: MAX_LIST_ENTRIES,
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }
}

/// Resolve `requested` and prove it is inside one of the scope roots *after*
/// resolving symlinks.
pub fn resolve_within(scope: &FileScope, requested: &str) -> Result<PathBuf, SafeError> {
    let want = std::fs::canonicalize(requested).map_err(|_| SafeError::Denied)?;
    for r in scope.roots() {
        if let Ok(root) = std::fs::canonicalize(r) {
            if want.starts_with(&root) {
                return Ok(want);
            }
        }
    }
    Err(SafeError::Denied)
}

fn clean_name(n: &std::ffi::OsStr) -> String {
    n.to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(255)
        .collect()
}

/// Execute an already-authorized operation. Read-only, bounded, and returns
/// no absolute paths.
pub fn execute(a: &Authorized) -> Result<serde_json::Value, SafeError> {
    match (&a.op, &a.args) {
        (Operation::SystemInfo, _) => Ok(serde_json::json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "grid_version": env!("CARGO_PKG_VERSION"),
        })),
        (Operation::FileList, Args::FileList { path, limit }) => {
            let dir = resolve_within(&a.scope, path)?;
            list_dir(
                &dir,
                (*limit).min(a.max_entries) as usize,
                a.max_response_bytes,
            )
        }
        // Declared and authorized, but not implemented yet (needs OS APIs).
        _ => Err(SafeError::Unavailable),
    }
}

fn list_dir(dir: &Path, limit: usize, max_bytes: usize) -> Result<serde_json::Value, SafeError> {
    let rd = std::fs::read_dir(dir).map_err(|_| SafeError::Unavailable)?;
    let (mut out, mut bytes, mut truncated) = (Vec::new(), 0usize, false);
    for e in rd.flatten() {
        if out.len() >= limit || bytes > max_bytes {
            truncated = true;
            break;
        }
        let name = clean_name(&e.file_name());
        // symlink_metadata: never follow links out of the scope while listing
        let kind = match e.path().symlink_metadata() {
            Ok(m) if m.file_type().is_symlink() => "symlink",
            Ok(m) if m.is_dir() => "dir",
            Ok(_) => "file",
            Err(_) => "unknown",
        };
        bytes += name.len() + 24;
        out.push(serde_json::json!({ "name": name, "type": kind }));
    }
    Ok(serde_json::json!({ "entries": out, "truncated": truncated }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::MemoryAudit;
    use crate::authorization::permissions::PermissionSet;
    use crate::crypto::ManualClock;
    use crate::pairing::identity::{Identity, test_identity};
    use crate::pairing::trust::{ApprovalRequest, DomainKind, DomainRole, RevokeReason};
    use serde_json::json;

    const T0: u64 = 1_800_000_000;

    struct Fx {
        root: Identity,
        peer: Identity,
        store: Arc<RwLock<TrustStore>>,
        dom: DomainId,
        audit: Arc<MemoryAudit>,
        authz: Authorizer,
    }

    fn fx(perms: &[Permission], scope: &[&str]) -> Fx {
        let (root, peer) = (test_identity("root"), test_identity("peer"));
        let mut ts = TrustStore::new(root.device_id());
        let dom = ts
            .found_domain("home", DomainKind::Personal, root.public())
            .unwrap();
        ts.approve(
            ApprovalRequest {
                domain: dom,
                identity: peer.public(),
                role: DomainRole::Device,
                permissions: PermissionSet::of(perms),
                file_scope: FileScope::new(scope).unwrap(),
                reapprove_revoked: false,
            },
            T0,
        )
        .unwrap();
        let store = Arc::new(RwLock::new(ts));
        let audit = Arc::new(MemoryAudit::default());
        let authz = Authorizer::new(store.clone(), audit.clone(), Arc::new(ManualClock::new(T0)));
        Fx {
            root,
            peer,
            store,
            dom,
            audit,
            authz,
        }
    }
    fn ap(f: &Fx) -> AuthenticatedPeer {
        AuthenticatedPeer::for_tests(f.peer.device_id(), f.peer.public_key(), vec![f.dom])
    }
    fn req(op: &str, args: serde_json::Value) -> Request {
        Request {
            op: op.into(),
            args,
        }
    }

    #[test]
    fn granted_permission_allows_only_that_operation() {
        let f = fx(&[Permission::SystemInfo], &[]);
        assert!(
            f.authz
                .authorize(&ap(&f), &f.dom, &req("system.info", json!(null)))
                .is_ok()
        );
        for op in ["storage.info", "sync.status"] {
            assert_eq!(
                f.authz
                    .authorize(&ap(&f), &f.dom, &req(op, json!(null)))
                    .unwrap_err(),
                SafeError::Denied
            );
        }
        assert_eq!(
            f.authz
                .authorize(
                    &ap(&f),
                    &f.dom,
                    &req("service.status", json!({"name": "sshd"}))
                )
                .unwrap_err(),
            SafeError::Denied
        );
    }

    #[test]
    fn pairing_alone_grants_nothing() {
        let f = fx(&[], &[]);
        for op in Operation::ALL {
            let args = match op {
                Operation::FileList => json!({"path": "/tmp"}),
                Operation::ServiceStatus => json!({"name": "x"}),
                _ => json!(null),
            };
            assert!(
                f.authz
                    .authorize(&ap(&f), &f.dom, &req(op.name(), args))
                    .is_err(),
                "{op:?}"
            );
        }
    }

    #[test]
    fn no_operation_requires_or_exposes_admin_and_no_shell_exists() {
        for op in Operation::ALL {
            assert!(!op.required().is_admin());
        }
        for bad in [
            "shell",
            "exec",
            "system.exec",
            "sudo",
            "admin.approve",
            "file.write",
            "../system.info",
            "",
        ] {
            assert!(Operation::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn revocation_applies_to_the_very_next_request_on_an_open_connection() {
        let f = fx(&[Permission::SystemInfo], &[]);
        let peer = ap(&f);
        assert!(
            f.authz
                .authorize(&peer, &f.dom, &req("system.info", json!(null)))
                .is_ok()
        );
        f.store
            .write()
            .unwrap()
            .revoke(&f.root, f.dom, f.peer.device_id(), RevokeReason::Lost, T0)
            .unwrap();
        assert_eq!(
            f.authz
                .authorize(&peer, &f.dom, &req("system.info", json!(null)))
                .unwrap_err(),
            SafeError::Denied
        );
    }

    #[test]
    fn authentication_in_one_domain_does_not_authorize_another() {
        let f = fx(&[Permission::SystemInfo], &[]);
        let other = DomainId::generate();
        assert_eq!(
            f.authz
                .authorize(&ap(&f), &other, &req("system.info", json!(null)))
                .unwrap_err(),
            SafeError::Denied
        );
        // a peer object claiming another key than the record
        let imp = AuthenticatedPeer::for_tests(
            f.peer.device_id(),
            test_identity("evil").public_key(),
            vec![f.dom],
        );
        assert_eq!(
            f.authz
                .authorize(&imp, &f.dom, &req("system.info", json!(null)))
                .unwrap_err(),
            SafeError::Denied
        );
    }

    #[test]
    fn invalid_requests_are_rejected_before_any_permission_logic() {
        let f = fx(
            &[
                Permission::FileList,
                Permission::ServiceStatus,
                Permission::SystemInfo,
            ],
            &["/srv/shared"],
        );
        let p = ap(&f);
        for r in [
            req("file.list", json!({"path": "/srv/shared", "extra": 1})),
            req("file.list", json!({"path": "relative"})),
            req("file.list", json!({"path": "/srv/shared/../../etc"})),
            req("file.list", json!({"path": "/srv/shared\0"})),
            req("file.list", json!({})),
            req("service.status", json!({"name": "a; rm -rf /"})),
            req("service.status", json!({"name": "$(id)"})),
            req("service.status", json!({"name": "x".repeat(65)})),
            req("system.info", json!({"unexpected": true})),
            req("system.info", json!("x".repeat(5000))),
            req(&"a".repeat(100), json!(null)),
        ] {
            assert_eq!(
                f.authz.authorize(&p, &f.dom, &r).unwrap_err(),
                SafeError::BadRequest,
                "{r:?}"
            );
        }
        assert!(serde_json::from_str::<Request>(r#"{"op":"system.info","sudo":true}"#).is_err());
    }

    #[test]
    fn file_scope_is_enforced_lexically_and_on_the_resolved_path() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join("shared");
        let secret = d.path().join("secret");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(shared.join("a.txt"), b"x").unwrap();
        std::fs::write(secret.join("passwords.txt"), b"x").unwrap();
        let f = fx(&[Permission::FileList], &[shared.to_str().unwrap()]);
        let p = ap(&f);

        let ok = f
            .authz
            .authorize(
                &p,
                &f.dom,
                &req("file.list", json!({"path": shared.to_str().unwrap()})),
            )
            .unwrap();
        let v = execute(&ok).unwrap();
        assert_eq!(v["entries"][0]["name"], "a.txt");
        assert!(
            !v.to_string().contains(d.path().to_str().unwrap()),
            "no absolute paths in responses"
        );

        assert_eq!(
            f.authz
                .authorize(
                    &p,
                    &f.dom,
                    &req("file.list", json!({"path": secret.to_str().unwrap()}))
                )
                .unwrap_err(),
            SafeError::Denied
        );
        let prefix = format!("{}-private", shared.to_str().unwrap());
        assert_eq!(
            f.authz
                .authorize(&p, &f.dom, &req("file.list", json!({"path": prefix})))
                .unwrap_err(),
            SafeError::Denied
        );

        #[cfg(unix)]
        {
            // symlink inside the shared dir pointing at the secret dir: lexically allowed, must fail on resolve
            std::os::unix::fs::symlink(&secret, shared.join("escape")).unwrap();
            let sneaky = shared.join("escape");
            let a = f
                .authz
                .authorize(
                    &p,
                    &f.dom,
                    &req("file.list", json!({"path": sneaky.to_str().unwrap()})),
                )
                .unwrap();
            assert_eq!(execute(&a).unwrap_err(), SafeError::Denied);
            // and the listing itself reports the link as a link, without following it
            let v = execute(&ok).unwrap();
            assert!(
                v["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["name"] == "escape" && e["type"] == "symlink")
            );
        }
    }

    #[test]
    fn listing_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..50 {
            std::fs::write(d.path().join(format!("f{i}")), b"").unwrap();
        }
        let f = fx(&[Permission::FileList], &[d.path().to_str().unwrap()]);
        let a = f
            .authz
            .authorize(
                &ap(&f),
                &f.dom,
                &req(
                    "file.list",
                    json!({"path": d.path().to_str().unwrap(), "limit": 5}),
                ),
            )
            .unwrap();
        let v = execute(&a).unwrap();
        assert_eq!(v["entries"].as_array().unwrap().len(), 5);
        assert_eq!(v["truncated"], true);
        // absurd limits are clamped, not honoured
        let (_, args) = validate(&req(
            "file.list",
            json!({"path": "/tmp", "limit": 4_000_000_000u64}),
        ))
        .unwrap();
        assert_eq!(
            args,
            Args::FileList {
                path: "/tmp".into(),
                limit: MAX_LIST_ENTRIES
            }
        );
    }

    #[test]
    fn per_device_rate_limit_and_audit_of_every_decision() {
        let f = fx(&[Permission::SystemInfo], &[]);
        let p = ap(&f);
        let mut limited = 0;
        for _ in 0..60 {
            if matches!(
                f.authz
                    .authorize(&p, &f.dom, &req("system.info", json!(null))),
                Err(SafeError::RateLimited)
            ) {
                limited += 1;
            }
        }
        assert!(limited >= 25);
        assert!(f.audit.count("authz", Outcome::Allowed) >= 25);
        assert!(f.audit.count("authz", Outcome::Denied) >= 25);
        // peer-visible errors carry no internals
        assert_eq!(SafeError::Denied.to_string(), "denied");
    }
}
