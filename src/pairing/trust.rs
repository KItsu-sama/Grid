//! The trust store: the single authoritative record of which devices this
//! device has approved, in which trust domain, with which permissions.
//!
//! Model (see docs/THREAT_MODEL.md §Roots):
//!
//! * A **domain** (personal, company, ...) is an independent trust universe.
//!   Records are keyed by `(domain, device)`; trust in one domain never
//!   implies trust in another.
//! * A domain has one or more **Roots**, pinned *locally by the user* (the
//!   founder, or a device the user approved as root). A **Sub-Root** is a
//!   normal approved device holding a Root-signed, expiring [`Delegation`]
//!   that lists exactly which permissions it may hand out and whether it may
//!   approve and/or revoke. Authority is never inferred from a device's
//!   self-declared role.
//! * Revocation never deletes: a revoked record stays as a **tombstone** so an
//!   old approval, cert or pairing token cannot resurrect the device.
//!   Re-approving a revoked device is an explicit Root-only act.
//! * Revocation propagates as signed [`RevocationNotice`]s. Conflicts resolve
//!   "revoke wins" (a notice at or after the approval time always applies; a
//!   notice older than the current approval is ignored as stale).
//! * The persisted file is signed by this device's identity key, so edits by
//!   anything that cannot read the key are detected. (Rollback to an older
//!   *validly signed* file is NOT detectable without an external monotonic
//!   counter; documented residual risk.)

use crate::authorization::permissions::{FileScope, PermissionSet};
use crate::crypto::{Transcript, hex_array};
use crate::pairing::identity::{
    self, DeviceId, Identity, IdentityError, PublicIdentity, RotationStatement, SigContext,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const MAX_AUDIT_NOTES: usize = 32;
pub const MAX_DELEGATION_TTL: u64 = 365 * 24 * 3600;
const FILE_MAGIC: &[u8; 8] = b"GRIDTS01";
const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum TrustError {
    #[error("unknown domain")]
    UnknownDomain,
    #[error("domain already exists")]
    DomainExists,
    #[error("not authorized for this action")]
    NotAuthorized,
    #[error("a device cannot approve itself")]
    SelfApproval,
    #[error("requested permissions exceed the delegation")]
    ExceedsDelegation,
    #[error("device already trusted")]
    AlreadyTrusted,
    #[error("device has a different key on record")]
    KeyConflict,
    #[error("device was revoked; explicit re-approval required")]
    Revoked,
    #[error("no such record")]
    NoSuchRecord,
    #[error("invalid delegation")]
    InvalidDelegation,
    #[error("invalid notice")]
    InvalidNotice,
    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),
    #[error("store file corrupt or tampered")]
    BadStoreFile,
}

// ------------------------------------------------------------------ domain

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DomainId([u8; 16]);

impl DomainId {
    pub fn generate() -> Self {
        Self(crate::crypto::random_array())
    }
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
    pub fn from_bytes(b: [u8; 16]) -> Self {
        Self(b)
    }
}
impl fmt::Display for DomainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}
impl fmt::Debug for DomainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DomainId({}…)", hex::encode(&self.0[..3]))
    }
}
impl Serialize for DomainId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for DomainId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
        Ok(Self(
            v.try_into()
                .map_err(|_| serde::de::Error::custom("bad domain id"))?,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    Personal,
    Company,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainRole {
    Root,
    SubRoot,
    Device,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootEntry {
    pub device_id: DeviceId,
    #[serde(with = "hex_array")]
    pub public_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainInfo {
    pub id: DomainId,
    pub name: String,
    pub kind: DomainKind,
    pub roots: Vec<RootEntry>,
}

// -------------------------------------------------------------- delegation

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub domain: DomainId,
    pub issuer: DeviceId,
    pub subject: DeviceId,
    #[serde(with = "hex_array")]
    pub subject_key: [u8; 32],
    /// The most this Sub-Root may grant to anyone it approves.
    pub allowed: PermissionSet,
    pub can_approve: bool,
    pub can_revoke: bool,
    pub issued_at: u64,
    pub not_after: u64,
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

impl Delegation {
    fn message(&self) -> Vec<u8> {
        Transcript::new("delegation")
            .field(self.domain.as_bytes())
            .field(self.issuer.as_bytes())
            .field(self.subject.as_bytes())
            .field(&self.subject_key)
            .field(
                serde_json::to_string(&self.allowed)
                    .unwrap_or_default()
                    .as_bytes(),
            )
            .field(&[self.can_approve as u8, self.can_revoke as u8])
            .u64(self.issued_at)
            .u64(self.not_after)
            .into_bytes()
    }
    pub fn issue(
        root: &Identity,
        domain: DomainId,
        subject: &PublicIdentity,
        allowed: PermissionSet,
        can_approve: bool,
        can_revoke: bool,
        now: u64,
        ttl: u64,
    ) -> Self {
        let mut d = Delegation {
            domain,
            issuer: root.device_id(),
            subject: subject.device_id,
            subject_key: subject.public_key,
            allowed,
            can_approve,
            can_revoke,
            issued_at: now,
            not_after: now.saturating_add(ttl.min(MAX_DELEGATION_TTL)),
            sig: [0; 64],
        };
        d.sig = root.sign(SigContext::Delegation, &d.message());
        d
    }
}

// ------------------------------------------------------------------ records

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStatus {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeReason {
    Lost,
    Compromised,
    Replaced,
    Removed,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditNote {
    pub ts: u64,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRecord {
    pub domain: DomainId,
    pub device_id: DeviceId,
    #[serde(with = "hex_array")]
    pub public_key: [u8; 32],
    pub key_version: u32,
    /// Display only; never used for any decision.
    pub device_name: String,
    pub role: DomainRole,
    pub status: TrustStatus,
    /// What *this* peer is allowed to do *to this device*.
    pub permissions: PermissionSet,
    pub file_scope: FileScope,
    pub approved_by: DeviceId,
    pub approved_at: u64,
    pub generation: u64,
    pub revoked_at: Option<u64>,
    pub revoked_by: Option<DeviceId>,
    pub revoke_reason: Option<RevokeReason>,
    pub audit: Vec<AuditNote>,
}

impl TrustRecord {
    fn note(&mut self, ts: u64, note: &str) {
        self.audit.push(AuditNote {
            ts,
            note: note.to_owned(),
        });
        if self.audit.len() > MAX_AUDIT_NOTES {
            self.audit.remove(0);
        }
    }
    pub fn is_active(&self) -> bool {
        self.status == TrustStatus::Active
    }
}

/// How the transport layer should treat a peer presenting `(id, key)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerStanding {
    Trusted {
        domains: Vec<DomainId>,
    },
    Revoked,
    /// A record exists for this DeviceId but with a different key: either an
    /// impostor or an un-applied rotation. Never accepted automatically.
    KeyMismatch,
    Unknown,
}

pub struct ApprovalRequest<'a> {
    pub domain: DomainId,
    pub identity: &'a PublicIdentity,
    pub role: DomainRole,
    pub permissions: PermissionSet,
    pub file_scope: FileScope,
    /// Explicitly allow replacing a revoked tombstone (Root only).
    pub reapprove_revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationNotice {
    pub domain: DomainId,
    pub issuer: DeviceId,
    pub target: DeviceId,
    #[serde(with = "hex_array")]
    pub target_key: [u8; 32],
    pub target_key_version: u32,
    pub reason: RevokeReason,
    pub issued_at: u64,
    #[serde(with = "hex_array")]
    pub sig: [u8; 64],
}

impl RevocationNotice {
    fn message(&self) -> Vec<u8> {
        Transcript::new("revocation")
            .field(self.domain.as_bytes())
            .field(self.issuer.as_bytes())
            .field(self.target.as_bytes())
            .field(&self.target_key)
            .u32(self.target_key_version)
            .field(
                serde_json::to_string(&self.reason)
                    .unwrap_or_default()
                    .as_bytes(),
            )
            .u64(self.issued_at)
            .into_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeResult {
    Applied,
    AlreadyRevoked,
    Ignored,
}

enum Authority<'a> {
    None,
    Root,
    Delegate(&'a Delegation),
}

// -------------------------------------------------------------------- store

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreFile {
    version: u16,
    local_device: DeviceId,
    epoch: u64,
    domains: Vec<DomainInfo>,
    delegations: Vec<Delegation>,
    records: Vec<TrustRecord>,
}

#[derive(Debug, Clone)]
pub struct TrustStore {
    local: DeviceId,
    epoch: u64,
    domains: BTreeMap<DomainId, DomainInfo>,
    delegations: Vec<Delegation>,
    records: BTreeMap<(DomainId, DeviceId), TrustRecord>,
}

impl TrustStore {
    pub fn new(local: DeviceId) -> Self {
        Self {
            local,
            epoch: 0,
            domains: BTreeMap::new(),
            delegations: vec![],
            records: BTreeMap::new(),
        }
    }
    pub fn local_device(&self) -> DeviceId {
        self.local
    }
    fn bump(&mut self) -> u64 {
        self.epoch += 1;
        self.epoch
    }

    // ---- domains -------------------------------------------------------

    /// Found a new domain with the local device as its (first) Root.
    pub fn found_domain(
        &mut self,
        name: &str,
        kind: DomainKind,
        local: &PublicIdentity,
    ) -> Result<DomainId, TrustError> {
        identity::validate_name(name)?;
        let id = DomainId::generate();
        self.domains.insert(
            id,
            DomainInfo {
                id,
                name: name.to_owned(),
                kind,
                roots: vec![RootEntry {
                    device_id: local.device_id,
                    public_key: local.public_key,
                }],
            },
        );
        self.bump();
        Ok(id)
    }

    /// Joining side: the *user* has verified and approved `root` as a Root of
    /// `domain` (after the SAS check). Records the Root as a trusted peer with
    /// exactly the permissions the user chose to grant it on this device.
    pub fn pin_root(
        &mut self,
        domain: DomainId,
        name: &str,
        kind: DomainKind,
        root: &PublicIdentity,
        grants: PermissionSet,
        additional_root: bool,
        now: u64,
    ) -> Result<(), TrustError> {
        root.validate()?;
        identity::validate_name(name)?;
        if root.device_id == self.local {
            return Err(TrustError::SelfApproval);
        }
        match self.domains.get_mut(&domain) {
            Some(d) => {
                if !additional_root || d.kind != kind {
                    return Err(TrustError::DomainExists);
                }
                if !d.roots.iter().any(|r| r.device_id == root.device_id) {
                    d.roots.push(RootEntry {
                        device_id: root.device_id,
                        public_key: root.public_key,
                    });
                }
            }
            None => {
                self.domains.insert(
                    domain,
                    DomainInfo {
                        id: domain,
                        name: name.to_owned(),
                        kind,
                        roots: vec![RootEntry {
                            device_id: root.device_id,
                            public_key: root.public_key,
                        }],
                    },
                );
            }
        }
        let g = self.bump();
        let local = self.local;
        let rec = TrustRecord {
            domain,
            device_id: root.device_id,
            public_key: root.public_key,
            key_version: root.key_version,
            device_name: root.device_name.clone(),
            role: DomainRole::Root,
            status: TrustStatus::Active,
            permissions: grants,
            file_scope: FileScope::default(),
            approved_by: local,
            approved_at: now,
            generation: g,
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            audit: vec![AuditNote {
                ts: now,
                note: "pinned as root".into(),
            }],
        };
        self.records.insert((domain, root.device_id), rec);
        Ok(())
    }

    pub fn domain(&self, id: &DomainId) -> Option<&DomainInfo> {
        self.domains.get(id)
    }
    pub fn domains(&self) -> impl Iterator<Item = &DomainInfo> {
        self.domains.values()
    }

    // ---- authority -----------------------------------------------------

    fn authority(&self, domain: &DomainId, who: &DeviceId, now: u64) -> Authority<'_> {
        let Some(d) = self.domains.get(domain) else {
            return Authority::None;
        };
        if d.roots.iter().any(|r| r.device_id == *who) {
            return Authority::Root;
        }
        let active = self
            .records
            .get(&(*domain, *who))
            .is_some_and(|r| r.is_active());
        if !active {
            return Authority::None;
        }
        self.delegations
            .iter()
            .find(|x| {
                x.domain == *domain && x.subject == *who && x.not_after > now && x.issued_at <= now
            })
            .map(Authority::Delegate)
            .unwrap_or(Authority::None)
    }

    /// Install a Root-signed delegation. The subject must already be an
    /// active approved device in the domain, and the key must match.
    pub fn add_delegation(&mut self, d: Delegation, now: u64) -> Result<(), TrustError> {
        let dom = self
            .domains
            .get(&d.domain)
            .ok_or(TrustError::UnknownDomain)?;
        let root = dom
            .roots
            .iter()
            .find(|r| r.device_id == d.issuer)
            .ok_or(TrustError::InvalidDelegation)?;
        if !identity::verify(
            &root.public_key,
            SigContext::Delegation,
            &d.message(),
            &d.sig,
        ) || d.not_after <= now
            || d.not_after.saturating_sub(d.issued_at) > MAX_DELEGATION_TTL
            || d.subject == d.issuer
        {
            return Err(TrustError::InvalidDelegation);
        }
        let rec = self
            .records
            .get(&(d.domain, d.subject))
            .ok_or(TrustError::NoSuchRecord)?;
        if !rec.is_active() || rec.public_key != d.subject_key {
            return Err(TrustError::InvalidDelegation);
        }
        match self
            .delegations
            .iter_mut()
            .find(|x| x.domain == d.domain && x.subject == d.subject)
        {
            Some(existing) if existing.issued_at >= d.issued_at => {
                return Err(TrustError::InvalidDelegation);
            }
            Some(existing) => *existing = d,
            None => self.delegations.push(d),
        }
        self.bump();
        Ok(())
    }

    // ---- approve -------------------------------------------------------

    /// The local device admits a new member into `domain`. Requires the local
    /// device to be a Root of the domain, or a Sub-Root whose delegation
    /// permits approval *and* covers every requested permission.
    pub fn approve(
        &mut self,
        req: ApprovalRequest<'_>,
        now: u64,
    ) -> Result<TrustRecord, TrustError> {
        req.identity.validate()?;
        let me = self.local;
        if req.identity.device_id == me {
            return Err(TrustError::SelfApproval);
        }
        match self.authority(&req.domain, &me, now) {
            Authority::None => {
                return Err(if self.domains.contains_key(&req.domain) {
                    TrustError::NotAuthorized
                } else {
                    TrustError::UnknownDomain
                });
            }
            Authority::Root => {}
            Authority::Delegate(d) => {
                if !d.can_approve || req.role != DomainRole::Device || req.reapprove_revoked {
                    return Err(TrustError::NotAuthorized);
                }
                if req.permissions.has_admin() && !req.permissions.is_subset_of(&d.allowed) {
                    return Err(TrustError::ExceedsDelegation);
                }
                if !req.permissions.is_subset_of(&d.allowed) {
                    return Err(TrustError::ExceedsDelegation);
                }
            }
        }
        let key = (req.domain, req.identity.device_id);
        let mut prior_audit = vec![];
        if let Some(existing) = self.records.get(&key) {
            match existing.status {
                TrustStatus::Active if existing.public_key == req.identity.public_key => {
                    return Err(TrustError::AlreadyTrusted);
                }
                TrustStatus::Active => return Err(TrustError::KeyConflict),
                TrustStatus::Revoked if !req.reapprove_revoked => return Err(TrustError::Revoked),
                TrustStatus::Revoked => prior_audit = existing.audit.clone(),
            }
        }
        let g = self.bump();
        let mut rec = TrustRecord {
            domain: req.domain,
            device_id: req.identity.device_id,
            public_key: req.identity.public_key,
            key_version: req.identity.key_version,
            device_name: req.identity.device_name.clone(),
            role: req.role,
            status: TrustStatus::Active,
            permissions: req.permissions,
            file_scope: req.file_scope,
            approved_by: me,
            approved_at: now,
            generation: g,
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            audit: prior_audit,
        };
        rec.note(
            now,
            if req.reapprove_revoked {
                "re-approved after revocation"
            } else {
                "approved"
            },
        );
        self.records.insert(key, rec.clone());
        Ok(rec)
    }

    // ---- revoke --------------------------------------------------------

    fn may_revoke(
        &self,
        domain: &DomainId,
        issuer: &DeviceId,
        target: &DeviceId,
        now: u64,
    ) -> bool {
        let Some(d) = self.domains.get(domain) else {
            return false;
        };
        if issuer == target {
            return true; // a device may always revoke itself
        }
        match self.authority(domain, issuer, now) {
            Authority::Root => true,
            Authority::Delegate(del) => {
                del.can_revoke
                    && !d.roots.iter().any(|r| r.device_id == *target)
                    && !self
                        .delegations
                        .iter()
                        .any(|x| x.domain == *domain && x.subject == *target)
            }
            Authority::None => false,
        }
    }

    fn do_revoke(
        &mut self,
        domain: DomainId,
        target: DeviceId,
        target_key: [u8; 32],
        target_version: u32,
        by: DeviceId,
        reason: RevokeReason,
        now: u64,
    ) {
        let g = self.bump();
        let entry = self
            .records
            .entry((domain, target))
            .or_insert_with(|| TrustRecord {
                domain,
                device_id: target,
                public_key: target_key,
                key_version: target_version,
                device_name: String::new(),
                role: DomainRole::Device,
                status: TrustStatus::Revoked,
                permissions: PermissionSet::empty(),
                file_scope: FileScope::default(),
                approved_by: by,
                approved_at: 0,
                generation: g,
                revoked_at: None,
                revoked_by: None,
                revoke_reason: None,
                audit: vec![],
            });
        entry.status = TrustStatus::Revoked;
        entry.permissions = PermissionSet::empty();
        entry.file_scope = FileScope::default();
        entry.revoked_at = Some(now);
        entry.revoked_by = Some(by);
        entry.revoke_reason = Some(reason);
        entry.generation = g;
        entry.note(now, "revoked");
        // A revoked sub-root loses its delegation immediately.
        self.delegations
            .retain(|x| !(x.domain == domain && x.subject == target));
    }

    /// Revoke locally and return a signed notice to distribute to peers.
    pub fn revoke(
        &mut self,
        identity: &Identity,
        domain: DomainId,
        target: DeviceId,
        reason: RevokeReason,
        now: u64,
    ) -> Result<RevocationNotice, TrustError> {
        if identity.device_id() != self.local {
            return Err(TrustError::NotAuthorized);
        }
        if !self.may_revoke(&domain, &self.local, &target, now) {
            return Err(TrustError::NotAuthorized);
        }
        let rec = self
            .records
            .get(&(domain, target))
            .ok_or(TrustError::NoSuchRecord)?;
        let (key, ver) = (rec.public_key, rec.key_version);
        self.do_revoke(domain, target, key, ver, self.local, reason, now);
        let mut n = RevocationNotice {
            domain,
            issuer: self.local,
            target,
            target_key: key,
            target_key_version: ver,
            reason,
            issued_at: now,
            sig: [0; 64],
        };
        n.sig = identity.sign(SigContext::Revocation, &n.message());
        Ok(n)
    }

    /// Apply a notice received from a peer after verifying who issued it and
    /// whether they had the authority to.
    pub fn apply_notice(
        &mut self,
        n: &RevocationNotice,
        now: u64,
    ) -> Result<NoticeResult, TrustError> {
        let dom = self
            .domains
            .get(&n.domain)
            .ok_or(TrustError::UnknownDomain)?;
        // Which key is the issuer expected to sign with?
        let issuer_key = if let Some(r) = dom.roots.iter().find(|r| r.device_id == n.issuer) {
            Some(r.public_key)
        } else if n.issuer == n.target {
            Some(n.target_key)
        } else {
            self.delegations
                .iter()
                .find(|x| x.domain == n.domain && x.subject == n.issuer)
                .map(|x| x.subject_key)
        };
        let key = issuer_key.ok_or(TrustError::InvalidNotice)?;
        if !identity::verify(&key, SigContext::Revocation, &n.message(), &n.sig) {
            return Err(TrustError::InvalidNotice);
        }
        if n.issued_at > now + 300 {
            return Err(TrustError::InvalidNotice); // from the future
        }
        if !self.may_revoke(&n.domain, &n.issuer, &n.target, now) {
            return Err(TrustError::NotAuthorized);
        }
        match self.records.get(&(n.domain, n.target)) {
            Some(r) if r.status == TrustStatus::Revoked => Ok(NoticeResult::AlreadyRevoked),
            Some(r) => {
                // stale: device was (re-)approved after this notice was issued
                if r.public_key != n.target_key || n.issued_at < r.approved_at {
                    return Ok(NoticeResult::Ignored);
                }
                self.do_revoke(
                    n.domain,
                    n.target,
                    n.target_key,
                    n.target_key_version,
                    n.issuer,
                    n.reason,
                    now,
                );
                Ok(NoticeResult::Applied)
            }
            None => {
                // Pre-emptive tombstone: blocks a later approval without an
                // explicit Root re-approval.
                self.do_revoke(
                    n.domain,
                    n.target,
                    n.target_key,
                    n.target_key_version,
                    n.issuer,
                    n.reason,
                    now,
                );
                Ok(NoticeResult::Applied)
            }
        }
    }

    /// Replace the bodies of old tombstones with the minimum needed to keep
    /// blocking the key. Never deletes a tombstone.
    pub fn compact_revoked(&mut self, older_than: u64, now: u64) -> usize {
        let mut n = 0;
        for r in self.records.values_mut() {
            if r.status == TrustStatus::Revoked
                && r.revoked_at.is_some_and(|t| t + older_than <= now)
                && !r.audit.is_empty()
            {
                r.audit.clear();
                r.device_name.clear();
                n += 1;
            }
        }
        n
    }

    // ---- rotation ------------------------------------------------------

    /// Apply a dual-signed rotation statement for every record of that
    /// device. Without this call a new identity key is *never* accepted for
    /// an existing DeviceId.
    pub fn apply_rotation(
        &mut self,
        st: &RotationStatement,
        now: u64,
    ) -> Result<usize, TrustError> {
        if !st.verify() {
            return Err(TrustError::Identity(IdentityError::BadRotationChain));
        }
        let mut changed = 0;
        let gens: Vec<u64> = (0..self.records.len()).map(|_| self.bump()).collect();
        let mut gi = gens.into_iter();
        for r in self.records.values_mut() {
            let g = gi.next().unwrap_or(0);
            if r.device_id == st.device_id
                && r.status == TrustStatus::Active
                && r.public_key == st.old_public_key
                && r.key_version + 1 == st.new_key_version
            {
                r.public_key = st.new_public_key;
                r.key_version = st.new_key_version;
                r.generation = g;
                r.note(now, "identity key rotated");
                changed += 1;
            }
        }
        if changed == 0 {
            return Err(TrustError::NoSuchRecord);
        }
        for d in self.domains.values_mut() {
            for root in d
                .roots
                .iter_mut()
                .filter(|x| x.device_id == st.device_id && x.public_key == st.old_public_key)
            {
                root.public_key = st.new_public_key;
            }
        }
        for del in self
            .delegations
            .iter_mut()
            .filter(|x| x.subject == st.device_id && x.subject_key == st.old_public_key)
        {
            del.subject_key = st.new_public_key; // Root should re-issue; authority kept meanwhile
        }
        Ok(changed)
    }

    // ---- queries ---------------------------------------------------------

    pub fn standing(&self, id: &DeviceId, key: &[u8; 32]) -> PeerStanding {
        let mut any = false;
        let mut revoked_same_key = false;
        let mut domains = vec![];
        for ((dom, did), r) in &self.records {
            if did != id {
                continue;
            }
            any = true;
            if r.public_key == *key {
                if r.is_active() {
                    domains.push(*dom);
                } else {
                    revoked_same_key = true;
                }
            }
        }
        if !domains.is_empty() {
            PeerStanding::Trusted { domains }
        } else if revoked_same_key {
            PeerStanding::Revoked
        } else if any {
            PeerStanding::KeyMismatch
        } else {
            PeerStanding::Unknown
        }
    }
    pub fn record(&self, domain: &DomainId, id: &DeviceId) -> Option<&TrustRecord> {
        self.records.get(&(*domain, *id))
    }
    pub fn records(&self) -> impl Iterator<Item = &TrustRecord> {
        self.records.values()
    }
    pub fn active_records(&self) -> impl Iterator<Item = &TrustRecord> {
        self.records.values().filter(|r| r.is_active())
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    // ---- persistence -------------------------------------------------------

    /// `MAGIC | u32 len | JSON payload | 64-byte Ed25519 signature`, signed by
    /// the local identity (context `TrustStoreFile`).
    pub fn to_signed_bytes(&self, identity: &Identity) -> Result<Vec<u8>, TrustError> {
        if identity.device_id() != self.local {
            return Err(TrustError::NotAuthorized);
        }
        let file = StoreFile {
            version: 1,
            local_device: self.local,
            epoch: self.epoch,
            domains: self.domains.values().cloned().collect(),
            delegations: self.delegations.clone(),
            records: self.records.values().cloned().collect(),
        };
        let payload = serde_json::to_vec(&file).map_err(|_| TrustError::BadStoreFile)?;
        let sig = identity.sign(SigContext::TrustStoreFile, &payload);
        let mut out = Vec::with_capacity(payload.len() + 76);
        out.extend_from_slice(FILE_MAGIC);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out.extend_from_slice(&sig);
        Ok(out)
    }

    pub fn from_signed_bytes(bytes: &[u8], local_key: &[u8; 32]) -> Result<Self, TrustError> {
        if bytes.len() < 12 + 64 || bytes.len() > MAX_STORE_BYTES || &bytes[..8] != FILE_MAGIC {
            return Err(TrustError::BadStoreFile);
        }
        let len = u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| TrustError::BadStoreFile)?,
        ) as usize;
        if bytes.len() != 12 + len + 64 {
            return Err(TrustError::BadStoreFile);
        }
        let payload = &bytes[12..12 + len];
        let sig: [u8; 64] = bytes[12 + len..]
            .try_into()
            .map_err(|_| TrustError::BadStoreFile)?;
        if !identity::verify(local_key, SigContext::TrustStoreFile, payload, &sig) {
            return Err(TrustError::BadStoreFile);
        }
        let f: StoreFile = serde_json::from_slice(payload).map_err(|_| TrustError::BadStoreFile)?;
        if f.version != 1 {
            return Err(TrustError::BadStoreFile);
        }
        Ok(Self {
            local: f.local_device,
            epoch: f.epoch,
            domains: f.domains.into_iter().map(|d| (d.id, d)).collect(),
            delegations: f.delegations,
            records: f
                .records
                .into_iter()
                .map(|r| ((r.domain, r.device_id), r))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::permissions::Permission;
    use crate::pairing::identity::{DeviceType, GridRole};

    const T0: u64 = 1_000_000;

    fn ident(n: &str) -> Identity {
        Identity::generate(n, DeviceType::Linux, GridRole::Client, T0).unwrap()
    }
    fn req<'a>(d: DomainId, p: &'a PublicIdentity, perms: PermissionSet) -> ApprovalRequest<'a> {
        ApprovalRequest {
            domain: d,
            identity: p,
            role: DomainRole::Device,
            permissions: perms,
            file_scope: FileScope::default(),
            reapprove_revoked: false,
        }
    }
    /// root store with one domain
    fn setup() -> (Identity, TrustStore, DomainId) {
        let root = ident("root");
        let mut ts = TrustStore::new(root.device_id());
        let d = ts
            .found_domain("home", DomainKind::Personal, root.public())
            .unwrap();
        (root, ts, d)
    }

    #[test]
    fn root_approves_and_standing_is_trusted() {
        let (_root, mut ts, d) = setup();
        let phone = ident("phone");
        assert_eq!(
            ts.standing(&phone.device_id(), &phone.public_key()),
            PeerStanding::Unknown
        );
        ts.approve(
            req(
                d,
                phone.public(),
                PermissionSet::of(&[Permission::SystemInfo]),
            ),
            T0,
        )
        .unwrap();
        assert_eq!(
            ts.standing(&phone.device_id(), &phone.public_key()),
            PeerStanding::Trusted { domains: vec![d] }
        );
    }

    #[test]
    fn plain_member_cannot_approve_others() {
        let member = ident("member");
        let root = ident("root");
        let mut ts = TrustStore::new(member.device_id());
        let d = DomainId::generate();
        ts.pin_root(
            d,
            "home",
            DomainKind::Personal,
            root.public(),
            PermissionSet::empty(),
            false,
            T0,
        )
        .unwrap();
        let other = ident("other");
        assert_eq!(
            ts.approve(req(d, other.public(), PermissionSet::empty()), T0)
                .unwrap_err(),
            TrustError::NotAuthorized
        );
    }

    #[test]
    fn no_self_approval_and_no_duplicate() {
        let (root, mut ts, d) = setup();
        assert_eq!(
            ts.approve(req(d, root.public(), PermissionSet::empty()), T0)
                .unwrap_err(),
            TrustError::SelfApproval
        );
        let a = ident("a");
        ts.approve(req(d, a.public(), PermissionSet::empty()), T0)
            .unwrap();
        assert_eq!(
            ts.approve(req(d, a.public(), PermissionSet::empty()), T0)
                .unwrap_err(),
            TrustError::AlreadyTrusted
        );
    }

    #[test]
    fn impostor_with_known_id_but_other_key_is_key_mismatch() {
        let (_r, mut ts, d) = setup();
        let a = ident("a");
        ts.approve(req(d, a.public(), PermissionSet::empty()), T0)
            .unwrap();
        let evil = ident("evil");
        assert_eq!(
            ts.standing(&a.device_id(), &evil.public_key()),
            PeerStanding::KeyMismatch
        );
        let mut forged = evil.public().clone();
        forged.device_id = a.device_id();
        assert!(
            ts.approve(req(d, &forged, PermissionSet::empty()), T0)
                .is_err()
        );
    }

    #[test]
    fn revocation_leaves_tombstone_and_blocks_reapproval() {
        let (root, mut ts, d) = setup();
        let a = ident("a");
        ts.approve(
            req(d, a.public(), PermissionSet::of(&[Permission::SystemInfo])),
            T0,
        )
        .unwrap();
        ts.revoke(&root, d, a.device_id(), RevokeReason::Lost, T0 + 5)
            .unwrap();
        assert_eq!(
            ts.standing(&a.device_id(), &a.public_key()),
            PeerStanding::Revoked
        );
        let rec = ts.record(&d, &a.device_id()).unwrap();
        assert!(rec.permissions.is_empty());
        assert_eq!(
            ts.approve(req(d, a.public(), PermissionSet::empty()), T0 + 10)
                .unwrap_err(),
            TrustError::Revoked
        );
        let mut r = req(d, a.public(), PermissionSet::empty());
        r.reapprove_revoked = true;
        ts.approve(r, T0 + 20).unwrap();
        assert!(matches!(
            ts.standing(&a.device_id(), &a.public_key()),
            PeerStanding::Trusted { .. }
        ));
    }

    #[test]
    fn domains_are_isolated() {
        let (root, mut ts, personal) = setup();
        let company = ts
            .found_domain("acme", DomainKind::Company, root.public())
            .unwrap();
        let a = ident("a");
        ts.approve(req(personal, a.public(), PermissionSet::empty()), T0)
            .unwrap();
        match ts.standing(&a.device_id(), &a.public_key()) {
            PeerStanding::Trusted { domains } => {
                assert!(domains.contains(&personal));
                assert!(!domains.contains(&company));
            }
            other => panic!("{other:?}"),
        }
        assert!(ts.record(&company, &a.device_id()).is_none());
    }

    #[test]
    fn subroot_limited_to_delegated_permissions() {
        let (root, mut rts, d) = setup();
        let sub = ident("sub");
        rts.approve(req(d, sub.public(), PermissionSet::empty()), T0)
            .unwrap();
        let del = Delegation::issue(
            &root,
            d,
            sub.public(),
            PermissionSet::of(&[Permission::SystemInfo]),
            true,
            false,
            T0,
            3600,
        );
        rts.add_delegation(del.clone(), T0).unwrap();

        // The sub-root's own store: it knows the root + holds the delegation.
        let mut sts = TrustStore::new(sub.device_id());
        sts.pin_root(
            d,
            "home",
            DomainKind::Personal,
            root.public(),
            PermissionSet::empty(),
            false,
            T0,
        )
        .unwrap();
        sts.approve_self_for_test(sub.public(), d, T0);
        sts.add_delegation(del, T0).unwrap();

        let dev = ident("dev");
        assert!(
            sts.approve(
                req(
                    d,
                    dev.public(),
                    PermissionSet::of(&[Permission::SystemInfo])
                ),
                T0
            )
            .is_ok()
        );
        let dev2 = ident("dev2");
        assert_eq!(
            sts.approve(
                req(d, dev2.public(), PermissionSet::of(&[Permission::FileList])),
                T0
            )
            .unwrap_err(),
            TrustError::ExceedsDelegation
        );
        let dev3 = ident("dev3");
        assert!(
            sts.approve(
                req(
                    d,
                    dev3.public(),
                    PermissionSet::of(&[Permission::ApproveDevices])
                ),
                T0
            )
            .is_err()
        );
        // cannot mint another sub-root
        let dev4 = ident("dev4");
        let mut r = req(d, dev4.public(), PermissionSet::empty());
        r.role = DomainRole::SubRoot;
        assert_eq!(sts.approve(r, T0).unwrap_err(), TrustError::NotAuthorized);
        // cannot revoke (can_revoke = false)
        assert_eq!(
            sts.revoke(&sub, d, dev.device_id(), RevokeReason::Other, T0)
                .unwrap_err(),
            TrustError::NotAuthorized
        );
    }

    #[test]
    fn delegation_expires_and_forgery_is_rejected() {
        let (root, mut ts, d) = setup();
        let sub = ident("sub");
        ts.approve(req(d, sub.public(), PermissionSet::empty()), T0)
            .unwrap();
        let mut del = Delegation::issue(
            &root,
            d,
            sub.public(),
            PermissionSet::of(&[Permission::SystemInfo]),
            true,
            true,
            T0,
            100,
        );
        // tampered: widen permissions
        let mut forged = del.clone();
        forged.allowed = PermissionSet::of(&[Permission::ApproveDevices]);
        assert_eq!(
            ts.add_delegation(forged, T0).unwrap_err(),
            TrustError::InvalidDelegation
        );
        // signed by a non-root
        let evil = ident("evil");
        let fake = Delegation::issue(
            &evil,
            d,
            sub.public(),
            PermissionSet::empty(),
            true,
            true,
            T0,
            100,
        );
        assert_eq!(
            ts.add_delegation(fake, T0).unwrap_err(),
            TrustError::InvalidDelegation
        );
        ts.add_delegation(del.clone(), T0).unwrap();
        del.not_after = T0; // expired by the time it's used
        assert!(
            ts.authority(&d, &sub.device_id(), T0 + 101)
                .is_none_for_test()
        );
    }

    #[test]
    fn revocation_notice_authority_and_revoke_wins() {
        let (root, mut rts, d) = setup();
        let member = ident("member");
        let victim = ident("victim");
        rts.approve(req(d, victim.public(), PermissionSet::empty()), T0)
            .unwrap();
        let notice = rts
            .revoke(
                &root,
                d,
                victim.device_id(),
                RevokeReason::Compromised,
                T0 + 50,
            )
            .unwrap();

        // Member store (offline until now): trusts root, has victim approved.
        let mut mts = TrustStore::new(member.device_id());
        mts.pin_root(
            d,
            "home",
            DomainKind::Personal,
            root.public(),
            PermissionSet::empty(),
            false,
            T0,
        )
        .unwrap();
        mts.set_active_for_test(d, victim.public(), T0);
        assert_eq!(
            mts.apply_notice(&notice, T0 + 60).unwrap(),
            NoticeResult::Applied
        );
        assert_eq!(
            mts.standing(&victim.device_id(), &victim.public_key()),
            PeerStanding::Revoked
        );
        assert_eq!(
            mts.apply_notice(&notice, T0 + 61).unwrap(),
            NoticeResult::AlreadyRevoked
        );

        // forged notice signed by a stranger
        let evil = ident("evil");
        let mut forged = notice.clone();
        forged.issuer = evil.device_id();
        forged.sig = evil.sign(SigContext::Revocation, &forged.message());
        assert!(mts.apply_notice(&forged, T0 + 62).is_err());
        // tampered notice (different target) fails signature
        let mut tampered = notice.clone();
        tampered.target = member.device_id();
        assert!(mts.apply_notice(&tampered, T0 + 62).is_err());
    }

    #[test]
    fn stale_notice_does_not_override_newer_approval() {
        let (root, mut ts, d) = setup();
        let a = ident("a");
        let mut other = TrustStore::new(ident("m").device_id());
        other
            .pin_root(
                d,
                "home",
                DomainKind::Personal,
                root.public(),
                PermissionSet::empty(),
                false,
                T0,
            )
            .unwrap();
        ts.approve(req(d, a.public(), PermissionSet::empty()), T0)
            .unwrap();
        let notice = ts
            .revoke(&root, d, a.device_id(), RevokeReason::Lost, T0 + 10)
            .unwrap();
        // 'other' re-approved the device later (e.g. it was re-paired at T0+100)
        other.set_active_for_test(d, a.public(), T0 + 100);
        assert_eq!(
            other.apply_notice(&notice, T0 + 200).unwrap(),
            NoticeResult::Ignored
        );
        assert!(matches!(
            other.standing(&a.device_id(), &a.public_key()),
            PeerStanding::Trusted { .. }
        ));
    }

    #[test]
    fn subroot_cannot_revoke_root_or_other_subroot() {
        let (root, mut rts, d) = setup();
        let s1 = ident("s1");
        let s2 = ident("s2");
        for s in [&s1, &s2] {
            rts.approve(req(d, s.public(), PermissionSet::empty()), T0)
                .unwrap();
            let del = Delegation::issue(
                &root,
                d,
                s.public(),
                PermissionSet::empty(),
                true,
                true,
                T0,
                3600,
            );
            rts.add_delegation(del, T0).unwrap();
        }
        assert!(rts.may_revoke(&d, &s1.device_id(), &s2.device_id(), T0) == false);
        assert!(rts.may_revoke(&d, &s1.device_id(), &root.device_id(), T0) == false);
        assert!(rts.may_revoke(&d, &root.device_id(), &s2.device_id(), T0));
    }

    #[test]
    fn rotation_updates_key_only_with_valid_statement() {
        let (_r, mut ts, d) = setup();
        let mut a = ident("a");
        ts.approve(req(d, a.public(), PermissionSet::empty()), T0)
            .unwrap();
        let old_pk = a.public_key();
        let st = a.rotate(T0 + 10).unwrap();
        // before the statement is applied the new key is NOT trusted
        assert_eq!(
            ts.standing(&a.device_id(), &a.public_key()),
            PeerStanding::KeyMismatch
        );
        // forged statement from an impostor is refused
        let mut evil = ident("evil");
        let est = evil.rotate(T0).unwrap();
        let mut bad = est.clone();
        bad.device_id = a.device_id();
        assert!(ts.apply_rotation(&bad, T0).is_err());
        assert_eq!(ts.apply_rotation(&st, T0 + 11).unwrap(), 1);
        assert!(matches!(
            ts.standing(&a.device_id(), &a.public_key()),
            PeerStanding::Trusted { .. }
        ));
        assert_eq!(
            ts.standing(&a.device_id(), &old_pk),
            PeerStanding::KeyMismatch
        );
        assert!(ts.apply_rotation(&st, T0 + 12).is_err()); // replay
    }

    #[test]
    fn persistence_roundtrip_and_tamper_detection() {
        let (root, mut ts, d) = setup();
        let a = ident("a");
        ts.approve(
            req(d, a.public(), PermissionSet::of(&[Permission::SyncStatus])),
            T0,
        )
        .unwrap();
        let bytes = ts.to_signed_bytes(&root).unwrap();
        let back = TrustStore::from_signed_bytes(&bytes, &root.public_key()).unwrap();
        assert!(matches!(
            back.standing(&a.device_id(), &a.public_key()),
            PeerStanding::Trusted { .. }
        ));
        // flip a byte in the payload (e.g. try to grant more permissions)
        let mut t = bytes.clone();
        let i = t.windows(10).position(|w| w == b"sync_statu").unwrap();
        t[i] = b'S';
        assert!(TrustStore::from_signed_bytes(&t, &root.public_key()).is_err());
        // wrong key / truncated / garbage
        assert!(TrustStore::from_signed_bytes(&bytes, &ident("x").public_key()).is_err());
        assert!(
            TrustStore::from_signed_bytes(&bytes[..bytes.len() - 1], &root.public_key()).is_err()
        );
        assert!(TrustStore::from_signed_bytes(b"GRIDTS01garbage", &root.public_key()).is_err());
    }

    // ----- test helpers (cfg(test) only) -----
    impl TrustStore {
        fn approve_self_for_test(&mut self, p: &PublicIdentity, d: DomainId, now: u64) {
            self.set_active_for_test(d, p, now);
        }
        fn set_active_for_test(&mut self, d: DomainId, p: &PublicIdentity, now: u64) {
            let g = self.bump();
            self.records.insert(
                (d, p.device_id),
                TrustRecord {
                    domain: d,
                    device_id: p.device_id,
                    public_key: p.public_key,
                    key_version: p.key_version,
                    device_name: p.device_name.clone(),
                    role: DomainRole::Device,
                    status: TrustStatus::Active,
                    permissions: PermissionSet::empty(),
                    file_scope: FileScope::default(),
                    approved_by: self.local,
                    approved_at: now,
                    generation: g,
                    revoked_at: None,
                    revoked_by: None,
                    revoke_reason: None,
                    audit: vec![],
                },
            );
        }
    }
    impl Authority<'_> {
        fn is_none_for_test(&self) -> bool {
            matches!(self, Authority::None)
        }
    }
}
