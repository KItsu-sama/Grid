//! Security audit trail. Events carry *fingerprints*, never secrets: tokens
//! appear only as a 4-byte hash prefix, keys only as DeviceIds.

use crate::pairing::identity::DeviceId;
use serde::Serialize;
use std::io::Write;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allowed,
    Denied,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts: u64,
    pub kind: String,
    pub actor: Option<DeviceId>,
    pub subject: Option<DeviceId>,
    pub outcome: Outcome,
    pub detail: String,
}

impl AuditEvent {
    pub fn new(ts: u64, kind: &str, outcome: Outcome) -> Self {
        Self {
            ts,
            kind: kind.to_owned(),
            actor: None,
            subject: None,
            outcome,
            detail: String::new(),
        }
    }
    pub fn actor(mut self, id: DeviceId) -> Self {
        self.actor = Some(id);
        self
    }
    pub fn subject(mut self, id: DeviceId) -> Self {
        self.subject = Some(id);
        self
    }
    /// Detail is attacker-influenced in places: strip control characters and
    /// cap the length so it cannot forge log lines or flood the log.
    pub fn detail(mut self, d: &str) -> Self {
        self.detail = d.chars().filter(|c| !c.is_control()).take(200).collect();
        self
    }
}

pub trait AuditSink: Send + Sync {
    fn record(&self, ev: AuditEvent);
}

#[derive(Default)]
pub struct MemoryAudit(Mutex<Vec<AuditEvent>>);
impl MemoryAudit {
    pub fn events(&self) -> Vec<AuditEvent> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn count(&self, kind: &str, outcome: Outcome) -> usize {
        self.events()
            .iter()
            .filter(|e| e.kind == kind && e.outcome == outcome)
            .count()
    }
}
impl AuditSink for MemoryAudit {
    fn record(&self, ev: AuditEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(ev);
    }
}

/// Append-only JSON-lines file (created owner-only).
pub struct FileAudit(Mutex<std::fs::File>);
impl FileAudit {
    pub fn open(path: &std::path::Path) -> Result<Self, crate::storage::secure_file::StorageError> {
        Ok(Self(Mutex::new(
            crate::storage::secure_file::open_append_private(path)?,
        )))
    }
}
impl AuditSink for FileAudit {
    fn record(&self, ev: AuditEvent) {
        if let (Ok(mut f), Ok(line)) = (self.0.lock(), serde_json::to_string(&ev)) {
            let _ = writeln!(f, "{line}");
        }
        tracing::info!(kind = %ev.kind, outcome = ?ev.outcome, "audit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detail_is_sanitised() {
        let e = AuditEvent::new(1, "x", Outcome::Info).detail("a\nb\u{1b}[31m");
        assert!(!e.detail.contains('\n') && !e.detail.contains('\u{1b}'));
        let long = AuditEvent::new(1, "x", Outcome::Info).detail(&"z".repeat(1000));
        assert_eq!(long.detail.len(), 200);
    }

    #[test]
    fn file_audit_appends_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let audit = FileAudit::open(&path).unwrap();
        audit.record(AuditEvent::new(1, "pairing", Outcome::Allowed));
        drop(audit);

        let contents = std::fs::read_to_string(path).unwrap();
        let event: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(event["kind"], "pairing");
        assert_eq!(event["outcome"], "allowed");
    }
}
