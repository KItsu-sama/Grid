//! The single pairing authority.
//!
//! Every onboarding method (LAN discovery + pairing window, QR, manual Device
//! ID, temporary code) ends up here and runs the *same* protocol
//! (`protocol.rs`) and the *same* human approval. This is also the only code
//! that turns a finished pairing into a trust-store change.
//!
//! Admission control for unauthenticated inbound requests:
//!   * pairing is **closed by default**: a Hello is only admitted while the
//!     user has opened a time-boxed pairing window, or when it carries the
//!     fingerprint of a live, unused token;
//!   * per-source rate limit and exponential back-off after failures (keyed by
//!     the *source*, never by the target device: no lock-out DoS);
//!   * hard caps on total and per-source pending sessions;
//!   * every session has a deadline; every token is single-use, session-bound,
//!     capped in lifetime and attempts, and burned on any outcome.

use super::protocol::{
    AbortCode, Decision, DomainOffer, Message, PairingError, PairingSession, SessionId,
};
use super::ratelimit::{Backoff, KeyedLimiter};
use super::token::{MAX_TOKEN_TTL, PairingToken};
use super::trust::{
    ApprovalRequest, DomainId, DomainRole, PeerStanding, TrustError, TrustStatus, TrustStore,
};
use crate::audit::{AuditEvent, AuditSink, Outcome};
use crate::authorization::permissions::PermissionSet;
use crate::crypto::Clock;
use crate::network::tls::PeerClaim;
use crate::pairing::identity::{DeviceId, GridRole, Identity, PublicIdentity};
use crate::pairing::state::PairingState;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

#[derive(Debug, Clone)]
pub struct PairingConfig {
    pub max_pending_total: usize,
    pub max_pending_per_source: usize,
    pub max_tokens: usize,
    pub session_ttl: u64,
    pub token_ttl: u64,
    pub max_window: u64,
    pub max_token_failures: u8,
    pub rate_per_window: u32,
    pub rate_window: u64,
    pub backoff_base: u64,
    pub backoff_max: u64,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            max_pending_total: 4,
            max_pending_per_source: 1,
            max_tokens: 4,
            session_ttl: 120,
            token_ttl: 300,
            max_window: 600,
            max_token_failures: 3,
            rate_per_window: 5,
            rate_window: 60,
            backoff_base: 2,
            backoff_max: 300,
        }
    }
}

/// Why an inbound message was not admitted. Peers only ever see a generic
/// `Abort`; the distinction is for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdmitError {
    #[error("pairing is not open")]
    Closed,
    #[error("rate limited")]
    RateLimited,
    #[error("source in back-off")]
    Backoff,
    #[error("too many pending sessions")]
    Busy,
    #[error("unknown or exhausted token")]
    BadToken,
    #[error("unknown session")]
    UnknownSession,
    #[error("message did not come from the session's peer")]
    WrongPeer,
    #[error("pairing failed: {0}")]
    Pairing(PairingError),
    #[error("could not record trust: {0}")]
    Trust(TrustError),
    #[error("could not persist trust store")]
    Persist,
}

#[derive(Debug, Clone)]
pub enum Event {
    None,
    /// Both users approved and the trust store was updated and persisted.
    Paired {
        peer: DeviceId,
        domain: DomainId,
    },
    Rejected,
    Failed(AdmitError),
}

#[derive(Debug, Clone)]
pub struct Dispatch {
    pub out: Vec<Message>,
    pub event: Event,
}

/// What the user needs in order to decide.
#[derive(Debug, Clone)]
pub struct PendingView {
    pub session_id: SessionId,
    pub peer: PublicIdentity,
    pub fingerprint: String,
    /// Must be compared with the code on the other device.
    pub sas: String,
    pub domain: Option<DomainOffer>,
    pub previously_revoked: bool,
    pub via_token: bool,
    pub claimed_role: GridRole,
}

type Persist = Arc<dyn Fn(&TrustStore) -> Result<(), String> + Send + Sync>;

struct Entry {
    s: PairingSession,
    source: IpAddr,
    token_id: Option<[u8; 8]>,
    /// Set by the user at approval time; consumed when the pairing completes.
    reapprove: bool,
}

struct TokenEntry {
    token: PairingToken,
    expires: u64,
    failures: u8,
    bound: Option<SessionId>,
}

struct Inner {
    sessions: HashMap<SessionId, Entry>,
    tokens: HashMap<[u8; 8], TokenEntry>,
    window_until: u64,
    limiter: KeyedLimiter<IpAddr>,
    backoff: Backoff<IpAddr>,
    offered_domain: Option<DomainId>,
}

pub struct PairingManager {
    identity: Arc<Identity>,
    trust: Arc<RwLock<TrustStore>>,
    clock: Arc<dyn Clock>,
    audit: Arc<dyn AuditSink>,
    cfg: PairingConfig,
    persist: Option<Persist>,
    inner: Mutex<Inner>,
}

impl PairingManager {
    pub fn new(
        identity: Arc<Identity>,
        trust: Arc<RwLock<TrustStore>>,
        clock: Arc<dyn Clock>,
        audit: Arc<dyn AuditSink>,
        cfg: PairingConfig,
        persist: Option<Persist>,
    ) -> Self {
        let inner = Inner {
            sessions: HashMap::new(),
            tokens: HashMap::new(),
            window_until: 0,
            limiter: KeyedLimiter::new(cfg.rate_per_window, cfg.rate_window, 1024),
            backoff: Backoff::new(cfg.backoff_base, cfg.backoff_max, 1024),
            offered_domain: None,
        };
        Self {
            identity,
            trust,
            clock,
            audit,
            cfg,
            persist,
            inner: Mutex::new(inner),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log(&self, kind: &str, outcome: Outcome, who: Option<DeviceId>, detail: &str) {
        let mut ev = AuditEvent::new(self.clock.now(), kind, outcome).detail(detail);
        if let Some(w) = who {
            ev = ev.subject(w);
        }
        self.audit.record(ev.actor(self.identity.device_id()));
    }

    // ---- user-facing controls ---------------------------------------------

    /// Accept un-tokened inbound pairing for a short, explicit period.
    pub fn open_window(&self, secs: u64) -> u64 {
        let until = self.clock.now() + secs.clamp(1, self.cfg.max_window);
        self.lock().window_until = until;
        self.log(
            "pairing.window_open",
            Outcome::Info,
            None,
            &format!("until {until}"),
        );
        until
    }
    pub fn close_window(&self) {
        self.lock().window_until = 0;
    }
    pub fn window_open(&self) -> bool {
        self.clock.now() < self.lock().window_until
    }

    /// Choose which domain this device offers when pairing (it must be a Root
    /// of it). `None`: this device joins whatever the peer offers.
    pub fn offer_domain(&self, domain: Option<DomainId>) -> Result<(), TrustError> {
        if let Some(d) = domain {
            let t = self.trust.read().map_err(|_| TrustError::NotAuthorized)?;
            let info = t.domain(&d).ok_or(TrustError::UnknownDomain)?;
            if !info
                .roots
                .iter()
                .any(|r| r.device_id == self.identity.device_id())
            {
                return Err(TrustError::NotAuthorized);
            }
        }
        self.lock().offered_domain = domain;
        Ok(())
    }

    fn domain_offer(&self, g: &Inner) -> Option<DomainOffer> {
        let d = g.offered_domain?;
        let t = self.trust.read().ok()?;
        let info = t.domain(&d)?;
        Some(DomainOffer {
            id: info.id,
            name: info.name.clone(),
            kind: info.kind,
        })
    }

    /// Create a single-use token (QR: 128-bit; `short`: 40-bit manual code).
    pub fn create_token(&self, short: bool) -> Option<(PairingToken, u64)> {
        let now = self.clock.now();
        let mut g = self.lock();
        g.tokens.retain(|_, t| now < t.expires);
        if g.tokens.len() >= self.cfg.max_tokens {
            return None;
        }
        let token = if short {
            PairingToken::generate_code()
        } else {
            PairingToken::generate_qr()
        };
        let ttl = if short {
            self.cfg.token_ttl.min(120)
        } else {
            self.cfg.token_ttl
        }
        .min(MAX_TOKEN_TTL);
        let expires = now + ttl;
        g.tokens.insert(
            token.id(),
            TokenEntry {
                token: token.clone(),
                expires,
                failures: 0,
                bound: None,
            },
        );
        drop(g);
        self.log(
            "pairing.token_created",
            Outcome::Info,
            None,
            &format!("fp {}", token.fingerprint()),
        );
        Some((token, expires))
    }

    // ---- sessions -------------------------------------------------------------

    fn pending_counts(g: &Inner, src: &IpAddr) -> (usize, usize) {
        let live = g.sessions.values().filter(|e| !e.s.state().is_terminal());
        (
            live.clone().count(),
            live.filter(|e| e.source == *src).count(),
        )
    }

    /// Begin pairing with a device we dialled (QR scan, manual Device ID, ...).
    /// `expect` pins who must answer.
    pub fn start_outbound(
        &self,
        peer_addr: IpAddr,
        claim: PeerClaim,
        exporter: [u8; 32],
        token: Option<PairingToken>,
        expect: Option<DeviceId>,
    ) -> Result<(SessionId, Message), AdmitError> {
        let now = self.clock.now();
        let mut g = self.lock();
        let (total, per) = Self::pending_counts(&g, &peer_addr);
        if total >= self.cfg.max_pending_total || per >= self.cfg.max_pending_per_source {
            return Err(AdmitError::Busy);
        }
        let offer = self.domain_offer(&g);
        let token_id = token.as_ref().map(|t| t.id());
        let (s, hello) = PairingSession::initiator(
            &self.identity,
            claim,
            exporter,
            offer,
            token,
            expect,
            now,
            self.cfg.session_ttl,
        )
        .map_err(AdmitError::Pairing)?;
        let sid = s.session_id();
        g.sessions.insert(
            sid,
            Entry {
                s,
                source: peer_addr,
                token_id,
                reapprove: false,
            },
        );
        drop(g);
        self.log("pairing.outbound_started", Outcome::Info, expect, "");
        Ok((sid, hello))
    }

    /// Single entry point for every inbound pairing message.
    pub fn on_message(
        &self,
        source: IpAddr,
        claim: PeerClaim,
        exporter: [u8; 32],
        msg: Message,
    ) -> Result<Dispatch, AdmitError> {
        let now = self.clock.now();
        let mut g = self.lock();
        self.sweep_locked(&mut g, now);
        let sid = msg.session_id();

        if let Message::Hello { token_id, .. } = &msg {
            if g.sessions.contains_key(&sid) {
                // duplicate Hello for a live session: protocol violation, burn it
                return Ok(self.finish_err(
                    &mut g,
                    sid,
                    AdmitError::Pairing(PairingError::Unexpected),
                    now,
                ));
            }
            if g.backoff.is_blocked(&source, now) {
                self.log(
                    "pairing.denied",
                    Outcome::Denied,
                    Some(claim.device_id),
                    "backoff",
                );
                return Err(AdmitError::Backoff);
            }
            if !g.limiter.allow(&source, now) {
                self.log(
                    "pairing.denied",
                    Outcome::Denied,
                    Some(claim.device_id),
                    "rate limited",
                );
                return Err(AdmitError::RateLimited);
            }
            // admission: token fingerprint (live, unused) or an open window
            let mut tok: Option<PairingToken> = None;
            let mut tid: Option<[u8; 8]> = None;
            if let Some(hex_id) = token_id {
                let id: Option<[u8; 8]> = hex::decode(hex_id).ok().and_then(|v| v.try_into().ok());
                match id.and_then(|i| g.tokens.get(&i).map(|t| (i, t))) {
                    Some((i, t))
                        if now < t.expires
                            && t.bound.is_none()
                            && t.failures < self.cfg.max_token_failures =>
                    {
                        tok = Some(t.token.clone());
                        tid = Some(i);
                    }
                    _ => {
                        g.backoff.record_failure(&source, now);
                        self.log(
                            "pairing.denied",
                            Outcome::Denied,
                            Some(claim.device_id),
                            "bad token",
                        );
                        return Err(AdmitError::BadToken);
                    }
                }
            } else if now >= g.window_until {
                self.log(
                    "pairing.denied",
                    Outcome::Denied,
                    Some(claim.device_id),
                    "closed",
                );
                return Err(AdmitError::Closed);
            }
            let (total, per) = Self::pending_counts(&g, &source);
            if total >= self.cfg.max_pending_total || per >= self.cfg.max_pending_per_source {
                self.log(
                    "pairing.denied",
                    Outcome::Denied,
                    Some(claim.device_id),
                    "busy",
                );
                return Err(AdmitError::Busy);
            }
            let offer = self.domain_offer(&g);
            let s = PairingSession::responder(
                &self.identity,
                claim,
                exporter,
                offer,
                tok,
                now,
                self.cfg.session_ttl,
            )
            .map_err(AdmitError::Pairing)?;
            // bind under the id the initiator will choose: done after Hello is processed
            let tmp_sid = s.session_id();
            g.sessions.insert(
                tmp_sid,
                Entry {
                    s,
                    source,
                    token_id: tid,
                    reapprove: false,
                },
            );
            return Ok(self.drive(&mut g, tmp_sid, msg, now, true));
        }

        let Some(e) = g.sessions.get(&sid) else {
            return Err(AdmitError::UnknownSession);
        };
        if e.source != source
            || e.s.claim().device_id != claim.device_id
            || e.s.claim().identity_key != claim.identity_key
        {
            return Err(AdmitError::WrongPeer);
        }
        Ok(self.drive(&mut g, sid, msg, now, false))
    }

    /// Run a message through the session and post-process the result.
    fn drive(
        &self,
        g: &mut Inner,
        key: SessionId,
        msg: Message,
        now: u64,
        rekey: bool,
    ) -> Dispatch {
        let r = match g.sessions.get_mut(&key) {
            Some(e) => e.s.handle(&self.identity, msg, now),
            None => {
                return Dispatch {
                    out: vec![],
                    event: Event::Failed(AdmitError::UnknownSession),
                };
            }
        };
        // Responder sessions are created under a temporary id; re-key to the initiator's.
        let mut key = key;
        if rekey {
            if let Some(e) = g.sessions.remove(&key) {
                key = e.s.session_id();
                if let (Some(tid), true) = (e.token_id, !e.s.state().is_terminal()) {
                    if let Some(t) = g.tokens.get_mut(&tid) {
                        t.bound = Some(key);
                    }
                }
                g.sessions.insert(key, e);
            }
        }
        match r {
            Ok(out) => {
                let paired =
                    g.sessions.get(&key).map(|e| e.s.state()) == Some(PairingState::Paired);
                if paired {
                    self.complete(g, key, out, now)
                } else {
                    Dispatch {
                        out,
                        event: Event::None,
                    }
                }
            }
            Err(PairingError::PeerRejected) => {
                self.retire(g, key);
                self.log("pairing.rejected_by_peer", Outcome::Denied, None, "");
                Dispatch {
                    out: vec![],
                    event: Event::Rejected,
                }
            }
            Err(e) => self.finish_err(g, key, AdmitError::Pairing(e), now),
        }
    }

    fn finish_err(&self, g: &mut Inner, sid: SessionId, err: AdmitError, now: u64) -> Dispatch {
        let (src, who, tfail) = match g.sessions.get(&sid) {
            Some(e) => (
                Some(e.source),
                Some(e.s.claim().device_id),
                e.s.token_failed(),
            ),
            None => (None, None, false),
        };
        if let Some(src) = src {
            g.backoff.record_failure(&src, now);
        }
        if tfail {
            if let Some(tid) = g.sessions.get(&sid).and_then(|e| e.token_id) {
                if let Some(t) = g.tokens.get_mut(&tid) {
                    t.failures += 1;
                }
            }
        }
        self.retire(g, sid);
        self.log("pairing.failed", Outcome::Denied, who, &err.to_string());
        Dispatch {
            out: vec![Message::Abort {
                session_id: sid,
                code: AbortCode::Failed,
            }],
            event: Event::Failed(err),
        }
    }

    /// Remove a finished session and burn its token (single use, always).
    fn retire(&self, g: &mut Inner, sid: SessionId) {
        if let Some(e) = g.sessions.remove(&sid) {
            if let Some(tid) = e.token_id {
                g.tokens.remove(&tid);
            }
        }
    }

    /// Both approvals verified: apply to the trust store (copy-on-write: the
    /// live store only changes if the new state was persisted).
    fn complete(&self, g: &mut Inner, sid: SessionId, out: Vec<Message>, now: u64) -> Dispatch {
        let outcome = g.sessions.get(&sid).and_then(|e| e.s.outcome());
        let reapprove = g.sessions.get(&sid).map(|e| e.reapprove).unwrap_or(false);
        let Some(o) = outcome else {
            self.retire(g, sid);
            return Dispatch {
                out,
                event: Event::Failed(AdmitError::Pairing(PairingError::Transition)),
            };
        };
        let res = self.apply_outcome(&o, reapprove, now);
        self.retire(g, sid);
        match res {
            Ok(domain) => {
                self.log(
                    "pairing.paired",
                    Outcome::Allowed,
                    Some(o.peer.device_id),
                    &format!("domain {}", domain),
                );
                Dispatch {
                    out,
                    event: Event::Paired {
                        peer: o.peer.device_id,
                        domain,
                    },
                }
            }
            Err(e) => {
                self.log(
                    "pairing.apply_failed",
                    Outcome::Denied,
                    Some(o.peer.device_id),
                    &e.to_string(),
                );
                Dispatch {
                    out: vec![Message::Abort {
                        session_id: sid,
                        code: AbortCode::Failed,
                    }],
                    event: Event::Failed(e),
                }
            }
        }
    }

    fn apply_outcome(
        &self,
        o: &super::protocol::Outcome,
        reapprove: bool,
        now: u64,
    ) -> Result<DomainId, AdmitError> {
        let mut guard = self.trust.write().map_err(|_| AdmitError::Persist)?;
        let mut next = guard.clone();
        let domain = match (&o.local_domain, &o.peer_domain) {
            // I am the root; the peer joins my domain.
            (Some(d), None) => {
                next.approve(
                    ApprovalRequest {
                        domain: d.id,
                        identity: &o.peer,
                        role: DomainRole::Device,
                        permissions: o.grants.clone(),
                        file_scope: o.scope.clone(),
                        reapprove_revoked: reapprove,
                    },
                    now,
                )
                .map_err(AdmitError::Trust)?;
                d.id
            }
            // I join the peer's domain; the peer is its root.
            (None, Some(d)) => {
                next.pin_root(d.id, &d.name, d.kind, &o.peer, o.grants.clone(), false, now)
                    .map_err(AdmitError::Trust)?;
                d.id
            }
            // Co-roots of the same domain.
            (Some(d), Some(_)) => {
                next.pin_root(d.id, &d.name, d.kind, &o.peer, o.grants.clone(), true, now)
                    .map_err(AdmitError::Trust)?;
                d.id
            }
            (None, None) => return Err(AdmitError::Pairing(PairingError::DomainConflict)),
        };
        if let Some(p) = &self.persist {
            p(&next).map_err(|_| AdmitError::Persist)?;
        }
        *guard = next;
        Ok(domain)
    }

    // ---- the human step -----------------------------------------------------------

    pub fn pending(&self) -> Vec<PendingView> {
        let now = self.clock.now();
        let mut g = self.lock();
        self.sweep_locked(&mut g, now);
        let trust = self.trust.read();
        g.sessions
            .values()
            .filter(|e| e.s.state() == PairingState::AwaitingApproval)
            .filter_map(|e| {
                let peer = e.s.peer()?.clone();
                let previously_revoked = trust
                    .as_ref()
                    .map(|t| {
                        t.records().any(|r| {
                            r.device_id == peer.device_id && r.status == TrustStatus::Revoked
                        })
                    })
                    .unwrap_or(false);
                Some(PendingView {
                    session_id: e.s.session_id(),
                    fingerprint: peer.device_id.fingerprint(),
                    sas: e.s.sas()?,
                    domain: e.s.peer_domain().cloned(),
                    previously_revoked,
                    via_token: e.s.has_token(),
                    claimed_role: peer.claimed_role,
                    peer,
                })
            })
            .collect()
    }

    /// The user's decision on a pending session.
    pub fn decide(
        &self,
        sid: SessionId,
        d: Decision,
        reapprove_revoked: bool,
    ) -> Result<Dispatch, AdmitError> {
        let now = self.clock.now();
        let mut g = self.lock();
        let Some(e) = g.sessions.get_mut(&sid) else {
            return Err(AdmitError::UnknownSession);
        };
        let is_approve = matches!(d, Decision::Approve { .. });
        if is_approve {
            e.reapprove = reapprove_revoked;
        }
        let r = e.s.decide(&self.identity, d, now);
        match r {
            Err(e) => Err(AdmitError::Pairing(e)),
            Ok(out) => {
                let st = g.sessions.get(&sid).map(|e| e.s.state());
                match st {
                    Some(PairingState::Paired) => {
                        let outcome = g.sessions.get(&sid).and_then(|e| e.s.outcome());
                        let Some(o) = outcome else {
                            self.retire(&mut g, sid);
                            return Err(AdmitError::Pairing(PairingError::Transition));
                        };
                        let res = self.apply_outcome(
                            &o,
                            reapprove_revoked
                                || g.sessions.get(&sid).map(|e| e.reapprove).unwrap_or(false),
                            now,
                        );
                        self.retire(&mut g, sid);
                        match res {
                            Ok(domain) => {
                                self.log(
                                    "pairing.paired",
                                    Outcome::Allowed,
                                    Some(o.peer.device_id),
                                    "",
                                );
                                Ok(Dispatch {
                                    out,
                                    event: Event::Paired {
                                        peer: o.peer.device_id,
                                        domain,
                                    },
                                })
                            }
                            Err(e) => Ok(Dispatch {
                                out: vec![Message::Abort {
                                    session_id: sid,
                                    code: AbortCode::Failed,
                                }],
                                event: Event::Failed(e),
                            }),
                        }
                    }
                    Some(s) if s.is_terminal() => {
                        let ev = if is_approve {
                            Event::None
                        } else {
                            Event::Rejected
                        };
                        let sas_mismatch = s == PairingState::Failed;
                        if sas_mismatch {
                            // The user saw different codes: possible MITM. Slow this source down.
                            if let Some(src) = g.sessions.get(&sid).map(|e| e.source) {
                                g.backoff.record_failure(&src, now);
                            }
                        }
                        self.retire(&mut g, sid);
                        self.log(
                            if sas_mismatch {
                                "pairing.sas_mismatch"
                            } else {
                                "pairing.rejected"
                            },
                            Outcome::Denied,
                            None,
                            "",
                        );
                        Ok(Dispatch { out, event: ev })
                    }
                    // approved locally, waiting for the peer's signed confirmation
                    _ => Ok(Dispatch {
                        out,
                        event: Event::None,
                    }),
                }
            }
        }
    }

    fn sweep_locked(&self, g: &mut Inner, now: u64) {
        g.tokens
            .retain(|_, t| now < t.expires && t.failures < self.cfg.max_token_failures);
        let expired: Vec<SessionId> = g
            .sessions
            .iter_mut()
            .filter_map(|(id, e)| {
                (e.s.expire_if_due(now) || e.s.state().is_terminal()).then_some(*id)
            })
            .collect();
        for id in expired {
            self.retire(g, id);
        }
    }

    pub fn sweep(&self) {
        let now = self.clock.now();
        let mut g = self.lock();
        self.sweep_locked(&mut g, now);
    }

    pub fn pending_count(&self) -> usize {
        self.lock()
            .sessions
            .values()
            .filter(|e| !e.s.state().is_terminal())
            .count()
    }
    pub fn token_count(&self) -> usize {
        self.lock().tokens.len()
    }
    pub fn standing_of(&self, id: &DeviceId, key: &[u8; 32]) -> PeerStanding {
        self.trust
            .read()
            .map(|t| t.standing(id, key))
            .unwrap_or(PeerStanding::Unknown)
    }
    pub fn identity(&self) -> &Arc<Identity> {
        &self.identity
    }
    pub fn trust(&self) -> &Arc<RwLock<TrustStore>> {
        &self.trust
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<PairingManager>();
    let _ = PermissionSet::empty();
}

#[cfg(test)]
mod tests;
