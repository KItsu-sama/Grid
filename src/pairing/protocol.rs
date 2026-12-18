//! The pairing protocol as a pure state machine (no I/O).
//!
//! Runs *inside* the pairing-mode TLS 1.3 channel (`network::tls`, ALPN
//! `grid-pair/1`), which already provides confidentiality and a proof that the
//! peer holds the transport key bound to an identity key. This layer adds:
//!
//! 1. **Freshness and session binding.** Each side contributes a 256-bit
//!    nonce; the transcript hash `TH` covers the protocol version, operation
//!    label, session id, *both* full identities (ids and keys), both nonces,
//!    both domain offers and the TLS exporter of this very channel.
//! 2. **Proof of possession of the identity key.** `Proof` = Ed25519 signature
//!    (domain-separated `PairingProof`) over `role || TH`. The role byte stops
//!    reflection; `TH` stops replay into any other session.
//! 3. **Channel binding / MITM detection.** The exporter differs on every TLS
//!    session, so a relay that terminates TLS on both legs cannot forward
//!    proofs (they fail), and the short authentication string derived from
//!    `TH` differs on the two legs.
//! 4. **Human verification.** The SAS (8 digits) is derived only from `TH`.
//!    The users compare it over a trusted channel. A mismatch aborts.
//! 5. **Explicit approval.** `Confirm` (signed, bound to `TH`) is exchanged
//!    only after each user approved; trust is persisted only when both
//!    approvals are verified. Nothing before that grants anything.
//! 6. Optional **token proof** (QR / manual code): HMAC over `role || TH`.

use crate::authorization::permissions::{FileScope, PermissionSet};
use crate::crypto::{Transcript, hex_array, random_array};
use crate::network::tls::PeerClaim;
use crate::pairing::identity::{self, Identity, PROTOCOL_VERSION, PublicIdentity, SigContext};
use crate::pairing::state::{InvalidTransition, PairingEvent, PairingState};
use crate::pairing::token::PairingToken;
use crate::pairing::trust::{DomainId, DomainKind};
use serde::{Deserialize, Serialize};

pub type SessionId = [u8; 16];
pub const ROLE_INITIATOR: u8 = 0;
pub const ROLE_RESPONDER: u8 = 1;
const OPERATION: &str = "pair";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainOffer {
    pub id: DomainId,
    pub name: String,
    pub kind: DomainKind,
}

impl DomainOffer {
    fn encode(o: &Option<DomainOffer>) -> Vec<u8> {
        match o {
            None => vec![0],
            Some(d) => {
                let mut v = vec![1];
                v.extend_from_slice(d.id.as_bytes());
                v.push(d.kind as u8);
                v.extend_from_slice(d.name.as_bytes());
                v
            }
        }
    }
    fn validate(&self) -> Result<(), PairingError> {
        identity::validate_name(&self.name).map_err(|_| PairingError::Malformed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbortCode {
    Rejected,
    Failed,
    Busy,
    Unsupported,
    Expired,
}

/// Wire messages. `deny_unknown_fields` + tagged enum: anything unexpected is
/// a parse error, not a silent default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Hello {
        proto: u16,
        #[serde(with = "hex_array")]
        session_id: SessionId,
        #[serde(with = "hex_array")]
        nonce: [u8; 32],
        identity: PublicIdentity,
        #[serde(default)]
        domain: Option<DomainOffer>,
        /// Non-secret token fingerprint (hex, 8 bytes) so the responder can find the token.
        #[serde(default)]
        token_id: Option<String>,
    },
    HelloAck {
        proto: u16,
        #[serde(with = "hex_array")]
        session_id: SessionId,
        #[serde(with = "hex_array")]
        nonce: [u8; 32],
        identity: PublicIdentity,
        #[serde(default)]
        domain: Option<DomainOffer>,
    },
    Proof {
        #[serde(with = "hex_array")]
        session_id: SessionId,
        #[serde(with = "hex_array")]
        sig: [u8; 64],
        #[serde(default)]
        token_mac: Option<String>,
    },
    Confirm {
        #[serde(with = "hex_array")]
        session_id: SessionId,
        approve: bool,
        #[serde(with = "hex_array")]
        sig: [u8; 64],
    },
    Abort {
        #[serde(with = "hex_array")]
        session_id: SessionId,
        code: AbortCode,
    },
}

impl Message {
    pub fn session_id(&self) -> SessionId {
        match self {
            Message::Hello { session_id, .. }
            | Message::HelloAck { session_id, .. }
            | Message::Proof { session_id, .. }
            | Message::Confirm { session_id, .. }
            | Message::Abort { session_id, .. } => *session_id,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum PairingError {
    #[error("malformed message")]
    Malformed,
    #[error("unexpected message for the current state")]
    Unexpected,
    #[error("wrong session")]
    WrongSession,
    #[error("peer identity does not match its transport certificate")]
    IdentityMismatch,
    #[error("peer is not the device that was expected")]
    UnexpectedPeer,
    #[error("unsupported protocol version")]
    Unsupported,
    #[error("identity proof invalid")]
    BadProof,
    #[error("pairing token proof invalid")]
    BadTokenProof,
    #[error("session expired")]
    Expired,
    #[error("session already finished")]
    Finished,
    #[error("confirmation codes did not match")]
    SasMismatch,
    #[error("peer rejected pairing")]
    PeerRejected,
    #[error("domain conflict")]
    DomainConflict,
    #[error("invalid state transition")]
    Transition,
}

impl From<InvalidTransition> for PairingError {
    fn from(_: InvalidTransition) -> Self {
        PairingError::Transition
    }
}

#[derive(Clone, Debug)]
pub enum Decision {
    Approve {
        grants: PermissionSet,
        scope: FileScope,
    },
    Reject,
    /// The user saw different codes on the two devices.
    SasMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expect {
    Hello,
    HelloAck,
    ProofFromInitiator,
    ProofFromResponder,
    Confirm,
    Nothing,
}

pub struct PairingSession {
    role: u8,
    state: PairingState,
    session_id: SessionId,
    deadline: u64,
    local: PublicIdentity,
    claim: PeerClaim,
    exporter: [u8; 32],
    nonce_local: [u8; 32],
    nonce_peer: Option<[u8; 32]>,
    peer: Option<PublicIdentity>,
    local_domain: Option<DomainOffer>,
    peer_domain: Option<DomainOffer>,
    token: Option<PairingToken>,
    expect_peer: Option<identity::DeviceId>,
    th: Option<[u8; 32]>,
    expect: Expect,
    local_grants: Option<(PermissionSet, FileScope)>,
    peer_approved: Option<bool>,
    token_failed: bool,
}

/// What a completed pairing yields. Applying it to the trust store is the
/// manager's job and happens only here.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub peer: PublicIdentity,
    pub local_domain: Option<DomainOffer>,
    pub peer_domain: Option<DomainOffer>,
    pub grants: PermissionSet,
    pub scope: FileScope,
}

fn hex_opt32(s: &Option<String>) -> Option<[u8; 32]> {
    hex::decode(s.as_ref()?).ok()?.try_into().ok()
}

impl PairingSession {
    fn base(
        role: u8,
        identity: &Identity,
        claim: PeerClaim,
        exporter: [u8; 32],
        domain: Option<DomainOffer>,
        token: Option<PairingToken>,
        now: u64,
        ttl: u64,
    ) -> Result<Self, PairingError> {
        if let Some(d) = &domain {
            d.validate()?;
        }
        let mut state = PairingState::Unpaired.apply(PairingEvent::Discover)?;
        state = state.apply(PairingEvent::StartPairing)?;
        Ok(Self {
            role,
            state,
            session_id: random_array(),
            deadline: now + ttl,
            local: identity.public().clone(),
            claim,
            exporter,
            nonce_local: random_array(),
            nonce_peer: None,
            peer: None,
            local_domain: domain,
            peer_domain: None,
            token,
            expect_peer: None,
            th: None,
            expect: Expect::Nothing,
            local_grants: None,
            peer_approved: None,
            token_failed: false,
        })
    }

    /// Start as initiator. `expect_peer` pins the responder (QR / manual Device
    /// ID): a different device answering is rejected, never "just paired".
    pub fn initiator(
        identity: &Identity,
        claim: PeerClaim,
        exporter: [u8; 32],
        domain: Option<DomainOffer>,
        token: Option<PairingToken>,
        expect_peer: Option<identity::DeviceId>,
        now: u64,
        ttl: u64,
    ) -> Result<(Self, Message), PairingError> {
        let mut s = Self::base(
            ROLE_INITIATOR,
            identity,
            claim,
            exporter,
            domain,
            token,
            now,
            ttl,
        )?;
        s.expect_peer = expect_peer;
        s.expect = Expect::HelloAck;
        let hello = Message::Hello {
            proto: PROTOCOL_VERSION,
            session_id: s.session_id,
            nonce: s.nonce_local,
            identity: s.local.clone(),
            domain: s.local_domain.clone(),
            token_id: s.token.as_ref().map(|t| hex::encode(t.id())),
        };
        Ok((s, hello))
    }

    pub fn responder(
        identity: &Identity,
        claim: PeerClaim,
        exporter: [u8; 32],
        domain: Option<DomainOffer>,
        token: Option<PairingToken>,
        now: u64,
        ttl: u64,
    ) -> Result<Self, PairingError> {
        let mut s = Self::base(
            ROLE_RESPONDER,
            identity,
            claim,
            exporter,
            domain,
            token,
            now,
            ttl,
        )?;
        s.expect = Expect::Hello;
        Ok(s)
    }

    // ---- accessors ------------------------------------------------------
    pub fn state(&self) -> PairingState {
        self.state
    }
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
    pub fn peer(&self) -> Option<&PublicIdentity> {
        self.peer.as_ref()
    }
    pub fn peer_domain(&self) -> Option<&DomainOffer> {
        self.peer_domain.as_ref()
    }
    pub fn local_domain(&self) -> Option<&DomainOffer> {
        self.local_domain.as_ref()
    }
    pub fn claim(&self) -> &PeerClaim {
        &self.claim
    }
    pub fn token_failed(&self) -> bool {
        self.token_failed
    }
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }
    pub fn is_initiator(&self) -> bool {
        self.role == ROLE_INITIATOR
    }

    /// Short authentication string, shown once the identity proofs verified.
    /// Derived solely from the authenticated transcript hash.
    pub fn sas(&self) -> Option<String> {
        if !matches!(
            self.state,
            PairingState::AwaitingApproval | PairingState::Paired
        ) {
            return None;
        }
        let h = Transcript::new("grid/v1/sas").field(&self.th?).hash();
        let n = u64::from_be_bytes(h[..8].try_into().ok()?) % 100_000_000;
        Some(format!("{:04} {:04}", n / 10_000, n % 10_000))
    }

    pub fn outcome(&self) -> Option<Outcome> {
        if self.state != PairingState::Paired {
            return None;
        }
        let (grants, scope) = self.local_grants.clone()?;
        Some(Outcome {
            peer: self.peer.clone()?,
            local_domain: self.local_domain.clone(),
            peer_domain: self.peer_domain.clone(),
            grants,
            scope,
        })
    }

    // ---- transcript ---------------------------------------------------------
    fn compute_th(&mut self) -> Result<(), PairingError> {
        let peer = self.peer.as_ref().ok_or(PairingError::Unexpected)?;
        let nonce_peer = self.nonce_peer.ok_or(PairingError::Unexpected)?;
        let (init, resp, ni, nr, di, dr) = if self.role == ROLE_INITIATOR {
            (
                &self.local,
                peer,
                self.nonce_local,
                nonce_peer,
                &self.local_domain,
                &self.peer_domain,
            )
        } else {
            (
                peer,
                &self.local,
                nonce_peer,
                self.nonce_local,
                &self.peer_domain,
                &self.local_domain,
            )
        };
        self.th = Some(
            Transcript::new("grid/v1/pairing")
                .field(OPERATION.as_bytes())
                .u32(PROTOCOL_VERSION as u32)
                .field(&self.session_id)
                .field(init.device_id.as_bytes())
                .field(&init.public_key)
                .field(resp.device_id.as_bytes())
                .field(&resp.public_key)
                .field(&ni)
                .field(&nr)
                .field(&DomainOffer::encode(di))
                .field(&DomainOffer::encode(dr))
                .field(&self.exporter)
                .hash(),
        );
        Ok(())
    }

    fn proof_msg(role: u8, th: &[u8; 32]) -> Vec<u8> {
        Transcript::new("proof")
            .field(&[role])
            .field(th)
            .into_bytes()
    }
    fn confirm_msg(role: u8, th: &[u8; 32], approve: bool) -> Vec<u8> {
        Transcript::new("confirm")
            .field(&[role])
            .field(th)
            .field(&[approve as u8])
            .into_bytes()
    }
    fn peer_role(&self) -> u8 {
        1 - self.role
    }

    fn my_proof(&self, identity: &Identity) -> Result<Message, PairingError> {
        let th = self.th.ok_or(PairingError::Unexpected)?;
        Ok(Message::Proof {
            session_id: self.session_id,
            sig: identity.sign(SigContext::PairingProof, &Self::proof_msg(self.role, &th)),
            token_mac: self
                .token
                .as_ref()
                .map(|t| hex::encode(t.mac(self.role, &th))),
        })
    }

    fn check_peer_identity(&self, id: &PublicIdentity, proto: u16) -> Result<(), PairingError> {
        if proto != PROTOCOL_VERSION || !id.supports(PROTOCOL_VERSION) {
            return Err(PairingError::Unsupported);
        }
        id.validate().map_err(|_| PairingError::Malformed)?;
        // The identity presented inside the channel must be exactly the one
        // bound to the TLS certificate that authenticated the channel.
        if id.device_id != self.claim.device_id
            || id.public_key != self.claim.identity_key
            || id.key_version != self.claim.key_version
        {
            return Err(PairingError::IdentityMismatch);
        }
        if id.device_id == self.local.device_id {
            return Err(PairingError::IdentityMismatch);
        }
        if let Some(want) = self.expect_peer {
            if want != id.device_id {
                return Err(PairingError::UnexpectedPeer);
            }
        }
        Ok(())
    }

    fn verify_proof(
        &mut self,
        sig: &[u8; 64],
        token_mac: &Option<String>,
    ) -> Result<(), PairingError> {
        let th = self.th.ok_or(PairingError::Unexpected)?;
        let peer = self.peer.as_ref().ok_or(PairingError::Unexpected)?;
        if !identity::verify(
            &peer.public_key,
            SigContext::PairingProof,
            &Self::proof_msg(self.peer_role(), &th),
            sig,
        ) {
            return Err(PairingError::BadProof);
        }
        if let Some(t) = &self.token {
            let ok = hex_opt32(token_mac).is_some_and(|m| t.verify_mac(self.peer_role(), &th, &m));
            if !ok {
                self.token_failed = true;
                return Err(PairingError::BadTokenProof);
            }
        }
        Ok(())
    }

    // ---- driving the protocol ----------------------------------------------

    fn apply(&mut self, ev: PairingEvent) -> Result<(), PairingError> {
        self.state = self.state.apply(ev)?;
        Ok(())
    }

    fn fail(&mut self, e: PairingError) {
        if self.state.is_terminal() {
            return;
        }
        let ev = match e {
            PairingError::Expired => PairingEvent::Timeout,
            PairingError::PeerRejected => PairingEvent::PeerReject,
            PairingError::BadProof | PairingError::BadTokenProof => PairingEvent::ProofInvalid,
            PairingError::SasMismatch => PairingEvent::SasMismatch,
            _ => PairingEvent::ProtocolViolation,
        };
        // From PairingPending/AwaitingApproval every one of these is legal.
        let _ = self.apply(ev);
        self.expect = Expect::Nothing;
    }

    pub fn expire_if_due(&mut self, now: u64) -> bool {
        if now > self.deadline && !self.state.is_terminal() {
            self.fail(PairingError::Expired);
            return true;
        }
        false
    }

    /// Process one inbound message; returns messages to send. **Any** error
    /// permanently ends the session (fail closed).
    pub fn handle(
        &mut self,
        identity: &Identity,
        msg: Message,
        now: u64,
    ) -> Result<Vec<Message>, PairingError> {
        if self.state.is_terminal() {
            return Err(PairingError::Finished);
        }
        if now > self.deadline {
            self.fail(PairingError::Expired);
            return Err(PairingError::Expired);
        }
        let r = self.handle_inner(identity, msg);
        if let Err(e) = &r {
            self.fail(*e);
        }
        r
    }

    fn handle_inner(
        &mut self,
        identity: &Identity,
        msg: Message,
    ) -> Result<Vec<Message>, PairingError> {
        if matches!(msg, Message::Hello { .. }) == false && msg.session_id() != self.session_id {
            return Err(PairingError::WrongSession);
        }
        match (self.expect.clone(), msg) {
            (_, Message::Abort { code, .. }) => match code {
                AbortCode::Rejected => Err(PairingError::PeerRejected),
                AbortCode::Expired => Err(PairingError::Expired),
                _ => Err(PairingError::Unexpected),
            },
            (
                Expect::Hello,
                Message::Hello {
                    proto,
                    session_id,
                    nonce,
                    identity: pid,
                    domain,
                    ..
                },
            ) => {
                self.check_peer_identity(&pid, proto)?;
                if let Some(d) = &domain {
                    d.validate()?;
                }
                self.session_id = session_id; // initiator chose it; we bind to it
                self.nonce_peer = Some(nonce);
                self.peer = Some(pid);
                self.peer_domain = domain;
                check_domains(&self.local_domain, &self.peer_domain)?;
                self.compute_th()?;
                self.expect = Expect::ProofFromInitiator;
                Ok(vec![Message::HelloAck {
                    proto: PROTOCOL_VERSION,
                    session_id: self.session_id,
                    nonce: self.nonce_local,
                    identity: self.local.clone(),
                    domain: self.local_domain.clone(),
                }])
            }
            (
                Expect::HelloAck,
                Message::HelloAck {
                    proto,
                    nonce,
                    identity: pid,
                    domain,
                    ..
                },
            ) => {
                self.check_peer_identity(&pid, proto)?;
                if let Some(d) = &domain {
                    d.validate()?;
                }
                self.nonce_peer = Some(nonce);
                self.peer = Some(pid);
                self.peer_domain = domain;
                check_domains(&self.local_domain, &self.peer_domain)?;
                self.compute_th()?;
                self.expect = Expect::ProofFromResponder;
                Ok(vec![self.my_proof(identity)?])
            }
            (Expect::ProofFromInitiator, Message::Proof { sig, token_mac, .. }) => {
                self.verify_proof(&sig, &token_mac)?;
                self.apply(PairingEvent::ProofsVerified)?;
                self.expect = Expect::Confirm;
                Ok(vec![self.my_proof(identity)?])
            }
            (Expect::ProofFromResponder, Message::Proof { sig, token_mac, .. }) => {
                self.verify_proof(&sig, &token_mac)?;
                self.apply(PairingEvent::ProofsVerified)?;
                self.expect = Expect::Confirm;
                Ok(vec![])
            }
            (Expect::Confirm, Message::Confirm { approve, sig, .. }) => {
                if self.peer_approved.is_some() {
                    return Err(PairingError::Unexpected); // duplicate
                }
                let th = self.th.ok_or(PairingError::Unexpected)?;
                let pk = self
                    .peer
                    .as_ref()
                    .ok_or(PairingError::Unexpected)?
                    .public_key;
                if !identity::verify(
                    &pk,
                    SigContext::PairingConfirm,
                    &Self::confirm_msg(self.peer_role(), &th, approve),
                    &sig,
                ) {
                    return Err(PairingError::BadProof);
                }
                self.peer_approved = Some(approve);
                if !approve {
                    return Err(PairingError::PeerRejected);
                }
                self.maybe_complete()?;
                Ok(vec![])
            }
            _ => Err(PairingError::Unexpected),
        }
    }

    fn maybe_complete(&mut self) -> Result<(), PairingError> {
        if self.local_grants.is_some() && self.peer_approved == Some(true) {
            self.apply(PairingEvent::BothApproved)?;
            self.expect = Expect::Nothing;
        }
        Ok(())
    }

    /// The local user's decision after comparing the SAS and reviewing the
    /// peer's identity.
    pub fn decide(
        &mut self,
        identity: &Identity,
        d: Decision,
        now: u64,
    ) -> Result<Vec<Message>, PairingError> {
        if self.state != PairingState::AwaitingApproval {
            return Err(if self.state.is_terminal() {
                PairingError::Finished
            } else {
                PairingError::Unexpected
            });
        }
        if now > self.deadline {
            self.fail(PairingError::Expired);
            return Err(PairingError::Expired);
        }
        let th = self.th.ok_or(PairingError::Unexpected)?;
        let sign = |approve: bool| {
            identity.sign(
                SigContext::PairingConfirm,
                &Self::confirm_msg(self.role, &th, approve),
            )
        };
        match d {
            Decision::SasMismatch => {
                self.fail(PairingError::SasMismatch);
                Ok(vec![Message::Abort {
                    session_id: self.session_id,
                    code: AbortCode::Failed,
                }])
            }
            Decision::Reject => {
                let m = Message::Confirm {
                    session_id: self.session_id,
                    approve: false,
                    sig: sign(false),
                };
                self.apply(PairingEvent::LocalReject)?;
                self.expect = Expect::Nothing;
                Ok(vec![m])
            }
            Decision::Approve { grants, scope } => {
                if self.local_grants.is_some() {
                    return Err(PairingError::Unexpected);
                }
                let m = Message::Confirm {
                    session_id: self.session_id,
                    approve: true,
                    sig: sign(true),
                };
                self.local_grants = Some((grants, scope));
                self.maybe_complete()?;
                Ok(vec![m])
            }
        }
    }
}

/// Exactly one side offers a domain (it is the Root; the other joins), or both
/// offer the *same* domain (co-roots). Anything else cannot be paired safely.
fn check_domains(
    local: &Option<DomainOffer>,
    peer: &Option<DomainOffer>,
) -> Result<(), PairingError> {
    match (local, peer) {
        (Some(a), Some(b)) if a.id == b.id && a.kind == b.kind => Ok(()),
        (Some(_), Some(_)) => Err(PairingError::DomainConflict),
        (None, None) => Err(PairingError::DomainConflict),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
