//! Explicit pairing state machine. Every legal transition is listed in
//! [`PairingState::apply`]; **anything not listed is an error**, and callers
//! treat an error as a protocol violation (fail closed).
//!
//! ```text
//!  Unpaired -> Discovered -> PairingPending -> AwaitingApproval -> Paired -> Authenticated
//!                 |               |                  |               |            |
//!               Expired    Rejected/Failed/Expired  (same)        Revoked      Revoked / (Disconnected -> Paired)
//! ```
//! Terminal states (`Expired`, `Rejected`, `Revoked`, `Failed`) accept no
//! events: a new attempt is a *new session*, never a resurrection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PairingState {
    Unpaired,
    Discovered,
    PairingPending,
    AwaitingApproval,
    Paired,
    Authenticated,
    Expired,
    Rejected,
    Revoked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairingEvent {
    Discover,
    StartPairing,
    ProofsVerified,
    BothApproved,
    LocalReject,
    PeerReject,
    SasMismatch,
    ProofInvalid,
    ProtocolViolation,
    Timeout,
    AuthSucceeded,
    Disconnected,
    Revoke,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid pairing transition {from:?} --{event:?}-->")]
pub struct InvalidTransition {
    pub from: PairingState,
    pub event: PairingEvent,
}

impl PairingState {
    pub const ALL: [PairingState; 10] = [
        Self::Unpaired,
        Self::Discovered,
        Self::PairingPending,
        Self::AwaitingApproval,
        Self::Paired,
        Self::Authenticated,
        Self::Expired,
        Self::Rejected,
        Self::Revoked,
        Self::Failed,
    ];
    pub const EVENTS: [PairingEvent; 13] = [
        PairingEvent::Discover,
        PairingEvent::StartPairing,
        PairingEvent::ProofsVerified,
        PairingEvent::BothApproved,
        PairingEvent::LocalReject,
        PairingEvent::PeerReject,
        PairingEvent::SasMismatch,
        PairingEvent::ProofInvalid,
        PairingEvent::ProtocolViolation,
        PairingEvent::Timeout,
        PairingEvent::AuthSucceeded,
        PairingEvent::Disconnected,
        PairingEvent::Revoke,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Expired | Self::Rejected | Self::Revoked | Self::Failed
        )
    }

    pub fn apply(self, ev: PairingEvent) -> Result<PairingState, InvalidTransition> {
        use PairingEvent as E;
        use PairingState as S;
        let next = match (self, ev) {
            (S::Unpaired, E::Discover) => S::Discovered,
            (S::Discovered, E::StartPairing) => S::PairingPending,
            (S::PairingPending, E::ProofsVerified) => S::AwaitingApproval,
            (S::AwaitingApproval, E::BothApproved) => S::Paired,
            (S::Paired, E::AuthSucceeded) => S::Authenticated,
            (S::Authenticated, E::AuthSucceeded) => S::Authenticated,
            (S::Authenticated, E::Disconnected) => S::Paired,
            (S::Discovered | S::PairingPending | S::AwaitingApproval, E::Timeout) => S::Expired,
            (S::PairingPending | S::AwaitingApproval, E::LocalReject | E::PeerReject) => {
                S::Rejected
            }
            (
                S::PairingPending | S::AwaitingApproval,
                E::SasMismatch | E::ProofInvalid | E::ProtocolViolation,
            ) => S::Failed,
            (S::Paired | S::Authenticated, E::Revoke) => S::Revoked,
            (from, event) => return Err(InvalidTransition { from, event }),
        };
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn legal() -> HashSet<(PairingState, PairingEvent)> {
        use PairingEvent as E;
        use PairingState as S;
        let mut s = HashSet::new();
        for t in [
            (S::Unpaired, E::Discover),
            (S::Discovered, E::StartPairing),
            (S::PairingPending, E::ProofsVerified),
            (S::AwaitingApproval, E::BothApproved),
            (S::Paired, E::AuthSucceeded),
            (S::Authenticated, E::AuthSucceeded),
            (S::Authenticated, E::Disconnected),
            (S::Discovered, E::Timeout),
            (S::PairingPending, E::Timeout),
            (S::AwaitingApproval, E::Timeout),
            (S::Paired, E::Revoke),
            (S::Authenticated, E::Revoke),
        ] {
            s.insert(t);
        }
        for st in [S::PairingPending, S::AwaitingApproval] {
            for e in [
                E::LocalReject,
                E::PeerReject,
                E::SasMismatch,
                E::ProofInvalid,
                E::ProtocolViolation,
            ] {
                s.insert((st, e));
            }
        }
        s
    }

    /// Exhaustive: every (state, event) pair outside the table must fail.
    #[test]
    fn only_listed_transitions_succeed() {
        let legal = legal();
        for s in PairingState::ALL {
            for e in PairingState::EVENTS {
                assert_eq!(s.apply(e).is_ok(), legal.contains(&(s, e)), "{s:?} + {e:?}");
            }
        }
    }

    #[test]
    fn terminal_states_accept_nothing() {
        for s in PairingState::ALL.into_iter().filter(|s| s.is_terminal()) {
            for e in PairingState::EVENTS {
                assert!(s.apply(e).is_err(), "{s:?} must be terminal");
            }
        }
    }

    #[test]
    fn cannot_skip_approval() {
        assert!(
            PairingState::PairingPending
                .apply(PairingEvent::BothApproved)
                .is_err()
        );
        assert!(
            PairingState::Discovered
                .apply(PairingEvent::BothApproved)
                .is_err()
        );
        assert!(
            PairingState::Unpaired
                .apply(PairingEvent::AuthSucceeded)
                .is_err()
        );
    }
}
