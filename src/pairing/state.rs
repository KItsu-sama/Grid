//! Explicit pairing state machine. Every legal transition is listed in
//! [`PairingState::apply`]; anything not listed is an error. Terminal states
//! represent completed attempts and cannot be revived by later events.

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

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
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

    pub fn apply(self, event: PairingEvent) -> Result<Self, InvalidTransition> {
        use PairingEvent as E;
        use PairingState as S;

        let next = match (self, event) {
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

    fn legal_transition(from: PairingState, event: PairingEvent) -> bool {
        use PairingEvent as E;
        use PairingState as S;

        matches!(
            (from, event),
            (S::Unpaired, E::Discover)
                | (S::Discovered, E::StartPairing)
                | (S::PairingPending, E::ProofsVerified)
                | (S::AwaitingApproval, E::BothApproved)
                | (S::Paired, E::AuthSucceeded)
                | (S::Authenticated, E::AuthSucceeded)
                | (S::Authenticated, E::Disconnected)
                | (S::Discovered, E::Timeout)
                | (S::PairingPending, E::Timeout)
                | (S::AwaitingApproval, E::Timeout)
                | (S::Paired, E::Revoke)
                | (S::Authenticated, E::Revoke)
        ) || (matches!(from, S::PairingPending | S::AwaitingApproval)
            && matches!(event, E::LocalReject | E::PeerReject))
            || (matches!(from, S::PairingPending | S::AwaitingApproval)
                && matches!(
                    event,
                    E::SasMismatch | E::ProofInvalid | E::ProtocolViolation
                ))
    }

    #[test]
    fn all_state_event_pairs_are_validated() {
        for state in PairingState::ALL {
            for event in PairingState::EVENTS {
                assert_eq!(
                    state.apply(event).is_ok(),
                    legal_transition(state, event),
                    "{state:?} --{event:?}-->"
                );
            }
        }
    }

    #[test]
    fn terminal_states_accept_no_events() {
        for state in [
            PairingState::Expired,
            PairingState::Rejected,
            PairingState::Revoked,
            PairingState::Failed,
        ] {
            for event in PairingState::EVENTS {
                assert!(state.apply(event).is_err());
            }
        }
    }

    #[test]
    fn approval_cannot_be_skipped() {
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
