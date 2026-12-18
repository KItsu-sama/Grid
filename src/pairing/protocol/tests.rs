use super::*;
use crate::pairing::identity::{DeviceType, GridRole};

const T0: u64 = 1_800_000_000;
const TTL: u64 = 120;

fn ident(n: &str) -> Identity {
    Identity::generate(n, DeviceType::Linux, GridRole::Client, T0).unwrap()
}
fn claim_of(i: &Identity) -> PeerClaim {
    PeerClaim {
        device_id: i.device_id(),
        identity_key: i.public_key(),
        key_version: i.key_version(),
        not_after: u64::MAX,
    }
}
fn offer() -> Option<DomainOffer> {
    Some(DomainOffer {
        id: DomainId::generate(),
        name: "home".into(),
        kind: DomainKind::Personal,
    })
}
fn approve() -> Decision {
    Decision::Approve {
        grants: PermissionSet::empty(),
        scope: FileScope::default(),
    }
}

struct Pair {
    a: Identity,
    b: Identity,
    sa: PairingSession,
    sb: PairingSession,
    hello: Message,
}

/// A = initiator (domain root), B = responder, both on the same TLS channel (same exporter).
fn pair_with(
    token_a: Option<PairingToken>,
    token_b: Option<PairingToken>,
    exp_a: [u8; 32],
    exp_b: [u8; 32],
) -> Pair {
    let (a, b) = (ident("a"), ident("b"));
    let (sa, hello) =
        PairingSession::initiator(&a, claim_of(&b), exp_a, offer(), token_a, None, T0, TTL)
            .unwrap();
    let sb = PairingSession::responder(&b, claim_of(&a), exp_b, None, token_b, T0, TTL).unwrap();
    Pair {
        a,
        b,
        sa,
        sb,
        hello,
    }
}
fn pair() -> Pair {
    let e = random_array();
    pair_with(None, None, e, e)
}

/// Runs the four-message exchange; returns the first error.
fn run_handshake(p: &mut Pair) -> Result<(), PairingError> {
    let ack = p.sb.handle(&p.b, p.hello.clone(), T0)?;
    let proof_a = p.sa.handle(&p.a, ack[0].clone(), T0)?;
    let proof_b = p.sb.handle(&p.b, proof_a[0].clone(), T0)?;
    p.sa.handle(&p.a, proof_b[0].clone(), T0)?;
    Ok(())
}

fn finish_both_approve(p: &mut Pair) {
    let ca = p.sa.decide(&p.a, approve(), T0).unwrap();
    let cb = p.sb.decide(&p.b, approve(), T0).unwrap();
    p.sa.handle(&p.a, cb[0].clone(), T0).unwrap();
    p.sb.handle(&p.b, ca[0].clone(), T0).unwrap();
}

#[test]
fn happy_path_pairs_with_matching_sas() {
    let mut p = pair();
    assert_eq!(p.sa.state(), PairingState::PairingPending);
    run_handshake(&mut p).unwrap();
    assert_eq!(
        (p.sa.state(), p.sb.state()),
        (
            PairingState::AwaitingApproval,
            PairingState::AwaitingApproval
        )
    );
    let (sas_a, sas_b) = (p.sa.sas().unwrap(), p.sb.sas().unwrap());
    assert_eq!(sas_a, sas_b);
    assert_eq!(sas_a.len(), 9);
    finish_both_approve(&mut p);
    assert_eq!(
        (p.sa.state(), p.sb.state()),
        (PairingState::Paired, PairingState::Paired)
    );
    assert_eq!(p.sa.outcome().unwrap().peer.device_id, p.b.device_id());
    assert_eq!(p.sb.outcome().unwrap().peer.device_id, p.a.device_id());
}

#[test]
fn no_trust_outcome_before_both_approve() {
    let mut p = pair();
    run_handshake(&mut p).unwrap();
    assert!(p.sa.outcome().is_none());
    p.sa.decide(&p.a, approve(), T0).unwrap();
    assert_ne!(
        p.sa.state(),
        PairingState::Paired,
        "own approval alone is not enough"
    );
    assert!(p.sa.outcome().is_none());
    assert!(p.sb.outcome().is_none());
}

#[test]
fn sas_differs_between_sessions() {
    let (mut p1, mut p2) = (pair(), pair());
    run_handshake(&mut p1).unwrap();
    run_handshake(&mut p2).unwrap();
    assert_ne!(p1.sa.sas(), p2.sa.sas());
}

#[test]
fn relay_that_terminates_tls_on_both_legs_is_detected_by_failed_proofs() {
    // A<->M and M<->B are two TLS sessions => different exporters. M forwards
    // the application messages unchanged (it cannot re-sign them).
    let mut p = pair_with(None, None, random_array(), random_array());
    assert_eq!(run_handshake(&mut p).unwrap_err(), PairingError::BadProof);
    assert_eq!(p.sb.state(), PairingState::Failed);
}

#[test]
fn full_mitm_with_own_identity_shows_different_sas_and_wrong_peer_to_the_user() {
    let (a, b, m) = (ident("a"), ident("b"), ident("mallory"));
    // leg 1: A <-> M(responder)   leg 2: M(initiator) <-> B ; different exporters
    let (e1, e2) = (random_array(), random_array());
    let (mut sa, hello_a) =
        PairingSession::initiator(&a, claim_of(&m), e1, offer(), None, None, T0, TTL).unwrap();
    let mut m_resp = PairingSession::responder(&m, claim_of(&a), e1, None, None, T0, TTL).unwrap();
    let (mut m_init, hello_m) =
        PairingSession::initiator(&m, claim_of(&b), e2, offer(), None, None, T0, TTL).unwrap();
    let mut sb = PairingSession::responder(&b, claim_of(&m), e2, None, None, T0, TTL).unwrap();
    // leg 1
    let ack = m_resp.handle(&m, hello_a, T0).unwrap();
    let pa = sa.handle(&a, ack[0].clone(), T0).unwrap();
    let pm = m_resp.handle(&m, pa[0].clone(), T0).unwrap();
    sa.handle(&a, pm[0].clone(), T0).unwrap();
    // leg 2
    let ack = sb.handle(&b, hello_m, T0).unwrap();
    let pm2 = m_init.handle(&m, ack[0].clone(), T0).unwrap();
    let pb = sb.handle(&b, pm2[0].clone(), T0).unwrap();
    m_init.handle(&m, pb[0].clone(), T0).unwrap();
    // Both sessions "work", but what the humans see exposes the attack:
    assert_ne!(
        sa.sas().unwrap(),
        sb.sas().unwrap(),
        "codes differ => user aborts"
    );
    assert_eq!(
        sa.peer().unwrap().device_id,
        m.device_id(),
        "A is told its peer is 'mallory', not B"
    );
    assert_ne!(sa.peer().unwrap().device_id, b.device_id());
    // user aborts on mismatch
    sa.decide(&a, Decision::SasMismatch, T0).unwrap();
    assert_eq!(sa.state(), PairingState::Failed);
}

#[test]
fn proof_replayed_into_another_session_fails() {
    let mut p1 = pair();
    let ack = p1.sb.handle(&p1.b, p1.hello.clone(), T0).unwrap();
    let recorded_proof_a = p1.sa.handle(&p1.a, ack[0].clone(), T0).unwrap()[0].clone();
    // new session between the same two devices
    let (mut sa2, hello2) = PairingSession::initiator(
        &p1.a,
        claim_of(&p1.b),
        [9; 32],
        offer(),
        None,
        None,
        T0,
        TTL,
    )
    .unwrap();
    let mut sb2 =
        PairingSession::responder(&p1.b, claim_of(&p1.a), [9; 32], None, None, T0, TTL).unwrap();
    let _ = sb2.handle(&p1.b, hello2, T0).unwrap();
    // attacker injects the recorded proof (right session id swapped in)
    let mut forged = recorded_proof_a;
    if let Message::Proof { session_id, .. } = &mut forged {
        *session_id = sb2.session_id();
    }
    assert_eq!(
        sb2.handle(&p1.b, forged, T0).unwrap_err(),
        PairingError::BadProof
    );
    let _ = &mut sa2;
}

#[test]
fn reflection_of_own_proof_fails() {
    let mut p = pair();
    let ack = p.sb.handle(&p.b, p.hello.clone(), T0).unwrap();
    let proof_a = p.sa.handle(&p.a, ack[0].clone(), T0).unwrap();
    // attacker reflects A's own proof back to A as if it were B's
    assert_eq!(
        p.sa.handle(&p.a, proof_a[0].clone(), T0).unwrap_err(),
        PairingError::BadProof
    );
}

#[test]
fn out_of_order_duplicate_and_post_terminal_messages_fail_closed() {
    // proof before hello
    let mut p = pair();
    let bogus = Message::Proof {
        session_id: p.sb.session_id(),
        sig: [0; 64],
        token_mac: None,
    };
    assert_eq!(
        p.sb.handle(&p.b, bogus, T0).unwrap_err(),
        PairingError::Unexpected
    );
    assert_eq!(p.sb.state(), PairingState::Failed);
    assert_eq!(
        p.sb.handle(&p.b, p.hello.clone(), T0).unwrap_err(),
        PairingError::Finished
    );

    // duplicate hello
    let mut p = pair();
    p.sb.handle(&p.b, p.hello.clone(), T0).unwrap();
    assert_eq!(
        p.sb.handle(&p.b, p.hello.clone(), T0).unwrap_err(),
        PairingError::Unexpected
    );
    assert_eq!(p.sb.state(), PairingState::Failed);

    // duplicate confirm
    let mut p = pair();
    run_handshake(&mut p).unwrap();
    let ca = p.sa.decide(&p.a, approve(), T0).unwrap();
    p.sb.handle(&p.b, ca[0].clone(), T0).unwrap();
    assert_eq!(
        p.sb.handle(&p.b, ca[0].clone(), T0).unwrap_err(),
        PairingError::Unexpected
    );

    // wrong session id
    let mut p = pair();
    let ack = p.sb.handle(&p.b, p.hello.clone(), T0).unwrap();
    let mut ack = ack[0].clone();
    if let Message::HelloAck { session_id, .. } = &mut ack {
        session_id[0] ^= 1;
    }
    assert_eq!(
        p.sa.handle(&p.a, ack, T0).unwrap_err(),
        PairingError::WrongSession
    );
}

#[test]
fn expired_sessions_are_rejected_and_unusable() {
    let mut p = pair();
    assert_eq!(
        p.sb.handle(&p.b, p.hello.clone(), T0 + TTL + 1)
            .unwrap_err(),
        PairingError::Expired
    );
    assert_eq!(p.sb.state(), PairingState::Expired);
    let mut p = pair();
    run_handshake(&mut p).unwrap();
    assert_eq!(
        p.sa.decide(&p.a, approve(), T0 + TTL + 1).unwrap_err(),
        PairingError::Expired
    );
    assert_eq!(p.sa.state(), PairingState::Expired);
}

#[test]
fn identity_in_hello_must_match_transport_certificate() {
    // B's channel certificate says "mallory", but the Hello claims to be A
    let (a, b, m) = (ident("a"), ident("b"), ident("m"));
    let (_, hello) =
        PairingSession::initiator(&a, claim_of(&b), [1; 32], offer(), None, None, T0, TTL).unwrap();
    let mut sb = PairingSession::responder(&b, claim_of(&m), [1; 32], None, None, T0, TTL).unwrap();
    assert_eq!(
        sb.handle(&b, hello, T0).unwrap_err(),
        PairingError::IdentityMismatch
    );
}

#[test]
fn unsupported_version_and_self_pairing_rejected() {
    let mut p = pair();
    let mut h = p.hello.clone();
    if let Message::Hello { proto, .. } = &mut h {
        *proto = 99;
    }
    assert_eq!(
        p.sb.handle(&p.b, h, T0).unwrap_err(),
        PairingError::Unsupported
    );
    let a = ident("a");
    let (_, hello) =
        PairingSession::initiator(&a, claim_of(&a), [1; 32], offer(), None, None, T0, TTL).unwrap();
    let mut s = PairingSession::responder(&a, claim_of(&a), [1; 32], None, None, T0, TTL).unwrap();
    assert!(s.handle(&a, hello, T0).is_err());
}

#[test]
fn pinned_peer_mismatch_is_rejected() {
    let (a, b, other) = (ident("a"), ident("b"), ident("other"));
    let e = [3; 32];
    let (mut sa, hello) = PairingSession::initiator(
        &a,
        claim_of(&b),
        e,
        offer(),
        None,
        Some(other.device_id()),
        T0,
        TTL,
    )
    .unwrap();
    let mut sb = PairingSession::responder(&b, claim_of(&a), e, None, None, T0, TTL).unwrap();
    let ack = sb.handle(&b, hello, T0).unwrap();
    assert_eq!(
        sa.handle(&a, ack[0].clone(), T0).unwrap_err(),
        PairingError::UnexpectedPeer
    );
}

#[test]
fn token_flow_requires_both_sides_to_know_the_token() {
    let e = random_array();
    let t = PairingToken::generate_qr();
    let mut ok = pair_with(Some(t.clone()), Some(t.clone()), e, e);
    run_handshake(&mut ok).unwrap();
    assert_eq!(ok.sa.state(), PairingState::AwaitingApproval);

    // initiator holds a different token
    let mut bad = pair_with(Some(PairingToken::generate_qr()), Some(t.clone()), e, e);
    assert_eq!(
        run_handshake(&mut bad).unwrap_err(),
        PairingError::BadTokenProof
    );
    assert!(bad.sb.token_failed());

    // initiator has none, responder expects one
    let mut none = pair_with(None, Some(t.clone()), e, e);
    assert_eq!(
        run_handshake(&mut none).unwrap_err(),
        PairingError::BadTokenProof
    );

    // responder impersonator that does not know the token (initiator pinned a token)
    let mut imp = pair_with(Some(t), Some(PairingToken::generate_qr()), e, e);
    assert!(run_handshake(&mut imp).is_err());
}

#[test]
fn reject_and_sas_mismatch_end_the_session() {
    let mut p = pair();
    run_handshake(&mut p).unwrap();
    let c = p.sa.decide(&p.a, Decision::Reject, T0).unwrap();
    assert_eq!(p.sa.state(), PairingState::Rejected);
    assert_eq!(
        p.sb.handle(&p.b, c[0].clone(), T0).unwrap_err(),
        PairingError::PeerRejected
    );
    assert_eq!(p.sb.state(), PairingState::Rejected);
    assert!(p.sb.outcome().is_none());
    assert!(
        p.sa.decide(&p.a, approve(), T0).is_err(),
        "no second chance in a finished session"
    );

    let mut p = pair();
    run_handshake(&mut p).unwrap();
    p.sb.decide(&p.b, Decision::SasMismatch, T0).unwrap();
    assert_eq!(p.sb.state(), PairingState::Failed);
    assert!(p.sb.decide(&p.b, approve(), T0).is_err());
}

#[test]
fn forged_confirmation_is_rejected() {
    let mut p = pair();
    run_handshake(&mut p).unwrap();
    let evil = ident("evil");
    let th_sig = evil.sign(SigContext::PairingConfirm, b"whatever");
    let forged = Message::Confirm {
        session_id: p.sb.session_id(),
        approve: true,
        sig: th_sig,
    };
    assert_eq!(
        p.sb.handle(&p.b, forged, T0).unwrap_err(),
        PairingError::BadProof
    );
    assert_eq!(p.sb.state(), PairingState::Failed);
}

#[test]
fn domain_rules_one_root_or_same_domain() {
    let (a, b) = (ident("a"), ident("b"));
    let e = [4; 32];
    // both offer different domains
    let (_, hello) =
        PairingSession::initiator(&a, claim_of(&b), e, offer(), None, None, T0, TTL).unwrap();
    let mut sb = PairingSession::responder(&b, claim_of(&a), e, offer(), None, T0, TTL).unwrap();
    assert_eq!(
        sb.handle(&b, hello, T0).unwrap_err(),
        PairingError::DomainConflict
    );
    // neither offers
    let (_, hello) =
        PairingSession::initiator(&a, claim_of(&b), e, None, None, None, T0, TTL).unwrap();
    let mut sb = PairingSession::responder(&b, claim_of(&a), e, None, None, T0, TTL).unwrap();
    assert_eq!(
        sb.handle(&b, hello, T0).unwrap_err(),
        PairingError::DomainConflict
    );
}

#[test]
fn tampering_with_domain_offer_in_flight_breaks_the_proofs() {
    let mut p = pair();
    let mut h = p.hello.clone();
    if let Message::Hello {
        domain: Some(d), ..
    } = &mut h
    {
        d.name = "company".into(); // attacker rewrites what the user will be shown
    }
    p.hello = h;
    assert_eq!(run_handshake(&mut p).unwrap_err(), PairingError::BadProof);
}

#[test]
fn hostile_messages_never_panic() {
    let mut s = 0x1357_9bdf_u64;
    for i in 0..300 {
        let mut p = pair();
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let sig: [u8; 64] = core::array::from_fn(|j| (s >> (j % 8)) as u8);
        let msgs = [
            Message::Proof {
                session_id: p.sb.session_id(),
                sig,
                token_mac: Some("zz".into()),
            },
            Message::Confirm {
                session_id: p.sb.session_id(),
                approve: i % 2 == 0,
                sig,
            },
            Message::Abort {
                session_id: p.sb.session_id(),
                code: AbortCode::Failed,
            },
        ];
        for m in msgs {
            let _ = p.sb.handle(&p.b, m, T0);
        }
    }
}
