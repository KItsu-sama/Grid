use super::*;
use crate::audit::MemoryAudit;
use crate::authorization::permissions::{FileScope, Permission};
use crate::crypto::{ManualClock, random_array};
use crate::pairing::identity::{DeviceType, GridRole};
use crate::pairing::trust::{DomainKind, RevokeReason};
use std::sync::atomic::{AtomicUsize, Ordering};

const T0: u64 = 1_800_000_000;
const IP_A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 10));
const IP_B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20));

struct Node {
    id: Arc<Identity>,
    store: Arc<RwLock<TrustStore>>,
    mgr: PairingManager,
    audit: Arc<MemoryAudit>,
    saves: Arc<AtomicUsize>,
}

fn node(name: &str, clock: &ManualClock, cfg: PairingConfig, persist_ok: bool) -> Node {
    let id = Arc::new(Identity::generate(name, DeviceType::Linux, GridRole::Main, T0).unwrap());
    let store = Arc::new(RwLock::new(TrustStore::new(id.device_id())));
    let audit = Arc::new(MemoryAudit::default());
    let saves = Arc::new(AtomicUsize::new(0));
    let s2 = saves.clone();
    let persist: Persist = Arc::new(move |_ts: &TrustStore| {
        if persist_ok {
            s2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        } else {
            Err("disk full".into())
        }
    });
    let mgr = PairingManager::new(
        id.clone(),
        store.clone(),
        Arc::new(clock.clone()),
        audit.clone(),
        cfg,
        Some(persist),
    );
    Node {
        id,
        store,
        mgr,
        audit,
        saves,
    }
}

fn claim_of(n: &Node) -> PeerClaim {
    PeerClaim {
        device_id: n.id.device_id(),
        identity_key: n.id.public_key(),
        key_version: n.id.key_version(),
        not_after: u64::MAX,
    }
}

/// `a` is the Root offering a domain; returns the domain.
fn make_root(a: &Node) -> DomainId {
    let d = a
        .store
        .write()
        .unwrap()
        .found_domain("home", DomainKind::Personal, a.id.public())
        .unwrap();
    a.mgr.offer_domain(Some(d)).unwrap();
    d
}

fn approve() -> Decision {
    Decision::Approve {
        grants: PermissionSet::of(&[Permission::SystemInfo]),
        scope: FileScope::default(),
    }
}

/// b initiates towards a. Returns the four-message handshake result for `a`'s and `b`'s views.
fn handshake(a: &Node, b: &Node, token: Option<PairingToken>) -> Result<(), AdmitError> {
    let e = random_array();
    let (_, hello) = b.mgr.start_outbound(IP_A, claim_of(a), e, token, None)?;
    let d = a.mgr.on_message(IP_B, claim_of(b), e, hello)?;
    let d = b.mgr.on_message(IP_A, claim_of(a), e, d.out[0].clone())?;
    let d = a.mgr.on_message(IP_B, claim_of(b), e, d.out[0].clone())?;
    if let Event::Failed(e) = d.event {
        return Err(e);
    }
    let d = b.mgr.on_message(IP_A, claim_of(a), e, d.out[0].clone())?;
    if let Event::Failed(e) = d.event {
        return Err(e);
    }
    Ok(())
}

fn finish(a: &Node, b: &Node, ra: bool, rb: bool) -> (Dispatch, Dispatch) {
    let e_a = a.mgr.pending();
    let e_b = b.mgr.pending();
    let (sa, sb) = (e_a[0].session_id, e_b[0].session_id);
    let da = a.mgr.decide(sa, approve(), ra).unwrap();
    let db = b.mgr.decide(sb, approve(), rb).unwrap();
    // exchange confirmations
    let ea = a
        .mgr
        .on_message(IP_B, claim_of(b), [0; 32], db.out[0].clone());
    let eb = b
        .mgr
        .on_message(IP_A, claim_of(a), [0; 32], da.out[0].clone());
    (
        ea.unwrap_or(Dispatch {
            out: vec![],
            event: Event::None,
        }),
        eb.unwrap_or(Dispatch {
            out: vec![],
            event: Event::None,
        }),
    )
}

fn cfg() -> PairingConfig {
    PairingConfig::default()
}

#[test]
fn pairing_is_closed_by_default_and_the_window_expires() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    assert_eq!(handshake(&a, &b, None).unwrap_err(), AdmitError::Closed);
    assert_eq!(a.mgr.pending_count(), 0);
    a.mgr.open_window(60);
    assert!(a.mgr.window_open());
    c.advance(61);
    assert!(!a.mgr.window_open());
    let b2 = node("b2", &c, cfg(), true);
    assert_eq!(handshake(&a, &b2, None).unwrap_err(), AdmitError::Closed);
    assert!(a.audit.count("pairing.denied", Outcome::Denied) >= 2);
}

#[test]
fn window_length_is_capped() {
    let c = ManualClock::new(T0);
    let a = node("a", &c, cfg(), true);
    assert_eq!(a.mgr.open_window(10_000_000), T0 + cfg().max_window);
}

#[test]
fn full_pairing_updates_both_trust_stores_only_after_both_approve() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    let dom = make_root(&a);
    a.mgr.open_window(60);
    handshake(&a, &b, None).unwrap();
    let (pa, pb) = (a.mgr.pending(), b.mgr.pending());
    assert_eq!((pa.len(), pb.len()), (1, 1));
    assert_eq!(pa[0].sas, pb[0].sas);
    assert_eq!(pa[0].peer.device_id, b.id.device_id());
    assert_eq!(pb[0].domain.as_ref().unwrap().id, dom);
    assert!(
        a.store.read().unwrap().is_empty() && b.store.read().unwrap().is_empty(),
        "nothing trusted before approval"
    );
    // one-sided approval changes nothing
    let da = a.mgr.decide(pa[0].session_id, approve(), false).unwrap();
    assert!(matches!(da.event, Event::None));
    assert!(a.store.read().unwrap().is_empty());
    let db = b.mgr.decide(pb[0].session_id, approve(), false).unwrap();
    let ea = a
        .mgr
        .on_message(IP_B, claim_of(&b), [0; 32], db.out[0].clone())
        .unwrap();
    let eb = b
        .mgr
        .on_message(IP_A, claim_of(&a), [0; 32], da.out[0].clone())
        .unwrap();
    let paired = [&da.event, &db.event, &ea.event, &eb.event]
        .iter()
        .filter(|e| matches!(e, Event::Paired { .. }))
        .count();
    assert_eq!(paired, 2, "exactly one Paired event per side");
    for (n, other) in [(&a, &b), (&b, &a)] {
        assert!(matches!(
            n.store
                .read()
                .unwrap()
                .standing(&other.id.device_id(), &other.id.public_key()),
            PeerStanding::Trusted { .. }
        ));
        assert!(n.saves.load(Ordering::SeqCst) >= 1);
    }
    // a (root) granted b exactly what its user chose; nothing more
    let rec = a
        .store
        .read()
        .unwrap()
        .record(&dom, &b.id.device_id())
        .unwrap()
        .clone();
    assert!(rec.permissions.contains(Permission::SystemInfo) && rec.permissions.len() == 1);
    assert_eq!(a.mgr.pending_count() + b.mgr.pending_count(), 0);
}

#[test]
fn persist_failure_leaves_trust_store_unchanged() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), false), node("b", &c, cfg(), true));
    make_root(&a);
    a.mgr.open_window(60);
    handshake(&a, &b, None).unwrap();
    let (ea, eb) = finish(&a, &b, false, false);
    let failed = matches!(ea.event, Event::Failed(AdmitError::Persist))
        || matches!(eb.event, Event::Failed(AdmitError::Persist));
    assert!(failed || a.store.read().unwrap().is_empty());
    assert!(
        a.store.read().unwrap().is_empty(),
        "no in-memory trust without durable trust"
    );
}

#[test]
fn token_is_single_use_expires_and_is_bound() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    let (tok, _) = a.mgr.create_token(false).unwrap();
    // window is closed, but a valid token admits exactly this session
    handshake(&a, &b, Some(tok.clone())).unwrap();
    assert_eq!(a.mgr.pending().len(), 1);
    // a second device using the same token concurrently is refused
    let b2 = node("b2", &c, cfg(), true);
    let e = random_array();
    let (_, h2) = b2
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, Some(tok.clone()), None)
        .unwrap();
    assert_eq!(
        a.mgr.on_message(IP_B, claim_of(&b2), e, h2).unwrap_err(),
        AdmitError::BadToken
    );
    // complete the first pairing; token is consumed
    finish(&a, &b, false, false);
    assert_eq!(a.mgr.token_count(), 0);
    c.advance(10); // let the earlier failed attempt's back-off lapse so we test the token itself
    let b3 = node("b3", &c, cfg(), true);
    assert_eq!(
        handshake(&a, &b3, Some(tok)).unwrap_err(),
        AdmitError::BadToken,
        "consumed token never works again"
    );
    c.advance(10);

    // expiry
    let (tok2, exp) = a.mgr.create_token(false).unwrap();
    c.advance(exp - c.current() + 1);
    let b4 = node("b4", &c, cfg(), true);
    assert_eq!(
        handshake(&a, &b4, Some(tok2)).unwrap_err(),
        AdmitError::BadToken
    );
}

#[test]
fn wrong_token_proof_burns_the_token_and_pairs_nothing() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    let (tok, _) = a.mgr.create_token(false).unwrap();
    // attacker knows the (non-secret) token id but not the token: forge it with a different token carrying the same id? impossible,
    // so emulate: initiator holds a token whose id matches nothing -> BadToken; and one with a different secret but we force the id.
    let wrong = PairingToken::generate_qr();
    let e = random_array();
    let (_, mut hello) = b
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, Some(wrong), None)
        .unwrap();
    if let crate::pairing::protocol::Message::Hello { token_id, .. } = &mut hello {
        *token_id = Some(hex::encode(tok.id())); // attacker replays the *fingerprint* of the real token
    }
    let d = a.mgr.on_message(IP_B, claim_of(&b), e, hello).unwrap();
    let d = b
        .mgr
        .on_message(IP_A, claim_of(&a), e, d.out[0].clone())
        .unwrap();
    let d = a
        .mgr
        .on_message(IP_B, claim_of(&b), e, d.out[0].clone())
        .unwrap();
    assert!(matches!(
        d.event,
        Event::Failed(AdmitError::Pairing(PairingError::BadTokenProof))
    ));
    assert_eq!(a.mgr.pending_count(), 0);
    assert_eq!(a.mgr.token_count(), 0, "token burned after a failed proof");
    assert!(a.store.read().unwrap().is_empty());
}

#[test]
fn unknown_token_triggers_backoff_for_that_source_only() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    a.mgr.open_window(60);
    let e = random_array();
    let (_, mut hello) = b
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, None, None)
        .unwrap();
    if let crate::pairing::protocol::Message::Hello { token_id, .. } = &mut hello {
        *token_id = Some("00".repeat(8));
    }
    assert_eq!(
        a.mgr.on_message(IP_B, claim_of(&b), e, hello).unwrap_err(),
        AdmitError::BadToken
    );
    // same source is now backed off, even though the window is open...
    let b2 = node("b2", &c, cfg(), true);
    let (_, h) = b2
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, None, None)
        .unwrap();
    assert_eq!(
        a.mgr.on_message(IP_B, claim_of(&b2), e, h).unwrap_err(),
        AdmitError::Backoff
    );
    // ...a different source is unaffected, and the backoff is temporary
    let other_ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 99));
    let b2b = node("b2b", &c, cfg(), true);
    let (_, h) = b2b
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, None, None)
        .unwrap();
    assert!(a.mgr.on_message(other_ip, claim_of(&b2b), e, h).is_ok());
    c.advance(cfg().backoff_base + 1);
    let b3 = node("b3", &c, cfg(), true);
    let (_, h) = b3
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, None, None)
        .unwrap();
    assert!(
        a.mgr.on_message(IP_B, claim_of(&b3), e, h).is_ok(),
        "back-off is temporary"
    );
}

#[test]
fn pending_session_caps_total_and_per_source() {
    let c = ManualClock::new(T0);
    let a = node(
        "a",
        &c,
        PairingConfig {
            rate_per_window: 1000,
            ..cfg()
        },
        true,
    );
    make_root(&a);
    a.mgr.open_window(60);
    let hello_from = |ip: IpAddr| {
        let b = node("b", &c, cfg(), true);
        let e = random_array();
        let (_, h) = b
            .mgr
            .start_outbound(IP_A, claim_of(&a), e, None, None)
            .unwrap();
        (a.mgr.on_message(ip, claim_of(&b), e, h), b)
    };
    let (r1, _b1) = hello_from(IP_B);
    assert!(r1.is_ok());
    let (r2, _b2) = hello_from(IP_B);
    assert_eq!(
        r2.unwrap_err(),
        AdmitError::Busy,
        "one pending session per source"
    );
    for i in 0..3u8 {
        let (r, _) = hello_from(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, i + 1)));
        assert!(r.is_ok());
    }
    assert_eq!(a.mgr.pending_count(), 4);
    let (r, _) = hello_from(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 9, 9)));
    assert_eq!(r.unwrap_err(), AdmitError::Busy, "global cap");
    // abandoned sessions expire and free their slots
    c.advance(cfg().session_ttl + 1);
    a.mgr.sweep();
    assert_eq!(a.mgr.pending_count(), 0);
}

#[test]
fn per_source_rate_limit_applies_to_hello_floods() {
    let c = ManualClock::new(T0);
    let a = node(
        "a",
        &c,
        PairingConfig {
            rate_per_window: 3,
            ..cfg()
        },
        true,
    );
    make_root(&a);
    a.mgr.open_window(60);
    let mut limited = 0;
    for _ in 0..10 {
        let b = node("b", &c, cfg(), true);
        let e = random_array();
        let (_, h) = b
            .mgr
            .start_outbound(IP_A, claim_of(&a), e, None, None)
            .unwrap();
        let r = a.mgr.on_message(IP_B, claim_of(&b), e, h);
        if matches!(r, Err(AdmitError::RateLimited | AdmitError::Backoff)) {
            limited += 1;
        }
        a.mgr.sweep();
    }
    assert!(limited >= 5);
}

#[test]
fn messages_must_come_from_the_session_peer() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    a.mgr.open_window(60);
    let e = random_array();
    let (_, hello) = b
        .mgr
        .start_outbound(IP_A, claim_of(&a), e, None, None)
        .unwrap();
    let ack = a.mgr.on_message(IP_B, claim_of(&b), e, hello).unwrap();
    let proof = b
        .mgr
        .on_message(IP_A, claim_of(&a), e, ack.out[0].clone())
        .unwrap();
    // same message from another address / another certificate identity
    let evil = node("evil", &c, cfg(), true);
    let elsewhere = IpAddr::V4(std::net::Ipv4Addr::new(6, 6, 6, 6));
    assert_eq!(
        a.mgr
            .on_message(elsewhere, claim_of(&b), e, proof.out[0].clone())
            .unwrap_err(),
        AdmitError::WrongPeer
    );
    assert_eq!(
        a.mgr
            .on_message(IP_B, claim_of(&evil), e, proof.out[0].clone())
            .unwrap_err(),
        AdmitError::WrongPeer
    );
    // unknown session id
    let mut bogus = proof.out[0].clone();
    if let crate::pairing::protocol::Message::Proof { session_id, .. } = &mut bogus {
        *session_id = [7; 16];
    }
    assert_eq!(
        a.mgr.on_message(IP_B, claim_of(&b), e, bogus).unwrap_err(),
        AdmitError::UnknownSession
    );
}

#[test]
fn sas_mismatch_aborts_and_trusts_nothing() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    make_root(&a);
    let (tok, _) = a.mgr.create_token(false).unwrap();
    handshake(&a, &b, Some(tok)).unwrap();
    let sid = a.mgr.pending()[0].session_id;
    let d = a.mgr.decide(sid, Decision::SasMismatch, false).unwrap();
    assert!(matches!(d.event, Event::Rejected));
    assert_eq!(a.mgr.pending_count(), 0);
    assert_eq!(a.mgr.token_count(), 0);
    assert!(a.store.read().unwrap().is_empty());
    assert!(
        a.mgr.decide(sid, approve(), false).is_err(),
        "no second chance"
    );
    // a reported mismatch slows that source down (possible MITM probing)
    a.mgr.open_window(60);
    let b2 = node("b2", &c, cfg(), true);
    assert_eq!(handshake(&a, &b2, None).unwrap_err(), AdmitError::Backoff);
}

#[test]
fn revoked_device_is_flagged_and_needs_explicit_root_reapproval() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    let dom = make_root(&a);
    a.mgr.open_window(600);
    handshake(&a, &b, None).unwrap();
    finish(&a, &b, false, false);
    assert!(matches!(
        a.store
            .read()
            .unwrap()
            .standing(&b.id.device_id(), &b.id.public_key()),
        PeerStanding::Trusted { .. }
    ));
    a.store
        .write()
        .unwrap()
        .revoke(&a.id, dom, b.id.device_id(), RevokeReason::Lost, T0 + 1)
        .unwrap();

    // b is back with the same identity
    c.advance(5);
    let b_again = Node {
        mgr: PairingManager::new(
            b.id.clone(),
            Arc::new(RwLock::new(TrustStore::new(b.id.device_id()))),
            Arc::new(c.clone()),
            b.audit.clone(),
            cfg(),
            None,
        ),
        store: Arc::new(RwLock::new(TrustStore::new(b.id.device_id()))),
        id: b.id.clone(),
        audit: b.audit.clone(),
        saves: b.saves.clone(),
    };
    handshake(&a, &b_again, None).unwrap();
    let v = a.mgr.pending();
    assert!(
        v[0].previously_revoked,
        "user is warned that this device was revoked"
    );
    // approving without the explicit re-approval flag must not resurrect it
    let (ea, _eb) = finish(&a, &b_again, false, false);
    let _ = ea;
    assert!(matches!(
        a.store
            .read()
            .unwrap()
            .standing(&b.id.device_id(), &b.id.public_key()),
        PeerStanding::Revoked
    ));
}

#[test]
fn only_a_root_can_offer_a_domain() {
    let c = ManualClock::new(T0);
    let (a, b) = (node("a", &c, cfg(), true), node("b", &c, cfg(), true));
    let dom = make_root(&a);
    assert_eq!(
        b.mgr.offer_domain(Some(dom)).unwrap_err(),
        TrustError::UnknownDomain
    );
    b.store
        .write()
        .unwrap()
        .pin_root(
            dom,
            "home",
            DomainKind::Personal,
            a.id.public(),
            PermissionSet::empty(),
            false,
            T0,
        )
        .unwrap();
    assert_eq!(
        b.mgr.offer_domain(Some(dom)).unwrap_err(),
        TrustError::NotAuthorized
    );
}
