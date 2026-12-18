// UDP broadcast local discovery: **untrusted hints only**.
//
// Hardening versus the original (Syncthing-derived) design:
//   * own protocol magic and port: no collision/confusion with Syncthing;
//   * fixed-size binary packet (151 bytes), exact-length check, no JSON, no
//     length fields, nothing allocated from attacker-controlled sizes;
//   * NO addresses inside the packet. The source IP of the datagram plus the
//     announced service port is the only address used, so an attacker cannot
//     point us at a third party (reflection / SSRF-style redirection);
//   * announcements are signed by the announced identity key and carry a
//     timestamp and a monotonic counter: spoofing an existing device needs its
//     key, stale/replayed packets are dropped;
//   * no names, tokens or secrets are ever broadcast;
//   * per-source rate limiting and a bounded peer cache;
//   * a hint never creates trust: connecting still requires mTLS against the
//     trust store (network::tls) and, for new devices, the pairing protocol.

use crate::crypto::{Clock, Transcript};
use crate::network::tls::PeerPolicy;
use crate::pairing::identity::{self, DeviceId, Identity, SigContext};
use crate::pairing::ratelimit::KeyedLimiter;
use crate::pairing::trust::PeerStanding;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// "GRDA" - Grid discovery announcement. Deliberately not Syncthing's 0x2EA7D90B.
pub const MAGIC: u32 = 0x4752_4441;
pub const VERSION: u8 = 1;
pub const PACKET_LEN: usize = 4 + 1 + 32 + 32 + 2 + 8 + 8 + 64;
pub const BROADCAST_INTERVAL: Duration = Duration::from_secs(30);
/// Not Syncthing's 21027.
pub const DEFAULT_PORT: u16 = 41874;
pub const MAX_AGE_SECS: u64 = 60;
pub const CACHE_TTL_SECS: u64 = 120;
pub const MAX_CACHE_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    BadLength,
    BadMagic,
    BadVersion,
    BadSignature,
    Stale,
    Replay,
    RateLimited,
    OwnPacket,
    Inconsistent,
    CacheFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub device_id: DeviceId,
    pub identity_key: [u8; 32],
    pub service_port: u16,
    pub timestamp: u64,
    pub counter: u64,
    /// `device_id == H(identity_key)`; false for rotated identities, which are
    /// then only accepted if already trusted.
    pub id_consistent: bool,
}

fn signed_message(id: &DeviceId, key: &[u8; 32], port: u16, ts: u64, ctr: u64) -> Vec<u8> {
    Transcript::new("announce")
        .field(id.as_bytes())
        .field(key)
        .field(&port.to_be_bytes())
        .u64(ts)
        .u64(ctr)
        .into_bytes()
}

/// Strict, allocation-free parser. Never panics, whatever the input.
pub fn parse(buf: &[u8], now: u64) -> Result<Announcement, DropReason> {
    if buf.len() != PACKET_LEN {
        return Err(DropReason::BadLength);
    }
    if buf[0..4] != MAGIC.to_be_bytes() {
        return Err(DropReason::BadMagic);
    }
    if buf[4] != VERSION {
        return Err(DropReason::BadVersion);
    }
    let arr32 = |r: std::ops::Range<usize>| -> [u8; 32] { buf[r].try_into().unwrap_or([0; 32]) };
    let device_id = DeviceId::from_bytes(arr32(5..37));
    let identity_key = arr32(37..69);
    let service_port = u16::from_be_bytes([buf[69], buf[70]]);
    let timestamp = u64::from_be_bytes(buf[71..79].try_into().unwrap_or([0; 8]));
    let counter = u64::from_be_bytes(buf[79..87].try_into().unwrap_or([0; 8]));
    let sig: [u8; 64] = buf[87..151].try_into().unwrap_or([0; 64]);
    if service_port == 0 {
        return Err(DropReason::BadSignature);
    }
    if !identity::verify(
        &identity_key,
        SigContext::Announcement,
        &signed_message(&device_id, &identity_key, service_port, timestamp, counter),
        &sig,
    ) {
        return Err(DropReason::BadSignature);
    }
    if now.abs_diff(timestamp) > MAX_AGE_SECS {
        return Err(DropReason::Stale);
    }
    Ok(Announcement {
        device_id,
        identity_key,
        service_port,
        timestamp,
        counter,
        id_consistent: DeviceId::from_genesis_key(&identity_key) == device_id,
    })
}

/// An unauthenticated hint: "something claiming to be `device_id` may be
/// reachable at `addr`". Carries no trust.
#[derive(Debug, Clone)]
pub struct Hint {
    pub device_id: DeviceId,
    pub identity_key: [u8; 32],
    pub addr: SocketAddr,
    pub last_seen: u64,
    last_counter: u64,
}

/// Bounded hint cache with TTL and replay protection.
#[derive(Default)]
pub struct HintCache {
    map: HashMap<DeviceId, Hint>,
}

impl HintCache {
    pub fn observe(
        &mut self,
        a: &Announcement,
        src: SocketAddr,
        now: u64,
        policy: &dyn PeerPolicy,
    ) -> Result<(), DropReason> {
        self.map.retain(|_, h| now < h.last_seen + CACHE_TTL_SECS);
        if !a.id_consistent
            && !matches!(
                policy.standing(&a.device_id, &a.identity_key),
                PeerStanding::Trusted { .. }
            )
        {
            return Err(DropReason::Inconsistent);
        }
        if let Some(h) = self.map.get_mut(&a.device_id) {
            if h.identity_key != a.identity_key {
                return Err(DropReason::Inconsistent); // same id, different key: ignore, do not overwrite
            }
            if a.counter <= h.last_counter {
                return Err(DropReason::Replay);
            }
            h.last_counter = a.counter;
            h.last_seen = now;
            h.addr = SocketAddr::new(src.ip(), a.service_port);
            return Ok(());
        }
        if self.map.len() >= MAX_CACHE_ENTRIES {
            return Err(DropReason::CacheFull);
        }
        self.map.insert(
            a.device_id,
            Hint {
                device_id: a.device_id,
                identity_key: a.identity_key,
                addr: SocketAddr::new(src.ip(), a.service_port),
                last_seen: now,
                last_counter: a.counter,
            },
        );
        Ok(())
    }
    pub fn get(&self, id: &DeviceId, now: u64) -> Option<&Hint> {
        self.map
            .get(id)
            .filter(|h| now < h.last_seen + CACHE_TTL_SECS)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

pub struct LocalDiscovery {
    socket: UdpSocket,
    identity: Arc<Identity>,
    service_port: u16,
    clock: Arc<dyn Clock>,
    counter: AtomicU64,
    limiter: Mutex<KeyedLimiter<IpAddr>>,
}

impl LocalDiscovery {
    /// `bind` should be a specific interface address where possible.
    pub fn new(
        identity: Arc<Identity>,
        bind: SocketAddr,
        service_port: u16,
        clock: Arc<dyn Clock>,
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(bind)?;
        socket.set_broadcast(true)?;
        let start = clock.now().saturating_mul(1000);
        Ok(Self {
            socket,
            identity,
            service_port,
            counter: AtomicU64::new(start),
            clock,
            limiter: Mutex::new(KeyedLimiter::new(20, 10, 1024)),
        })
    }

    pub fn announcement_pkt(&self) -> Vec<u8> {
        let now = self.clock.now();
        let ctr = self.counter.fetch_add(1, Ordering::SeqCst);
        let (id, key) = (self.identity.device_id(), self.identity.public_key());
        let sig = self.identity.sign(
            SigContext::Announcement,
            &signed_message(&id, &key, self.service_port, now, ctr),
        );
        let mut p = Vec::with_capacity(PACKET_LEN);
        p.extend_from_slice(&MAGIC.to_be_bytes());
        p.push(VERSION);
        p.extend_from_slice(id.as_bytes());
        p.extend_from_slice(&key);
        p.extend_from_slice(&self.service_port.to_be_bytes());
        p.extend_from_slice(&now.to_be_bytes());
        p.extend_from_slice(&ctr.to_be_bytes());
        p.extend_from_slice(&sig);
        debug_assert_eq!(p.len(), PACKET_LEN);
        p
    }

    pub fn send_broadcast(&self, port: u16) -> std::io::Result<()> {
        self.socket.send_to(
            &self.announcement_pkt(),
            SocketAddr::from(([255, 255, 255, 255], port)),
        )?;
        Ok(())
    }

    /// Validate one datagram. Pure policy; no I/O.
    pub fn accept(&self, datagram: &[u8], src: SocketAddr) -> Result<Announcement, DropReason> {
        let now = self.clock.now();
        // Rate-limit before doing any signature work (cheap DoS guard).
        let allowed = self
            .limiter
            .lock()
            .map(|mut l| l.allow(&src.ip(), now))
            .unwrap_or(false);
        if !allowed {
            return Err(DropReason::RateLimited);
        }
        let a = parse(datagram, now)?;
        if a.device_id == self.identity.device_id() {
            return Err(DropReason::OwnPacket);
        }
        Ok(a)
    }

    pub fn recv(&self) -> std::io::Result<Result<(Announcement, SocketAddr), DropReason>> {
        let mut buf = [0u8; 512];
        let (n, src) = self.socket.recv_from(&mut buf)?;
        Ok(self.accept(&buf[..n], src).map(|a| (a, src)))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ManualClock;
    use crate::pairing::identity::test_identity;

    const T0: u64 = 1_800_000_000;

    #[derive(Debug)]
    struct NoTrust;
    impl PeerPolicy for NoTrust {
        fn standing(&self, _: &DeviceId, _: &[u8; 32]) -> PeerStanding {
            PeerStanding::Unknown
        }
    }

    fn ld(name: &str, clock: &ManualClock) -> LocalDiscovery {
        LocalDiscovery::new(
            Arc::new(test_identity(name)),
            "127.0.0.1:0".parse().unwrap(),
            4242,
            Arc::new(clock.clone()),
        )
        .unwrap()
    }
    fn src(last: u8) -> SocketAddr {
        SocketAddr::from(([192, 168, 1, last], 5555))
    }

    #[test]
    fn magic_and_port_differ_from_syncthing() {
        assert_ne!(MAGIC, 0x2EA7D90B);
        assert_ne!(DEFAULT_PORT, 21027);
    }

    #[test]
    fn announcement_roundtrip_and_fixed_size() {
        let c = ManualClock::new(T0);
        let (a, b) = (ld("a", &c), ld("b", &c));
        let pkt = a.announcement_pkt();
        assert_eq!(pkt.len(), PACKET_LEN);
        let ann = b.accept(&pkt, src(5)).unwrap();
        assert_eq!(ann.device_id, a.identity.device_id());
        assert!(ann.id_consistent);
        assert_eq!(ann.service_port, 4242);
    }

    #[test]
    fn contains_no_name_and_no_secret() {
        let c = ManualClock::new(T0);
        let a = ld("super-secret-device-name", &c);
        let pkt = a.announcement_pkt();
        assert!(!pkt.windows(5).any(|w| w == b"super"));
    }

    #[test]
    fn forged_or_tampered_packets_are_dropped() {
        let c = ManualClock::new(T0);
        let (a, b) = (ld("a", &c), ld("b", &c));
        let pkt = a.announcement_pkt();
        // every single-bit flip anywhere must be rejected
        for i in 0..pkt.len() {
            let mut t = pkt.clone();
            t[i] ^= 0x01;
            assert!(parse(&t, T0).is_err(), "bit flip at {i} accepted");
        }
        // attacker claims a's device id with its own key
        let evil = ld("evil", &c);
        let mut forged = evil.announcement_pkt();
        forged[5..37].copy_from_slice(a.identity.device_id().as_bytes());
        assert_eq!(
            b.accept(&forged, src(6)).unwrap_err(),
            DropReason::BadSignature
        );
    }

    #[test]
    fn wrong_length_magic_version_rejected_without_panic() {
        let c = ManualClock::new(T0);
        let a = ld("a", &c);
        let pkt = a.announcement_pkt();
        assert_eq!(
            parse(&pkt[..PACKET_LEN - 1], T0).unwrap_err(),
            DropReason::BadLength
        );
        let mut long = pkt.clone();
        long.push(0);
        assert_eq!(parse(&long, T0).unwrap_err(), DropReason::BadLength);
        let mut m = pkt.clone();
        m[0] ^= 0xff;
        assert_eq!(parse(&m, T0).unwrap_err(), DropReason::BadMagic);
        let mut v = pkt.clone();
        v[4] = 9;
        assert_eq!(parse(&v, T0).unwrap_err(), DropReason::BadVersion);
        // syncthing-style packet
        let mut st = vec![0u8; PACKET_LEN];
        st[..4].copy_from_slice(&0x2EA7D90Bu32.to_be_bytes());
        assert_eq!(parse(&st, T0).unwrap_err(), DropReason::BadMagic);
        let mut s = 0x1234_5678_9abc_def1u64;
        for _ in 0..5000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let len = (s % 300) as usize;
            let v: Vec<u8> = (0..len).map(|i| (s >> (i % 8)) as u8).collect();
            let _ = parse(&v, T0);
        }
    }

    #[test]
    fn stale_and_replayed_packets_dropped() {
        let c = ManualClock::new(T0);
        let a = ld("a", &c);
        let pkt = a.announcement_pkt();
        assert_eq!(
            parse(&pkt, T0 + MAX_AGE_SECS + 1).unwrap_err(),
            DropReason::Stale
        );
        let mut cache = HintCache::default();
        let ann = parse(&pkt, T0).unwrap();
        cache.observe(&ann, src(5), T0, &NoTrust).unwrap();
        assert_eq!(
            cache.observe(&ann, src(99), T0, &NoTrust).unwrap_err(),
            DropReason::Replay
        );
        // address only changes on a *newer* counter
        let ann2 = parse(&a.announcement_pkt(), T0).unwrap();
        cache.observe(&ann2, src(7), T0, &NoTrust).unwrap();
        assert_eq!(
            cache.get(&ann.device_id, T0).unwrap().addr.ip().to_string(),
            "192.168.1.7"
        );
    }

    #[test]
    fn address_comes_only_from_source_ip_and_port_not_packet_content() {
        let c = ManualClock::new(T0);
        let a = ld("a", &c);
        let ann = parse(&a.announcement_pkt(), T0).unwrap();
        let mut cache = HintCache::default();
        cache.observe(&ann, src(5), T0, &NoTrust).unwrap();
        assert_eq!(
            cache.get(&ann.device_id, T0).unwrap().addr,
            "192.168.1.5:4242".parse().unwrap()
        );
    }

    #[test]
    fn cache_is_bounded_and_expires() {
        let c = ManualClock::new(T0);
        let mut cache = HintCache::default();
        for i in 0..(MAX_CACHE_ENTRIES + 50) {
            let d = ld(&format!("d{i}"), &c);
            let ann = parse(&d.announcement_pkt(), T0).unwrap();
            let _ = cache.observe(&ann, src(5), T0, &NoTrust);
        }
        assert_eq!(cache.len(), MAX_CACHE_ENTRIES);
        c.advance(CACHE_TTL_SECS + 1);
        let d2 = ld("fresh", &c);
        let ann2 = parse(&d2.announcement_pkt(), c.current()).unwrap();
        cache.observe(&ann2, src(5), c.current(), &NoTrust).unwrap();
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn per_source_rate_limit() {
        let c = ManualClock::new(T0);
        let (a, b) = (ld("a", &c), ld("b", &c));
        let mut denied = 0;
        for _ in 0..100 {
            if b.accept(&a.announcement_pkt(), src(5)) == Err(DropReason::RateLimited) {
                denied += 1;
            }
        }
        assert!(denied >= 70);
        assert!(b.accept(&a.announcement_pkt(), src(6)).is_ok()); // other source unaffected
    }

    #[test]
    fn own_packets_ignored() {
        let c = ManualClock::new(T0);
        let a = ld("a", &c);
        assert_eq!(
            a.accept(&a.announcement_pkt(), src(1)).unwrap_err(),
            DropReason::OwnPacket
        );
    }
}
