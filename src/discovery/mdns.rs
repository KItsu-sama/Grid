// mDNS discovery (mdns-sd). Advertise + browse _grid._tcp.
//
// TODO: Implement mDNS discovery:
//   1. Advertise service: _grid._tcp.local with TXT records:
//      - device_id=<hex>
//      - pubkey=<hex>
//      - version=<semver>
//      (NO secrets, tokens or device names in TXT records; they are broadcast to the whole LAN.)
//   2. Browse for _grid._tcp.local services
//   3. Resolve discovered services -> SocketAddr -> feed peer_cache as an UNTRUSTED HINT
//      (bounded, rate-limited, never authoritative; see broadcast.rs for the rules).
//
// NOTE: Add mdns-sd crate to Cargo.toml.
// NOTE: Study Syncthing lib/discover/local.go for multicast patterns
//   (IPv6 multicast on ff12::8384:21027).
// NOTE: mDNS complements broadcast.rs (some networks block broadcast).