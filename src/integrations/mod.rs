// integrations: Adapters to external tools (not the core implementation).
pub mod syncthing;
pub mod tailscale;

// NOTE: These are adapters only. Do NOT reimplement syncthing/tailscale here.
//
// What to take from Syncthing (temp.rb:177-187):
//   lib/discover/local.go         -> LAN discovery (implemented in discovery/)
//   lib/discover/manager.go       -> Multiple discovery sources (discovery/mod.rs)
//   lib/discover/cache.go         -> Peer caching (discovery/peer_cache.rs)
//   lib/tlsutil/tlsutil.go        -> Device identity and certs (pairing/identity.rs)
//   lib/connections/service.go    -> Connection management (network/connection.rs)
//   lib/protocol/                 -> Device communication concepts (devices/)
//
// What to take from Tailscale (temp.rb:188-196):
//   disco/disco.go                -> Peer discovery/endpoint comm (discovery/)
//   magicsock/endpoint.go         -> Endpoint selection (network/peer.rs)
//   magicsock/magicsock.go        -> Connection management (network/connection.rs)
//   magicsock/relaymanager.go     -> Relay management (network/ TODO)
//   types/key/                    -> Key separation (pairing/identity.rs + network/)
//   wgengine/                     -> Network engine architecture (network/)