// Handshake protocol: identity exchange and authentication between peers.
//
// TODO: Implement the pairing handshake:
//   1. TCP/TLS connect to discovered peer
//   2. Exchange identities: send (DeviceId, Ed25519 pubkey, metadata)
//   3. Verify peer's signature over a challenge (nonce)
//   4. Exchange disco keys (X25519) for future encrypted discovery
//   5. If both Unpaired -> create PairingRequest -> PendingApproval
//
// Handshake message format (simplified):
//   magic(4) + version(1) + deviceId(32) + pubkey(32) + sig(64) + metadata(json)
//
// NOTE: Study Syncthing lib/discover/local.go:229-304 (registerDevice)
//   for how peer info is parsed from announcements.
// NOTE: Study Tailscale disco/disco.go for encrypted discovery messages
//   (nacl box with senderDiscoPub + nonce).
// NOTE: Study Syncthing lib/tlsutil/tlsutil.go for cert-based identity.
