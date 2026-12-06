# Threat Model

**Discovery is not authentication. Authentication is not authorization.** They are three separate decisions in three separate modules:

| Decision | Question | Where | Output |
|---|---|---|---|
| Discovery | "Where might a device be?" | `discovery/` | `Hint` (unauthenticated, bounded, expiring) |
| Authentication | "Which approved identity is this connection?" | `network/tls.rs` | `AuthenticatedPeer` (unforgeable outside that module) |
| Pairing | "Should an unknown device become trusted?" | `pairing/` | trust-store record, only after a human approved a verified code |
| Authorization | "May this device do *this* now?" | `authorization/ops.rs` | `Authorized` (per request) |

Never treated as evidence of trust: being on the LAN, appearing in mDNS/broadcast, arriving over Tailscale, having a device name, knowing a public DeviceId, holding an old certificate or pairing token.

## Threats, defences, limits

| # | Attacker capability | Defence (code) | Remaining limitation |
|---|---|---|---|
| 1 | Same Wi-Fi/LAN, passive | All traffic is TLS 1.3 (rustls/ring); discovery packets carry only ids, keys, a port, a signature | Discovery reveals that a Grid device with a given id exists on the LAN |
| 2 | Forged discovery messages | Fixed 151-byte format, Ed25519 signature by the announced key, ±60 s timestamp, monotonic counter, per-source rate limit, bounded cache, address taken from the datagram source (never from content) | An attacker can still jam/flood or replay a packet *before* the real one arrives; consequence is a wrong hint that fails authentication, not a wrong peer |
| 3 | Pretend to be another Grid device | Peer must present a cert whose binding is signed by the identity key; `DeviceId` must derive from that key (genesis) via a verified rotation chain; trust store pins id → key | Stolen identity key = identity (see 9) |
| 4 | Intercept / modify / delay / replay | TLS 1.3 AEAD; pairing proofs bind session id, both identities, both nonces and the TLS exporter; discovery has timestamp+counter | Delay of a *valid* message inside its window is not detectable |
| 5 | MITM during pairing | Initiator pins the responder from QR/Device ID; SAS derived from the transcript incl. TLS exporter, so terminating TLS on both legs gives different codes (tested); relayed proofs fail (tested) | A user who does not compare the code, or an attacker who also controls the comparison channel |
| 6 | Pair without owner approval | Pairing is closed by default (explicit window or a live token); nothing is persisted until *both* users approve and both signed confirmations verify; QR/Device ID/code alone never approve | Social engineering of the user into approving |
| 7 | Steal config files | Secrets in separate 0600 files; public records contain no secret; trust store is signed (edits detected); `Debug`/`Serialize` can't leak keys | Rollback of the trust store by someone who can also read the identity key (needs a monotonic counter); key at rest is not hardware-protected |
| 8 | Old pairing code/token | 128-bit (QR) / 40-bit (code) from OS CSPRNG, single-use, ≤10 min, session-bound, burned on success/failure/expiry, 3 failed proofs max, only a fingerprint is ever logged | The 40-bit manual code relies on the encrypted channel + attempt limits, not entropy alone |
| 9 | Use a revoked identity | Tombstone retained; `Authenticated` handshake consults the live trust store; resumption disabled; authorization re-checks every request (tested over an open connection) | Peers that were offline learn of revocation only when they receive the signed notice |
| 10 | Malformed protocol messages | Strict parsers, `deny_unknown_fields`, size caps before allocation, timeouts, every error ends the session; deterministic fuzz loops over every parser | Fuzzing here is a smoke test, not a campaign |
| 11 | Escalate permissions | Pairing grants only what the approving user chose; admin permissions are a separate class, never in role templates, no operation needs them; Sub-Roots capped by their Root-signed delegation; no shell/exec exists | Over-broad grants by the user |
| 12 | Compromised/outdated peer | Peer can do only what it was granted; arguments validated; scope checked after symlink resolution; rate-limited; every denial audited | A peer with legitimately granted permissions can use them |

## Multiple Roots, Sub-Roots, domains

* **Domain** = independent trust universe (personal, company). Records are keyed `(domain, device)`; authentication in one domain never authorizes in another (tested). Cross-domain communication requires an explicit relationship that **is not implemented** (the types refuse it: there is no code path that trusts across domains).
* **Root**: pinned locally by the user (founder, or a device the user approved as Root during pairing). Multiple Roots in one domain are allowed (co-root pairing: both offer the same domain id; each pins the other).
* **Sub-Root** = ordinary approved device + Root-signed, expiring (≤ 365 days) **delegation** listing the permissions it may grant and whether it may approve/revoke. It can never create another Sub-Root, grant admin permissions it was not given, or revoke a Root or another Sub-Root. A revoked Sub-Root loses its delegation immediately.
* **Revocation authority**: Root (anyone in the domain), Sub-Root with `can_revoke` (non-root, non-sub-root targets), a device for itself.
* **Revocation propagation**: signed `RevocationNotice`s, verified against the issuer's authority; applied idempotently; **revoke wins**: a notice issued at or after the current approval always applies, a notice older than a re-approval is ignored as stale. A notice for an unknown device installs a tombstone so a later pairing needs explicit Root re-approval.
* **Offline devices** converge when they next receive the notice (distribution transport not implemented yet). **Offline Root**: members keep working with existing trust; no new devices can be approved and no revocations issued until a Root (or a delegated Sub-Root) is available. **Loss of a Root** does not transfer authority to anyone: another Root must already exist, or the domain is re-founded by the user.
* **Conflicting updates**: per-record generation, revoke-wins, signature + authority checked on every update. **Compromised Sub-Root**: Root revokes it → its delegation dies on every device that processes the notice; approvals it made earlier stay valid unless individually revoked (limitation: no cascading revoke "everything approved by X" yet).
* **Key rotation** requires a statement signed by both old and new key; peers apply it explicitly. A new key under an existing DeviceId is otherwise `KeyMismatch` and refused even for pairing.