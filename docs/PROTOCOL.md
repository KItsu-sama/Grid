# Protocol and Design Reference

## 1. Identity
* Ed25519 identity key from the OS CSPRNG (`getrandom`); never derived from names, clocks or hardware ids. Secret stored as PKCS#8 PEM in a 0600 file; public record (`identity.pub.json`) is a different type.
* `DeviceId = SHA-256("grid/v1/device-id" ‖ genesis public key)`; stable across rotations. Rotation: `RotationStatement` signed by **old and new** key; a chain (≤ 4) from the genesis key proves a current key belongs to a DeviceId.
* Every signature is domain separated (`SigContext`: tls-binding, pairing-proof, pairing-confirm, key-rotation, delegation, revocation, announcement, trust-store-file, request-auth) and all signed bytes are length-prefixed transcripts (`crypto::Transcript`) so field boundaries are unambiguous. Verification uses `verify_strict`.

## 2. Transport Trust Design (one design)
* mutual TLS 1.3, rustls + ring, no TLS 1.2, no 0-RTT, **no session resumption** (a resumed session skips certificate verification; shown by mutation test to let a revoked device back in).
* The *transport key* (Ed25519, fresh per certificate) is independent of the identity key. The X.509 certificate (v3, self-signed, non-CA, 90-day validity, renew at 30 days) carries one private extension, the **binding**: identity-key signature over `(device_id, identity key, key version, transport public key, not_before, not_after)` + the rotation chain.
* `GridVerifier` is the only trust decision; it enforces: exactly one certificate, canonical DER envelope, Ed25519 only, self-signature, validity (± 5 min skew), binding present once and valid for *this* transport key, chain from genesis to the DeviceId, then `PeerPolicy::standing` against the live trust store.
* Modes, separated by ALPN: `Authenticated` (`grid/1`, peer must be Active) and `Pairing` (`grid-pair/1`, unknown or previously revoked peers may connect, **only** to run §3). `KeyMismatch` is refused in both modes.
* Certificate renewal changes the transport key only; it never authorizes a new identity.

## 3. Pairing Protocol (inside the `grid-pair/1` channel)
States: `Unpaired → Discovered → PairingPending → AwaitingApproval → Paired → Authenticated`, plus terminal `Expired | Rejected | Revoked | Failed`. The transition table in `pairing/state.rs` is exhaustive-tested: every pair not listed fails.

```
A (initiator)                                        B (responder)
Hello{proto, session_id, nonce_a, identity_a, domain_a?, token_id?} ──►
                          ◄── HelloAck{proto, session_id, nonce_b, identity_b, domain_b?}
TH = H("grid/v1/pairing" ‖ "pair" ‖ proto ‖ session_id ‖ id_a ‖ key_a ‖ id_b ‖ key_b ‖ nonce_a ‖ nonce_b ‖ domain_a ‖ domain_b ‖ TLS-exporter)
Proof{ Sign_A(role=0 ‖ TH), HMAC_token(role=0 ‖ TH)? } ──►
                          ◄── Proof{ Sign_B(role=1 ‖ TH), HMAC_token(role=1 ‖ TH)? }
SAS = first 8 digits of H("grid/v1/sas" ‖ TH)   shown on both screens → humans compare
(user decides) Confirm{approve, Sign(role ‖ TH ‖ approve)} ──►  ◄── Confirm{...}
trust persisted only when local approval AND peer's verified Confirm(approve=true)
```
* Identity inside Hello/HelloAck must equal the identity bound to the TLS certificate (else abort).
* Any error, duplicate, out-of-order, wrong-session or post-terminal message ends the session; nothing is retried.
* Mismatching codes → user chooses "codes differ" → session `Failed`, token burned, nothing stored, source backs off.
* Domain rule: exactly one side offers a domain (it is Root; the other pins it) or both offer the *same* domain (co-roots). Otherwise `DomainConflict`.

## 4. Onboarding Methods (all end in §3)
* **Discovery + window**: user opens a ≤ 10 min window; un-tokened Hellos accepted only then.
* **QR**: `grid://pair?v=1&d=<id>&k=<identity key>&a=<ip:port>&t=<token>&x=<expiry>`; public data + one-time token; scanner pins responder id/key (tested: wrong responder rejected). No private key ever.
* **Manual Device ID**: id is an identifier, not a secret; initiator pins it, still needs window or token, SAS and approval.
* **Temporary code** (`ABCD-EFGH`, 40 bit, ≤ 2 min, 3 attempts): proof is an HMAC inside the encrypted channel, never sent.
* Limits: 5 Hellos/min/source, exponential back-off per **source** (max 5 min, never permanent, never per target device), ≤ 4 pending total, 1 per source, 120 s session TTL.

## 5. Trust Store
`TrustStore` is authoritative: `(domain, device) → {key, key_version, status, permissions, file scope, approved_by/at, generation, revocation info, audit notes}`. File = `GRIDTS01 | len | JSON | Ed25519 signature` by the local identity; atomic 0600 write; load refuses another device's store. Persistence is copy-on-write: the live store changes only after the new state was written.

## 6. Authorization
Operations: `system.info`, `storage.info`, `service.status`, `file.list`, `sync.status` (read-only). Per request: rate limit → strict validation → peer's domain → **current** record Active and key/version match → permission → file scope (lexical, then canonicalized against symlinks) → audit → bounded execution, generic error (`denied`, `bad request`, `rate limited`, `unavailable`). `system.info` and `file.list` execute; the other three authorize but return `unavailable` (they need OS APIs not yet written).

## 7. Discovery
UDP port 41874 (configurable, 21027 refused), magic `GRDA`. Packet: magic(4) ver(1) device_id(32) identity_key(32) port(2) timestamp(8) counter(8) signature(64). No names, no addresses, no tokens. Treated as a hint (§ THREAT_MODEL table 2).

## 8. Not Implemented (Explicit)
Revocation-notice transport/sync; a CLI/UI for approval (the `PairingManager` API is the seam: `pending()`, `decide()`); mDNS; cross-domain trust; OS keystore/DPAPI/TPM key storage; Windows ACL verification on read; cascading revoke; wiring `PairingManager` into `main`/runtime.