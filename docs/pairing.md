# Device Pairing Flow (Hardened v0.0.2)

## Overview
Grid uses a role-based device identity system with explicit approval for new devices joining the network. The pairing protocol is hardened with mutual TLS 1.3, SAS verification, and an exhaustive state machine.

### Roles
- MAIN: Trusted main device with full permissions
- WORKER: Can synchronize folders, send-only capabilities
- CLIENT: Limited capabilities, receives updates only

## Hardened Pairing Protocol

### Architecture Principles
1. **Discovery ≠ Authentication ≠ Authorization** — Three separate decisions in three separate modules
2. **Only established primitives** — Ed25519, SHA-256, HMAC, TLS 1.3 (rustls/ring)
3. **Fail closed** — Any protocol error ends the session; no unauthenticated fallback
4. **Secrets never `Clone`/`Serialize`/`Debug`** — Private files 0600 + `O_NOFOLLOW` + atomic

### Transport Channel
- Mutual TLS 1.3 only (rustls + ring), no TLS 1.2, no 0-RTT, **no session resumption**
- ALPN: `grid-pair/1` (Pairing mode — unknown or previously revoked peers may connect only for pairing)
- X.509 certificate with identity binding extension (transport key independent of identity key)

### Protocol Flow (inside `grid-pair/1` channel)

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

### State Machine
States: `Unpaired → Discovered → PairingPending → AwaitingApproval → Paired → Authenticated`, plus terminal `Expired | Rejected | Revoked | Failed`

- Exhaustive transition table in `pairing/state.rs` — 130 (state, event) pairs tested
- Any unlisted transition fails
- Identity inside Hello/HelloAck must equal identity bound to TLS certificate (else abort)
- Mismatching SAS codes → user chooses "codes differ" → session `Failed`, token burned, nothing stored
- Domain rule: exactly one side offers a domain (Root; other pins it) or both offer same domain (co-roots)

### Onboarding Methods (all end in the same protocol)

| Method | Description | Security |
|--------|-------------|----------|
| **Discovery + window** | User opens ≤10 min window; un-tokened Hellos accepted only then | Rate-limited (5/min/source), exponential back-off per source (max 5 min) |
| **QR code** | `grid://pair?v=1&d=<id>&k=<identity key>&a=<ip:port>&t=<token>&x=<expiry>` | Public data + one-time token; scanner pins responder id/key (wrong responder rejected) |
| **Manual Device ID** | ID is identifier, not secret; initiator pins it | Still needs window or token, SAS and approval |
| **Temporary code** | `ABCD-EFGH` (40 bit, ≤2 min, 3 attempts) | Proof is HMAC inside encrypted channel, never sent |

### Limits
- 5 Hellos/min/source
- Exponential back-off per **source** (max 5 min, never permanent, never per target)
- ≤4 pending total, 1 per source
- 120 s session TTL
- 3 failed proofs max per token

### Trust Store Persistence
- Format: `GRIDTS01 | len | JSON | Ed25519 signature` by local identity
- Atomic 0600 write; load refuses another device's store
- Copy-on-write: live store changes only after new state written
- Tombstones retained for revoked devices; Root-only re-approval required

### Pairing Flow (User-Facing)

1. **Seed node** generates initial configuration with device identity keys
2. **Joining device** runs preflight to detect Grid environment
3. **Onboarding** via one of four methods (Discovery window, QR, Manual ID, Temporary code)
4. **SAS verification** — 8-digit code displayed on both screens; humans compare
5. **Explicit approval** — both users must approve
6. **syncconfig.json** generated with approved device details
7. **Device registered** in trust store with public key verification and rotation chain
8. **Role assigned** based on device type (MAIN/WORKER/CLIENT)

### Security Properties
- Never automatically trust an unknown device
- Enrollment link key is short-lived and single-use; not a long-term credential
- Private identity keys never in enrollment link
- Discovery never treated as proof of identity
- Invalid authentication rejected
- Private keys stored securely (0600, `O_NOFOLLOW`, atomic)
- No private keys transmitted during pairing
- Revocation supported (tombstones, signed notices)
- Revoked device cannot establish authorized session (resumption disabled)