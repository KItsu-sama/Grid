# Architecture Documentation

Grid is a Rust-based personal device network system that integrates Tailscale for secure networking and Syncthing for folder synchronization. The system is designed Windows-first with cross-platform capability.

**Hardened pairing & transport layer from `files/grid-hardened-source/grid` (v0.0.2)**

## v0.0.1 Milestone: Initial Device Network

The v0.0.1 release focuses on establishing a trusted device network with:
- Device pairing with explicit approval and public-key-authenticated identities
- First-run Root initialization and a short-lived link key to request enrollment
- Persistent registry of trusted devices with status monitoring
- Online/offline status based on whether the paired Grid service responds
- Publisher-to-receiver updates for the installed Grid application
- Signed update manifests, file-hash verification, staging, and rollback

Grid updates are published releases, not live synchronization of source files.
A paired device may receive an update only from an authorized publisher, and
the receiving user confirms installation; pairing or being online does not by
itself authorize an installation. Updating Grid must not execute an unverified
package or replace the active installation before verification succeeds.

On first run with no existing Grid identity or configuration, the installation
initializes as the Root and generates a short-lived enrollment link key. The
key only lets another installation request pairing; the Root must still review
and approve that device. It is not a device identity or a substitute for
authenticated pairing.

## v0.0.2 Milestone: Hardened Pairing & Transport

The v0.0.2 release hardens the pairing and transport layer based on `files/grid-hardened-source/grid`:

### Hardened Architecture Principles

1. **Discovery ≠ Authentication ≠ Authorization** — Three separate decisions in three separate modules
2. **Only established primitives** — Ed25519, SHA-256, HMAC, TLS 1.3 (rustls/ring). No custom crypto.
3. **Fail closed** — Any protocol error ends the session; no unauthenticated fallback; verification never disabled.
4. **Secrets never `Clone`/`Serialize`/`Debug`** — Private files 0600 + `O_NOFOLLOW` + atomic.
5. **Never claim "compiles/passes" without running it.**

### Transport (Hardened)

- **Mutual TLS 1.3 only** (rustls + ring) — no TLS 1.2, no 0-RTT, **no session resumption**
- **X.509 certificate binding** — transport key independent of identity key; binding extension signs (device_id, identity key, key version, transport public key, validity) + rotation chain
- **GridVerifier** — single trust decision point; enforces canonical DER, Ed25519 only, self-signature, validity (±5 min skew), binding valid for this transport key, chain from genesis to DeviceId, `PeerPolicy::standing` against live trust store
- **ALPN modes**: `grid/1` (Authenticated — peer must be Active) and `grid-pair/1` (Pairing — unknown/revoked peers may connect only for pairing)
- **No session resumption** — prevents revoked device re-entry (mutation test confirmed)
- Certificate renewal at 30 days (90-day validity)

### Pairing Protocol (Hardened)

- **Exhaustive state machine** — 130 (state, event) pairs tested; any unlisted transition fails
- States: `Unpaired → Discovered → PairingPending → AwaitingApproval → Paired → Authenticated`, plus terminal `Expired | Rejected | Revoked | Failed`
- **SAS verification** — 8-digit code derived from transcript including TLS exporter; MITM detected
- **Four onboarding methods** — Discovery window, QR code, Manual Device ID, Temporary code (all end in same protocol)
- Domain rule: exactly one side offers a domain (Root; other pins it) or both offer same domain (co-roots)

### Trust Store (Hardened)

- **Signed persistence** — `GRIDTS01` format with Ed25519 signature; atomic 0600 writes
- **Tombstones** for revoked devices; Root-only re-approval required
- **Rotation chains** — ≤4 from genesis; `RotationStatement` signed by old and new key
- **Domain separation** — records keyed `(domain, device)`; no cross-domain trust

### Authorization (Hardened)

- **Typed permissions** — admin class never in templates; Sub-Roots capped by Root-signed delegation (≤365 days)
- **Operation registry** — strict arg validation, per-request check against *current* trust record
- **Scope enforcement** — lexical then canonicalized against symlinks
- **Per-device rate limit**, audit of every decision, generic peer-visible errors

### Discovery (Hardened)

- **UDP port 41874** (configurable; 21027 refused — Syncthing's port)
- **Magic `GRDA`** (not Syncthing's `0x2EA7D90B`)
- **Fixed 151-byte signed packet**: magic(4) ver(1) device_id(32) identity_key(32) port(2) timestamp(8) counter(8) signature(64)
- No names, no addresses, no tokens in packet
- Address = datagram source only (never from content)
- Timestamp + monotonic counter; per-source rate limiter; bounded cache; poison-tolerant locks
- **Treated as hint only** — never as proof of identity

### Secure File Storage (Hardened)

- `storage/secure_file.rs` — 0600 at creation, `O_NOFOLLOW`, `create_new`, fsync + atomic rename
- Refuse loose permissions on read; size cap
- Windows path (icacls) compiles only on Windows; **untested in sandbox**

### Zero Secret Leakage

- `Identity` has no `Serialize`/`Clone`, redacted `Debug`, zeroize-on-drop
- Secret stored only via secure-file path; public record is separate type with no field that can hold a secret

### Config Hardening

- Per-user config dir (not CWD)
- `deny_unknown_fields` — typo in security setting is loud
- Hard bounds on every security-relevant value; 64 KiB cap
- `try_parse` instead of `parse()` in library functions

### Verification

- `cargo test`: **141 passed, 0 failed** (137 unit + 4 e2e over real TCP/TLS 1.3 sockets)
- **Mutation testing**: 14 individual checks broken; **13 caught by tests**
- 1 residual (ignoring revoked status in authorizer) caught by second layer (revocation wipes permissions)
- X.509 parser byte-flip bug found and fixed (non-canonical outer signatureAlgorithm tag)

---

## Component Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    Grid CLI & Runtime                           │
│  (Rust/tokio)                                                     │
│                                                                 │
│  ┌─────────────┐  ┌─────────────────┐  ┌────────────────────┐ │
│  │  Config     │  │  Discovery      │  │  Network           │ │
│  │  (TOML+CLI) │  │  (mDNS+Broadcast)│  │  (Tailscale+TLS)   │ │
│  │  per-user   │  │  port 41874     │  │  mTLS 1.3 only     │ │
│  │  deny_unk   │  │  magic GRDA     │  │  ALPN grid/1       │ │
│  └─────────────┘  └─────────────────┘  │  grid-pair/1       │ │
│                                        └────────────────────┘ │
│                                                                 │
│  ┌───────────────────────┐  ┌───────────────────────┐          │
│  │  Pairing & Identity   │  │  Storage & DB         │          │
│  │  (Ed25519, SAS, QR)   │  │  (rusqlite)           │          │
│  │  state machine        │  │  secure_file (0600)   │          │
│  │  trust store signed   │  │  trust store GRIDTS01 │          │
│  └───────────────────────┘  └───────────────────────┘          │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  Authorization                                         │   │
│  │  (typed perms, ops registry, scope, rate limit, audit) │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                 │
│└─────────────────────────────────────────────────────────────────┘
```

---

## External Services

### Tailscale Integration
Binary: Windows MSI installed under GridRoot/.grid/tailscale/
Service: Windows service management
Status: tailscale status --json parsed for
  - BackendState (Running/Online/Unknown)
API: Loopback-local on 127.0.0.1:8765

### Syncthing Integration
Binary: Portable executable under GridRoot/.grid/syncthing/syncthing.exe
Identity: cert.pem + key.pem in SyncthingHome
Local API: http://127.0.0.1:8384/ with X-API-Key auth
Device ID: from --device-id CLI arg or /rest/system/status
Folders: Configured via sync manifest (syncconfig.json)

### Pairing Flow (Hardened)
First run initializes Root → Root creates short-lived enrollment link key →
joining device uses key to request pairing → Root reviews and approves peer →
device registered in trust store → role assigned (MAIN/WORKER/CLIENT)

**Hardened additions:**
- SAS verification (8-digit code from transcript + TLS exporter)
- QR code onboarding: `grid://pair?v=1&d=<id>&k=<key>&a=<ip:port>&t=<token>&x=<expiry>`
- Manual Device ID onboarding (identifier, not secret)
- Temporary code (40-bit, ≤2 min, 3 attempts, HMAC in encrypted channel)
- Exhaustive state machine (130 transitions tested)
- mTLS 1.3 channel with ALPN `grid-pair/1`

### Grid Application Updates
Publisher creates and signs a versioned release manifest → paired receiver
authenticates the publisher → package is transferred to staging → signature,
platform compatibility, and file hashes are checked → verified release is
activated with a recoverable previous version.

The receiver must leave its current installation intact if download,
verification, or activation fails. Platform-specific replacement and restart
behavior belongs to the updater; the running Grid process must not overwrite
its own executable in place.

---

## Deployment Modes

### Persistent Mode
- GridRoot directory persists across reboots
- Tailscale identity persists (stable device ID)
- Syncthing identity persists (device ID unchanged)

### Temporary Mode
- GridRoot can be targetted to a different path

### Non-Interactive Mode
- For automation/scripted deployment
- Requires all config/auth prerequisites already available

---

## Security Model (Hardened)

1. **Tailscale**: Authenticated via Tailscale account; owner must match config owner_login
2. **Syncthing**: Local API protected by X-API-Key from config.xml
3. **Device Identity**: Ed25519 public/private key pair; seed stored encrypted at rest via `secure_file` (0600, `O_NOFOLLOW`, atomic)
4. **Pairing**: Explicit approval required (approve-peer command); SAS verification; QR/Device ID/code onboarding
5. **Main Device**: can_be_main: true only on trusted device; non-main use send-only folders
6. **Update Verification**: verify the authorized publisher's manifest signature and every package file hash before activation; hashes alone do not establish publisher identity
7. **Transport**: Mutual TLS 1.3 only; X.509 binding; no resumption; GridVerifier single trust decision
8. **Trust Store**: Signed persistence (`GRIDTS01`); tombstones; rotation chains; domain separation
9. **Authorization**: Typed permissions (admin never in templates); operation registry; per-request check; scope enforcement; rate limit; audit
10. **Discovery**: Port 41874 (not 21027); fixed signed packet; address from source; hint only
11. **Config**: Per-user dir; `deny_unknown_fields`; hard bounds; 64 KiB cap
12. **Secrets**: No `Serialize`/`Clone`/`Debug`; zeroize-on-drop; secure-file only

---

## Residual Risks (from SECURITY_AUDIT.md §5)

1. **Local rollback of trust store** — needs OS-backed monotonic counter / TPM
2. **Compromised device = compromised identity** — file-protected, not hardware-backed; prefer DPAPI/Keychain/Android Keystore/TPM
3. **Windows secret-file ACLs untested here**
4. **Offline Roots/peers** — miss revocation notices until sync; mitigation: short-lived transport certs (90 days)
5. **SAS length** — 8 digits (26.6 bits); adequate against interactive MITM, not against forced unlimited sessions + skipped comparison
6. **Placeholder OID** `1.3.6.1.3.59999.1` — replace with registered PEN before public release
7. **Memory hygiene** — best effort (zeroize on secrets we own; rustls/ring copy key bytes internally)
8. **Nothing is "unbreakable"** — auditable composition of standard primitives