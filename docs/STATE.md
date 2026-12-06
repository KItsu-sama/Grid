# STATE

**Done:** v0.0.1 + v0.0.2 hardening. `cargo test`: 141 passed / 0 failed. Compiler warnings: none.
**Active:** Documentation sync with `files/grid-hardened-source/grid` (this update: v0.0.2).
**Blockers:** `cargo clippy` unavailable in build sandbox; `cargo audit` slow to build there.
**Next actions:** run `cargo audit` + `cargo clippy --all-targets` locally; review `docs/SECURITY_AUDIT.md` §5 residual risks; wire `PairingManager` into runtime/CLI (`pending()`/`decide()`).
**Verify checklist:** `cargo test` · `cargo test --test pairing_e2e` · on Windows: `cargo test` (secure_file Windows path untested).

## Documentation Sync (v0.0.2)

This update synchronizes root `grid/docs/` with `files/grid-hardened-source/grid`:

| File | Source | Status |
|------|--------|--------|
| `v0.0.2.md` | `STATE.md`, `ROADMAP.md`, `PROJECT.md`, `docs/*` | Created |
| `README.md` | `PROJECT.md`, `STATE.md` | Updated with v0.0.2 milestone |
| `architecture.md` | `THREAT_MODEL.md`, `PROTOCOL.md`, `SECURITY_AUDIT.md` | Updated with hardened patterns |
| `THREAT_MODEL.md` | `docs/THREAT_MODEL.md` | Created |
| `PROTOCOL.md` | `docs/PROTOCOL.md` | Created |
| `SECURITY_AUDIT.md` | `docs/SECURITY_AUDIT.md` | Created |
| `pairing.md` | `docs/PROTOCOL.md` §3-4 | Updated with hardened protocol |
| `v0.0.1-quickstart.md` | `STATE.md`, `PROTOCOL.md` | Updated to v0.0.2 quickstart |

## Hardened Source Verification (from `files/grid-hardened-source/grid`)

| Check | Result |
|-------|--------|
| `cargo check` | Passes |
| `cargo test` | **141 passed, 0 failed** (137 unit + 4 e2e over real TCP/TLS 1.3 sockets) |
| Mutation testing | 14 individual checks broken; **13 caught by tests** |
| `cargo clippy` | Not run (unavailable in sandbox) — **run locally** |
| `cargo audit` | Not completed (build timeout) — **run locally** |

## Critical Fixes Applied (v0.0.1 → v0.0.2)

| ID | Issue | Fix |
|----|-------|-----|
| **C1** | No peer authentication | `AuthenticatedPeer` required for `on_connected`/`HeartbeatTracker::record` |
| **C2** | Cert helper returned raw bytes | Real X.509 (rcgen); rustls TLS 1.3 only; custom verifier as single trust decision |
| **C3** | Private key default permissions | `storage::secure_file` (0600, `O_NOFOLLOW`, `create_new`, atomic rename) |
| **H4** | Secret exposure by serialization | No `Serialize`/`Clone`, redacted `Debug`, zeroize-on-drop |
| **H5** | Trust store didn't bind id to key | Full `TrustRecord` model, tombstones, signed persistence |
| **H6** | Discovery spoofable (Syncthing port) | Own port 41874, magic `GRDA`, fixed signed packet, address from source |
| **M7** | Pairing state freely settable | Private field, `PairingState::apply`, exhaustive 130 transition test |
| **M8** | No authorization layer | Typed permissions, operation registry, per-request check, scope enforcement |
| **M9** | Config in CWD, unknown keys ignored | Per-user config dir, `deny_unknown_fields`, hard bounds, 64 KiB cap |

## Residual Risks (from `SECURITY_AUDIT.md` §5)

1. **Local rollback of trust store** — needs OS-backed monotonic counter / TPM
2. **Compromised device = compromised identity** — prefer DPAPI/Keychain/Android Keystore/TPM
3. **Windows secret-file ACLs untested here**
4. **Offline Roots/peers** — mitigation: short-lived transport certs (90 days)
5. **SAS length** — 8 digits (26.6 bits); adequate for interactive MITM only
6. **Placeholder OID** `1.3.6.1.3.59999.1` — replace with registered PEN before public release
7. **Memory hygiene** — best effort
8. **Nothing is "unbreakable"** — auditable composition of standard primitives