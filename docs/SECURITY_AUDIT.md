# Personal Grid: Pairing / Transport Security Audit

**Scope:** the Rust crate `grid/` (src/network, pairing, discovery, devices, storage, authorization, app, sync)  
**Triage-only:** the Go/Python agent under `ref/Grid`  
**Method:** read every Rust source file first, built it, then changed code. Every "FIXED" below refers to code and a test in this change; nothing is claimed that was not run.

## 0. Baseline: what was actually true before any change

| Check | Result |
|---|---|
| `cargo check` on the uploaded tree | **Failed**: 2 syntax errors (a Python `"""` docstring in `pairing/mod.rs`; stray text in `app/runtime.rs`). Both sit in uncommitted working-tree changes. |
| After removing only those two errors | Builds; **18 tests pass**, but they only exercised stubs. |
| Security-relevant code present | Identity generation, a (non-functional) cert helper, an in-memory key map, a UDP discovery sender. No authentication path, no pairing, no authorization. |

## 1. Architecture as found

* `pairing/identity.rs`: Ed25519 key from `rand`, `DeviceId = SHA-256(pubkey)`.
* `pairing/trust.rs`: `HashMap<DeviceId, VerifyingKey>` (in-memory only).
* `network/tls.rs`: `generate_certificate()`, `save_*`, config builders; **not functional** (see C2).
* `network/{connection,peer,heartbeat}.rs`: connection state machine and liveness; no authentication concept.
* `discovery/`: UDP broadcast with Syncthing's magic and port, JSON addresses, unbounded cache; mDNS is a stub.
* `devices/`: registry with a mutable public `pairing` field; `authorization/`, `pairing/{manager,session,...}`: TODO stubs.
* `sync/`: manifest types; `verify_manifest` returns `Err` unconditionally.

## 2. Findings

Severity is for the code *as uploaded*. Status is after this change.

### CRITICAL

**C1. No peer authentication exists anywhere.**
Attack: anything that can reach the port (same LAN, any process on a Tailscale node) is "a peer"; `Connection::on_connected()` took no proof, `HeartbeatTracker::record(DeviceId)` accepted a bare id. Impact: impersonation of every device; liveness spoofing. Fix: `network::tls::AuthenticatedPeer` can only be constructed from a verified certificate whose identity is Active in the trust store; `on_connected` and `HeartbeatTracker::record` now *require* one (compile-time enforcement). **FIXED**, tests `network::connection::*`, e2e.

**C2. `generate_certificate()` returned raw public-key bytes as `cert_der` and the raw 32-byte seed as `key_der`.**
Neither is X.509 / PKCS#8. Impact: nothing could verify them; the realistic "fix" under deadline is to disable verification (the classic `dangerous()` bypass), which would remove all transport security. `rcgen`/`rustls` were declared but unused; TLS 1.2 was the configured minimum with an RSA-style cipher list that does not match Ed25519. Fix: real X.509 (rcgen), rustls TLS-1.3-only, custom verifier that is the single trust decision point (identity binding + trust store), mutual auth mandatory. **FIXED**, 17 TLS tests + e2e.

**C3. Private key written with default permissions.**
`save_private_key` used a plain write: mode 0644 under the usual umask, no `O_NOFOLLOW`, not atomic, no `create_new`. Attack: any local user reads the key; a planted symlink redirects the write. Fix: `storage::secure_file` (0600 at creation, `O_NOFOLLOW`, `create_new`, fsync + atomic rename, refuse loose permissions on read, size cap). **FIXED on Unix and tested.** Windows path (icacls) compiles only on Windows and is **untested here**; see Residual risks.

### HIGH

**H4. Secret exposure by serialization.** `Identity` implemented `Serialize` including the seed (hex) and was `Clone`; any `serde_json::to_string(&identity)`, config dump, or debug endpoint would leak it, and clones lingered unzeroized. Fix: no `Serialize`/`Clone`, redacted `Debug`, zeroize-on-drop, secret stored only via the secure-file path, public record is a separate type with no field that can hold a secret. **FIXED**, test `debug_and_json_never_contain_secret`.

**H5. Trust store did not bind id to key.** `trust(id, key)` accepted any pair, so a caller (or a bug) could register `id -> attacker key`; `revoke` *deleted* the entry (no tombstone, so re-adding is silent); no persistence, status, permissions, domain or audit data. Fix: full `TrustRecord` model, id/key/rotation-chain validation on every approval, tombstones, Root-only re-approval, signed persistence. **FIXED**, 13 trust tests.

**H6. Discovery was spoofable, redirectable and conflicted with Syncthing.** Used Syncthing's magic `0x2EA7D90B` and port 21027 (bind collisions and parse confusion with the Syncthing you run alongside); accepted JSON with arbitrary addresses (an attacker could make you dial a third party); malformed JSON silently became an empty announcement (`unwrap_or_default`); any packet could create/overwrite a cache entry (unbounded memory; id spoofing); `Mutex::lock().unwrap()` turned one panic into permanent DoS. Fix: own magic/port, fixed 151-byte signed packet, address = datagram source only, timestamp + counter, per-source limiter, bounded cache, poison-tolerant locks. **FIXED**, 10 broadcast tests incl. every single-bit flip rejected.

### MEDIUM

**M7. Pairing state was freely settable.** `DeviceRecord.pairing` was a public field; `Unpaired -> Paired` was one assignment. Fix: private field, `PairingState::apply` with an explicit table; exhaustive test over all 130 (state, event) pairs. **FIXED**.

**M8. No authorization layer.** Fix: typed permissions (admin class never in templates), operation registry with strict arg validation, per-request check against the *current* trust record, scope enforcement incl. symlink resolution, per-device rate limit, audit of every decision, generic peer-visible errors. **FIXED**, 12 tests.

**M9. Configuration.** CLI named `my-app`; `config.toml` looked up in the CWD (plant a file, change behaviour); unknown keys ignored (typo in a security setting is silent); unbounded values; `CliArgs::parse()` inside a library function; default discovery port was Syncthing's. Fix: per-user config dir, `deny_unknown_fields`, hard bounds on every security-relevant value, 64 KiB cap, `try_parse`. **FIXED**, 4 tests.

**M10. Dependency configuration.** `rustls` default features pull `aws-lc-rs` (needs a C/NASM toolchain; painful on Windows) and TLS 1.2; `rusqlite` without `bundled` breaks Windows builds; `x25519-dalek`, `mdns-sd`, `rusqlite` are declared but unused (supply-chain surface). Fix: rustls pinned to `ring`, TLS 1.3 only, versions pinned in the manifest. **PARTIALLY FIXED**: unused crates left in place on purpose (they are on your roadmap); remove or gate them if they stay unused.

**M11. `sync::ManifestFile.path` is an unvalidated `String`.** Today harmless because `verify_manifest` fails closed. When implemented: reject absolute paths, `..`, NUL and reserved Windows names, require a publisher signature and an anti-rollback version. **OPEN** (design requirement, no code to fix yet).

### LOW / INFORMATIONAL

* L12: key material came from `rand::rng()` (a seeded userspace CSPRNG, acceptable) but now comes straight from the OS (`getrandom`), seeds are zeroized.
* L13: DeviceId was a bare hash of the key; now domain-separated and stable across key rotation.
* I14: the uploaded archive contains compiled binaries (`grid-agent.exe`) and `__pycache__`; they cannot be audited from source; do not ship them in the repo, build reproducibly.
* I15: no secrets were found in logging calls in the Rust crate (ids are logged as 8-hex-char short forms).

### Go/Python agent (`ref/Grid`), triage only

Read `peer_api.go` and `identity.go`. Its model (Tailscale `whois` + signed hello) is more complete than the Rust crate, but: (a) device ids are not derived from the key; (b) the signed hello has a one-minute timestamp window but no nonce and no binding to the recipient or channel (replayable inside the window); (c) key rotation is signed by the old key only (no proof the new key exists, no counter); (d) the identity file's `0600` has no effect on Windows. If this agent is what actually runs on your devices today, the same fixes apply and the new Rust design is the reference for them. Not exhaustively audited.

## 3. What was verified and how

* `cargo test`: **141 passed, 0 failed** (137 unit + 4 end-to-end over real TCP/TLS 1.3 sockets).
* **Mutation testing** of the security checks: I broke 14 individual checks one at a time (accept revoked peers, skip binding signature, enable TLS resumption, skip token MAC, drop the TLS exporter from the transcript, skip proof verification, skip permission check, ignore revoked status, pairing always open, tokens never burned, everyone is Root, skip discovery signature, allow skipping approval, allow `..`). 13 were caught by tests. The 14th ("ignore revoked status" in the authorizer) is not a gap: revocation also wipes the record's permissions, so a second layer still denies.
* One real bug was found by exhaustive testing during this work: the X.509 parser tolerated a non-canonical tag in the *outer* signatureAlgorithm field (byte-flip test). Not an authentication bypass (signed content untouched) but now rejected by a strict-envelope check.
* Resumption hazard confirmed empirically: with resumption enabled on both ends, a revoked device *did* reconnect (test failed); with it disabled it cannot.
* **Not run**: `cargo clippy` (not installable in this environment), Windows build and the Windows ACL code, mobile targets, fuzzing beyond the deterministic in-test loops. `cargo audit`: see §4.

## 4. Dependency advisories

`cargo audit` was **not completed** in the build sandbox (the tool did not finish compiling within the time limits). Run `cargo install cargo-audit --locked && cargo audit` (and `cargo deny check`) locally before release. Note the unused crates called out in M10.

## 5. Residual risks (honest list)

1. **Local rollback of the trust store.** The file is signed by the local identity, which detects edits by anything that cannot read the key. An attacker who can read the key *and* replace the file with an older, validly signed copy can resurrect a revoked device on that machine. Needs an OS-backed monotonic counter / TPM / keystore.
2. **Compromised device = compromised identity.** Private keys are file-protected, not hardware-backed. Prefer DPAPI / Keychain / Android Keystore / TPM-wrapped keys (`SecretStore` seam is where they plug in).
3. **Windows secret-file ACLs untested here.**
4. **Offline Roots / peers.** A peer that was offline misses revocation notices until it syncs; there is no global online revocation check. Mitigation: short-lived transport certs (90 days) bound the window for *transport* keys but not for identity keys.
5. **SAS length.** 8 digits (26.6 bits) per session, one attempt per session, rate-limited and back-off; adequate against interactive MITM, not against an attacker who can force unlimited fresh sessions *and* a human who skips the comparison.
6. **Placeholder OID** `1.3.6.1.3.59999.1` for the binding extension: replace with a registered PEN before any public release.
7. **Memory hygiene** is best effort (zeroize on secrets we own; rustls/ring copy key bytes internally).
8. Nothing here is "unbreakable". It is an auditable composition of standard primitives (Ed25519, SHA-256, HMAC, TLS 1.3 via rustls/ring).