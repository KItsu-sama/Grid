# Grid (Root)

A self-hosted system for connecting, monitoring, and synchronizing your devices.
**Integrated Technologies from `ref/Grid` + Hardened Pairing/Transport from `files/grid-hardened-source/grid`**

The Rust CLI reads configuration from `%APPDATA%\grid\config.toml` on Windows
or `$XDG_CONFIG_HOME/grid/config.toml` (falling back to
$HOME/.config/grid/config.toml`) on Unix. Set `GRID_CONFIG` or pass
`--config <path>` to select another file. Unknown settings and values outside
the documented limits are rejected; Grid's discovery port defaults to `41874`
and must not be Syncthing's `21027`.

This project incorporates proven patterns from the `ref/Grid` reference implementation **and** the hardened pairing/transport implementation from `files/grid-hardened-source/grid`:

| Feature | Integration Source |
|---|---|
| **Tailscale Networking** | Bootstrap `tailscale.ps1` - binary management, service control, login flow, status checking |
| **Syncthing Folder Sync** | Bootstrap `syncthing.ps1` - binary installation, identity management, local API access |
| **Device Identity & Pairing** | Agent `device.json` - `gridDeviceId`, `tailscaleEmail`, `isMain` role system |
| **SHA-256 Verified Installations** | Bootstrap package verification - hash-checked vendor packages |
| **Preflight/Check Workflow** | Bootstrap `preflight.ps1` - comprehensive Windows environment validation |
| **Audit/Repair Workflow** | Bootstrap scripts - health checks, repair logic, component restart |
| **Agent Daemon Pattern** | Go agent `daemon.go` - local/peer APIs with bearer token authentication |
| **FastAPI Service** | `ref/Grid/api/main.py` - `/health`, `/ask` endpoints with role loading |
| **Hardened Pairing Protocol** | `files/grid-hardened-source/grid` - SAS, QR/manual/code onboarding, mTLS 1.3, exhaustive state machine |
| **Hardened Transport** | `files/grid-hardened-source/grid` - X.509 binding, rustls/ring TLS 1.3 only, no resumption |
| **Trust Store** | `files/grid-hardened-source/grid` - signed persistence, tombstones, rotation chains |
| **Authorization** | `files/grid-hardened-source/grid` - typed permissions, operation registry, per-request checks |

## 🔧 Technology Stack

| Layer | Technology |
|---|---|
| **Systems Language** | Rust 2024 edition |
| **Networking** | Tailscale (WireGuard), Syncthing HTTP API |
| **Discovery** | mDNS-SD (`mdns-sd` crate), UDP broadcast (port 41874, magic `GRDA`) |
| **Database** | SQLite (`rusqlite`) |
| **Cryptography** | Ed25519, SHA-256, HMAC, TLS 1.3 (rustls/ring) |
| **Async Runtime** | Tokio |
| **Logging** | Tracing-subscriber |
| **CLI** | Clap |
| **Config** | TOML deserialization (per-user config dir, `deny_unknown_fields`) |
| **API** | (Optional) FastAPI Python service for Phase 5 stub |
| **Certificate** | rcgen (X.509 v3, self-signed, 90-day, Ed25519) |

## 🎯 v0.0.1 Milestone: Initial Device Network

The v0.0.1 release focuses on establishing a trusted device network with:

- **First-run setup** that initializes the first installation as Root and creates a Ed25519 enrollment key
- **Device pairing** with explicit approval and public-key-authenticated identities
- **Persistent registry** of trusted devices with status monitoring
- **Online/offline status** based on whether the paired Grid service responds
- **Grid application updates** published to paired devices, with local install confirmation
- **Signed manifests, file-hash verification, staging, and rollback** for releases

## 🎯 v0.0.2 Milestone: Hardened Pairing & Transport

The v0.0.2 release hardens the pairing and transport layer based on `files/grid-hardened-source/grid`:

- **Mutual TLS 1.3 only** (rustls + ring) — no TLS 1.2, no 0-RTT, **no session resumption**
- **X.509 certificate binding** — transport key independent of identity key; binding extension signs (device_id, identity key, key version, transport public key, validity) + rotation chain
- **Exhaustive pairing state machine** — 130 (state, event) pairs tested; any unlisted transition fails
- **SAS verification** — 8-digit code derived from transcript including TLS exporter; MITM detected
- **Four onboarding methods** — Discovery window, QR code, Manual Device ID, Temporary code (all end in same protocol)
- **Signed trust store** — `GRIDTS01` format with Ed25519 signature; atomic 0600 writes; tombstones for revocation
- **Secure file storage** — 0600 at creation, `O_NOFOLLOW`, `create_new`, fsync + atomic rename
- **Zero secret leakage** — `Identity` has no `Serialize`/`Clone`, redacted `Debug`, zeroize-on-drop
- **Discovery hardened** — Own port 41874 (not Syncthing's 21027), fixed 151-byte signed packet, address from datagram source only
- **Authorization layer** — Typed permissions, operation registry, strict arg validation, scope enforcement (symlink resolution), audit of every decision
- **Config hardening** — Per-user config dir, `deny_unknown_fields`, hard bounds on security-relevant values, 64 KiB cap
- **Verification**: `cargo test` 141 passed; 14 mutation tests (13 caught, 1 redundant layer)


## 🛠️ Core Components

### Hardened Architecture Principles (v0.0.2)

1. **Discovery ≠ Authentication ≠ Authorization** — Three separate decisions in three separate modules
2. **Only established primitives** — Ed25519, SHA-256, HMAC, TLS 1.3 (rustls/ring). No custom crypto.
3. **Fail closed** — Any protocol error ends the session; no unauthenticated fallback; verification never disabled.
4. **Secrets never `Clone`/`Serialize`/`Debug`** — Private files 0600 + `O_NOFOLLOW` + atomic.
5. **Never claim "compiles/passes" without running it.**

### Pairing (Hardened)
- First run without an existing identity or configuration initializes the device as Root
- Root creates a short-lived enrollment link key for inviting another device
- New devices must be approved before becoming trusted
- Ed25519 identity keys for authenticated device identification
- Role system: MAIN (trusted main device) / WORKER / CLIENT
- Pairing flow: seed device → approve-peer → syncconfig.json generation
- **Hardened**: SAS verification, QR/manual/code onboarding, exhaustive state machine, mTLS 1.3 channel

### Grid Application Updates
- Publish versioned Grid application releases; source-file edits are not live-synchronized
- Only authorized publishers can offer updates, and receiving users confirm installation
- Verify manifest signatures and file hashes before activation
- Keep the previous application version available for recovery

### Discovery (Hardened)
- mDNS/LAN peer discovery via `mdns-sd` crate
- **UDP broadcast** on port 41874 (magic `GRDA`) — not Syncthing's port 21027
- Fixed 151-byte signed packet: device_id, identity_key, port, timestamp, counter, signature
- Address taken from datagram source only (never from content)
- Per-source rate limiting, bounded cache, poison-tolerant locks
- Device cache for lookup deduplication
- **Treated as hint only** — never as proof of identity

### Networking (Hardened)
- **Tailscale** for secure, authenticated mesh networking
  - Windows MSI binary installation under GridRoot
  - Loopback-local API on 127.0.0.1
  - Peer API on Tailscale-assigned addresses
  - Status: running, logged_in, addresses, owner detection
- **Syncthing** for folder synchronization
  - Portable binary installation
  - Local GUI API (X-API-Key auth)
  - Device ID management and sharing
  - Status and restart management
- **Grid Transport** (v0.0.2)
  - Mutual TLS 1.3 only (rustls + ring)
  - X.509 certificates with identity binding extension
  - ALPN modes: `grid/1` (Authenticated) and `grid-pair/1` (Pairing)
  - No session resumption (prevents revoked device re-entry)
  - Certificate renewal at 30 days (90-day validity)

### Authorization (Hardened)
- Trust store with public key verification and rotation chains
- Capability-based access (app.launch, etc.)
- Main device permission enforcement
- `-Mode persistent|temporary` for deployment flexibility
- **Hardened**: Typed permissions (admin class never in templates), operation registry with strict arg validation, per-request check against *current* trust record, file scope enforcement (canonicalized against symlinks), per-device rate limit, audit of every decision

### Sync & Storage (Hardened)
- SQLite persistence via `rusqlite` for devices, trust, pairing state
- **Encrypted identity seed at rest** via `storage/secure_file.rs` (0600, `O_NOFOLLOW`, atomic)
- Sync manifest management (`syncconfig.json`)
- Folder pairing and approval flows
- **Trust store**: signed persistence (`GRIDTS01`), tombstones, Root-only re-approval

### CLI
- PowerShell bootstrap: `.Grid.ps1` commands
  - `preflight` - check prerequisites (no changes)
  - `setup` - detect → persist → prepare → Tailscale → Syncthing → pair → configure → startup → audit
  - `start` - start services (no install/signin)
  - `stop` - stop Syncthing only
  - `status` / `audit` - read-only health checks
  - `repair` - recreate missing folders/files, restart components
  - `uninstall` - clean removal (with `-RemoveData` option)
  - `approve-peer` - explicit device trust

## 📋 Setup Workflow

### First-Time Installation (Seed Node)

```powershell
# 1. Check prerequisites
.Grid.ps1 preflight -Seed

# 2. Install and configure Grid
.Grid.ps1 setup -Seed

# 3. Start services
.Grid.ps1 start

# 4. Check status
.Grid.ps1 status

# 5. Full health check
.Grid.ps1 audit
```

### Joining Device

```powershell
# Obtain pairing config from seed node
.Grid.ps1 preflight

# Approve the peer device
.Grid.ps1 approve-peer -PeerId "<DEVICE_ID>" -PeerName "<NAME>"

# Verify status
.Grid.ps1 audit
```

### Typical Commands Reference

| Command | Purpose |
|---|---|
| `preflight` | Check prerequisites without changing the system |
| `setup` | Install/configure Grid (Tailscale + Syncthing + pairing) |
| `start` | Start Grid services |
| `stop` | Stop Grid services |
| `status` | Show current Grid state |
| `audit` | Perform complete health check |
| `approve-peer` | Explicitly approve a Syncthing device |
| `repair` | Repair an existing installation |
| `uninstall` | Remove Grid |
| `uninstall -RemoveData` | Remove Grid and its runtime data |
```

## 📁 Project Structure
## Project Structure
├── README.md              # This file
