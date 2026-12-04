# Grid (Root)

A self-hosted system for connecting, monitoring, and synchronizing your devices.
**Integrated Technologies from `ref/Grid`**

This project incorporates proven patterns from the `ref/Grid` reference implementation:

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

## 🔧 Technology Stack

| Layer | Technology |
|---|---|
| **Systems Language** | Rust 2024 edition |
| **Networking** | Tailscale (WireGuard), Syncthing HTTP API |
| **Discovery** | mDNS-SD (`mdns-sd` crate) |
| **Database** | SQLite (`rusqlite`) |
| **Cryptography** | Ed25519, x25519, SHA-256, Rustls |
| **Async Runtime** | Tokio |
| **Logging** | Tracing-subscriber |
| **CLI** | Clap |
| **Config** | TOML deserialization |
| **API** | (Optional) FastAPI Python service for Phase 5 stub |
```

## 🎯 v0.0.1 Milestone: Initial Device Network

The v0.0.1 release focuses on establishing a trusted device network with:

- **First-run setup** that initializes the first installation as Root and creates a Ed25519 enrollment key
- **Device pairing** with explicit approval and public-key-authenticated identities
- **Persistent registry** of trusted devices with status monitoring
- **Online/offline status** based on whether the paired Grid service responds
- **Grid application updates** published to paired devices, with local install confirmation
- **Signed manifests, file-hash verification, staging, and rollback** for releases

## 🛠️ Core Components

### Pairing
- First run without an existing identity or configuration initializes the device as Root
- Root creates a short-lived, single-use enrollment link; joining devices still require explicit approval
- New devices must be approved before becoming trusted
- Ed25519 identity keys for authenticated device identification
- Role system: MAIN (trusted main device) / WORKER / CLIENT
- Pairing flow: seed device → approve-peer → syncconfig.json generation

### Grid Application Updates
- Publish versioned Grid application releases; source-file edits are not live-synchronized
- Only authorized publishers can offer updates, and receiving users confirm installation
- Verify manifest signatures and file hashes before activation
- Keep the previous application version available for recovery

### Discovery
- mDNS/LAN peer discovery via `mdns-sd` crate
- Broadcast-based peer announcement
- Device cache for lookup deduplication

### Networking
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

### Authorization
- Trust store with public key verification
- Capability-based access (app.launch, etc.)
- Main device permission enforcement
- `-Mode persistent|temporary` for deployment flexibility

### Sync & Storage
- SQLite persistence via `rusqlite` for devices, trust, pairing state
- Encrypted identity seed at rest
- Sync manifest management (`syncconfig.json`)
- Folder pairing and approval flows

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
