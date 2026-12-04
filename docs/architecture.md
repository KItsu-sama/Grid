# Architecture Documentation
Grid is a Rust-based personal device network system that integrates Tailscale for secure networking and Syncthing for folder synchronization. The system is designed Windows-first with cross-platform capability.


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

## Component Diagram


`

┌─────────────────────────────────────────────────────────────────┐
│                    Grid CLI & Runtime                           │
│  (Rust/tokio)                                                     │
│                                                                 │
│  ┌─────────────┐  ┌─────────────────┐  ┌────────────────────┐ │
│  │  Config     │  │  Discovery      │  │  Network           │ │
│  │  (TOML+CLI) │  │  (mDNS+Broadcast)│  │  (Tailscale+TLS)   │ │
│  └─────────────┘  └─────────────────┘  └────────────────────┘ │
│                                                                 │
│  ┌───────────────────────┐  ┌───────────────────────┐          │
│  │  Pairing & Identity   │  │  Storage & DB         │          │
│  │  (Ed25519, device.json)│  │  (rusqlite)           │          │
│  └───────────────────────┘  └───────────────────────┘          │
│                                                                 │
│└─────────────────────────────────────────────────────────────────┘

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
### Pairing Flow
First run initializes Root -> Root creates short-lived enrollment link key ->
joining device uses key to request pairing -> Root reviews and approves peer ->
device registered in trust store -> role assigned (MAIN/WORKER/CLIENT)

### Grid Application Updates
Publisher creates and signs a versioned release manifest -> paired receiver
authenticates the publisher -> package is transferred to staging -> signature,
platform compatibility, and file hashes are checked -> verified release is
activated with a recoverable previous version.

The receiver must leave its current installation intact if download,
verification, or activation fails. Platform-specific replacement and restart
behavior belongs to the updater; the running Grid process must not overwrite
its own executable in place.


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


## Security Model
1. Tailscale: Authenticated via Tailscale account; owner must match config owner_login
2. Syncthing: Local API protected by X-API-Key from config.xml
3. Device Identity: Ed25519 public/private key pair; seed stored encrypted at rest
4. Pairing: Explicit approval required (approve-peer command)
5. Main Device: can_be_main: true only on trusted device; non-main use send-only folders
6. Update Verification: verify the authorized publisher's manifest signature
   and every package file hash before activation; hashes alone do not establish
   publisher identity
