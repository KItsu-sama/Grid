# Setup Guide (Hardened v0.0.2)

## First-Time Installation (Seed Node)

### Prerequisites Check
- Run: `.Grid.ps1 preflight -Seed`
- Resolve any blockers before proceeding

### Install and Configure Grid
- Run: `.Grid.ps1 setup -Seed`
  - Detects environment
  - Persists configuration
  - Prepares Tailscale (Windows MSI install under GridRoot)
  - Prepares Syncthing (portable binary install)
  - Initializes Root identity (Ed25519, stored via `secure_file` 0600)
  - Generates short-lived enrollment link key
  - Configures pairing (ALPN `grid-pair/1`, mutual TLS 1.3)
  - Configures discovery (port 41874, magic `GRDA`)
  - Sets up startup

### Start Services
- Run: `.Grid.ps1 start`
- Run: `.Grid.ps1 status`
- Run: `.Grid.ps1 audit`

## Joining Device

### Obtain Pairing Config from Seed
Choose one of four onboarding methods (all end in same hardened protocol):

#### 1. Discovery + Window (simplest)
```powershell
# On seed node
.Grid.ps1 pair --window

# On joining device
.Grid.ps1 preflight
.Grid.ps1 pair --window
# SAS (8-digit code) displayed on both screens — compare and approve
```

#### 2. QR Code
```powershell
# On seed node
.Grid.ps1 pair --qr
# Scan QR with joining device

# On joining device
.Grid.ps1 preflight
# SAS displayed — compare and approve
```

#### 3. Manual Device ID
```powershell
# On seed node
.Grid.ps1 identity
# Note the Device ID

# On joining device
.Grid.ps1 preflight
.Grid.ps1 pair --device-id <DEVICE_ID>
# SAS displayed — compare and approve
```

#### 4. Temporary Code
```powershell
# On seed node
.Grid.ps1 pair --code
# Note the code (e.g., ABCD-EFGH, 40-bit, ≤2 min)

# On joining device
.Grid.ps1 preflight
.Grid.ps1 pair --code ABCD-EFGH
# SAS displayed — compare and approve
```

### Approve the Peer Device
- Both users must see the same 8-digit SAS code
- Both users explicitly approve
- Trust persisted only when both signed confirmations verify
- Device registered in trust store with public key verification
- Role assigned (MAIN/WORKER/CLIENT)

### Verify Status
```powershell
.Grid.ps1 audit
```

## Hardened Properties (v0.0.2)

- **Mutual TLS 1.3 only** — no TLS 1.2, no 0-RTT, no session resumption
- **SAS verification** — 8-digit code from transcript + TLS exporter
- **Four onboarding methods** — all end in same protocol
- **Signed trust store** — `GRIDTS01` format; atomic 0600 writes; tombstones
- **Secure file storage** — 0600, `O_NOFOLLOW`, `create_new`, fsync + atomic rename
- **Zero secret leakage** — no `Serialize`/`Clone`, redacted `Debug`, zeroize-on-drop
- **Discovery hardened** — port 41874 (not Syncthing's 21027), fixed signed packet
- **Authorization layer** — typed permissions, operation registry, per-request checks
- **Config hardening** — per-user config dir, `deny_unknown_fields`, hard bounds

## Verification Checklist
- `cargo test`: 141 passed / 0 failed
- Mutation testing: 13/14 checks caught
- Windows: `cargo test` (secure_file Windows path untested)
- Run `cargo clippy --all-targets` locally
- Run `cargo audit` locally