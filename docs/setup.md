# Grid Setup Guide (v0.0.2 spec)

Grid is a Rust CLI library (`edition 2024`). There are no PowerShell scripts — setup is done by building the crate and running the `grid` binary.

## Prerequisites

- Rust toolchain (stable): `rustc --version`, `cargo --version`
- Windows: `windows-sys` crate is used for file ACLs (`cfg(windows)`)

## 1. Build

```powershell
cargo build
```

Binary output: `target/debug/grid.exe`

Run with `cargo run -- <command>` or install to PATH:

```powershell
cargo install --path .
```

## 2. First-Time Installation (Seed Node)

### Initialize identity

```powershell
# Creates .grid-node state dir and generates an Ed25519 identity key
cargo run -- init
```

State directory defaults to `.grid-node` (current working dir). Override with `--state-dir <path>`.

### Show your device identity (this is v0.0.2 so the security is not the best)

```powershell
cargo run -- identity
```

Output:
```
Device ID: <hex>
Public key: <hex>
```

Share your **Device ID** and **public key** with each peer you want to trust. Only trust keys obtained directly from the device owner.

### Trust a peer

```powershell
cargo run -- trust <DEVICE_ID> <PUBLIC_KEY_HEX>
```

Run this on both sides (each device trusts the other) before pairing.

### Start serving

```powershell
cargo run -- serve
```

Defaults: bind `0.0.0.0`, port from `protocol::DEFAULT_PORT`.

Override:

```powershell
cargo run -- serve --bind 127.0.0.1 --port 41874
```

## 3. Joining Device

Repeat steps 1–2 on the joining device. Then:

1. Exchange Device IDs and public keys (out of band, e.g. in person or over an existing secure channel).
2. On each device: `cargo run -- trust <PEER_DEVICE_ID> <PEER_PUBLIC_KEY_HEX>`.
3. Start serving: `cargo run -- serve`.

## 4. Core Commands

| Command | Purpose |
|---------|---------|
| `init` | Create state dir and generate Ed25519 identity |
| `identity` | Show this device's Device ID and public key |
| `trust <id> <pubkey>` | Add a trusted peer |
| `serve [--bind] [--port]` | Start the protocol server |
| `status <address> <device_id>` | Check a peer's status |
| `push <address> <project_dir> [--name]` | Sign and push a release to a peer |
| `updates` | List received updates |
| `apply <project> <version> --to <path>` | Apply a received update (keeps previous version) |

### Example: push an update from seed to peer

```powershell
# On seed
cargo run -- push <PEER_ADDRESS> ./my-project --name my-project

# On peer
cargo run -- updates
cargo run -- apply my-project <VERSION> --to ./install
```

## 5. State Directory

Default: `.grid-node` in the current working directory. Contains:
- Identity (Ed25519 secret key, 0600, atomic write)
- Trusted peers registry

Override globally:

```powershell
cargo run -- --state-dir C:\path\to\grid-state <command>
```

## 6. Verify

```powershell
cargo test        # 122 passed, 0 failed
cargo build       # clean build
```

> **Honest status:** The CLI subcommands `grid device`, `grid peer`, and `grid sync` are declared in `src/cli/` but not yet wired into `main` (see `src/cli/mod.rs:12`). Only the `grid` binary commands in `src/cli/v001.rs` are implemented. Pairing, mDNS, discovery, and the authorization layer are specified in `docs/` but not yet wired into runtime.
