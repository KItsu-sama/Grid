# Grid Setup Guide (v0.0.1 workflows)

Grid is a Rust CLI application (`edition 2024`). Build and run it with Cargo or install the binary.

## Prerequisites and build

- Rust stable toolchain: `rustc --version`, `cargo --version`
- Windows: the crate uses `windows-sys` for restrictive state-file permissions

```powershell
cargo build
cargo test
cargo install --path .
```

The binary is written to `target/debug/grid.exe` on Windows. Use `cargo run -- <command>` during development.

## Initialize the Root

```powershell
cargo run -- init
cargo run -- identity
```

Initialization creates a persistent Ed25519 identity, signed Root trust domain, audit log, and identity-bound TLS certificate. The default state directory is `.grid-node` in the current working directory. Override it with `--state-dir <path>`.

When initializing an existing state directory, Grid migrates a complete legacy CLI identity into the runtime layout without changing its device ID. Incomplete or conflicting identity files stop initialization rather than replacing an identity.

Share the Root's address and Device ID with the joining device through a trusted channel. Pairing authenticates the peer certificate to its Grid identity and requires both users to compare a short authentication string (SAS).

## Pair devices

On the Root:

```powershell
cargo run -- pair serve --bind 0.0.0.0 --port 47652 --window-secs 120
```

This opens a bounded pairing window and runs the pairing TLS listener, authenticated update service (port `47651`), signed LAN discovery, heartbeat polling, and interactive approval console. The console commands are:

```text
invite
pending
approve <session-id> [publisher] [reapprove]
reject <session-id>
mismatch <session-id>
window <seconds>
close
exit
```

`invite` prints a single-use token with a limited lifetime. A join request may also use the explicit pairing window without a token. The console shows the request identity, fingerprint, and SAS before accepting a decision.

On a joining device:

```powershell
cargo run -- pair join 192.168.1.10:47652 --token <ONE_TIME_TOKEN>
```

Omit `--token` only while the Root's pairing window is open. The joining CLI also displays the SAS and prompts for a decision. Enter `approve updates` only when authorizing the Root to publish Grid updates to this device; otherwise enter `approve`. Either side can reject or report an SAS mismatch. Trust is saved only after both users approve.

The Root console's optional `publisher` flag authorizes the joining peer to publish updates to the Root. Update-publishing permission is separate from ordinary pairing trust and is not included in role templates.

## Availability and update commands

| Command | Purpose |
|---|---|
| `serve [--bind] [--port]` | Start the authenticated update service, signed discovery, and heartbeat polling |
| `status <address> <device_id>` | Check service availability over authenticated TLS |
| `trust <id> <pubkey> [--publisher]` | Manually pin a peer; optionally authorize update publishing |
| `push <address> <project_dir> [--name]` | Sign and transfer a platform-specific release |
| `updates` | List received, staged releases |
| `apply <project> <version> --to <path>` | Re-verify, confirm, and activate a release |

Example:

```powershell
# On an authorized publisher
cargo run -- push <PEER_ADDRESS> .\my-project --name grid

# On the receiver; installation prompts for confirmation by default
cargo run -- updates
cargo run -- apply grid <VERSION> --to .\install
```

The `apply` command can use `--yes` for automation only when confirmation is handled by an explicit external workflow. Updates from a peer lacking `PublishUpdates` permission or targeting a different platform are rejected. The receiver verifies the signed manifest and file hashes before activation and retains the prior version for recovery.

## State directory

Default: `.grid-node`. It contains:

- `config/identity.key`, public identity, and TLS key/certificate
- `data/trust.store` (signed trust records) and `data/audit.log`
- received release files and installation version records
- `identity.key` and `trusted.json` compatibility files for the manual trust workflow

Override the state directory globally:

```powershell
cargo run -- --state-dir C:\path\to\grid-state <command>
```

## Scope note

The v0.0.1 workflow covers pairing, device availability, and signed Grid application updates. It does not implement bidirectional source synchronization, distributed storage, remote execution, or the later Roots/Sub-Roots vision. Activation keeps a recoverable prior directory and does not overwrite the running executable in place; automatic restart and health-check supervision remain platform-specific.
