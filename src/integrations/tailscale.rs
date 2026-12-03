// TODO: Tailscale adapter (optional interop). Wraps tailscale if present.
//
// NOTE: adapter, not a reimplementation of VPN/transport.
//
// Possible integration:
//   - Detect if tailscaled is running (connect to its Unix socket)
//   - Use Tailscale for encrypted transport, Grid for sync/trust
//   - Or: use Tailscale's DERP relays for NAT traversal
//
// NOTE: tailscaled socket at /var/run/tailscale/tailscaled.sock (Linux)
//   or \\.\pipe\ProtectedPrefix\Administrators\Tailscale (Windows).