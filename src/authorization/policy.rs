// Policy engine: rules deciding what a peer may do.
//
// TODO: Implement policy evaluation:
//   - Policy rules: (device_pattern, action, effect)
//   - Actions: "sync.read", "sync.write", "relay", "connect"
//   - Effects: Allow, Deny
//   - Default: Deny (secure by default)
//
// Policy example:
//   [policy]
//   default = "deny"
//   rules = [
//     { device = "admin-*", action = "*", effect = "allow" },
//     { device = "*", action = "sync.read", effect = "allow" },
//   ]
//
// NOTE: Study Tailscale tailcfg/ for ACL policy structure.