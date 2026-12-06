// Device metadata: name, platform, version, capabilities.
//
// Pattern source:
//   - Syncthing lib/protocol (DeviceID + connection info)
//   - Tailscale tailcfg.Node (Name, OS, Version, Capabilities)
//
// NOTE: Metadata is exchanged during pairing handshake
// (pairing/handshake.rs) and stored in the registry (devices/registry.rs).

use serde::{Deserialize, Serialize};

/// Static metadata about a Grid device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMetadata {
    /// Human-readable device name (e.g. "Admin-Laptop").
    pub name: String,
    /// Platform identifier (e.g. "windows-x86_64", "linux-aarch64").
    pub platform: String,
    /// Grid version running on the device (e.g. "0.1.0").
    pub version: String,
    /// Capability flags (e.g. ["sync", "relay", "exit-node"]).
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl DeviceMetadata {
    pub fn new(
        name: impl Into<String>,
        platform: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            platform: platform.into(),
            version: version.into(),
            capabilities: Vec::new(),
        }
    }

    pub fn with_capability(mut self, cap: impl Into<String>) -> Self {
        self.capabilities.push(cap.into());
        self
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == cap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_roundtrip() {
        let m = DeviceMetadata::new("laptop", "windows-x86_64", "0.1.0").with_capability("sync");
        let json = serde_json::to_string(&m).unwrap();
        let back: DeviceMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(m, back);
        assert!(back.has_capability("sync"));
        assert!(!back.has_capability("relay"));
    }
}
