// Trust store: persist trusted device keys, verify signatures.
//
// Pattern source:
//   - Syncthing lib/protocol/deviceid.go (DeviceID as trust anchor)
//   - Tailscale types/key/tl.go + tka/ (trusted key store)
//
// The TrustStore maps a DeviceId -> VerifyingKey for every paired device.
// A device is trusted iff its key is present here.

use std::collections::HashMap;

use ed25519_dalek::VerifyingKey;

use crate::pairing::identity::DeviceId;

/// Persistent store of trusted device public keys.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    trusted: HashMap<DeviceId, VerifyingKey>,
    revoked: HashMap<DeviceId, VerifyingKey>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self {
            trusted: HashMap::new(),
            revoked: HashMap::new(),
        }
    }

    /// Trust a device by recording its public key.
    ///
    /// NOTE: Called after pairing approval (pairing/approval.rs).
    pub fn trust(&mut self, id: DeviceId, key: VerifyingKey) {
        self.revoked.remove(&id);
        self.trusted.insert(id, key);
    }

    /// Explicit re-approval of a previously revoked device.
    pub fn reapprove(&mut self, id: DeviceId, key: VerifyingKey) -> bool {
        if self.revoked.get(&id) != Some(&key) {
            return false;
        }
        self.revoked.remove(&id);
        self.trusted.insert(id, key);
        true
    }

    /// Revoke trust for a device.
    ///
    /// NOTE: After revocation, future connections are denied
    /// (pairing/revocation.rs).
    pub fn revoke(&mut self, id: &DeviceId) -> Option<VerifyingKey> {
        if let Some(key) = self.trusted.remove(id) {
            self.revoked.insert(*id, key);
            self.revoked.get(id).copied()
        } else {
            None
        }
    }

    pub fn is_revoked(&self, id: &DeviceId) -> bool {
        self.revoked.contains_key(id)
    }

    /// Check whether a device is trusted.
    pub fn is_trusted(&self, id: &DeviceId) -> bool {
        self.trusted.contains_key(id)
    }

    /// Get the trusted public key for a device.
    pub fn get(&self, id: &DeviceId) -> Option<&VerifyingKey> {
        self.trusted.get(id)
    }

    /// Iterate over all trusted devices.
    pub fn all(&self) -> impl Iterator<Item = (&DeviceId, &VerifyingKey)> {
        self.trusted.iter()
    }

    pub fn len(&self) -> usize {
        self.trusted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trusted.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::Identity;

    #[test]
    fn trust_and_revoke() {
        let id = Identity::generate();
        let dev_id = id.device_id();
        let vk = id.verifying_key();

        let mut ts = TrustStore::new();
        assert!(!ts.is_trusted(&dev_id));

        ts.trust(dev_id, vk);
        assert!(ts.is_trusted(&dev_id));

        ts.revoke(&dev_id);
        assert!(!ts.is_trusted(&dev_id));
        assert!(ts.is_revoked(&dev_id));
        assert!(ts.reapprove(dev_id, vk));
        assert!(ts.is_trusted(&dev_id));
        assert!(!ts.is_revoked(&dev_id));
    }
}
