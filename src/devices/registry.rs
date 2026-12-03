// Device registry: CRUD for known devices, keyed by DeviceId.
//
// Pattern source:
//   - Syncthing lib/protocol/deviceid.go (DeviceID as map key)
//   - Tailscale wgengine/magicsock/peermap.go (peerMap index)
//
// NOTE: In-memory for now. Persistence is TODO (storage/database.rs).
// NOTE: The registry is the bridge between discovery (finds peers),
//   pairing (establishes trust), and network (maintains connections).

use std::collections::HashMap;
use std::time::SystemTime;

use crate::pairing::identity::DeviceId;

use super::metadata::DeviceMetadata;
use super::status::{ConnectionState, PairingState, SyncState};

/// A full record for a known device.
#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub metadata: DeviceMetadata,
    pub pairing: PairingState,
    pub connection: ConnectionState,
    pub sync: SyncState,
    pub last_seen: Option<SystemTime>,
}

impl DeviceRecord {
    pub fn new(id: DeviceId, metadata: DeviceMetadata) -> Self {
        Self {
            id,
            metadata,
            pairing: PairingState::Unpaired,
            connection: ConnectionState::Offline,
            sync: SyncState::Idle,
            last_seen: None,
        }
    }
}

/// In-memory registry of known devices.
#[derive(Debug, Default)]
pub struct DeviceRegistry {
    devices: HashMap<DeviceId, DeviceRecord>,
}

impl DeviceRegistry {
    pub fn new() -> Self {
        Self {
            devices: HashMap::new(),
        }
    }

    pub fn insert(&mut self, record: DeviceRecord) -> Option<DeviceRecord> {
        self.devices.insert(record.id, record)
    }

    pub fn get(&self, id: &DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(id)
    }

    pub fn get_mut(&mut self, id: &DeviceId) -> Option<&mut DeviceRecord> {
        self.devices.get_mut(id)
    }

    pub fn remove(&mut self, id: &DeviceId) -> Option<DeviceRecord> {
        self.devices.remove(id)
    }

    pub fn all(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.values()
    }

    pub fn all_mut(&mut self) -> impl Iterator<Item = &mut DeviceRecord> {
        self.devices.values_mut()
    }

    /// Devices in a given pairing state.
    pub fn by_pairing(&self, state: PairingState) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.values().filter(move |r| r.pairing == state)
    }

    /// Devices currently connected.
    pub fn connected(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices
            .values()
            .filter(|r| r.connection == ConnectionState::Connected)
    }

    pub fn len(&self) -> usize {
        self.devices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::Identity;

    #[test]
    fn registry_crud() {
        let id = Identity::generate();
        let dev_id = id.device_id();
        let meta = DeviceMetadata::new("test", "linux", "0.1.0");

        let mut reg = DeviceRegistry::new();
        assert!(reg.is_empty());

        reg.insert(DeviceRecord::new(dev_id, meta));
        assert_eq!(reg.len(), 1);
        assert!(reg.get(&dev_id).is_some());

        let rec = reg.get_mut(&dev_id).unwrap();
        rec.pairing = PairingState::Paired;
        rec.connection = ConnectionState::Connected;

        assert_eq!(reg.connected().count(), 1);
        assert_eq!(reg.by_pairing(PairingState::Paired).count(), 1);

        reg.remove(&dev_id);
        assert!(reg.is_empty());
    }
}