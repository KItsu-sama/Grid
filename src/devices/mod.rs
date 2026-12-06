// devices: Registry of known devices and their metadata.
pub mod metadata;
pub mod registry;
pub mod status;

pub use metadata::DeviceMetadata;
pub use registry::{DeviceRecord, DeviceRegistry, RegistryPairingError};
pub use status::{ConnectionState, PairingState, SyncState};

// TODO: persist device records (storage/database.rs), expose to pairing + cli.
