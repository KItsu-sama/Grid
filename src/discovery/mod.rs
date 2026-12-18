// discovery: Find peers on the LAN.
pub mod broadcast;
pub mod mdns;
pub mod peer_cache;

pub use broadcast::{
    Announcement, BROADCAST_INTERVAL, DEFAULT_PORT, DropReason, Hint, HintCache, LocalDiscovery,
    MAGIC,
};
pub use peer_cache::{Cache, CacheEntry, CachedFinder};

use crate::pairing::identity::DeviceId;

/// A Finder provides address lookups for a device.
///
/// **Results are hints, not facts.** An address returned here may belong to an
/// attacker; callers must authenticate the peer (network::tls) before sending
/// anything sensitive, and must treat names/ids learned here as unverified.
///
/// Pattern source: Syncthing lib/discover/discover.go:18-23 (Finder interface).
pub trait Finder: Send + Sync {
    fn lookup(&self, id: &DeviceId) -> Option<Vec<String>>;
    fn name(&self) -> &str;
}

/// Aggregates results from multiple Finders.
///
/// Pattern source: Syncthing lib/discover/manager.go:42-71 (manager struct).
/// Each finder has its own cache; lookups are merged and deduplicated.
#[derive(Default)]
pub struct DiscoveryManager {
    finders: Vec<Box<dyn Finder>>,
}

impl DiscoveryManager {
    pub fn new() -> Self {
        Self {
            finders: Vec::new(),
        }
    }

    pub fn add(&mut self, finder: Box<dyn Finder>) {
        self.finders.push(finder);
    }

    pub fn remove(&mut self, name: &str) {
        self.finders.retain(|f| f.name() != name);
    }

    /// Lookup across all finders, merging + deduplicating results.
    ///
    /// NOTE: Syncthing manager.go:108-123 does the same merge+sort+unique.
    pub fn lookup(&self, id: &DeviceId) -> Vec<String> {
        let mut addrs: Vec<String> = self
            .finders
            .iter()
            .filter_map(|f| f.lookup(id))
            .flatten()
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs
    }

    pub fn finder_names(&self) -> Vec<&str> {
        self.finders.iter().map(|f| f.name()).collect()
    }
}

// NOTE: Discovery feeds peer_cache, which feeds network/ and pairing/.
// TODO: Wire LocalDiscovery + MdnsFinder into DiscoveryManager at startup
//   (app/runtime.rs).
