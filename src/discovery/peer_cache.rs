// Peer cache: store discovered peers with TTL, dedupe addresses.
//
// Pattern source: Syncthing lib/discover/cache.go (full file, 110 lines).
//
// Key concepts replicated:
//   - CacheEntry: addresses + timestamp + found flag + validUntil + instanceID
//   - cache: mutex-protected HashMap<DeviceId, CacheEntry>
//   - CachedFinder: wraps a Finder with cacheTime / negCacheTime

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::pairing::identity::DeviceId;

pub const MAX_ENTRIES: usize = 1024;
pub const MAX_ADDRS_PER_ENTRY: usize = 8;
pub const MAX_ADDR_LEN: usize = 128;

/// A single cache entry for a discovered device.
///
/// Matches Syncthing CacheEntry (discover.go:25-31).
#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub addresses: Vec<String>,
    pub when: Instant,
    pub found: bool,
    pub valid_until: Option<Instant>,
    pub instance_id: Option<i64>,
}

/// Thread-safe cache mapping DeviceId -> CacheEntry.
///
/// Matches Syncthing cache struct (cache.go:80-109).
#[derive(Debug, Default)]
pub struct Cache {
    entries: Mutex<HashMap<DeviceId, CacheEntry>>,
}

impl Cache {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceId, CacheEntry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sanitise(entry: &mut CacheEntry) {
        entry
            .addresses
            .retain(|a| a.len() <= MAX_ADDR_LEN && !a.chars().any(|c| c.is_control()));
        entry.addresses.truncate(MAX_ADDRS_PER_ENTRY);
    }

    pub fn set(&self, id: DeviceId, entry: CacheEntry) {
        let mut entry = entry;
        Self::sanitise(&mut entry);
        let mut entries = self.lock();
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&id) {
            return;
        }
        entries.insert(id, entry);
    }

    pub fn get(&self, id: &DeviceId) -> Option<CacheEntry> {
        self.lock().get(id).cloned()
    }

    pub fn all(&self) -> HashMap<DeviceId, CacheEntry> {
        self.lock().clone()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().unwrap().is_empty()
    }
}

/// A finder wrapper with positive/negative caching.
///
/// Matches Syncthing cachedFinder (cache.go:20-76).
pub struct CachedFinder {
    pub cache: Cache,
    pub cache_time: Duration,
    pub neg_cache_time: Duration,
}

impl CachedFinder {
    pub fn new(cache_time: Duration, neg_cache_time: Duration) -> Self {
        Self {
            cache: Cache::new(),
            cache_time,
            neg_cache_time,
        }
    }

    /// Lookup with caching. `finder` is called only on cache miss.
    ///
    /// NOTE: Syncthing cache.go:35-76 logic:
    ///   - positive hit within cacheTime -> return cached
    ///   - negative hit within negCacheTime -> return None (don't retry)
    ///   - miss -> call finder, cache result
    pub fn lookup<F>(&self, id: &DeviceId, finder: F) -> Option<Vec<String>>
    where
        F: FnOnce(&DeviceId) -> Option<Vec<String>>,
    {
        if let Some(entry) = self.cache.get(id) {
            if entry.found && entry.when.elapsed() < self.cache_time {
                tracing::debug!(?id, "cached discovery hit");
                return Some(entry.addresses);
            }
            let valid = entry.valid_until.map_or(false, |v| Instant::now() < v)
                || entry.when.elapsed() < self.neg_cache_time;
            if !entry.found && valid {
                tracing::debug!(?id, "negative cache hit");
                return None;
            }
        }

        let addrs = finder(id);
        let found = addrs.as_ref().is_some_and(|a| !a.is_empty());
        self.cache.set(
            *id,
            CacheEntry {
                addresses: addrs.clone().unwrap_or_default(),
                when: Instant::now(),
                found,
                valid_until: None,
                instance_id: None,
            },
        );
        addrs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::Identity;

    #[test]
    fn cache_hit_avoids_second_lookup() {
        let id = Identity::generate().device_id();
        let cf = CachedFinder::new(Duration::from_secs(60), Duration::from_secs(10));

        let r1 = cf.lookup(&id, |_| Some(vec!["1.2.3.4:22".into()]));
        assert_eq!(r1.unwrap().len(), 1);

        let r2 = cf.lookup(&id, |_| panic!("should not be called"));
        assert_eq!(r2.unwrap().len(), 1);
    }

    #[test]
    fn negative_cache_blocks_retry() {
        let id = Identity::generate().device_id();
        let cf = CachedFinder::new(Duration::from_secs(60), Duration::from_secs(10));

        let r1 = cf.lookup(&id, |_| None);
        assert!(r1.is_none());

        let r2 = cf.lookup(&id, |_| panic!("should not retry"));
        assert!(r2.is_none());
    }

    #[test]
    fn cache_is_bounded_and_sanitises_addresses() {
        let cache = Cache::new();
        for i in 0..(MAX_ENTRIES + 10) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cache.set(
                id,
                CacheEntry {
                    addresses: vec!["1.2.3.4:1".into()],
                    when: Instant::now(),
                    found: true,
                    valid_until: None,
                    instance_id: None,
                },
            );
        }
        assert_eq!(cache.len(), MAX_ENTRIES);

        let existing = [0u8; 32];
        cache.set(
            existing,
            CacheEntry {
                addresses: vec!["x".repeat(500), "bad\n".into(), "ok:1".into()],
                when: Instant::now(),
                found: true,
                valid_until: None,
                instance_id: None,
            },
        );
        assert_eq!(
            cache.get(&existing).unwrap().addresses,
            vec!["ok:1".to_string()]
        );
    }
}
