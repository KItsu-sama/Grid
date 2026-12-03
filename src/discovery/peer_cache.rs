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

    pub fn set(&self, id: DeviceId, entry: CacheEntry) {
        self.entries.lock().unwrap().insert(id, entry);
    }

    pub fn get(&self, id: &DeviceId) -> Option<CacheEntry> {
        self.entries.lock().unwrap().get(id).cloned()
    }

    pub fn all(&self) -> HashMap<DeviceId, CacheEntry> {
        self.entries.lock().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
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
            let valid = entry
                .valid_until
                .map_or(false, |v| Instant::now() < v)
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
}