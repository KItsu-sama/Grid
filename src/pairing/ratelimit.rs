//! Bounded fixed-window and backoff controls for unauthenticated entry points.

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug)]
pub struct KeyedLimiter<K: Eq + Hash + Clone> {
    max_per_window: u32,
    window_secs: u64,
    max_keys: usize,
    map: HashMap<K, (u64, u32)>,
}

impl<K: Eq + Hash + Clone> KeyedLimiter<K> {
    pub fn new(max_per_window: u32, window_secs: u64, max_keys: usize) -> Self {
        Self {
            max_per_window,
            window_secs: window_secs.max(1),
            max_keys,
            map: HashMap::new(),
        }
    }

    pub fn allow(&mut self, key: &K, now: u64) -> bool {
        if let Some((start, count)) = self.map.get_mut(key) {
            if now >= *start + self.window_secs {
                *start = now;
                *count = 0;
            }
            if *count >= self.max_per_window {
                return false;
            }
            *count += 1;
            return true;
        }

        if self.map.len() >= self.max_keys {
            self.map
                .retain(|_, (start, _)| now < *start + self.window_secs);
            if self.map.len() >= self.max_keys {
                return false;
            }
        }
        self.map.insert(key.clone(), (now, 1));
        true
    }

    pub fn tracked(&self) -> usize {
        self.map.len()
    }
}

#[derive(Debug)]
pub struct Backoff<K: Eq + Hash + Clone> {
    base_secs: u64,
    max_secs: u64,
    max_keys: usize,
    map: HashMap<K, (u32, u64)>,
}

impl<K: Eq + Hash + Clone> Backoff<K> {
    pub fn new(base_secs: u64, max_secs: u64, max_keys: usize) -> Self {
        Self {
            base_secs,
            max_secs,
            max_keys,
            map: HashMap::new(),
        }
    }

    pub fn is_blocked(&self, key: &K, now: u64) -> bool {
        self.map.get(key).is_some_and(|(_, until)| now < *until)
    }

    pub fn record_failure(&mut self, key: &K, now: u64) {
        if self.map.len() >= self.max_keys && !self.map.contains_key(key) {
            self.map.retain(|_, (_, until)| now < *until);
            if self.map.len() >= self.max_keys {
                return;
            }
        }

        let entry = self.map.entry(key.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        let multiplier = 1u64 << entry.0.min(20).saturating_sub(1);
        let wait = self.base_secs.saturating_mul(multiplier).min(self.max_secs);
        entry.1 = now + wait;
    }

    pub fn record_success(&mut self, key: &K) {
        self.map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_limit_and_reset() {
        let mut limiter = KeyedLimiter::new(3, 10, 100);
        assert!((0..3).all(|_| limiter.allow(&"a", 100)));
        assert!(!limiter.allow(&"a", 105));
        assert!(limiter.allow(&"b", 105));
        assert!(limiter.allow(&"a", 110));
    }

    #[test]
    fn key_table_is_bounded() {
        let mut limiter = KeyedLimiter::new(1, 60, 8);
        for i in 0..100u32 {
            limiter.allow(&i, 100);
        }
        assert!(limiter.tracked() <= 8);
        assert!(!limiter.allow(&999, 100));
        assert!(limiter.allow(&999, 200));
    }

    #[test]
    fn backoff_grows_is_capped_and_never_permanent() {
        let mut backoff = Backoff::new(2, 60, 100);
        backoff.record_failure(&"x", 0);
        assert!(backoff.is_blocked(&"x", 1));
        assert!(!backoff.is_blocked(&"x", 2));
        for _ in 0..30 {
            backoff.record_failure(&"x", 1000);
        }
        assert!(backoff.is_blocked(&"x", 1059));
        assert!(!backoff.is_blocked(&"x", 1060));
        backoff.record_success(&"x");
        assert!(!backoff.is_blocked(&"x", 1000));
    }
}
