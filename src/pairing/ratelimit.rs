//! Abuse controls for unauthenticated entry points (discovery packets,
//! pairing requests).
//!
//! * [`KeyedLimiter`]: fixed-window counter per key with a hard cap on the
//!   number of tracked keys (an attacker rotating source addresses cannot grow
//!   memory without bound; when full, *unknown* keys are denied).
//! * [`Backoff`]: exponential cool-down after failures, capped. It is keyed by
//!   the *source*, never by the target device, and never becomes a permanent
//!   lockout, so an attacker cannot use it to lock the legitimate owner out.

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
        if let Some((start, n)) = self.map.get_mut(key) {
            if now >= *start + self.window_secs {
                *start = now;
                *n = 0;
            }
            if *n >= self.max_per_window {
                return false;
            }
            *n += 1;
            return true;
        }
        if self.map.len() >= self.max_keys {
            let w = self.window_secs;
            self.map.retain(|_, (s, _)| now < *s + w);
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
    map: HashMap<K, (u32, u64)>, // (failures, blocked_until)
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
        let e = self.map.entry(key.clone()).or_insert((0, 0));
        e.0 = e.0.saturating_add(1);
        let wait = self
            .base_secs
            .saturating_mul(1u64 << e.0.min(20).saturating_sub(1))
            .min(self.max_secs);
        e.1 = now + wait;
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
        let mut l = KeyedLimiter::new(3, 10, 100);
        assert!((0..3).all(|_| l.allow(&"a", 100)));
        assert!(!l.allow(&"a", 105));
        assert!(l.allow(&"b", 105)); // other keys unaffected
        assert!(l.allow(&"a", 110)); // new window
    }

    #[test]
    fn key_table_is_bounded() {
        let mut l = KeyedLimiter::new(1, 60, 8);
        for i in 0..100u32 {
            l.allow(&i, 100);
        }
        assert!(l.tracked() <= 8);
        assert!(
            !l.allow(&999, 100),
            "new keys are denied when the table is full"
        );
        assert!(
            l.allow(&999, 200),
            "after the window expires space is reclaimed"
        );
    }

    #[test]
    fn backoff_grows_is_capped_and_never_permanent() {
        let mut b = Backoff::new(2, 60, 100);
        b.record_failure(&"x", 0);
        assert!(b.is_blocked(&"x", 1) && !b.is_blocked(&"x", 2));
        for _ in 0..30 {
            b.record_failure(&"x", 1000);
        }
        assert!(b.is_blocked(&"x", 1059) && !b.is_blocked(&"x", 1060));
        b.record_success(&"x");
        assert!(!b.is_blocked(&"x", 1000));
    }
}
