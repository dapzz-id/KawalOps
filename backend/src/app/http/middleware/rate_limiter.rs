use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Default)]
pub struct RateLimiter(Arc<Mutex<HashMap<String, (Instant, u8)>>>);

impl RateLimiter {
    pub fn allow(&self, key: String) -> bool {
        let Ok(mut entries) = self.0.lock() else {
            return false;
        };
        let now = Instant::now();
        entries.retain(|_, (since, _)| now.duration_since(*since) < Duration::from_secs(60));
        if entries.len() >= 2048 && !entries.contains_key(&key) {
            return false;
        }
        let (_, count) = entries.entry(key).or_insert((now, 0));
        if *count >= 8 {
            return false;
        }
        *count += 1;
        true
    }
}
