//! Learning mode of the whitelist: for a few minutes a child's DNS proxy lets through the names that the
//! whitelist would block, and records them; the parent then adds them to the whitelist at once
//! (`familylinux dns <child> learn start|stop|cancel`). It lives only in memory: an agent restart ends it.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Enough for a few sites with their CDNs, trackers and APIs; more names are let through but not recorded.
const MAX_NAMES: usize = 500;
pub const MAX_LENGTH: Duration = Duration::from_secs(60 * 60);

#[derive(Debug)]
pub struct Learning {
    pub until: Instant,
    /// Name → number of queries.
    pub names: BTreeMap<String, u64>,
}

impl Learning {
    pub fn new(now: Instant, length: Duration) -> Self {
        Self {
            until: now + length.min(MAX_LENGTH),
            names: BTreeMap::new(),
        }
    }

    pub fn active(&self, now: Instant) -> bool {
        now < self.until
    }

    /// Records a name the whitelist blocks; `false` when learning has ended (the name stays blocked).
    pub fn record(&mut self, name: &str, now: Instant) -> bool {
        if !self.active(now) {
            return false;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        // reverse lookups and single labels (local names) are no sites
        if name.ends_with(".arpa") || !name.contains('.') {
            return true;
        }
        if let Some(count) = self.names.get_mut(&name) {
            *count += 1;
        } else if self.names.len() < MAX_NAMES {
            self.names.insert(name, 1);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_while_active() {
        let t0 = Instant::now();
        let mut learning = Learning::new(t0, Duration::from_secs(60));
        assert!(learning.record("upload.wikimedia.org.", t0));
        assert!(learning.record("Upload.Wikimedia.org", t0));
        assert!(learning.record("4.3.2.1.in-addr.arpa", t0));
        assert!(learning.record("printer", t0));
        assert_eq!(
            learning.names.iter().collect::<Vec<_>>(),
            vec![(&"upload.wikimedia.org".to_string(), &2)]
        );
        // after the end: blocked again, nothing recorded
        assert!(!learning.record("example.com", t0 + Duration::from_secs(61)));
        assert_eq!(learning.names.len(), 1);
    }

    #[test]
    fn at_most_an_hour() {
        let t0 = Instant::now();
        let learning = Learning::new(t0, Duration::from_secs(5 * 3600));
        assert!(!learning.active(t0 + MAX_LENGTH));
    }
}
