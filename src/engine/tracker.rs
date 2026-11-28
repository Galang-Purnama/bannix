use crate::firewall::IpSubnet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpStrikeHistory {
    pub first_seen: u64,
    pub last_seen: u64,
    pub strikes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrikeResult {
    Whitelisted,
    Recorded { strikes: u16 },
    BanTriggered { strikes: u16 },
}

/// High-performance sliding-window strike rate limiter.
/// Tracks attacker offenses and enforces strike thresholds within `findtime`.
pub struct SlidingWindowTracker {
    history: RwLock<HashMap<IpAddr, IpStrikeHistory>>,
    findtime: u64,
    maxretry: u16,
}

const MAX_TRACKER_ENTRIES: usize = 50_000;
const MAX_SUBNET_ENTRIES: usize = 10_000;

impl SlidingWindowTracker {
    pub fn new(findtime: u64, maxretry: u16) -> Self {
        Self {
            history: RwLock::new(HashMap::new()),
            findtime,
            maxretry,
        }
    }

    pub fn findtime(&self) -> u64 {
        self.findtime
    }

    pub fn maxretry(&self) -> u16 {
        self.maxretry
    }

    pub fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Records a strike at the current wall-clock timestamp.
    /// Returns true if strike count reaches or exceeds `maxretry`.
    pub fn record_strike(&self, ip: IpAddr) -> bool {
        self.record_strike_at(ip, Self::current_timestamp())
    }

    /// Records a strike at a specific Unix timestamp (zero-sleep deterministic execution).
    pub fn record_strike_at(&self, ip: IpAddr, timestamp: u64) -> bool {
        let mut map = self.history.write().unwrap();
        if map.len() >= MAX_TRACKER_ENTRIES {
            map.retain(|_, v| timestamp.saturating_sub(v.last_seen) <= self.findtime);
        }

        let entry = map.entry(ip).or_insert(IpStrikeHistory {
            first_seen: timestamp,
            last_seen: timestamp,
            strikes: 0,
        });

        if timestamp.saturating_sub(entry.first_seen) > self.findtime {
            entry.first_seen = timestamp;
            entry.strikes = 1;
        } else {
            entry.strikes = entry.strikes.saturating_add(1);
        }
        entry.last_seen = timestamp;

        entry.strikes >= self.maxretry
    }

    /// Evaluates a strike while verifying against a whitelist check.
    /// If the IP is whitelisted, no strike is recorded and `StrikeResult::Whitelisted` is returned.
    pub fn evaluate_strike<W>(&self, ip: IpAddr, timestamp: u64, is_whitelisted: W) -> StrikeResult
    where
        W: Fn(IpAddr) -> bool,
    {
        if is_whitelisted(ip) {
            return StrikeResult::Whitelisted;
        }

        let mut map = self.history.write().unwrap();
        if map.len() >= MAX_TRACKER_ENTRIES {
            map.retain(|_, v| timestamp.saturating_sub(v.last_seen) <= self.findtime);
        }

        let entry = map.entry(ip).or_insert(IpStrikeHistory {
            first_seen: timestamp,
            last_seen: timestamp,
            strikes: 0,
        });

        if timestamp.saturating_sub(entry.first_seen) > self.findtime {
            entry.first_seen = timestamp;
            entry.strikes = 1;
        } else {
            entry.strikes = entry.strikes.saturating_add(1);
        }
        entry.last_seen = timestamp;

        if entry.strikes >= self.maxretry {
            StrikeResult::BanTriggered {
                strikes: entry.strikes,
            }
        } else {
            StrikeResult::Recorded {
                strikes: entry.strikes,
            }
        }
    }

    /// Periodic garbage collection of expired strike entries to maintain strict RAM budget.
    pub fn prune_expired(&self) {
        self.prune_expired_at(Self::current_timestamp());
    }

    pub fn prune_expired_at(&self, timestamp: u64) {
        let mut map = self.history.write().unwrap();
        map.retain(|_, history| timestamp.saturating_sub(history.last_seen) <= self.findtime);
    }

    pub fn reset_ip(&self, ip: &IpAddr) {
        let mut map = self.history.write().unwrap();
        map.remove(ip);
    }

    pub fn get_strikes(&self, ip: &IpAddr) -> Option<IpStrikeHistory> {
        let map = self.history.read().unwrap();
        map.get(ip).copied()
    }

    pub fn get_active_strikes_at(&self, ip: &IpAddr, now: u64) -> Option<IpStrikeHistory> {
        let map = self.history.read().unwrap();
        map.get(ip).copied().filter(|h| {
            now.saturating_sub(h.first_seen) <= self.findtime
                && now.saturating_sub(h.last_seen) <= self.findtime
        })
    }

    pub fn list_active_strikes_at(&self, now: u64) -> Vec<(IpAddr, IpStrikeHistory)> {
        let map = self.history.read().unwrap();
        let mut list: Vec<(IpAddr, IpStrikeHistory)> = map
            .iter()
            .filter(|(_, h)| {
                now.saturating_sub(h.first_seen) <= self.findtime
                    && now.saturating_sub(h.last_seen) <= self.findtime
            })
            .map(|(ip, h)| (*ip, *h))
            .collect();
        list.sort_by(|a, b| {
            b.1.strikes
                .cmp(&a.1.strikes)
                .then_with(|| b.1.last_seen.cmp(&a.1.last_seen))
        });
        list
    }

    pub fn active_count_at(&self, now: u64) -> usize {
        let map = self.history.read().unwrap();
        map.values()
            .filter(|h| {
                now.saturating_sub(h.first_seen) <= self.findtime
                    && now.saturating_sub(h.last_seen) <= self.findtime
            })
            .count()
    }

    pub fn clear(&self) {
        let mut map = self.history.write().unwrap();
        map.clear();
    }
}

/// Tracks distinct offending IPs grouped by CIDR subnet (`/24` IPv4 and `/64` IPv6)
/// to detect distributed botnet sweeps from the same network block.
pub struct SubnetOffenseTracker {
    subnets: RwLock<HashMap<IpSubnet, HashMap<IpAddr, u64>>>,
}

impl Default for SubnetOffenseTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SubnetOffenseTracker {
    pub fn new() -> Self {
        Self {
            subnets: RwLock::new(HashMap::new()),
        }
    }

    /// Records an offending IP in its normalized subnet and returns `Some((subnet, distinct_count))`
    /// if the number of distinct offending IPs in that subnet within `window` reaches `threshold`.
    pub fn record_offender(
        &self,
        ip: IpAddr,
        now: u64,
        ipv4_prefix: u8,
        ipv6_prefix: u8,
        window_secs: u64,
        threshold: u16,
    ) -> Option<(IpSubnet, usize)> {
        if threshold == 0 {
            return None;
        }
        let prefix = match ip {
            IpAddr::V4(_) => ipv4_prefix,
            IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    ipv4_prefix
                } else {
                    ipv6_prefix
                }
            }
        };
        let subnet = IpSubnet::from_ip_and_prefix(ip, prefix)?;

        let mut guard = self.subnets.write().unwrap();
        if guard.len() >= MAX_SUBNET_ENTRIES {
            guard.retain(|_, ips| {
                ips.retain(|_, seen| now.saturating_sub(*seen) <= window_secs);
                !ips.is_empty()
            });
        }

        let ips_map = guard.entry(subnet).or_default();
        ips_map.retain(|_, seen| now.saturating_sub(*seen) <= window_secs);
        ips_map.insert(ip, now);

        let distinct_count = ips_map.len();
        if distinct_count >= threshold as usize {
            ips_map.clear();
            Some((subnet, distinct_count))
        } else {
            None
        }
    }

    pub fn remove_ip(&self, ip: &IpAddr) {
        let mut guard = self.subnets.write().unwrap();
        for ips_map in guard.values_mut() {
            ips_map.remove(ip);
        }
        guard.retain(|_, ips| !ips.is_empty());
    }

    pub fn remove_subnet(&self, subnet: &IpSubnet) {
        let mut guard = self.subnets.write().unwrap();
        guard.remove(subnet);
    }

    pub fn prune_expired(&self, now: u64, window_secs: u64) {
        let mut guard = self.subnets.write().unwrap();
        guard.retain(|_, ips| {
            ips.retain(|_, seen| now.saturating_sub(*seen) <= window_secs);
            !ips.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracker_sliding_window_threshold() {
        let tracker = SlidingWindowTracker::new(600, 3);
        let ip: IpAddr = "192.0.2.10".parse().unwrap();

        assert!(!tracker.record_strike_at(ip, 1000));
        assert_eq!(tracker.get_strikes(&ip).unwrap().strikes, 1);

        assert!(!tracker.record_strike_at(ip, 1100));
        assert_eq!(tracker.get_strikes(&ip).unwrap().strikes, 2);

        assert!(tracker.record_strike_at(ip, 1200));
        assert_eq!(tracker.get_strikes(&ip).unwrap().strikes, 3);
    }

    #[test]
    fn test_tracker_window_expiry_reset() {
        let tracker = SlidingWindowTracker::new(600, 3);
        let ip: IpAddr = "192.0.2.20".parse().unwrap();

        assert!(!tracker.record_strike_at(ip, 1000));
        assert!(!tracker.record_strike_at(ip, 1100));

        assert!(!tracker.record_strike_at(ip, 1701));
        assert_eq!(tracker.get_strikes(&ip).unwrap().strikes, 1);
    }

    #[test]
    fn test_tracker_evaluate_with_whitelist() {
        let tracker = SlidingWindowTracker::new(600, 2);
        let whitelisted_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let attacker_ip: IpAddr = "198.51.100.55".parse().unwrap();

        let is_whitelist = |ip: IpAddr| ip == whitelisted_ip;

        assert_eq!(
            tracker.evaluate_strike(whitelisted_ip, 1000, is_whitelist),
            StrikeResult::Whitelisted
        );
        assert_eq!(tracker.get_strikes(&whitelisted_ip), None);

        assert_eq!(
            tracker.evaluate_strike(attacker_ip, 1000, is_whitelist),
            StrikeResult::Recorded { strikes: 1 }
        );

        assert_eq!(
            tracker.evaluate_strike(attacker_ip, 1010, is_whitelist),
            StrikeResult::BanTriggered { strikes: 2 }
        );
    }

    #[test]
    fn test_subnet_offense_tracker_ipv4_and_ipv6() {
        let sub_tracker = SubnetOffenseTracker::new();

        // 3 distinct IPs in 198.51.100.0/24 within 3600s triggers /24 ban
        assert_eq!(
            sub_tracker.record_offender("198.51.100.1".parse().unwrap(), 1000, 24, 64, 3600, 3),
            None
        );
        // Same IP repeated doesn't increment distinct count
        assert_eq!(
            sub_tracker.record_offender("198.51.100.1".parse().unwrap(), 1005, 24, 64, 3600, 3),
            None
        );
        assert_eq!(
            sub_tracker.record_offender("198.51.100.2".parse().unwrap(), 1010, 24, 64, 3600, 3),
            None
        );
        let triggered = sub_tracker
            .record_offender("198.51.100.99".parse().unwrap(), 1020, 24, 64, 3600, 3)
            .expect("trigger /24 subnet ban");
        assert_eq!(
            triggered.0,
            IpSubnet::parse_cidr("198.51.100.0/24").unwrap()
        );
        assert_eq!(triggered.1, 3);

        // IPv6 /64 detection
        assert_eq!(
            sub_tracker.record_offender("2001:db8:1:2::a".parse().unwrap(), 2000, 24, 64, 3600, 2),
            None
        );
        let triggered_v6 = sub_tracker
            .record_offender("2001:db8:1:2::b".parse().unwrap(), 2010, 24, 64, 3600, 2)
            .expect("trigger /64 subnet ban");
        assert_eq!(
            triggered_v6.0,
            IpSubnet::parse_cidr("2001:db8:1:2::/64").unwrap()
        );
        assert_eq!(triggered_v6.1, 2);
    }
}
