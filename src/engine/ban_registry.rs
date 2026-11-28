use crate::config::RecidiveConfig;
use crate::firewall::IpSubnet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanEntry {
    pub ip: IpAddr,
    pub jail: String,
    pub banned_at: u64,          // Unix timestamp in seconds
    pub duration_secs: u64,      // 0 = permanent
    pub expires_at: Option<u64>, // None = permanent, Some(unix timestamp)
    pub offense_count: u32,      // 1-based progressive offense count
}

impl BanEntry {
    pub fn is_expired(&self, now: u64) -> bool {
        match self.expires_at {
            Some(exp) => now >= exp,
            None => false,
        }
    }

    pub fn remaining_secs(&self, now: u64) -> Option<u64> {
        self.expires_at.map(|exp| exp.saturating_sub(now))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetBanEntry {
    pub subnet: IpSubnet,
    pub jail: String,
    pub banned_at: u64,
    pub duration_secs: u64,
    pub expires_at: Option<u64>,
    pub distinct_ips: usize,
}

impl SubnetBanEntry {
    pub fn is_expired(&self, now: u64) -> bool {
        match self.expires_at {
            Some(exp) => now >= exp,
            None => false,
        }
    }

    pub fn remaining_secs(&self, now: u64) -> Option<u64> {
        self.expires_at.map(|exp| exp.saturating_sub(now))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffenseRecord {
    pub count: u32,
    pub first_offense_at: u64,
    pub last_offense_at: u64,
}

pub struct BanRegistry {
    bans: RwLock<HashMap<IpAddr, BanEntry>>,
    subnet_bans: RwLock<HashMap<IpSubnet, SubnetBanEntry>>,
    offenses: RwLock<HashMap<IpAddr, OffenseRecord>>,
    dirty: AtomicBool,
}

impl Default for BanRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BanRegistry {
    pub fn new() -> Self {
        Self {
            bans: RwLock::new(HashMap::new()),
            subnet_bans: RwLock::new(HashMap::new()),
            offenses: RwLock::new(HashMap::new()),
            dirty: AtomicBool::new(false),
        }
    }

    pub fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    #[inline]
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Flushes persistent ban state to disk only if dirty (debounced I/O protection).
    pub fn flush_if_dirty<P: AsRef<std::path::Path>>(&self, path: P) -> std::io::Result<bool> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        if let Err(e) = self.save_to_file(path) {
            self.dirty.store(true, Ordering::Release);
            return Err(e);
        }
        Ok(true)
    }

    pub fn record_ban(&self, ip: IpAddr, jail: &str, duration_secs: u64) {
        self.record_ban_at(ip, jail, duration_secs, Self::current_timestamp());
    }

    pub fn record_ban_at(&self, ip: IpAddr, jail: &str, duration_secs: u64, timestamp: u64) {
        self.record_ban_with_offense_at(ip, jail, duration_secs, 1, timestamp);
    }

    pub fn record_ban_with_offense_at(
        &self,
        ip: IpAddr,
        jail: &str,
        duration_secs: u64,
        offense_count: u32,
        timestamp: u64,
    ) {
        let expires_at = if duration_secs > 0 {
            Some(timestamp.saturating_add(duration_secs))
        } else {
            None
        };

        let entry = BanEntry {
            ip,
            jail: jail.to_string(),
            banned_at: timestamp,
            duration_secs,
            expires_at,
            offense_count: offense_count.max(1),
        };

        let mut map = self.bans.write().unwrap();
        map.insert(ip, entry);
        drop(map);
        self.mark_dirty();
    }

    /// Increments the offender counter for `ip` within `recidive.window` and computes the
    /// escalated ban duration `(effective_bantime_secs, offense_count, was_escalated)`.
    pub fn evaluate_recidive_at(
        &self,
        ip: IpAddr,
        base_bantime: u64,
        recidive_enabled: bool,
        recidive: &RecidiveConfig,
        now: u64,
    ) -> (u64, u32, bool) {
        let mut offenses = self.offenses.write().unwrap();
        let rec = offenses.entry(ip).or_insert(OffenseRecord {
            count: 0,
            first_offense_at: now,
            last_offense_at: now,
        });

        if recidive.window > 0 && now.saturating_sub(rec.last_offense_at) > recidive.window {
            rec.count = 1;
            rec.first_offense_at = now;
            rec.last_offense_at = now;
        } else {
            rec.count = rec.count.saturating_add(1);
            rec.last_offense_at = now;
        }
        let count = rec.count;
        drop(offenses);

        if !recidive_enabled {
            return (base_bantime, count, false);
        }

        let mut effective_cfg = recidive.clone();
        effective_cfg.enabled = true;
        let (bantime, escalated) = effective_cfg.calculate_bantime(base_bantime, count);
        (bantime, count, escalated)
    }

    pub fn get_offense_record(
        &self,
        ip: &IpAddr,
        window_secs: u64,
        now: u64,
    ) -> Option<OffenseRecord> {
        let offenses = self.offenses.read().unwrap();
        offenses.get(ip).copied().filter(|rec| {
            window_secs == 0 || now.saturating_sub(rec.last_offense_at) <= window_secs
        })
    }

    pub fn reset_offense(&self, ip: &IpAddr) {
        let mut offenses = self.offenses.write().unwrap();
        offenses.remove(ip);
    }

    pub fn record_subnet_ban(
        &self,
        subnet: IpSubnet,
        jail: &str,
        duration_secs: u64,
        distinct_ips: usize,
    ) {
        self.record_subnet_ban_at(
            subnet,
            jail,
            duration_secs,
            distinct_ips,
            Self::current_timestamp(),
        );
    }

    pub fn record_subnet_ban_at(
        &self,
        subnet: IpSubnet,
        jail: &str,
        duration_secs: u64,
        distinct_ips: usize,
        timestamp: u64,
    ) {
        let expires_at = if duration_secs > 0 {
            Some(timestamp.saturating_add(duration_secs))
        } else {
            None
        };
        let entry = SubnetBanEntry {
            subnet,
            jail: jail.to_string(),
            banned_at: timestamp,
            duration_secs,
            expires_at,
            distinct_ips: distinct_ips.max(1),
        };
        let mut map = self.subnet_bans.write().unwrap();
        map.insert(subnet, entry);
        drop(map);
        self.mark_dirty();
    }

    pub fn remove_ban(&self, ip: &IpAddr) -> bool {
        let mut map = self.bans.write().unwrap();
        let removed = map.remove(ip).is_some();
        drop(map);
        if removed {
            self.mark_dirty();
        }
        removed
    }

    pub fn remove_subnet_ban(&self, subnet: &IpSubnet) -> bool {
        let mut map = self.subnet_bans.write().unwrap();
        let removed = map.remove(subnet).is_some();
        drop(map);
        if removed {
            self.mark_dirty();
        }
        removed
    }

    pub fn get_active_ban(&self, ip: &IpAddr, now: u64) -> Option<BanEntry> {
        let map = self.bans.read().unwrap();
        map.get(ip).filter(|e| !e.is_expired(now)).cloned()
    }

    pub fn find_covering_subnet_ban(&self, ip: IpAddr, now: u64) -> Option<SubnetBanEntry> {
        let map = self.subnet_bans.read().unwrap();
        map.values()
            .find(|e| !e.is_expired(now) && e.subnet.contains(ip))
            .cloned()
    }

    /// Returns true if `ip` is already blocked by an active IP ban or an active CIDR subnet ban.
    pub fn is_ip_or_subnet_banned(&self, ip: IpAddr, now: u64) -> bool {
        if self
            .bans
            .read()
            .unwrap()
            .get(&ip)
            .is_some_and(|e| !e.is_expired(now))
        {
            return true;
        }
        self.subnet_bans
            .read()
            .unwrap()
            .values()
            .any(|e| !e.is_expired(now) && e.subnet.contains(ip))
    }

    pub fn prune_expired(&self, now: u64) {
        {
            let mut map = self.bans.write().unwrap();
            map.retain(|_, entry| !entry.is_expired(now));
        }
        {
            let mut smap = self.subnet_bans.write().unwrap();
            smap.retain(|_, entry| !entry.is_expired(now));
        }
    }

    pub fn list_active(&self, jail_filter: Option<&str>) -> Vec<BanEntry> {
        let now = Self::current_timestamp();
        self.prune_expired(now);

        let map = self.bans.read().unwrap();
        let mut list: Vec<BanEntry> = map
            .values()
            .filter(|entry| {
                if let Some(j) = jail_filter {
                    if !j.is_empty() && !entry.jail.eq_ignore_ascii_case(j) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        list.sort_by_key(|e| e.expires_at.unwrap_or(u64::MAX));
        list
    }

    pub fn list_active_subnets(&self, jail_filter: Option<&str>) -> Vec<SubnetBanEntry> {
        let now = Self::current_timestamp();
        self.prune_expired(now);

        let map = self.subnet_bans.read().unwrap();
        let mut list: Vec<SubnetBanEntry> = map
            .values()
            .filter(|entry| {
                if let Some(j) = jail_filter {
                    if !j.is_empty() && !entry.jail.eq_ignore_ascii_case(j) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        list.sort_by_key(|e| e.expires_at.unwrap_or(u64::MAX));
        list
    }

    pub fn count_for_jail(&self, jail: &str) -> usize {
        let now = Self::current_timestamp();
        let map = self.bans.read().unwrap();
        map.values()
            .filter(|e| !e.is_expired(now) && e.jail.eq_ignore_ascii_case(jail))
            .count()
    }

    pub fn subnet_count_for_jail(&self, jail: &str) -> usize {
        let now = Self::current_timestamp();
        let map = self.subnet_bans.read().unwrap();
        map.values()
            .filter(|e| !e.is_expired(now) && e.jail.eq_ignore_ascii_case(jail))
            .count()
    }

    pub fn total_active(&self) -> usize {
        let now = Self::current_timestamp();
        let map = self.bans.read().unwrap();
        map.values().filter(|e| !e.is_expired(now)).count()
    }

    pub fn total_active_subnets(&self) -> usize {
        let now = Self::current_timestamp();
        let map = self.subnet_bans.read().unwrap();
        map.values().filter(|e| !e.is_expired(now)).count()
    }

    pub fn sync_with_kernel(&self, kernel_bans: &[(IpAddr, Option<u64>)]) -> bool {
        let now = Self::current_timestamp();
        let mut map = self.bans.write().unwrap();
        let initial_len = map.len();
        let mut modified = false;

        let kernel_map: HashMap<IpAddr, Option<u64>> = kernel_bans.iter().copied().collect();

        for (ip, remaining) in &kernel_map {
            if let Some(entry) = map.get_mut(ip) {
                if let Some(rem) = remaining {
                    let new_exp = now.saturating_add(*rem);
                    if entry.expires_at != Some(new_exp) {
                        entry.expires_at = Some(new_exp);
                        modified = true;
                    }
                }
            } else {
                let duration = remaining.unwrap_or(3600);
                let expires_at = remaining.map(|r| now.saturating_add(r));
                map.insert(
                    *ip,
                    BanEntry {
                        ip: *ip,
                        jail: "kernel".to_string(),
                        banned_at: now,
                        duration_secs: duration,
                        expires_at,
                        offense_count: 1,
                    },
                );
                modified = true;
            }
        }

        map.retain(|ip, entry| {
            if kernel_map.contains_key(ip) {
                true
            } else {
                now.saturating_sub(entry.banned_at) < 2
            }
        });

        if map.len() != initial_len {
            modified = true;
        }
        drop(map);

        if modified {
            self.mark_dirty();
        }

        modified
    }

    pub fn sync_subnets_with_kernel(&self, kernel_subnets: &[(IpSubnet, Option<u64>)]) -> bool {
        let now = Self::current_timestamp();
        let mut map = self.subnet_bans.write().unwrap();
        let initial_len = map.len();
        let mut modified = false;

        let kernel_map: HashMap<IpSubnet, Option<u64>> = kernel_subnets.iter().copied().collect();

        for (subnet, remaining) in &kernel_map {
            if let Some(entry) = map.get_mut(subnet) {
                if let Some(rem) = remaining {
                    let new_exp = now.saturating_add(*rem);
                    if entry.expires_at != Some(new_exp) {
                        entry.expires_at = Some(new_exp);
                        modified = true;
                    }
                }
            } else {
                let duration = remaining.unwrap_or(7200);
                let expires_at = remaining.map(|r| now.saturating_add(r));
                map.insert(
                    *subnet,
                    SubnetBanEntry {
                        subnet: *subnet,
                        jail: "kernel".to_string(),
                        banned_at: now,
                        duration_secs: duration,
                        expires_at,
                        distinct_ips: 1,
                    },
                );
                modified = true;
            }
        }

        map.retain(|subnet, entry| {
            if kernel_map.contains_key(subnet) {
                true
            } else {
                now.saturating_sub(entry.banned_at) < 2
            }
        });

        if map.len() != initial_len {
            modified = true;
        }
        drop(map);

        if modified {
            self.mark_dirty();
        }

        modified
    }

    pub fn default_state_path() -> std::path::PathBuf {
        if std::path::Path::new("/var/lib/bannix").is_dir() {
            std::path::PathBuf::from("/var/lib/bannix/bans.state")
        } else if std::path::Path::new("/run/bannix").is_dir() {
            std::path::PathBuf::from("/run/bannix/bans.state")
        } else {
            std::path::PathBuf::from("/tmp/bannix_bans.state")
        }
    }

    pub fn save_to_file<P: AsRef<std::path::Path>>(&self, path: P) -> std::io::Result<()> {
        let now = Self::current_timestamp();
        self.prune_expired(now);

        let mut content = String::with_capacity(1024);

        {
            let map = self.bans.read().unwrap();
            for entry in map.values() {
                let exp_str = match entry.expires_at {
                    Some(e) => e.to_string(),
                    None => "0".to_string(),
                };
                content.push_str(&format!(
                    "{} {} {} {} {} {}\n",
                    entry.ip,
                    entry.jail,
                    entry.banned_at,
                    entry.duration_secs,
                    exp_str,
                    entry.offense_count
                ));
            }
        }

        {
            let smap = self.subnet_bans.read().unwrap();
            for entry in smap.values() {
                let exp_str = match entry.expires_at {
                    Some(e) => e.to_string(),
                    None => "0".to_string(),
                };
                content.push_str(&format!(
                    "SUBNET {} {} {} {} {} {}\n",
                    entry.subnet,
                    entry.jail,
                    entry.banned_at,
                    entry.duration_secs,
                    exp_str,
                    entry.distinct_ips
                ));
            }
        }

        {
            let offenses = self.offenses.read().unwrap();
            for (ip, rec) in offenses.iter() {
                // Retain recidive offense history up to 7 days on disk
                if now.saturating_sub(rec.last_offense_at) <= 7 * 86_400 {
                    content.push_str(&format!(
                        "RECIDIVE {} {} {} {}\n",
                        ip, rec.count, rec.first_offense_at, rec.last_offense_at
                    ));
                }
            }
        }

        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = format!("{}.tmp.{}", p.display(), std::process::id());
        std::fs::write(&tmp, content)?;
        std::fs::rename(&tmp, p)?;
        self.dirty.store(false, Ordering::Release);
        Ok(())
    }

    pub fn load_from_file<P: AsRef<std::path::Path>>(&self, path: P) -> std::io::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let mut map = self.bans.write().unwrap();
        let mut smap = self.subnet_bans.write().unwrap();
        let mut offenses = self.offenses.write().unwrap();
        let mut loaded = 0;
        let now = Self::current_timestamp();

        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }

            if parts[0] == "SUBNET" && parts.len() >= 6 {
                if let Some(subnet) = IpSubnet::parse_cidr(parts[1]) {
                    let jail = parts[2].to_string();
                    let banned_at = parts[3].parse::<u64>().unwrap_or(now);
                    let duration_secs = parts[4].parse::<u64>().unwrap_or(7200);
                    let exp_num = parts[5].parse::<u64>().unwrap_or(0);
                    let distinct_ips = parts
                        .get(6)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1);
                    let expires_at = if exp_num > 0 { Some(exp_num) } else { None };
                    let entry = SubnetBanEntry {
                        subnet,
                        jail,
                        banned_at,
                        duration_secs,
                        expires_at,
                        distinct_ips,
                    };
                    if !entry.is_expired(now) {
                        smap.insert(subnet, entry);
                        loaded += 1;
                    }
                }
                continue;
            }

            if parts[0] == "RECIDIVE" && parts.len() >= 5 {
                if let Ok(ip) = parts[1].parse::<IpAddr>() {
                    let count = parts[2].parse::<u32>().unwrap_or(1);
                    let first_at = parts[3].parse::<u64>().unwrap_or(now);
                    let last_at = parts[4].parse::<u64>().unwrap_or(now);
                    offenses.insert(
                        ip,
                        OffenseRecord {
                            count,
                            first_offense_at: first_at,
                            last_offense_at: last_at,
                        },
                    );
                }
                continue;
            }

            if parts.len() < 5 {
                continue;
            }

            if let Ok(ip) = parts[0].parse::<IpAddr>() {
                let jail = parts[1].to_string();
                let banned_at = parts[2].parse::<u64>().unwrap_or(now);
                let duration_secs = parts[3].parse::<u64>().unwrap_or(3600);
                let exp_num = parts[4].parse::<u64>().unwrap_or(0);
                let offense_count = parts
                    .get(5)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(1);
                let expires_at = if exp_num > 0 { Some(exp_num) } else { None };

                let entry = BanEntry {
                    ip,
                    jail,
                    banned_at,
                    duration_secs,
                    expires_at,
                    offense_count,
                };
                if !entry.is_expired(now) {
                    map.insert(ip, entry);
                    loaded += 1;
                }
            }
        }
        self.dirty.store(false, Ordering::Release);
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ban_entry_lifecycle() {
        let registry = BanRegistry::new();
        let ip: IpAddr = "192.0.2.100".parse().unwrap();
        let now = BanRegistry::current_timestamp();

        registry.record_ban_at(ip, "ssh", 300, now);
        assert_eq!(registry.total_active(), 1);
        assert_eq!(registry.count_for_jail("ssh"), 1);
        assert_eq!(registry.count_for_jail("nginx"), 0);

        let active = registry.list_active(None);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].ip, ip);
        assert_eq!(active[0].jail, "ssh");
        assert_eq!(active[0].duration_secs, 300);
        assert_eq!(active[0].expires_at, Some(now + 300));
        assert!(active[0].remaining_secs(now).unwrap() <= 300);

        assert!(registry.remove_ban(&ip));
        assert_eq!(registry.total_active(), 0);
    }

    #[test]
    fn test_ban_prune_expired() {
        let registry = BanRegistry::new();
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let now = BanRegistry::current_timestamp();

        registry.record_ban_at(ip1, "ssh", 100, now.saturating_sub(200));
        registry.record_ban_at(ip2, "ssh", 500, now);

        registry.prune_expired(now);
        assert_eq!(registry.total_active(), 1);

        let remaining = registry.list_active(None);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].ip, ip2);
    }

    #[test]
    fn test_sync_with_kernel() {
        let registry = BanRegistry::new();
        let ip_known: IpAddr = "192.0.2.1".parse().unwrap();
        let ip_kernel_only: IpAddr = "192.0.2.2".parse().unwrap();
        let now = BanRegistry::current_timestamp();

        registry.record_ban_at(ip_known, "ssh", 3600, now);

        let kernel_bans = vec![(ip_known, Some(500)), (ip_kernel_only, Some(1000))];
        registry.sync_with_kernel(&kernel_bans);

        let list = registry.list_active(None);
        assert_eq!(list.len(), 2);

        let known_entry = list.iter().find(|e| e.ip == ip_known).unwrap();
        assert_eq!(known_entry.jail, "ssh");

        let kernel_entry = list.iter().find(|e| e.ip == ip_kernel_only).unwrap();
        assert_eq!(kernel_entry.jail, "kernel");

        let ip_old: IpAddr = "192.0.2.3".parse().unwrap();
        registry.record_ban_at(ip_old, "nginx", 3600, now.saturating_sub(10));
        assert_eq!(registry.total_active(), 3);

        registry.sync_with_kernel(&[]);
        assert_eq!(registry.total_active(), 2);
        assert!(registry.list_active(None).iter().all(|e| e.ip != ip_old));
    }

    #[test]
    fn test_ban_registry_save_and_load_persistence() {
        let registry = BanRegistry::new();
        let ip1: IpAddr = "192.0.2.10".parse().unwrap();
        let ip2: IpAddr = "2001:db8::20".parse().unwrap();
        let subnet = IpSubnet::parse_cidr("198.51.100.0/24").unwrap();
        let now = BanRegistry::current_timestamp();

        let rec_cfg = RecidiveConfig {
            enabled: true,
            ..Default::default()
        };
        let (dur1, off1, _) = registry.evaluate_recidive_at(ip1, 3600, true, &rec_cfg, now);
        registry.record_ban_with_offense_at(ip1, "ssh", dur1, off1, now);
        registry.record_ban_at(ip2, "nginx", 1800, now);
        registry.record_subnet_ban_at(subnet, "ssh", 7200, 4, now);

        let state_path = format!("/tmp/bannix_test_state_{}.state", std::process::id());
        let _ = std::fs::remove_file(&state_path);

        assert!(registry.is_dirty());
        assert!(registry.flush_if_dirty(&state_path).unwrap());
        assert!(!registry.is_dirty());
        // Second flush when clean does zero disk I/O
        assert!(!registry.flush_if_dirty(&state_path).unwrap());

        let new_registry = BanRegistry::new();
        let loaded = new_registry
            .load_from_file(&state_path)
            .expect("load state");
        assert_eq!(loaded, 3);
        assert_eq!(new_registry.count_for_jail("ssh"), 1);
        assert_eq!(new_registry.count_for_jail("nginx"), 1);
        assert_eq!(new_registry.total_active_subnets(), 1);
        assert!(new_registry.is_ip_or_subnet_banned("198.51.100.88".parse().unwrap(), now));

        // Recidive offense count persisted across restart -> 2nd offense escalates 1h -> 6h!
        let (dur2, off2, esc2) =
            new_registry.evaluate_recidive_at(ip1, 3600, true, &rec_cfg, now + 100);
        assert_eq!(off2, 2);
        assert_eq!(dur2, 21_600);
        assert!(esc2);

        let _ = std::fs::remove_file(&state_path);
    }

    #[test]
    fn test_sync_with_kernel_change_detection() {
        let registry = BanRegistry::new();
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        let now = BanRegistry::current_timestamp();

        registry.record_ban_at(ip, "ssh", 3600, now);
        let bans = vec![(ip, Some(3600))];

        let changed1 = registry.sync_with_kernel(&bans);
        assert!(!changed1);

        let ip_new: IpAddr = "192.0.2.88".parse().unwrap();
        let bans_with_new = vec![(ip, Some(3600)), (ip_new, Some(1800))];
        let changed2 = registry.sync_with_kernel(&bans_with_new);
        assert!(changed2);

        let changed3 = registry.sync_with_kernel(&bans_with_new);
        assert!(!changed3);
    }
}
