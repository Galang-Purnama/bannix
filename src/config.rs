use crate::engine::matcher::PatternMatcher;
use crate::firewall::netlink::valid_nft_identifier;
use crate::firewall::IpSubnet;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_table_name")]
    pub table_name: String,
    #[serde(default = "default_socket_path")]
    pub socket_path: String,
    #[serde(default)]
    pub purge_on_exit: bool,
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_backend() -> String {
    "auto".to_string()
}

fn default_table_name() -> String {
    "bannix_filter".to_string()
}

fn default_socket_path() -> String {
    "/run/bannix/bannix.sock".to_string()
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            backend: default_backend(),
            table_name: default_table_name(),
            socket_path: default_socket_path(),
            purge_on_exit: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct WhitelistConfig {
    #[serde(default)]
    pub ips: Vec<String>,
}

/// Progressive / exponential ban escalation (`recidive`) for repeat offenders.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecidiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_recidive_window")]
    pub window: u64,
    #[serde(default = "default_recidive_multiplier")]
    pub multiplier: u64,
    #[serde(default = "default_recidive_max_bantime")]
    pub max_bantime: u64,
    #[serde(default = "default_recidive_permanent_after")]
    pub permanent_after: u32,
    #[serde(default)]
    pub steps: Vec<u64>,
}

fn default_recidive_window() -> u64 {
    86_400 // 24 hours
}

fn default_recidive_multiplier() -> u64 {
    6 // e.g. 1h -> 6h -> 24h (capped) -> permanent
}

fn default_recidive_max_bantime() -> u64 {
    86_400 // 24 hours cap before permanent escalation
}

fn default_recidive_permanent_after() -> u32 {
    4 // 4th ban within window becomes permanent (0 = never permanent)
}

impl Default for RecidiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window: default_recidive_window(),
            multiplier: default_recidive_multiplier(),
            max_bantime: default_recidive_max_bantime(),
            permanent_after: default_recidive_permanent_after(),
            steps: Vec::new(),
        }
    }
}

impl RecidiveConfig {
    /// Computes `(effective_bantime_secs, was_escalated)` given `base_bantime` and 1-based `offense_count`.
    pub fn calculate_bantime(&self, base_bantime: u64, offense_count: u32) -> (u64, bool) {
        if !self.enabled || offense_count <= 1 || base_bantime == 0 {
            return (base_bantime, false);
        }

        if !self.steps.is_empty() {
            let idx = (offense_count as usize - 1).min(self.steps.len() - 1);
            let dur = self.steps[idx];
            return (dur, dur != base_bantime);
        }

        if self.permanent_after > 0 && offense_count >= self.permanent_after {
            return (0, true);
        }

        let mult = self.multiplier.max(2);
        let factor = mult.saturating_pow(offense_count - 1);
        let mut duration = base_bantime.saturating_mul(factor);
        if self.max_bantime > 0 && duration > self.max_bantime {
            duration = self.max_bantime;
        }
        (duration, duration != base_bantime)
    }
}

/// Coordinated botnet subnet banning (`/24` IPv4 and `/64` IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SubnetBanConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ipv4_prefix")]
    pub ipv4_prefix: u8,
    #[serde(default = "default_ipv6_prefix")]
    pub ipv6_prefix: u8,
    #[serde(default = "default_subnet_threshold")]
    pub threshold: u16,
    #[serde(default = "default_subnet_window")]
    pub window: u64,
    #[serde(default = "default_subnet_bantime")]
    pub bantime: u64,
}

fn default_ipv4_prefix() -> u8 {
    24
}

fn default_ipv6_prefix() -> u8 {
    64
}

fn default_subnet_threshold() -> u16 {
    3
}

fn default_subnet_window() -> u64 {
    3600
}

fn default_subnet_bantime() -> u64 {
    7200
}

impl Default for SubnetBanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_prefix: default_ipv4_prefix(),
            ipv6_prefix: default_ipv6_prefix(),
            threshold: default_subnet_threshold(),
            window: default_subnet_window(),
            bantime: default_subnet_bantime(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct JailConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub log_path: String,
    #[serde(default = "default_mode")]
    pub mode: String, // inotify | journald
    #[serde(default = "default_findtime")]
    pub findtime: u64,
    #[serde(default = "default_maxretry")]
    pub maxretry: u16,
    #[serde(default = "default_bantime")]
    pub bantime: u64,
    #[serde(default)]
    pub recidive: Option<bool>,
    #[serde(default)]
    pub subnet_ban: Option<bool>,
    #[serde(default)]
    pub patterns: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_mode() -> String {
    "inotify".to_string()
}

fn default_findtime() -> u64 {
    600
}

fn default_maxretry() -> u16 {
    5
}

fn default_bantime() -> u64 {
    3600
}

impl Default for JailConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: "/var/log/auth.log".to_string(),
            mode: default_mode(),
            findtime: default_findtime(),
            maxretry: default_maxretry(),
            bantime: default_bantime(),
            recidive: None,
            subnet_ban: None,
            patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub whitelist: WhitelistConfig,
    #[serde(default)]
    pub recidive: RecidiveConfig,
    #[serde(default)]
    pub subnet_ban: SubnetBanConfig,
    #[serde(default)]
    pub jails: HashMap<String, JailConfig>,
}

impl AppConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref)?;
        let mut config: AppConfig = toml::from_str(&content)?;

        if let Some(parent) = path_ref.parent() {
            let jails_d = parent.join("jails.d");
            if jails_d.is_dir() {
                config.load_jails_d(&jails_d)?;
            }
        }

        Ok(config)
    }

    pub fn load_jails_d<P: AsRef<Path>>(
        &mut self,
        dir_path: P,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let entries = fs::read_dir(dir_path)?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("toml") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let content = fs::read_to_string(&path)?;
                    if let Ok(jail) = toml::from_str::<JailConfig>(&content) {
                        self.jails.insert(stem.to_string(), jail);
                    } else if let Ok(wrapped) =
                        toml::from_str::<HashMap<String, JailConfig>>(&content)
                    {
                        for (k, v) in wrapped {
                            let jail_name = if k == "jail" || k == stem {
                                stem.to_string()
                            } else {
                                k
                            };
                            self.jails.insert(jail_name, v);
                        }
                    } else if let Ok(nested) = toml::from_str::<AppConfig>(&content) {
                        for (k, v) in nested.jails {
                            self.jails.insert(k, v);
                        }
                    } else {
                        eprintln!("Warning: Failed to parse jail drop-in {:?}", path);
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates semantic correctness of the configuration (returning non-fatal warnings on `Ok`).
    pub fn validate(&self) -> Result<Vec<String>, String> {
        let mut warnings = Vec::new();

        if !valid_nft_identifier(&self.daemon.table_name) {
            return Err(format!(
                "Invalid daemon.table_name '{}' (must be 1..=64 ASCII alphanumeric or '_' chars)",
                self.daemon.table_name
            ));
        }

        match self.daemon.backend.as_str() {
            "auto" | "nftables" | "ipset" | "iptables" => {}
            other => {
                return Err(format!(
                    "Invalid daemon.backend '{}' (expected: auto | nftables | ipset | iptables)",
                    other
                ));
            }
        }

        for entry in &self.whitelist.ips {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.parse::<IpAddr>().is_ok() {
                continue;
            }
            if IpSubnet::parse_cidr(trimmed).is_some() {
                continue;
            }
            return Err(format!("Invalid whitelist entry: '{}'", entry));
        }

        if self.subnet_ban.ipv4_prefix == 0 || self.subnet_ban.ipv4_prefix > 32 {
            return Err(format!(
                "Invalid subnet_ban.ipv4_prefix {} (must be 1..=32)",
                self.subnet_ban.ipv4_prefix
            ));
        }
        if self.subnet_ban.ipv6_prefix == 0 || self.subnet_ban.ipv6_prefix > 128 {
            return Err(format!(
                "Invalid subnet_ban.ipv6_prefix {} (must be 1..=128)",
                self.subnet_ban.ipv6_prefix
            ));
        }
        if self.subnet_ban.enabled && self.subnet_ban.threshold == 0 {
            return Err("subnet_ban.threshold must be >= 1 when subnet_ban is enabled".to_string());
        }

        for (name, jail) in &self.jails {
            if jail.mode != "inotify" && jail.mode != "journald" {
                return Err(format!(
                    "Jail '{}' has invalid mode '{}' (expected: inotify | journald)",
                    name, jail.mode
                ));
            }
            if jail.enabled && jail.maxretry == 0 {
                return Err(format!("Jail '{}' has maxretry = 0 (must be >= 1)", name));
            }
            if jail.enabled && jail.mode == "inotify" && jail.log_path.trim().is_empty() {
                return Err(format!(
                    "Jail '{}' uses mode = 'inotify' but log_path is empty",
                    name
                ));
            }
            if jail.patterns.is_empty() && jail.enabled {
                warnings.push(format!(
                    "Jail '{}' is enabled but has no patterns defined.",
                    name
                ));
            }
            if let Err(e) = PatternMatcher::new(&jail.patterns) {
                return Err(format!("Jail '{}' pattern compilation FAILED: {}", name, e));
            }
        }

        Ok(warnings)
    }

    /// Returns the matching whitelist entry string if `ip` is whitelisted.
    pub fn matching_whitelist_rule(&self, ip: IpAddr) -> Option<String> {
        let mapped_v4 = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
            _ => None,
        };

        for entry in &self.whitelist.ips {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Ok(parsed_ip) = trimmed.parse::<IpAddr>() {
                if parsed_ip == ip {
                    return Some(trimmed.to_string());
                }
                if let Some(v4) = mapped_v4 {
                    if parsed_ip == IpAddr::V4(v4) {
                        return Some(trimmed.to_string());
                    }
                }
            } else if let Some((cidr_ip, prefix_len)) = trimmed.split_once('/') {
                if let (Ok(net_ip), Ok(bits)) =
                    (cidr_ip.parse::<IpAddr>(), prefix_len.parse::<u8>())
                {
                    if Self::ip_matches_cidr(ip, net_ip, bits) {
                        return Some(trimmed.to_string());
                    }
                    if let Some(v4) = mapped_v4 {
                        if Self::ip_matches_cidr(IpAddr::V4(v4), net_ip, bits) {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    pub fn is_ip_whitelisted(&self, ip: IpAddr) -> bool {
        self.matching_whitelist_rule(ip).is_some()
    }

    /// Ensures a candidate subnet ban never overlaps any whitelisted IP or CIDR range.
    pub fn subnet_overlaps_whitelist(&self, subnet: IpSubnet) -> bool {
        for entry in &self.whitelist.ips {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(w_ip) = trimmed.parse::<IpAddr>() {
                if subnet.contains(w_ip) {
                    return true;
                }
            } else if let Some(w_sub) = IpSubnet::parse_cidr(trimmed) {
                if subnet.contains(w_sub.net) || w_sub.contains(subnet.net) {
                    return true;
                }
            }
        }
        false
    }

    pub fn is_recidive_enabled_for(&self, jail: &JailConfig) -> bool {
        jail.recidive.unwrap_or(self.recidive.enabled)
    }

    pub fn is_subnet_ban_enabled_for(&self, jail: &JailConfig) -> bool {
        jail.subnet_ban.unwrap_or(self.subnet_ban.enabled)
    }

    fn ip_matches_cidr(ip: IpAddr, net_ip: IpAddr, bits: u8) -> bool {
        match (ip, net_ip) {
            (IpAddr::V4(target), IpAddr::V4(net)) => {
                if bits == 0 {
                    return true;
                }
                if bits > 32 {
                    return false;
                }
                let mask = if bits == 32 {
                    !0u32
                } else {
                    !0u32 << (32 - bits)
                };
                (u32::from(target) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(target), IpAddr::V6(net)) => {
                if bits == 0 {
                    return true;
                }
                if bits > 128 {
                    return false;
                }
                let mask = if bits == 128 {
                    !0u128
                } else {
                    !0u128 << (128 - bits)
                };
                (u128::from(target) & mask) == (u128::from(net) & mask)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whitelist_exact_and_cidr() {
        let mut cfg = AppConfig::default();
        cfg.whitelist.ips = vec![
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "192.168.0.0/16".to_string(),
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "2001:db8::/32".to_string(),
        ];

        assert!(cfg.is_ip_whitelisted("127.0.0.1".parse().unwrap()));
        assert!(cfg.is_ip_whitelisted("::1".parse().unwrap()));

        assert!(cfg.is_ip_whitelisted("192.168.1.1".parse().unwrap()));
        assert!(cfg.is_ip_whitelisted("192.168.254.254".parse().unwrap()));
        assert!(!cfg.is_ip_whitelisted("192.169.1.1".parse().unwrap()));

        assert!(cfg.is_ip_whitelisted("10.200.5.1".parse().unwrap()));
        assert!(!cfg.is_ip_whitelisted("11.0.0.1".parse().unwrap()));

        assert!(cfg.is_ip_whitelisted("172.16.0.1".parse().unwrap()));
        assert!(cfg.is_ip_whitelisted("172.31.255.254".parse().unwrap()));
        assert!(!cfg.is_ip_whitelisted("172.32.0.1".parse().unwrap()));

        assert!(cfg.is_ip_whitelisted("2001:db8:ffff::1".parse().unwrap()));
        assert!(!cfg.is_ip_whitelisted("2001:db9::1".parse().unwrap()));

        let mapped_v6: IpAddr = "::ffff:192.168.1.50".parse().unwrap();
        assert!(cfg.is_ip_whitelisted(mapped_v6));
        assert_eq!(
            cfg.matching_whitelist_rule(mapped_v6).as_deref(),
            Some("192.168.0.0/16")
        );
    }

    #[test]
    fn test_recidive_escalation_schedule() {
        let rec = RecidiveConfig {
            enabled: true, // default: multiplier=6, max_bantime=86400, permanent_after=4
            ..Default::default()
        };

        // 1h -> 6h -> 24h -> permanent
        assert_eq!(rec.calculate_bantime(3600, 1), (3600, false));
        assert_eq!(rec.calculate_bantime(3600, 2), (21_600, true));
        assert_eq!(rec.calculate_bantime(3600, 3), (86_400, true));
        assert_eq!(rec.calculate_bantime(3600, 4), (0, true));
    }

    #[test]
    fn test_subnet_whitelist_overlap_guard() {
        let mut cfg = AppConfig::default();
        cfg.whitelist.ips = vec!["203.0.113.50".to_string(), "10.0.0.0/8".to_string()];

        let admin_subnet = IpSubnet::parse_cidr("203.0.113.0/24").unwrap();
        assert!(cfg.subnet_overlaps_whitelist(admin_subnet));

        let lan_subnet = IpSubnet::parse_cidr("10.10.5.0/24").unwrap();
        assert!(cfg.subnet_overlaps_whitelist(lan_subnet));

        let attacker_subnet = IpSubnet::parse_cidr("198.51.100.0/24").unwrap();
        assert!(!cfg.subnet_overlaps_whitelist(attacker_subnet));
    }
}
