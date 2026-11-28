use crate::config::AppConfig;
use crate::engine::BanRegistry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Default)]
pub struct JailMetrics {
    pub lines_scanned: AtomicU64,
    pub pattern_matches: AtomicU64,
    pub strikes_recorded: AtomicU64,
    pub bans_triggered: AtomicU64,
}

impl JailMetrics {
    #[inline]
    pub fn inc_lines(&self) {
        self.lines_scanned.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_matches(&self) {
        self.pattern_matches.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_strikes(&self) {
        self.strikes_recorded.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_bans(&self) {
        self.bans_triggered.fetch_add(1, Ordering::Relaxed);
    }
}

/// Lock-free atomic telemetry counters exported in Prometheus exposition format via `bannix metrics`.
#[derive(Default)]
pub struct DaemonMetrics {
    pub lines_scanned_total: AtomicU64,
    pub pattern_matches_total: AtomicU64,
    pub strikes_recorded_total: AtomicU64,
    pub whitelisted_ignored_total: AtomicU64,
    pub already_banned_skipped_total: AtomicU64,
    pub bans_triggered_total: AtomicU64,
    pub recidive_escalations_total: AtomicU64,
    pub subnet_bans_triggered_total: AtomicU64,
    pub manual_bans_total: AtomicU64,
    pub manual_unbans_total: AtomicU64,
    pub config_reloads_total: AtomicU64,
    pub ipc_requests_total: AtomicU64,
    pub state_flushes_total: AtomicU64,
    jails: RwLock<HashMap<String, Arc<JailMetrics>>>,
}

impl DaemonMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jail_metrics(&self, jail_name: &str) -> Arc<JailMetrics> {
        if let Some(existing) = self.jails.read().unwrap().get(jail_name) {
            return Arc::clone(existing);
        }
        let mut write_guard = self.jails.write().unwrap();
        Arc::clone(
            write_guard
                .entry(jail_name.to_string())
                .or_insert_with(|| Arc::new(JailMetrics::default())),
        )
    }

    pub fn render_prometheus(
        &self,
        uptime_secs: u64,
        backend_name: &str,
        cfg: &AppConfig,
        bans: &BanRegistry,
        tracked_by_jail: &[(String, usize)],
    ) -> String {
        let mut out = String::with_capacity(2048);

        out.push_str("# HELP bannix_info Static daemon build and firewall metadata.\n");
        out.push_str("# TYPE bannix_info gauge\n");
        out.push_str(&format!(
            "bannix_info{{version=\"{}\",backend=\"{}\",table=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION"),
            escape_prom_label(backend_name),
            escape_prom_label(&cfg.daemon.table_name),
        ));

        out.push_str("# HELP bannix_uptime_seconds Daemon uptime in seconds.\n");
        out.push_str("# TYPE bannix_uptime_seconds gauge\n");
        out.push_str(&format!("bannix_uptime_seconds {}\n", uptime_secs));

        out.push_str(
            "# HELP bannix_active_bans Current number of actively banned individual IPs.\n",
        );
        out.push_str("# TYPE bannix_active_bans gauge\n");
        out.push_str(&format!("bannix_active_bans {}\n", bans.total_active()));

        out.push_str(
            "# HELP bannix_active_subnet_bans Current number of actively banned CIDR subnets.\n",
        );
        out.push_str("# TYPE bannix_active_subnet_bans gauge\n");
        out.push_str(&format!(
            "bannix_active_subnet_bans {}\n",
            bans.total_active_subnets()
        ));

        out.push_str("# HELP bannix_whitelist_entries Configured whitelist IP/CIDR entries.\n");
        out.push_str("# TYPE bannix_whitelist_entries gauge\n");
        out.push_str(&format!(
            "bannix_whitelist_entries {}\n",
            cfg.whitelist.ips.len()
        ));

        let counter_defs: &[(&str, &str, u64)] = &[
            (
                "bannix_lines_scanned_total",
                "Total log lines ingested across all jails.",
                self.lines_scanned_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_pattern_matches_total",
                "Total log lines matching failure DFA patterns.",
                self.pattern_matches_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_strikes_recorded_total",
                "Total offender strikes recorded in sliding windows.",
                self.strikes_recorded_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_whitelisted_ignored_total",
                "Total matching log events ignored due to whitelist.",
                self.whitelisted_ignored_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_already_banned_skipped_total",
                "Total duplicate offender events skipped while already banned.",
                self.already_banned_skipped_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_bans_triggered_total",
                "Total automatic IP bans executed by jails.",
                self.bans_triggered_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_recidive_escalations_total",
                "Total progressive/exponential ban escalations triggered.",
                self.recidive_escalations_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_subnet_bans_triggered_total",
                "Total automatic CIDR subnet bans triggered.",
                self.subnet_bans_triggered_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_manual_bans_total",
                "Total manual bans issued via IPC.",
                self.manual_bans_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_manual_unbans_total",
                "Total manual unbans issued via IPC.",
                self.manual_unbans_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_config_reloads_total",
                "Total live configuration reloads applied.",
                self.config_reloads_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_ipc_requests_total",
                "Total IPC control requests processed.",
                self.ipc_requests_total.load(Ordering::Relaxed),
            ),
            (
                "bannix_state_flushes_total",
                "Total persistent ban state file flushes to disk.",
                self.state_flushes_total.load(Ordering::Relaxed),
            ),
        ];

        for (name, help, val) in counter_defs {
            out.push_str(&format!("# HELP {} {}\n", name, help));
            out.push_str(&format!("# TYPE {} counter\n", name));
            out.push_str(&format!("{} {}\n", name, val));
        }

        let mut jail_names: Vec<String> = cfg.jails.keys().cloned().collect();
        jail_names.sort();

        out.push_str("# HELP bannix_jail_enabled Whether a configured jail is enabled (1) or disabled (0).\n");
        out.push_str("# TYPE bannix_jail_enabled gauge\n");
        for name in &jail_names {
            if let Some(j) = cfg.jails.get(name) {
                out.push_str(&format!(
                    "bannix_jail_enabled{{jail=\"{}\"}} {}\n",
                    escape_prom_label(name),
                    if j.enabled { 1 } else { 0 }
                ));
            }
        }

        out.push_str("# HELP bannix_jail_active_bans Active banned IPs attributed to each jail.\n");
        out.push_str("# TYPE bannix_jail_active_bans gauge\n");
        for name in &jail_names {
            out.push_str(&format!(
                "bannix_jail_active_bans{{jail=\"{}\"}} {}\n",
                escape_prom_label(name),
                bans.count_for_jail(name)
            ));
        }

        out.push_str(
            "# HELP bannix_jail_tracked_ips IPs currently accumulating strikes in each jail.\n",
        );
        out.push_str("# TYPE bannix_jail_tracked_ips gauge\n");
        for (name, count) in tracked_by_jail {
            out.push_str(&format!(
                "bannix_jail_tracked_ips{{jail=\"{}\"}} {}\n",
                escape_prom_label(name),
                count
            ));
        }

        let jails_map = self.jails.read().unwrap();
        let mut jm_entries: Vec<_> = jails_map.iter().collect();
        jm_entries.sort_by_key(|(k, _)| (*k).clone());

        if !jm_entries.is_empty() {
            out.push_str("# HELP bannix_jail_lines_scanned_total Log lines scanned per jail.\n");
            out.push_str("# TYPE bannix_jail_lines_scanned_total counter\n");
            for (name, jm) in &jm_entries {
                out.push_str(&format!(
                    "bannix_jail_lines_scanned_total{{jail=\"{}\"}} {}\n",
                    escape_prom_label(name),
                    jm.lines_scanned.load(Ordering::Relaxed)
                ));
            }

            out.push_str("# HELP bannix_jail_strikes_total Strikes recorded per jail.\n");
            out.push_str("# TYPE bannix_jail_strikes_total counter\n");
            for (name, jm) in &jm_entries {
                out.push_str(&format!(
                    "bannix_jail_strikes_total{{jail=\"{}\"}} {}\n",
                    escape_prom_label(name),
                    jm.strikes_recorded.load(Ordering::Relaxed)
                ));
            }

            out.push_str("# HELP bannix_jail_bans_total Bans triggered per jail.\n");
            out.push_str("# TYPE bannix_jail_bans_total counter\n");
            for (name, jm) in &jm_entries {
                out.push_str(&format!(
                    "bannix_jail_bans_total{{jail=\"{}\"}} {}\n",
                    escape_prom_label(name),
                    jm.bans_triggered.load(Ordering::Relaxed)
                ));
            }
        }

        out
    }
}

fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}
