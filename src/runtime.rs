use crate::config::{AppConfig, JailConfig};
use crate::engine::ban_registry::BanRegistry;
use crate::engine::matcher::PatternMatcher;
use crate::engine::metrics::{DaemonMetrics, JailMetrics};
use crate::engine::parser::IpParser;
use crate::engine::tracker::{
    IpStrikeHistory, SlidingWindowTracker, StrikeResult, SubnetOffenseTracker,
};
use crate::firewall::{FirewallBackend, IpSubnet};
use crate::watcher::{InotifyWatcher, JournalWatcher};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

#[derive(Debug, Clone)]
pub struct JailStrikeSnapshot {
    pub jail: String,
    pub ip: IpAddr,
    pub history: IpStrikeHistory,
    pub maxretry: u16,
    pub findtime: u64,
}

#[derive(Debug, Clone)]
pub struct ReloadSummary {
    pub active_jails: usize,
    pub started: usize,
    pub updated: usize,
    pub stopped: usize,
    pub unchanged: usize,
    pub whitelist_count: usize,
    pub warnings: Vec<String>,
}

struct ManagedJailWorker {
    jail_cfg: JailConfig,
    tracker: Arc<SlidingWindowTracker>,
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

/// Manages active asynchronous jail workers, enabling true zero-downtime hot-reload
/// via `SIGHUP` or `bannix reload` without dropping unaffected log streams.
pub struct JailRuntimeManager {
    config_path: PathBuf,
    cfg: Arc<RwLock<AppConfig>>,
    fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
    bans: Arc<RwLock<BanRegistry>>,
    subnet_tracker: Arc<SubnetOffenseTracker>,
    metrics: Arc<DaemonMetrics>,
    dry_run: bool,
    workers: HashMap<String, ManagedJailWorker>,
}

impl JailRuntimeManager {
    pub fn new(
        config_path: PathBuf,
        cfg: Arc<RwLock<AppConfig>>,
        fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
        bans: Arc<RwLock<BanRegistry>>,
        subnet_tracker: Arc<SubnetOffenseTracker>,
        metrics: Arc<DaemonMetrics>,
        dry_run: bool,
    ) -> Self {
        Self {
            config_path,
            cfg,
            fw,
            bans,
            subnet_tracker,
            metrics,
            dry_run,
            workers: HashMap::new(),
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn spawn_initial_jails(&mut self) -> usize {
        let jails_snapshot: Vec<(String, JailConfig)> = {
            let cfg_read = self.cfg.read().unwrap();
            cfg_read
                .jails
                .iter()
                .filter(|(_, j)| j.enabled)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        for (name, jail_cfg) in jails_snapshot {
            let tracker = Arc::new(SlidingWindowTracker::new(
                jail_cfg.findtime,
                jail_cfg.maxretry,
            ));
            self.spawn_worker(name, jail_cfg, tracker);
        }

        self.workers.len()
    }

    fn spawn_worker(
        &mut self,
        name: String,
        jail_cfg: JailConfig,
        tracker: Arc<SlidingWindowTracker>,
    ) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg_ref = Arc::clone(&self.cfg);
        let fw_ref = Arc::clone(&self.fw);
        let bans_ref = Arc::clone(&self.bans);
        let subnet_ref = Arc::clone(&self.subnet_tracker);
        let metrics_ref = Arc::clone(&self.metrics);
        let jail_metrics = self.metrics.jail_metrics(&name);
        let tracker_ref = Arc::clone(&tracker);
        let jail_cloned = jail_cfg.clone();
        let name_cloned = name.clone();
        let dry_run = self.dry_run;

        let handle = tokio::spawn(async move {
            run_jail_worker(
                name_cloned,
                jail_cloned,
                tracker_ref,
                cfg_ref,
                fw_ref,
                bans_ref,
                subnet_ref,
                metrics_ref,
                jail_metrics,
                shutdown_rx,
                dry_run,
            )
            .await;
        });

        self.workers.insert(
            name,
            ManagedJailWorker {
                jail_cfg,
                tracker,
                shutdown_tx,
                handle,
            },
        );
    }

    /// Validates configuration on disk and hot-reloads whitelist, recidive/subnet settings,
    /// and reconciles all jail workers without interrupting unchanged jails.
    pub fn reload_from_disk(&mut self) -> Result<ReloadSummary, String> {
        let new_cfg = AppConfig::load_from_file(&self.config_path)
            .map_err(|e| format!("Failed to parse {:?}: {}", self.config_path, e))?;
        let warnings = new_cfg.validate()?;
        Ok(self.reconcile_with_config(new_cfg, warnings))
    }

    pub fn reconcile_with_config(
        &mut self,
        new_cfg: AppConfig,
        warnings: Vec<String>,
    ) -> ReloadSummary {
        let mut started = 0usize;
        let mut updated = 0usize;
        let mut stopped = 0usize;
        let mut unchanged = 0usize;

        // 1. Stop workers that were removed or disabled
        let current_names: Vec<String> = self.workers.keys().cloned().collect();
        for name in current_names {
            let keep = new_cfg.jails.get(&name).is_some_and(|j| j.enabled);
            if !keep {
                if let Some(worker) = self.workers.remove(&name) {
                    info!("Stopping jail worker '{}'", name);
                    let _ = worker.shutdown_tx.send(true);
                    worker.handle.abort();
                    stopped += 1;
                }
            }
        }

        // 2. Update Global AppConfig first so spawned/existing workers see fresh settings
        let whitelist_count = new_cfg.whitelist.ips.len();
        let new_jails = new_cfg.jails.clone();
        {
            let mut cfg_write = self.cfg.write().unwrap();
            *cfg_write = new_cfg;
        }

        // 3. Start new jails or restart modified jails
        for (name, jail_cfg) in new_jails {
            if !jail_cfg.enabled {
                continue;
            }

            if let Some(existing) = self.workers.get(&name) {
                if existing.jail_cfg == jail_cfg {
                    unchanged += 1;
                    continue;
                }
            }

            if let Some(old_worker) = self.workers.remove(&name) {
                info!(
                    "Restarting jail worker '{}' with updated configuration",
                    name
                );
                let _ = old_worker.shutdown_tx.send(true);
                old_worker.handle.abort();

                let tracker = if old_worker.jail_cfg.findtime == jail_cfg.findtime
                    && old_worker.jail_cfg.maxretry == jail_cfg.maxretry
                {
                    old_worker.tracker
                } else {
                    Arc::new(SlidingWindowTracker::new(
                        jail_cfg.findtime,
                        jail_cfg.maxretry,
                    ))
                };
                self.spawn_worker(name, jail_cfg, tracker);
                updated += 1;
            } else {
                let tracker = Arc::new(SlidingWindowTracker::new(
                    jail_cfg.findtime,
                    jail_cfg.maxretry,
                ));
                self.spawn_worker(name, jail_cfg, tracker);
                started += 1;
            }
        }

        self.metrics
            .config_reloads_total
            .fetch_add(1, Ordering::Relaxed);

        ReloadSummary {
            active_jails: self.workers.len(),
            started,
            updated,
            stopped,
            unchanged,
            whitelist_count,
            warnings,
        }
    }

    pub fn reset_ip_strikes(&self, ip: &IpAddr) {
        for worker in self.workers.values() {
            worker.tracker.reset_ip(ip);
        }
        self.subnet_tracker.remove_ip(ip);
    }

    pub fn reset_subnet_strikes(&self, subnet: &IpSubnet) {
        let now = SlidingWindowTracker::current_timestamp();
        for worker in self.workers.values() {
            for (ip, _) in worker.tracker.list_active_strikes_at(now) {
                if subnet.contains(ip) {
                    worker.tracker.reset_ip(&ip);
                }
            }
        }
        self.subnet_tracker.remove_subnet(subnet);
    }

    pub fn snapshot_strikes(&self, jail_filter: Option<&str>) -> Vec<JailStrikeSnapshot> {
        let now = SlidingWindowTracker::current_timestamp();
        let mut results = Vec::new();
        for (name, worker) in &self.workers {
            if let Some(filter) = jail_filter {
                if !filter.is_empty() && !name.eq_ignore_ascii_case(filter) {
                    continue;
                }
            }
            for (ip, history) in worker.tracker.list_active_strikes_at(now) {
                results.push(JailStrikeSnapshot {
                    jail: name.clone(),
                    ip,
                    history,
                    maxretry: worker.jail_cfg.maxretry,
                    findtime: worker.jail_cfg.findtime,
                });
            }
        }
        results.sort_by(|a, b| {
            b.history
                .strikes
                .cmp(&a.history.strikes)
                .then_with(|| b.history.last_seen.cmp(&a.history.last_seen))
                .then_with(|| a.jail.cmp(&b.jail))
        });
        results
    }

    pub fn check_ip_strikes(&self, ip: &IpAddr) -> Vec<JailStrikeSnapshot> {
        let now = SlidingWindowTracker::current_timestamp();
        let mut list = Vec::new();
        for (name, worker) in &self.workers {
            if let Some(history) = worker.tracker.get_active_strikes_at(ip, now) {
                list.push(JailStrikeSnapshot {
                    jail: name.clone(),
                    ip: *ip,
                    history,
                    maxretry: worker.jail_cfg.maxretry,
                    findtime: worker.jail_cfg.findtime,
                });
            }
        }
        list.sort_by(|a, b| a.jail.cmp(&b.jail));
        list
    }

    pub fn tracked_counts_by_jail(&self) -> Vec<(String, usize)> {
        let now = SlidingWindowTracker::current_timestamp();
        let mut counts: Vec<(String, usize)> = self
            .workers
            .iter()
            .map(|(name, w)| (name.clone(), w.tracker.active_count_at(now)))
            .collect();
        counts.sort_by(|a, b| a.0.cmp(&b.0));
        counts
    }

    pub fn shutdown_all(&mut self) {
        for (_, worker) in self.workers.drain() {
            let _ = worker.shutdown_tx.send(true);
            worker.handle.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_jail_worker(
    name: String,
    jail: JailConfig,
    tracker: Arc<SlidingWindowTracker>,
    cfg: Arc<RwLock<AppConfig>>,
    fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
    bans: Arc<RwLock<BanRegistry>>,
    subnet_tracker: Arc<SubnetOffenseTracker>,
    metrics: Arc<DaemonMetrics>,
    jail_metrics: Arc<JailMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    dry_run: bool,
) {
    info!(
        "Starting jail '{}' monitoring '{}' (mode: {})",
        name, jail.log_path, jail.mode
    );

    let matcher = match PatternMatcher::new(&jail.patterns) {
        Ok(m) => m,
        Err(e) => {
            error!("Failed to compile patterns for jail '{}': {}", name, e);
            return;
        }
    };

    let mut prune_interval = tokio::time::interval(Duration::from_secs(60));
    prune_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = prune_interval.tick().await;

    if jail.mode == "journald" {
        let mut journal = JournalWatcher::new(&jail.log_path);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = prune_interval.tick() => {
                    let now = SlidingWindowTracker::current_timestamp();
                    tracker.prune_expired_at(now);
                    let window = cfg.read().unwrap().subnet_ban.window;
                    subnet_tracker.prune_expired(now, window);
                }
                res = journal.wait_and_drain(|line| {
                    process_line_event(
                        &name,
                        line,
                        &matcher,
                        &tracker,
                        &cfg,
                        &jail,
                        &fw,
                        &bans,
                        &subnet_tracker,
                        &metrics,
                        &jail_metrics,
                        dry_run,
                    );
                }) => {
                    if let Err(e) = res {
                        warn!("Journal watcher error on jail '{}': {}", name, e);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    } else {
        let mut inotify = match InotifyWatcher::new(&jail.log_path, true) {
            Ok(w) => w,
            Err(e) => {
                error!(
                    "Failed to initialize inotify watcher for jail '{}' ({}): {}",
                    name, jail.log_path, e
                );
                return;
            }
        };

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = prune_interval.tick() => {
                    let now = SlidingWindowTracker::current_timestamp();
                    tracker.prune_expired_at(now);
                    let window = cfg.read().unwrap().subnet_ban.window;
                    subnet_tracker.prune_expired(now, window);
                }
                res = inotify.wait_and_drain(|line| {
                    process_line_event(
                        &name,
                        line,
                        &matcher,
                        &tracker,
                        &cfg,
                        &jail,
                        &fw,
                        &bans,
                        &subnet_tracker,
                        &metrics,
                        &jail_metrics,
                        dry_run,
                    );
                }) => {
                    if let Err(e) = res {
                        warn!("Inotify error on jail '{}' ({}): {}", name, jail.log_path, e);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn process_line_event(
    jail_name: &str,
    line: &[u8],
    matcher: &PatternMatcher,
    tracker: &SlidingWindowTracker,
    cfg_arc: &Arc<RwLock<AppConfig>>,
    jail: &JailConfig,
    fw: &Arc<Mutex<Box<dyn FirewallBackend>>>,
    bans: &Arc<RwLock<BanRegistry>>,
    subnet_tracker: &Arc<SubnetOffenseTracker>,
    metrics: &Arc<DaemonMetrics>,
    jail_metrics: &Arc<JailMetrics>,
    dry_run: bool,
) {
    metrics.lines_scanned_total.fetch_add(1, Ordering::Relaxed);
    jail_metrics.inc_lines();

    if !matcher.is_match(line) {
        return;
    }

    metrics
        .pattern_matches_total
        .fetch_add(1, Ordering::Relaxed);
    jail_metrics.inc_matches();

    let ip = match IpParser::extract_ip_from_bytes(line) {
        Some(ip) => ip,
        None => return,
    };

    let now = SlidingWindowTracker::current_timestamp();

    // Deduplicate: skip redundant strike evaluation & kernel writes if IP or its subnet is already banned
    if bans.read().unwrap().is_ip_or_subnet_banned(ip, now) {
        metrics
            .already_banned_skipped_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let result = {
        let cfg = cfg_arc.read().unwrap();
        tracker.evaluate_strike(ip, now, |target_ip| cfg.is_ip_whitelisted(target_ip))
    };

    match result {
        StrikeResult::Whitelisted => {
            metrics
                .whitelisted_ignored_total
                .fetch_add(1, Ordering::Relaxed);
        }
        StrikeResult::Recorded { strikes } => {
            metrics
                .strikes_recorded_total
                .fetch_add(1, Ordering::Relaxed);
            jail_metrics.inc_strikes();
            info!(
                "Jail '{}': Strike {}/{} for IP {}",
                jail_name, strikes, jail.maxretry, ip
            );
        }
        StrikeResult::BanTriggered { strikes } => {
            metrics
                .strikes_recorded_total
                .fetch_add(1, Ordering::Relaxed);
            jail_metrics.inc_strikes();

            // Clear strike window immediately so unbanning or expiry starts from a clean slate
            tracker.reset_ip(&ip);

            let (recidive_enabled, recidive_cfg, subnet_enabled, subnet_cfg) = {
                let cfg = cfg_arc.read().unwrap();
                (
                    cfg.is_recidive_enabled_for(jail),
                    cfg.recidive.clone(),
                    cfg.is_subnet_ban_enabled_for(jail),
                    cfg.subnet_ban.clone(),
                )
            };

            let (effective_bantime, offense_count, escalated) = bans
                .read()
                .unwrap()
                .evaluate_recidive_at(ip, jail.bantime, recidive_enabled, &recidive_cfg, now);

            if escalated {
                metrics
                    .recidive_escalations_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    "🚨 Jail '{}': Progressive recidive escalation (offense #{}) for IP {} -> bantime: {}",
                    jail_name,
                    offense_count,
                    ip,
                    if effective_bantime == 0 {
                        "Permanent".to_string()
                    } else {
                        format!("{}s", effective_bantime)
                    }
                );
            } else {
                warn!(
                    "🚨 Jail '{}': Triggering ban for IP {} (strikes: {}, bantime: {}s)",
                    jail_name, ip, strikes, effective_bantime
                );
            }

            let ban_applied = if !dry_run {
                let mut fw_lock = fw.lock().unwrap();
                match fw_lock.ban_ip(ip, effective_bantime) {
                    Ok(()) => {
                        info!("Successfully banned IP {} in kernel firewall", ip);
                        true
                    }
                    Err(e) => {
                        error!("Failed to ban IP {} via firewall: {}", ip, e);
                        false
                    }
                }
            } else {
                info!(
                    "[DRY-RUN] Would ban IP {} for {}s (offense #{})",
                    ip, effective_bantime, offense_count
                );
                true
            };

            if ban_applied {
                bans.read().unwrap().record_ban_with_offense_at(
                    ip,
                    jail_name,
                    effective_bantime,
                    offense_count,
                    now,
                );
                metrics.bans_triggered_total.fetch_add(1, Ordering::Relaxed);
                jail_metrics.inc_bans();

                // Evaluate distributed botnet Subnet Banning (/24 IPv4 & /64 IPv6)
                if subnet_enabled {
                    if let Some((subnet, distinct_ips)) = subnet_tracker.record_offender(
                        ip,
                        now,
                        subnet_cfg.ipv4_prefix,
                        subnet_cfg.ipv6_prefix,
                        subnet_cfg.window,
                        subnet_cfg.threshold,
                    ) {
                        let overlaps_whitelist =
                            cfg_arc.read().unwrap().subnet_overlaps_whitelist(subnet);
                        if overlaps_whitelist {
                            warn!(
                                "Skipping subnet ban for {} (overlaps with whitelisted IP/range)",
                                subnet
                            );
                        } else {
                            warn!(
                                "🛡️ Jail '{}': Escalating to CIDR SUBNET BAN {} ({} distinct IPs in {}s, bantime: {}s)",
                                jail_name, subnet, distinct_ips, subnet_cfg.window, subnet_cfg.bantime
                            );
                            let sub_ok = if !dry_run {
                                let mut fw_lock = fw.lock().unwrap();
                                match fw_lock.ban_subnet(subnet, subnet_cfg.bantime) {
                                    Ok(()) => true,
                                    Err(e) => {
                                        error!(
                                            "Failed to ban subnet {} via firewall: {}",
                                            subnet, e
                                        );
                                        false
                                    }
                                }
                            } else {
                                info!(
                                    "[DRY-RUN] Would ban subnet {} for {}s",
                                    subnet, subnet_cfg.bantime
                                );
                                true
                            };

                            if sub_ok {
                                bans.read().unwrap().record_subnet_ban_at(
                                    subnet,
                                    jail_name,
                                    subnet_cfg.bantime,
                                    distinct_ips,
                                    now,
                                );
                                metrics
                                    .subnet_bans_triggered_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }
    }
}
