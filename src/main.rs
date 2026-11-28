use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn, Level};
use tracing_subscriber::FmtSubscriber;

use bannix::c_ffi::KernelProbeBridge;
use bannix::config::AppConfig;
use bannix::engine::ban_registry::BanRegistry;
use bannix::engine::metrics::DaemonMetrics;
use bannix::engine::tracker::SubnetOffenseTracker;
use bannix::firewall::{self, FirewallBackend};
use bannix::ipc::IpcContext;
use bannix::runtime::JailRuntimeManager;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let mut config_path = PathBuf::from("config/bannix.toml");
    let mut custom_socket: Option<String> = None;
    let mut dry_run = false;
    let mut test_config_only = false;
    let mut json_output = false;
    let mut subcommand: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "status" | "ping" | "reload" | "metrics" => {
                subcommand = Some(args[i].clone());
            }
            "unban" | "ban" | "check-ip" | "check" => {
                subcommand = Some(args[i].clone());
                while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    sub_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            "list" | "banned" | "bans" | "jails" | "strikes" => {
                subcommand = Some(args[i].clone());
                while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    sub_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            "-j" | "--json" => {
                json_output = true;
            }
            "-s" | "--socket" => {
                if i + 1 < args.len() {
                    custom_socket = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "-c" | "--config" => {
                if i + 1 < args.len() {
                    config_path = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--dry-run" => {
                dry_run = true;
            }
            "--test-config" => {
                test_config_only = true;
            }
            "-v" | "--version" => {
                println!("bannix v{}", VERSION);
                return Ok(());
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            unknown => {
                eprintln!("Unknown option or command: {}", unknown);
                print_help();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    // Handle CLI Subcommands via IPC socket
    if let Some(cmd) = subcommand {
        let sock_path = match bannix::ipc::find_socket_path(custom_socket.as_deref()) {
            Some(p) => p,
            None => {
                eprintln!("Error: Cannot connect to bannix daemon. No active socket found.");
                eprintln!(
                    "Is bannix daemon running? (checked: {})",
                    bannix::ipc::FALLBACK_SOCKETS.join(", ")
                );
                std::process::exit(1);
            }
        };

        let request = match cmd.as_str() {
            "status" => "STATUS".to_string(),
            "ping" => "PING".to_string(),
            "reload" => "RELOAD".to_string(),
            "metrics" => "METRICS".to_string(),
            "list" => {
                let first = sub_args.first().map(|s| s.as_str());
                if first == Some("banned") || first == Some("bans") {
                    let jail = sub_args.get(1).map(|s| s.as_str()).unwrap_or("");
                    if json_output {
                        format!("BANNED_JSON {}", jail).trim().to_string()
                    } else {
                        format!("BANNED {}", jail).trim().to_string()
                    }
                } else if first == Some("jails") {
                    let jail = sub_args.get(1).map(|s| s.as_str()).unwrap_or("");
                    if json_output {
                        format!("LIST_JSON {}", jail).trim().to_string()
                    } else {
                        format!("LIST {}", jail).trim().to_string()
                    }
                } else if first == Some("strikes") {
                    let jail = sub_args.get(1).map(|s| s.as_str()).unwrap_or("");
                    if json_output {
                        format!("STRIKES_JSON {}", jail).trim().to_string()
                    } else {
                        format!("STRIKES {}", jail).trim().to_string()
                    }
                } else {
                    let jail = first.unwrap_or("");
                    if json_output {
                        format!("LIST_JSON {}", jail).trim().to_string()
                    } else {
                        format!("LIST {}", jail).trim().to_string()
                    }
                }
            }
            "banned" | "bans" => {
                let jail = sub_args.first().map(|s| s.as_str()).unwrap_or("");
                if json_output {
                    format!("BANNED_JSON {}", jail).trim().to_string()
                } else {
                    format!("BANNED {}", jail).trim().to_string()
                }
            }
            "jails" => {
                let jail = sub_args.first().map(|s| s.as_str()).unwrap_or("");
                if json_output {
                    format!("LIST_JSON {}", jail).trim().to_string()
                } else {
                    format!("LIST {}", jail).trim().to_string()
                }
            }
            "strikes" => {
                let jail = sub_args.first().map(|s| s.as_str()).unwrap_or("");
                if json_output {
                    format!("STRIKES_JSON {}", jail).trim().to_string()
                } else {
                    format!("STRIKES {}", jail).trim().to_string()
                }
            }
            "check-ip" | "check" => {
                if sub_args.is_empty() {
                    eprintln!("Error: Missing IP address to inspect.");
                    eprintln!("Usage: bannix check-ip <IP> [--json]");
                    std::process::exit(1);
                }
                if json_output {
                    format!("CHECK_IP_JSON {}", sub_args[0])
                } else {
                    format!("CHECK_IP {}", sub_args[0])
                }
            }
            "unban" => {
                if sub_args.is_empty() {
                    eprintln!("Error: Missing IP address or CIDR to unban.");
                    eprintln!("Usage: bannix unban <IP|CIDR>");
                    std::process::exit(1);
                }
                format!("UNBAN {}", sub_args[0])
            }
            "ban" => {
                if sub_args.is_empty() {
                    eprintln!("Error: Missing IP address or CIDR to ban.");
                    eprintln!("Usage: bannix ban <IP|CIDR> [SECONDS]");
                    std::process::exit(1);
                }
                let timeout = sub_args.get(1).map(|s| s.as_str()).unwrap_or("3600");
                format!("BAN {} {}", sub_args[0], timeout)
            }
            _ => unreachable!(),
        };

        match bannix::ipc::send_command(&sock_path, &request).await {
            Ok(resp) => {
                print!("{}", resp);
                if resp.starts_with("ERROR:") {
                    std::process::exit(1);
                }
                return Ok(());
            }
            Err(e) => {
                eprintln!("Error communicating with daemon at {:?}: {}", sock_path, e);
                std::process::exit(1);
            }
        }
    }

    if !config_path.exists() && PathBuf::from("/etc/bannix/bannix.toml").exists() {
        config_path = PathBuf::from("/etc/bannix/bannix.toml");
    }

    // --test-config Mode
    if test_config_only {
        return run_config_test(&config_path);
    }

    println!("Starting bannix v{} (Ultra-Lightweight IPS)...", VERSION);
    if dry_run {
        println!("⚠️ Running in DRY-RUN mode. No firewall rules will be applied.");
    }

    let cfg = match AppConfig::load_from_file(&config_path) {
        Ok(c) => {
            if let Err(err) = c.validate() {
                eprintln!(
                    "Error validating configuration {:?}: {}",
                    config_path, err
                );
                std::process::exit(1);
            }
            println!("Loaded configuration from {:?}", config_path);
            c
        }
        Err(e) => {
            eprintln!("Error loading configuration from {:?}: {}", config_path, e);
            std::process::exit(1);
        }
    };

    let log_level = match cfg.daemon.log_level.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "warn" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    };

    let subscriber = FmtSubscriber::builder().with_max_level(log_level).finish();
    let _ = tracing::subscriber::set_global_default(subscriber);

    let kernel_ver =
        KernelProbeBridge::get_kernel_release().unwrap_or_else(|| "unknown".to_string());
    let host_env = KernelProbeBridge::detect_env();
    let has_net_admin = KernelProbeBridge::has_net_admin();

    info!(
        "bannix daemon initialized (kernel: {}, env: {}, cap_net_admin: {}, log_level: {}, backend: {}, dry_run: {})",
        kernel_ver, host_env, has_net_admin, cfg.daemon.log_level, cfg.daemon.backend, dry_run
    );

    if !dry_run && !has_net_admin {
        warn!(
            "Process lacks CAP_NET_ADMIN capability; kernel firewall operations may fail unless granted."
        );
    }

    // Initialize Firewall Backend
    let mut fw = firewall::detect_backend(&cfg.daemon.backend, &cfg.daemon.table_name);
    info!("Firewall backend selected: {}", fw.name());

    if !dry_run {
        fw.init()?;
    } else {
        info!("[DRY-RUN] Firewall initialization skipped.");
    }

    let bans_arc = Arc::new(RwLock::new(BanRegistry::new()));
    let state_file = BanRegistry::default_state_path();
    let loaded_count = bans_arc
        .read()
        .unwrap()
        .load_from_file(&state_file)
        .unwrap_or(0);
    if loaded_count > 0 {
        info!(
            "Loaded {} active ban/subnet entry(s) from persistent state file",
            loaded_count
        );
        if !dry_run {
            let now = BanRegistry::current_timestamp();
            let loaded_ips = bans_arc.read().unwrap().list_active(None);
            for ban in loaded_ips {
                let remaining = ban.remaining_secs(now).unwrap_or(0);
                if let Err(e) = fw.ban_ip(ban.ip, remaining) {
                    warn!(
                        "Failed to restore persistent ban for IP {} to firewall: {}",
                        ban.ip, e
                    );
                }
            }
            let loaded_subnets = bans_arc.read().unwrap().list_active_subnets(None);
            for sub in loaded_subnets {
                let remaining = sub.remaining_secs(now).unwrap_or(0);
                if let Err(e) = fw.ban_subnet(sub.subnet, remaining) {
                    warn!(
                        "Failed to restore persistent subnet ban {} to firewall: {}",
                        sub.subnet, e
                    );
                }
            }
        }
    }
    if !dry_run {
        let kernel_bans = fw.list_banned();
        let kernel_subnets = fw.list_banned_subnets();
        let reg = bans_arc.read().unwrap();
        reg.sync_with_kernel(&kernel_bans);
        reg.sync_subnets_with_kernel(&kernel_subnets);
        let _ = reg.save_to_file(&state_file);
    }

    let firewall_arc: Arc<Mutex<Box<dyn FirewallBackend>>> = Arc::new(Mutex::new(fw));
    let cfg_arc = Arc::new(RwLock::new(cfg));
    let subnet_tracker_arc = Arc::new(SubnetOffenseTracker::new());
    let metrics_arc = Arc::new(DaemonMetrics::new());

    // Launch Jail Runtime Manager (supports live SIGHUP & IPC hot-reload)
    let mut manager = JailRuntimeManager::new(
        config_path.clone(),
        Arc::clone(&cfg_arc),
        Arc::clone(&firewall_arc),
        Arc::clone(&bans_arc),
        Arc::clone(&subnet_tracker_arc),
        Arc::clone(&metrics_arc),
        dry_run,
    );
    let active_jails = manager.spawn_initial_jails();
    info!(
        "All active jails launched (total: {}). Daemon listening for attacks.",
        active_jails
    );
    let runtime_arc = Arc::new(Mutex::new(manager));

    // Spawn Debounced Persistent State Flusher (caps disk writes during massive botnet floods)
    let bans_flush_ref = Arc::clone(&bans_arc);
    let metrics_flush_ref = Arc::clone(&metrics_arc);
    let state_file_flush = state_file.clone();
    let flusher_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Ok(true) = bans_flush_ref.read().unwrap().flush_if_dirty(&state_file_flush) {
                metrics_flush_ref
                    .state_flushes_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // Start IPC Control Socket Server
    let socket_path = bannix::ipc::resolve_socket_path(&cfg_arc.read().unwrap().daemon.socket_path);
    let start_time = Instant::now();
    let socket_path_cloned = socket_path.clone();
    let ipc_ctx = IpcContext {
        cfg: Arc::clone(&cfg_arc),
        fw: Arc::clone(&firewall_arc),
        bans: Arc::clone(&bans_arc),
        metrics: Arc::clone(&metrics_arc),
        runtime: Some(Arc::clone(&runtime_arc)),
        start_time,
    };

    let ipc_handle = tokio::spawn(async move {
        if let Err(e) = bannix::ipc::run_ipc_server_with_context(socket_path_cloned, ipc_ctx).await
        {
            error!("Failed to run IPC server: {}", e);
        }
    });

    // Unix Signals: SIGINT, SIGTERM, SIGHUP
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received SIGINT (Ctrl+C). Shutting down bannix daemon...");
                break;
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM. Shutting down bannix daemon...");
                break;
            }
            _ = sighup.recv() => {
                info!("Received SIGHUP. Reloading configuration & reconciling jail workers from {:?}...", config_path);
                let reload_res = runtime_arc.lock().unwrap().reload_from_disk();
                match reload_res {
                    Ok(summary) => {
                        for w in &summary.warnings {
                            warn!("Config reload warning: {}", w);
                        }
                        info!(
                            "Configuration hot-reloaded! Active jails: {} (started: {}, updated: {}, stopped: {}, unchanged: {}), whitelist: {} entries",
                            summary.active_jails,
                            summary.started,
                            summary.updated,
                            summary.stopped,
                            summary.unchanged,
                            summary.whitelist_count
                        );
                    }
                    Err(e) => {
                        error!("Failed to reload configuration: {}. Retaining previous configuration & workers.", e);
                    }
                }
            }
        }
    }

    // Stop workers, flusher, and IPC server cleanly
    runtime_arc.lock().unwrap().shutdown_all();
    flusher_handle.abort();
    ipc_handle.abort();

    // Cleanup IPC socket
    let _ = std::fs::remove_file(&socket_path);

    // Final atomic save of persistent ban state
    if bans_arc.read().unwrap().save_to_file(&state_file).is_ok() {
        metrics_arc
            .state_flushes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // Cleanup on exit if configured
    let purge_on_exit = cfg_arc.read().unwrap().daemon.purge_on_exit;
    if purge_on_exit && !dry_run {
        info!("Purging firewall table upon exit as configured by purge_on_exit = true");
        let mut fw_lock = firewall_arc.lock().unwrap();
        let _ = fw_lock.cleanup();
    } else if !dry_run {
        info!("Retaining active kernel firewall bans (purge_on_exit = false)");
    }

    info!("bannix daemon exited cleanly.");
    Ok(())
}

fn print_help() {
    println!(
        "bannix v{} - Ultra-Lightweight Intrusion Prevention System",
        VERSION
    );
    println!("Usage: bannix [COMMAND] [OPTIONS]");
    println!();
    println!("Commands:");
    println!("  status                 Show daemon status, uptime, backend, policies, and active jails");
    println!("  list [JAIL]            List configured jails, status, and ban counts (or details of a jail)");
    println!("  banned [JAIL]          List all currently banned IPs and CIDR subnets");
    println!("  strikes [JAIL]         List offending IPs currently accumulating strikes");
    println!("  check-ip <IP>          Inspect whitelist, ban, subnet ban, strike, and recidive state for an IP");
    println!("  reload                 Hot-reload configuration and reconcile jail workers via IPC");
    println!("  metrics                Export daemon and per-jail metrics in Prometheus exposition format");
    println!("  unban <IP|CIDR>        Manually unban an IP or subnet and reset its strike/recidive history");
    println!("  ban <IP|CIDR> [SECS]   Manually ban an IP or CIDR subnet (default: 3600 seconds)");
    println!("  ping                   Test connectivity to running bannix daemon");
    println!();
    println!("Options:");
    println!("  -c, --config <PATH>    Path to configuration file (default: config/bannix.toml)");
    println!(
        "  -s, --socket <PATH>    Path to IPC control socket (default: /run/bannix/bannix.sock)"
    );
    println!("  -j, --json             Output in JSON format (for list, banned, strikes, check-ip)");
    println!("      --dry-run          Simulate attacks and rate-limiting without modifying kernel firewall");
    println!("      --test-config      Validate syntax and semantics of configuration and exit");
    println!("  -v, --version          Show version information");
    println!("  -h, --help             Show help information");
}

fn run_config_test(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    println!("Validating bannix configuration from {:?}...", path);
    let cfg = match AppConfig::load_from_file(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("❌ Configuration validation FAILED: {}", e);
            std::process::exit(1);
        }
    };

    let warnings = match cfg.validate() {
        Ok(w) => w,
        Err(err) => {
            eprintln!("❌ Configuration validation FAILED: {}", err);
            std::process::exit(1);
        }
    };

    for w in &warnings {
        eprintln!("⚠️ Warning: {}", w);
    }

    println!("  ✓ TOML syntax and structure: Valid");
    println!(
        "  ✓ Daemon backend: '{}', table: '{}', log_level: '{}'",
        cfg.daemon.backend, cfg.daemon.table_name, cfg.daemon.log_level
    );
    println!(
        "  ✓ Whitelist entries: {} validated",
        cfg.whitelist.ips.len()
    );
    println!(
        "  ✓ Protection policies: recidive={} (window: {}s, mult: {}x), subnet_ban={} (v4:/{}, v6:/{}, threshold: {})",
        cfg.recidive.enabled,
        cfg.recidive.window,
        cfg.recidive.multiplier,
        cfg.subnet_ban.enabled,
        cfg.subnet_ban.ipv4_prefix,
        cfg.subnet_ban.ipv6_prefix,
        cfg.subnet_ban.threshold
    );
    println!(
        "  ✓ Jails configured: {} (compiled DFA pattern engines successfully)",
        cfg.jails.len()
    );

    println!("\n✅ Configuration syntax and logic are completely VALID!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_present() {
        assert!(!VERSION.is_empty());
    }
}
