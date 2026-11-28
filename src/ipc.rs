use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info};

use crate::config::AppConfig;
use crate::engine::metrics::DaemonMetrics;
use crate::engine::BanRegistry;
use crate::firewall::{FirewallBackend, IpSubnet};
use crate::runtime::JailRuntimeManager;

const MAX_IPC_COMMAND_BYTES: usize = 4096;
const MAX_IPC_CONNECTIONS: usize = 64;

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub const DEFAULT_SOCKET: &str = "/run/bannix/bannix.sock";
pub const FALLBACK_SOCKETS: &[&str] = &[
    "/run/bannix/bannix.sock",
    "/run/bannix.sock",
    "/tmp/bannix.sock",
];

#[derive(Clone)]
pub struct IpcContext {
    pub cfg: Arc<RwLock<AppConfig>>,
    pub fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
    pub bans: Arc<RwLock<BanRegistry>>,
    pub metrics: Arc<DaemonMetrics>,
    pub runtime: Option<Arc<Mutex<JailRuntimeManager>>>,
    pub start_time: Instant,
}

impl IpcContext {
    pub fn basic(
        cfg: Arc<RwLock<AppConfig>>,
        fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
        bans: Arc<RwLock<BanRegistry>>,
        start_time: Instant,
    ) -> Self {
        Self {
            cfg,
            fw,
            bans,
            metrics: Arc::new(DaemonMetrics::new()),
            runtime: None,
            start_time,
        }
    }
}

pub fn resolve_socket_path(preferred: &str) -> PathBuf {
    let p = Path::new(preferred);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_ok() {
            return p.to_path_buf();
        }
    }
    if Path::new("/run").is_dir()
        && fs::metadata("/run")
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false)
    {
        PathBuf::from("/run/bannix.sock")
    } else {
        PathBuf::from("/tmp/bannix.sock")
    }
}

pub fn find_socket_path(custom: Option<&str>) -> Option<PathBuf> {
    if let Some(c) = custom {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    for candidate in FALLBACK_SOCKETS {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn valid_ipc_line(line: &str) -> bool {
    line.len() <= MAX_IPC_COMMAND_BYTES && line.ends_with('\n')
}

pub async fn send_command(socket_path: &Path, command: &str) -> Result<String, std::io::Error> {
    let mut stream = UnixStream::connect(socket_path).await?;
    stream.write_all(command.as_bytes()).await?;
    if !command.ends_with('\n') {
        stream.write_all(b"\n").await?;
    }
    stream.shutdown().await?;

    let mut response = String::new();
    let mut reader = TokioBufReader::new(stream);
    reader.read_to_string(&mut response).await?;
    Ok(response)
}

pub async fn run_ipc_server(
    socket_path: PathBuf,
    cfg: Arc<RwLock<AppConfig>>,
    fw: Arc<Mutex<Box<dyn FirewallBackend>>>,
    bans: Arc<RwLock<BanRegistry>>,
    start_time: Instant,
) -> Result<(), std::io::Error> {
    let ctx = IpcContext::basic(cfg, fw, bans, start_time);
    run_ipc_server_with_context(socket_path, ctx).await
}

pub async fn run_ipc_server_with_context(
    socket_path: PathBuf,
    ctx: IpcContext,
) -> Result<(), std::io::Error> {
    if let Some(parent) = socket_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(metadata) = fs::symlink_metadata(&socket_path) {
        if !metadata.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "refusing to replace a non-socket IPC path",
            ));
        }
        fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))?;
    info!("IPC control socket listening at {:?}", socket_path);
    let active_connections = Arc::new(AtomicUsize::new(0));

    loop {
        match listener.accept().await {
            Ok((mut stream, _)) => {
                if active_connections.fetch_add(1, Ordering::Relaxed) >= MAX_IPC_CONNECTIONS {
                    active_connections.fetch_sub(1, Ordering::Relaxed);
                    let _ = stream.shutdown().await;
                    continue;
                }
                let ctx_cloned = ctx.clone();
                let active = Arc::clone(&active_connections);

                tokio::spawn(async move {
                    let _guard = ConnectionGuard(active);
                    let (reader, mut writer) = stream.split();
                    let buf_reader = TokioBufReader::new(reader);
                    let mut line = String::new();
                    let result = tokio::time::timeout(
                        Duration::from_secs(5),
                        buf_reader
                            .take((MAX_IPC_COMMAND_BYTES + 1) as u64)
                            .read_line(&mut line),
                    )
                    .await;
                    if let Ok(Ok(_)) = result {
                        if valid_ipc_line(&line) {
                            let response =
                                handle_ipc_command_with_context(line.trim(), &ctx_cloned);
                            let _ = writer.write_all(response.as_bytes()).await;
                        } else {
                            let _ = writer
                                .write_all(b"ERROR: Invalid or oversized IPC command\n")
                                .await;
                        }
                    }
                    let _ = writer.shutdown().await;
                });
            }
            Err(e) => {
                debug!("IPC accept error: {}", e);
            }
        }
    }
}

pub fn handle_ipc_command(
    cmd: &str,
    cfg: &Arc<RwLock<AppConfig>>,
    fw: &Arc<Mutex<Box<dyn FirewallBackend>>>,
    bans: &Arc<RwLock<BanRegistry>>,
    start_time: Instant,
) -> String {
    let ctx = IpcContext::basic(
        Arc::clone(cfg),
        Arc::clone(fw),
        Arc::clone(bans),
        start_time,
    );
    handle_ipc_command_with_context(cmd, &ctx)
}

pub fn handle_ipc_command_with_context(cmd: &str, ctx: &IpcContext) -> String {
    ctx.metrics
        .ipc_requests_total
        .fetch_add(1, Ordering::Relaxed);

    let trimmed = cmd.trim();
    if trimmed.eq_ignore_ascii_case("PING") {
        return "PONG\n".to_string();
    }
    if trimmed.eq_ignore_ascii_case("STATUS") {
        return format_status(ctx);
    }
    if trimmed.eq_ignore_ascii_case("RELOAD") {
        return handle_reload(ctx);
    }
    if trimmed.eq_ignore_ascii_case("METRICS") {
        return format_metrics(ctx);
    }

    if let Some(arg) = strip_cmd_prefix(trimmed, "UNBAN ") {
        return handle_unban(arg.trim(), ctx);
    }
    if let Some(arg) = strip_cmd_prefix(trimmed, "BAN ") {
        return handle_ban(arg.trim(), ctx);
    }

    if let Some(arg) = strip_cmd_prefix(trimmed, "CHECK_IP_JSON ") {
        return format_check_ip(arg.trim(), ctx, true);
    }
    if let Some(arg) = strip_cmd_prefix(trimmed, "CHECK_IP ") {
        return format_check_ip(arg.trim(), ctx, false);
    }

    if let Some(arg) = strip_cmd_word(trimmed, "STRIKES_JSON") {
        return format_strikes(opt_non_empty(arg), ctx, true);
    }
    if let Some(arg) = strip_cmd_word(trimmed, "STRIKES") {
        return format_strikes(opt_non_empty(arg), ctx, false);
    }

    if let Some(arg) = strip_cmd_word(trimmed, "LIST_JSON") {
        return format_list_jails(ctx, opt_non_empty(arg), true);
    }
    if let Some(arg) = strip_cmd_word(trimmed, "LIST") {
        return format_list_jails(ctx, opt_non_empty(arg), false);
    }

    if let Some(arg) = strip_cmd_word(trimmed, "BANNED_JSON") {
        return format_banned_ips(ctx, opt_non_empty(arg), true);
    }
    if let Some(arg) = strip_cmd_word(trimmed, "BANNED") {
        return format_banned_ips(ctx, opt_non_empty(arg), false);
    }

    "ERROR: Unknown command. Supported: status, list [jail], banned [jail], strikes [jail], check-ip <IP>, reload, metrics, unban <IP|CIDR>, ban <IP|CIDR> [seconds], ping\n".to_string()
}

fn strip_cmd_prefix<'a>(input: &'a str, prefix_upper: &str) -> Option<&'a str> {
    if input.len() < prefix_upper.len() {
        return None;
    }
    let (head, rest) = input.split_at(prefix_upper.len());
    if head.eq_ignore_ascii_case(prefix_upper) {
        Some(rest)
    } else {
        None
    }
}

fn strip_cmd_word<'a>(input: &'a str, word_upper: &str) -> Option<&'a str> {
    if input.len() < word_upper.len() {
        return None;
    }
    let (head, rest) = input.split_at(word_upper.len());
    if !head.eq_ignore_ascii_case(word_upper) {
        return None;
    }
    if rest.is_empty() {
        Some("")
    } else if rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

fn opt_non_empty(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn sync_firewall_to_registry(ctx: &IpcContext) {
    let (kernel_bans, kernel_subnets) = {
        let fw_lock = ctx.fw.lock().unwrap();
        (fw_lock.list_banned(), fw_lock.list_banned_subnets())
    };
    let registry = ctx.bans.read().unwrap();
    let changed_ips = registry.sync_with_kernel(&kernel_bans);
    let changed_subs = registry.sync_subnets_with_kernel(&kernel_subnets);
    if changed_ips || changed_subs {
        registry.mark_dirty();
    }
}

fn handle_reload(ctx: &IpcContext) -> String {
    let Some(runtime_arc) = &ctx.runtime else {
        return "ERROR: Live reload manager is not attached in standalone test mode\n".to_string();
    };

    let res = {
        let mut rt = runtime_arc.lock().unwrap();
        rt.reload_from_disk()
    };

    match res {
        Ok(summary) => {
            let mut msg = format!(
                "OK: Configuration reloaded (active jails: {}, started: {}, updated: {}, stopped: {}, unchanged: {}, whitelist: {} entries)\n",
                summary.active_jails,
                summary.started,
                summary.updated,
                summary.stopped,
                summary.unchanged,
                summary.whitelist_count
            );
            for w in summary.warnings {
                msg.push_str(&format!("WARNING: {}\n", w));
            }
            msg
        }
        Err(err) => format!("ERROR: Reload rejected: {}\n", err),
    }
}

fn handle_unban(arg: &str, ctx: &IpcContext) -> String {
    if let Some(subnet) = IpSubnet::parse_cidr(arg) {
        let fw_res = {
            let mut fw_lock = ctx.fw.lock().unwrap();
            fw_lock.unban_subnet(subnet)
        };
        return match fw_res {
            Ok(_) => {
                {
                    let reg = ctx.bans.read().unwrap();
                    reg.remove_subnet_ban(&subnet);
                    let _ = reg.flush_if_dirty(BanRegistry::default_state_path());
                }
                if let Some(rt) = &ctx.runtime {
                    rt.lock().unwrap().reset_subnet_strikes(&subnet);
                }
                ctx.metrics
                    .manual_unbans_total
                    .fetch_add(1, Ordering::Relaxed);
                format!("OK: Unbanned subnet {}\n", subnet)
            }
            Err(e) => format!("ERROR: Failed to unban subnet {}: {}\n", subnet, e),
        };
    }

    match arg.parse::<IpAddr>() {
        Ok(ip) => {
            let fw_res = {
                let mut fw_lock = ctx.fw.lock().unwrap();
                fw_lock.unban_ip(ip)
            };
            match fw_res {
                Ok(_) => {
                    {
                        let reg = ctx.bans.read().unwrap();
                        reg.remove_ban(&ip);
                        reg.reset_offense(&ip);
                        let _ = reg.flush_if_dirty(BanRegistry::default_state_path());
                    }
                    if let Some(rt) = &ctx.runtime {
                        rt.lock().unwrap().reset_ip_strikes(&ip);
                    }
                    ctx.metrics
                        .manual_unbans_total
                        .fetch_add(1, Ordering::Relaxed);
                    format!("OK: Unbanned IP {}\n", ip)
                }
                Err(e) => format!("ERROR: Failed to unban {}: {}\n", ip, e),
            }
        }
        Err(_) => format!("ERROR: Invalid IP address or CIDR '{}'\n", arg),
    }
}

fn handle_ban(arg: &str, ctx: &IpcContext) -> String {
    let parts: Vec<&str> = arg.split_whitespace().collect();
    if parts.is_empty() {
        return "ERROR: Missing IP address or CIDR\n".to_string();
    }
    let timeout = parts
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let jail = parts.get(2).copied().unwrap_or("manual");

    if let Some(subnet) = IpSubnet::parse_cidr(parts[0]) {
        let fw_res = {
            let mut fw_lock = ctx.fw.lock().unwrap();
            fw_lock.ban_subnet(subnet, timeout)
        };
        return match fw_res {
            Ok(_) => {
                let reg = ctx.bans.read().unwrap();
                reg.record_subnet_ban(subnet, jail, timeout, 1);
                let _ = reg.flush_if_dirty(BanRegistry::default_state_path());
                ctx.metrics
                    .manual_bans_total
                    .fetch_add(1, Ordering::Relaxed);
                format!(
                    "OK: Banned subnet {} for {}s (jail: {})\n",
                    subnet, timeout, jail
                )
            }
            Err(e) => format!("ERROR: Failed to ban subnet {}: {}\n", subnet, e),
        };
    }

    match parts[0].parse::<IpAddr>() {
        Ok(ip) => {
            let fw_res = {
                let mut fw_lock = ctx.fw.lock().unwrap();
                fw_lock.ban_ip(ip, timeout)
            };
            match fw_res {
                Ok(_) => {
                    let reg = ctx.bans.read().unwrap();
                    reg.record_ban(ip, jail, timeout);
                    let _ = reg.flush_if_dirty(BanRegistry::default_state_path());
                    ctx.metrics
                        .manual_bans_total
                        .fetch_add(1, Ordering::Relaxed);
                    format!("OK: Banned IP {} for {}s (jail: {})\n", ip, timeout, jail)
                }
                Err(e) => format!("ERROR: Failed to ban {}: {}\n", ip, e),
            }
        }
        Err(_) => format!("ERROR: Invalid IP address or CIDR '{}'\n", parts[0]),
    }
}

fn format_status(ctx: &IpcContext) -> String {
    sync_firewall_to_registry(ctx);

    let backend_name = ctx.fw.lock().unwrap().name();
    let cfg_read = ctx.cfg.read().unwrap();
    let registry = ctx.bans.read().unwrap();
    let uptime = ctx.start_time.elapsed().as_secs();

    let mut out = String::new();
    out.push_str(&format!("bannix daemon v{}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!("Uptime: {}s\n", uptime));
    out.push_str(&format!(
        "Backend: {} (table: {})\n",
        backend_name, cfg_read.daemon.table_name
    ));
    out.push_str(&format!(
        "Whitelisted: {} entries\n",
        cfg_read.whitelist.ips.len()
    ));
    let sub_count = registry.total_active_subnets();
    if sub_count > 0 {
        out.push_str(&format!(
            "Currently Banned: {} IP(s), {} Subnet(s)\n",
            registry.total_active(),
            sub_count
        ));
    } else {
        out.push_str(&format!(
            "Currently Banned: {} IP(s)\n",
            registry.total_active()
        ));
    }
    out.push_str(&format!(
        "Protection Policies: recidive={}, subnet_ban={}\n",
        if cfg_read.recidive.enabled {
            "enabled"
        } else {
            "disabled"
        },
        if cfg_read.subnet_ban.enabled {
            "enabled"
        } else {
            "disabled"
        }
    ));

    let mut active_jails: Vec<_> = cfg_read.jails.iter().filter(|(_, j)| j.enabled).collect();
    active_jails.sort_by_key(|(name, _)| *name);
    out.push_str(&format!("Active Jails ({}):\n", active_jails.len()));
    for (name, jail) in active_jails {
        let jail_banned = registry.count_for_jail(name);
        out.push_str(&format!(
            "  • {:<10} | log: {} | mode: {} | retry: {}/{}s | ban: {}s | banned: {}\n",
            name, jail.log_path, jail.mode, jail.maxretry, jail.findtime, jail.bantime, jail_banned
        ));
    }
    out
}

fn format_check_ip(arg: &str, ctx: &IpcContext, is_json: bool) -> String {
    let Ok(ip) = arg.parse::<IpAddr>() else {
        return format!("ERROR: Invalid IP address '{}'\n", arg);
    };

    sync_firewall_to_registry(ctx);

    let strikes = match &ctx.runtime {
        Some(rt) => rt.lock().unwrap().check_ip_strikes(&ip),
        None => Vec::new(),
    };

    let now = BanRegistry::current_timestamp();
    let cfg_read = ctx.cfg.read().unwrap();
    let registry = ctx.bans.read().unwrap();

    let whitelist_match = cfg_read.matching_whitelist_rule(ip);
    let active_ban = registry.get_active_ban(&ip, now);
    let covering_subnet = registry.find_covering_subnet_ban(ip, now);
    let offense_rec = registry.get_offense_record(&ip, cfg_read.recidive.window, now);

    if is_json {
        let wl_json = match &whitelist_match {
            Some(rule) => format!("\"{}\"", escape_json_str(rule)),
            None => "null".to_string(),
        };
        let ban_json = match &active_ban {
            Some(b) => {
                let rem = b
                    .remaining_secs(now)
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"jail\": \"{}\", \"banned_at\": {}, \"duration\": {}, \"remaining\": {}, \"offense_count\": {}}}",
                    escape_json_str(&b.jail),
                    b.banned_at,
                    b.duration_secs,
                    rem,
                    b.offense_count
                )
            }
            None => "null".to_string(),
        };
        let sub_json = match &covering_subnet {
            Some(s) => {
                let rem = s
                    .remaining_secs(now)
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"subnet\": \"{}\", \"jail\": \"{}\", \"remaining\": {}}}",
                    s.subnet,
                    escape_json_str(&s.jail),
                    rem
                )
            }
            None => "null".to_string(),
        };
        let mut strikes_json = String::from("[");
        for (idx, st) in strikes.iter().enumerate() {
            if idx > 0 {
                strikes_json.push_str(", ");
            }
            let win_rem = st
                .history
                .first_seen
                .saturating_add(st.findtime)
                .saturating_sub(now);
            strikes_json.push_str(&format!(
                "{{\"jail\": \"{}\", \"strikes\": {}, \"maxretry\": {}, \"window_remaining\": {}}}",
                escape_json_str(&st.jail),
                st.history.strikes,
                st.maxretry,
                win_rem
            ));
        }
        strikes_json.push(']');

        let offenses_cnt = offense_rec.map(|o| o.count).unwrap_or(0);
        return format!(
            "{{\"ip\": \"{}\", \"whitelisted\": {}, \"whitelist_rule\": {}, \"banned\": {}, \"ban\": {}, \"subnet_ban\": {}, \"recidive_offenses\": {}, \"strikes\": {}}}\n",
            ip,
            whitelist_match.is_some(),
            wl_json,
            active_ban.is_some() || covering_subnet.is_some(),
            ban_json,
            sub_json,
            offenses_cnt,
            strikes_json
        );
    }

    let mut out = String::new();
    out.push_str(
        "========================================================================================\n",
    );
    out.push_str(&format!(
        "                                IP Security Inspection: {}\n",
        ip
    ));
    out.push_str(
        "========================================================================================\n",
    );

    match &whitelist_match {
        Some(rule) => out.push_str(&format!("Whitelist      : PROTECTED (matched '{}')\n", rule)),
        None => out.push_str("Whitelist      : Not whitelisted\n"),
    }

    match &active_ban {
        Some(b) => {
            let rem = b
                .remaining_secs(now)
                .map(format_duration_short)
                .unwrap_or_else(|| "Permanent".to_string());
            out.push_str(&format!(
                "IP Ban Status  : BANNED in jail '{}' (offense #{}, expires: {})\n",
                b.jail, b.offense_count, rem
            ));
        }
        None => out.push_str("IP Ban Status  : Not individually banned\n"),
    }

    if let Some(sub) = &covering_subnet {
        let rem = sub
            .remaining_secs(now)
            .map(format_duration_short)
            .unwrap_or_else(|| "Permanent".to_string());
        out.push_str(&format!(
            "Subnet Ban     : BLOCKED by CIDR {} (jail: '{}', expires: {})\n",
            sub.subnet, sub.jail, rem
        ));
    } else {
        out.push_str("Subnet Ban     : None\n");
    }

    if let Some(off) = offense_rec {
        out.push_str(&format!(
            "Recidive Count : {} offense(s) (last at {} UTC)\n",
            off.count,
            format_unix_timestamp(off.last_offense_at)
        ));
    } else {
        out.push_str("Recidive Count : 0 prior offenses in window\n");
    }

    if strikes.is_empty() {
        out.push_str("Active Strikes : 0 (not currently watched in any sliding window)\n");
    } else {
        out.push_str(&format!("Active Strikes ({} jail(s)):\n", strikes.len()));
        for st in &strikes {
            let win_rem = st
                .history
                .first_seen
                .saturating_add(st.findtime)
                .saturating_sub(now);
            out.push_str(&format!(
                "  • {:<10} : {}/{} strikes (window resets in {})\n",
                st.jail,
                st.history.strikes,
                st.maxretry,
                format_duration_short(win_rem)
            ));
        }
    }
    out.push_str(
        "========================================================================================\n",
    );
    out
}

fn format_strikes(jail_filter: Option<&str>, ctx: &IpcContext, is_json: bool) -> String {
    if let Some(j) = jail_filter {
        let cfg_read = ctx.cfg.read().unwrap();
        if !cfg_read.jails.contains_key(j) {
            let mut available: Vec<_> = cfg_read.jails.keys().cloned().collect();
            available.sort();
            return format!(
                "ERROR: Jail '{}' not found. Configured jails: {}\n",
                j,
                available.join(", ")
            );
        }
    }

    let entries = match &ctx.runtime {
        Some(rt) => rt.lock().unwrap().snapshot_strikes(jail_filter),
        None => Vec::new(),
    };
    let now = BanRegistry::current_timestamp();

    if is_json {
        let mut json = format!("{{\"total\": {}, \"strikes\": [", entries.len());
        for (i, st) in entries.iter().enumerate() {
            if i > 0 {
                json.push_str(", ");
            }
            let win_rem = st
                .history
                .first_seen
                .saturating_add(st.findtime)
                .saturating_sub(now);
            json.push_str(&format!(
                "{{\"ip\": \"{}\", \"jail\": \"{}\", \"strikes\": {}, \"maxretry\": {}, \"first_seen\": {}, \"last_seen\": {}, \"window_remaining\": {}}}",
                st.ip,
                escape_json_str(&st.jail),
                st.history.strikes,
                st.maxretry,
                st.history.first_seen,
                st.history.last_seen,
                win_rem
            ));
        }
        json.push_str("]}\n");
        return json;
    }

    let mut out = String::new();
    out.push_str(
        "========================================================================================\n",
    );
    if let Some(j) = jail_filter {
        out.push_str(&format!(
            "                                bannix Active Strikes ({})\n",
            j
        ));
    } else {
        out.push_str(
            "                                  bannix Active Strikes                                 \n",
        );
    }
    out.push_str(
        "========================================================================================\n",
    );

    if entries.is_empty() {
        out.push_str("No IP addresses are currently accumulating strikes.\n");
    } else {
        out.push_str(&format!(
            "{:<22} {:<10} {:<10} {:<21} {:<16}\n",
            "IP ADDRESS", "JAIL", "STRIKES", "LAST SEEN (UTC)", "WINDOW RESETS"
        ));
        out.push_str(&format!("{}\n", "-".repeat(88)));
        for st in &entries {
            let win_rem = st
                .history
                .first_seen
                .saturating_add(st.findtime)
                .saturating_sub(now);
            out.push_str(&format!(
                "{:<22} {:<10} {:<10} {:<21} {:<16}\n",
                st.ip.to_string(),
                st.jail,
                format!("{}/{}", st.history.strikes, st.maxretry),
                format_unix_timestamp(st.history.last_seen),
                format_duration_short(win_rem)
            ));
        }
        out.push_str(&format!("{}\n", "-".repeat(88)));
    }
    out.push_str(&format!("Total Watched Offenders: {} IP(s)\n", entries.len()));
    out.push_str(
        "========================================================================================\n",
    );
    out
}

fn format_metrics(ctx: &IpcContext) -> String {
    sync_firewall_to_registry(ctx);
    let tracked_by_jail = match &ctx.runtime {
        Some(rt) => rt.lock().unwrap().tracked_counts_by_jail(),
        None => Vec::new(),
    };
    let backend_name = ctx.fw.lock().unwrap().name();
    let cfg_read = ctx.cfg.read().unwrap();
    let registry = ctx.bans.read().unwrap();
    let uptime = ctx.start_time.elapsed().as_secs();

    ctx.metrics
        .render_prometheus(uptime, backend_name, &cfg_read, &registry, &tracked_by_jail)
}

fn format_list_jails(ctx: &IpcContext, jail_filter: Option<&str>, is_json: bool) -> String {
    sync_firewall_to_registry(ctx);

    let cfg_read = ctx.cfg.read().unwrap();
    let registry = ctx.bans.read().unwrap();
    let now = BanRegistry::current_timestamp();

    if let Some(jail_name) = jail_filter {
        if let Some(jail) = cfg_read.jails.get(jail_name) {
            let active_bans = registry.list_active(Some(jail_name));
            if is_json {
                let mut json = String::new();
                json.push_str(&format!(
                    "{{\"name\": \"{}\", \"enabled\": {}, \"mode\": \"{}\", \"log_path\": \"{}\", \"maxretry\": {}, \"findtime\": {}, \"bantime\": {}, \"banned_count\": {}, \"banned_ips\": [",
                    escape_json_str(jail_name),
                    jail.enabled,
                    escape_json_str(&jail.mode),
                    escape_json_str(&jail.log_path),
                    jail.maxretry,
                    jail.findtime,
                    jail.bantime,
                    active_bans.len()
                ));
                for (i, b) in active_bans.iter().enumerate() {
                    if i > 0 {
                        json.push_str(", ");
                    }
                    let rem_str = b
                        .remaining_secs(now)
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| "null".to_string());
                    json.push_str(&format!(
                        "{{\"ip\": \"{}\", \"remaining\": {}, \"offenses\": {}}}",
                        b.ip, rem_str, b.offense_count
                    ));
                }
                json.push_str("]}\n");
                return json;
            }

            let mut out = String::new();
            out.push_str("========================================================================================\n");
            out.push_str(&format!(
                "                                   Jail Details: {:<20}\n",
                jail_name
            ));
            out.push_str("========================================================================================\n");
            out.push_str(&format!(
                "Status         : {}\n",
                if jail.enabled { "active" } else { "disabled" }
            ));
            out.push_str(&format!("Log Path       : {}\n", jail.log_path));
            out.push_str(&format!("Mode           : {}\n", jail.mode));
            out.push_str(&format!("Max Retries    : {} strikes\n", jail.maxretry));
            out.push_str(&format!(
                "Find Time      : {}s ({})\n",
                jail.findtime,
                format_duration_short(jail.findtime)
            ));
            out.push_str(&format!(
                "Ban Time       : {}s ({})\n",
                jail.bantime,
                format_duration_short(jail.bantime)
            ));
            out.push_str(&format!("Active Bans    : {} IP(s)\n", active_bans.len()));
            out.push_str(&format!("\nDFA Patterns ({}):\n", jail.patterns.len()));
            for (idx, p) in jail.patterns.iter().enumerate() {
                out.push_str(&format!("  [{}] {}\n", idx + 1, p));
            }

            out.push_str(&format!(
                "\nCurrently Banned IPs ({}):\n",
                active_bans.len()
            ));
            if active_bans.is_empty() {
                out.push_str("  (None)\n");
            } else {
                for b in &active_bans {
                    let rem_str = match b.remaining_secs(now) {
                        Some(r) => format!("expires in {}", format_duration_short(r)),
                        None => "Permanent".to_string(),
                    };
                    out.push_str(&format!(
                        "  • {:<16} ({}, offense #{})\n",
                        b.ip, rem_str, b.offense_count
                    ));
                }
            }
            out.push_str("========================================================================================\n");
            return out;
        } else {
            let mut available: Vec<_> = cfg_read.jails.keys().cloned().collect();
            available.sort();
            return format!(
                "ERROR: Jail '{}' not found. Configured jails: {}\n",
                jail_name,
                available.join(", ")
            );
        }
    }

    let mut jail_entries: Vec<_> = cfg_read.jails.iter().collect();
    jail_entries.sort_by_key(|(k, _)| (*k).clone());

    if is_json {
        let mut json = String::new();
        json.push_str(&format!(
            "{{\"total_jails\": {}, \"active_jails\": {}, \"total_banned\": {}, \"total_subnet_bans\": {}, \"jails\": [",
            jail_entries.len(),
            jail_entries.iter().filter(|(_, j)| j.enabled).count(),
            registry.total_active(),
            registry.total_active_subnets(),
        ));
        for (i, (name, j)) in jail_entries.iter().enumerate() {
            if i > 0 {
                json.push_str(", ");
            }
            let count = registry.count_for_jail(name);
            json.push_str(&format!(
                "{{\"name\": \"{}\", \"enabled\": {}, \"mode\": \"{}\", \"log_path\": \"{}\", \"maxretry\": {}, \"findtime\": {}, \"bantime\": {}, \"banned_count\": {}}}",
                escape_json_str(name),
                j.enabled,
                escape_json_str(&j.mode),
                escape_json_str(&j.log_path),
                j.maxretry,
                j.findtime,
                j.bantime,
                count
            ));
        }
        json.push_str("]}\n");
        return json;
    }

    let mut out = String::new();
    out.push_str(
        "========================================================================================\n",
    );
    out.push_str(
        "                                   bannix Jails Status                                  \n",
    );
    out.push_str(
        "========================================================================================\n",
    );
    out.push_str(&format!(
        "{:<10} {:<10} {:<10} {:<26} {:<7} {:<10} {:<10} {:<8}\n",
        "JAIL", "STATUS", "MODE", "LOG PATH", "RETRY", "FINDTIME", "BANTIME", "BANNED"
    ));
    out.push_str(&format!("{}\n", "-".repeat(95)));

    let mut active_count = 0;
    for (name, jail) in &jail_entries {
        if jail.enabled {
            active_count += 1;
        }
        let banned_cnt = registry.count_for_jail(name);
        out.push_str(&format!(
            "{:<10} {:<10} {:<10} {:<26} {:<7} {:<10} {:<10} {:<8}\n",
            name,
            if jail.enabled { "active" } else { "disabled" },
            jail.mode,
            jail.log_path,
            jail.maxretry,
            format!("{}s", jail.findtime),
            format!("{}s", jail.bantime),
            banned_cnt
        ));
    }

    out.push_str(&format!("{}\n", "-".repeat(95)));
    out.push_str(&format!(
        "Total Configured: {} | Active Jails: {} | Total Active Bans: {} (Subnets: {})\n",
        jail_entries.len(),
        active_count,
        registry.total_active(),
        registry.total_active_subnets()
    ));
    out.push_str(
        "Tip: Run 'bannix list <JAIL>' for details, or 'bannix banned' to see all banned IPs.\n",
    );
    out.push_str(
        "========================================================================================\n",
    );
    out
}

fn format_banned_ips(ctx: &IpcContext, jail_filter: Option<&str>, is_json: bool) -> String {
    sync_firewall_to_registry(ctx);

    let registry = ctx.bans.read().unwrap();
    let active_bans = registry.list_active(jail_filter);
    let active_subnets = registry.list_active_subnets(jail_filter);
    let now = BanRegistry::current_timestamp();

    if is_json {
        let mut json = String::new();
        json.push_str(&format!(
            "{{\"total\": {}, \"total_subnets\": {}, \"bans\": [",
            active_bans.len(),
            active_subnets.len()
        ));
        for (i, ban) in active_bans.iter().enumerate() {
            if i > 0 {
                json.push_str(", ");
            }
            let remaining = ban
                .remaining_secs(now)
                .map(|r| r.to_string())
                .unwrap_or_else(|| "null".to_string());
            json.push_str(&format!(
                "{{\"ip\": \"{}\", \"jail\": \"{}\", \"banned_at\": {}, \"duration\": {}, \"remaining\": {}, \"expires_at\": {}, \"offense_count\": {}}}",
                ban.ip,
                escape_json_str(&ban.jail),
                ban.banned_at,
                ban.duration_secs,
                remaining,
                ban.expires_at.map(|e| e.to_string()).unwrap_or_else(|| "null".to_string()),
                ban.offense_count
            ));
        }
        json.push_str("], \"subnets\": [");
        for (i, sub) in active_subnets.iter().enumerate() {
            if i > 0 {
                json.push_str(", ");
            }
            let remaining = sub
                .remaining_secs(now)
                .map(|r| r.to_string())
                .unwrap_or_else(|| "null".to_string());
            json.push_str(&format!(
                "{{\"subnet\": \"{}\", \"jail\": \"{}\", \"banned_at\": {}, \"duration\": {}, \"remaining\": {}, \"distinct_ips\": {}}}",
                sub.subnet,
                escape_json_str(&sub.jail),
                sub.banned_at,
                sub.duration_secs,
                remaining,
                sub.distinct_ips
            ));
        }
        json.push_str("]}\n");
        return json;
    }

    let mut out = String::new();
    out.push_str(
        "========================================================================================\n",
    );
    if let Some(j) = jail_filter {
        out.push_str(&format!(
            "                                 bannix Banned IPs ({})\n",
            j
        ));
    } else {
        out.push_str(
            "                                    bannix Banned IPs                                   \n",
        );
    }
    out.push_str(
        "========================================================================================\n",
    );

    if active_bans.is_empty() && active_subnets.is_empty() {
        if let Some(j) = jail_filter {
            out.push_str(&format!(
                "No IP addresses are currently banned in jail '{}'.\n",
                j
            ));
        } else {
            out.push_str("No IP addresses are currently banned.\n");
        }
    } else {
        out.push_str(&format!(
            "{:<20} {:<10} {:<21} {:<10} {:<14} {:<8}\n",
            "TARGET", "JAIL", "BANNED AT (UTC)", "DURATION", "EXPIRES IN", "STATUS"
        ));
        out.push_str(&format!("{}\n", "-".repeat(88)));

        for ban in &active_bans {
            let remaining_str = match ban.remaining_secs(now) {
                Some(rem) => format_duration_short(rem),
                None => "Permanent".to_string(),
            };
            let duration_str = if ban.duration_secs == 0 {
                "Permanent".to_string()
            } else {
                format!("{}s", ban.duration_secs)
            };
            let status_str = if ban.offense_count > 1 {
                format!("Act(#{})", ban.offense_count)
            } else {
                "Active".to_string()
            };

            out.push_str(&format!(
                "{:<20} {:<10} {:<21} {:<10} {:<14} {:<8}\n",
                ban.ip.to_string(),
                ban.jail,
                format_unix_timestamp(ban.banned_at),
                duration_str,
                remaining_str,
                status_str
            ));
        }

        for sub in &active_subnets {
            let remaining_str = match sub.remaining_secs(now) {
                Some(rem) => format_duration_short(rem),
                None => "Permanent".to_string(),
            };
            let duration_str = if sub.duration_secs == 0 {
                "Permanent".to_string()
            } else {
                format!("{}s", sub.duration_secs)
            };
            out.push_str(&format!(
                "{:<20} {:<10} {:<21} {:<10} {:<14} {:<8}\n",
                sub.subnet.to_string(),
                sub.jail,
                format_unix_timestamp(sub.banned_at),
                duration_str,
                remaining_str,
                "Subnet"
            ));
        }
        out.push_str(&format!("{}\n", "-".repeat(88)));
    }

    let backend_name = ctx.fw.lock().unwrap().name();
    let table_name = ctx.cfg.read().unwrap().daemon.table_name.clone();
    out.push_str(&format!(
        "Total Banned: {} IP(s), {} Subnet(s) | Firewall: {} (table: {})\n",
        active_bans.len(),
        active_subnets.len(),
        backend_name,
        table_name
    ));
    out.push_str("Tip: Use 'bannix unban <IP|CIDR>' to unban manually.\n");
    out.push_str(
        "========================================================================================\n",
    );
    out
}

pub fn format_duration_short(secs: u64) -> String {
    if secs >= 86400 {
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        format!("{}d {}h", days, hours)
    } else if secs >= 3600 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        format!("{}h {}m", hours, mins)
    } else if secs >= 60 {
        let mins = secs / 60;
        let s = secs % 60;
        format!("{}m {}s", mins, s)
    } else {
        format!("{}s", secs)
    }
}

pub fn format_unix_timestamp(ts: u64) -> String {
    let sec = (ts % 60) as u32;
    let min = ((ts / 60) % 60) as u32;
    let hour = ((ts / 3600) % 24) as u32;
    let mut days = (ts / 86400) as i64;

    let mut year = 1970;
    loop {
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let days_in_year = if is_leap { 366 } else { 365 };
        if days < days_in_year {
            break;
        }
        days -= days_in_year;
        year += 1;
    }

    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let days_in_months = [
        31,
        if is_leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1;
    for &d in &days_in_months {
        if days < d {
            break;
        }
        days -= d;
        month += 1;
    }
    let day = (days + 1) as u32;

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year, month, day, hour, min, sec
    )
}
