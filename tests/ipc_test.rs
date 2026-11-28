use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use bannix::config::{AppConfig, JailConfig};
use bannix::engine::metrics::DaemonMetrics;
use bannix::engine::tracker::SubnetOffenseTracker;
use bannix::engine::BanRegistry;
use bannix::firewall::iptables::IptablesBackend;
use bannix::firewall::FirewallBackend;
use bannix::ipc::{
    IpcContext, run_ipc_server, run_ipc_server_with_context, send_command,
};
use bannix::runtime::JailRuntimeManager;

#[tokio::test]
async fn test_ipc_commands_lifecycle() {
    let socket_path = PathBuf::from(format!("/tmp/bannix_ipc_test_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket_path);

    let mut default_cfg = AppConfig::default();
    default_cfg
        .jails
        .insert("ssh".to_string(), JailConfig::default());
    default_cfg
        .jails
        .insert("nginx".to_string(), JailConfig::default());
    let cfg = Arc::new(RwLock::new(default_cfg));
    let fw: Arc<Mutex<Box<dyn FirewallBackend>>> =
        Arc::new(Mutex::new(Box::new(IptablesBackend::new("bannix_ipc_fw"))));
    let bans = Arc::new(RwLock::new(BanRegistry::new()));
    let start_time = Instant::now();

    let sock_clone = socket_path.clone();
    let cfg_clone = Arc::clone(&cfg);
    let fw_clone = Arc::clone(&fw);
    let bans_clone = Arc::clone(&bans);

    tokio::spawn(async move {
        let _ = run_ipc_server(sock_clone, cfg_clone, fw_clone, bans_clone, start_time).await;
    });

    for _ in 0..20 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(socket_path.exists(), "Socket file should exist");

    // 1. Test PING
    let ping_resp = send_command(&socket_path, "PING").await.expect("send PING");
    assert_eq!(ping_resp.trim(), "PONG");

    // 2. Test STATUS
    let status_resp = send_command(&socket_path, "STATUS")
        .await
        .expect("send STATUS");
    assert!(status_resp.contains("bannix daemon v"));
    assert!(status_resp.contains("Backend:"));
    assert!(status_resp.contains("Whitelisted:"));
    assert!(status_resp.contains("Currently Banned: 0 IP(s)"));

    // 3. Test BAN (IP and Subnet)
    let ban_resp = send_command(&socket_path, "BAN 192.0.2.55 600 ssh")
        .await
        .expect("send BAN");
    assert!(ban_resp.starts_with("OK: Banned IP 192.0.2.55"));

    let sub_ban_resp = send_command(&socket_path, "BAN 198.51.100.0/24 1200 ssh")
        .await
        .expect("send subnet BAN");
    assert!(sub_ban_resp.starts_with("OK: Banned subnet 198.51.100.0/24"));

    // 4. Test LIST (Jails overview)
    let list_resp = send_command(&socket_path, "LIST").await.expect("send LIST");
    assert!(list_resp.contains("bannix Jails Status"));
    assert!(list_resp.contains("ssh"));
    assert!(list_resp.contains("nginx"));

    // 5. Test BANNED (Banned IPs & Subnets list)
    let banned_resp = send_command(&socket_path, "BANNED")
        .await
        .expect("send BANNED");
    assert!(banned_resp.contains("bannix Banned IPs"));
    assert!(banned_resp.contains("192.0.2.55"));
    assert!(banned_resp.contains("198.51.100.0/24"));

    // 6. Test JSON outputs
    let banned_json = send_command(&socket_path, "BANNED_JSON")
        .await
        .expect("send BANNED_JSON");
    assert!(banned_json.contains("\"total\": 1"));
    assert!(banned_json.contains("\"total_subnets\": 1"));
    assert!(banned_json.contains("\"ip\": \"192.0.2.55\""));

    let list_json = send_command(&socket_path, "LIST_JSON")
        .await
        .expect("send LIST_JSON");
    assert!(list_json.contains("\"total_jails\":"));

    // 7. Test UNBAN (IP and Subnet)
    let unban_resp = send_command(&socket_path, "UNBAN 192.0.2.55")
        .await
        .expect("send UNBAN");
    assert_eq!(unban_resp.trim(), "OK: Unbanned IP 192.0.2.55");

    let unban_sub_resp = send_command(&socket_path, "UNBAN 198.51.100.0/24")
        .await
        .expect("send subnet UNBAN");
    assert_eq!(unban_sub_resp.trim(), "OK: Unbanned subnet 198.51.100.0/24");

    let banned_empty = send_command(&socket_path, "BANNED")
        .await
        .expect("send BANNED empty");
    assert!(banned_empty.contains("No IP addresses are currently banned."));

    // 8. Test Invalid IP
    let err_resp = send_command(&socket_path, "UNBAN not-an-ip")
        .await
        .expect("send invalid UNBAN");
    assert!(err_resp.starts_with("ERROR: Invalid IP"));

    // 9. Test Unknown Command
    let unk_resp = send_command(&socket_path, "UNKNOWN_CMD")
        .await
        .expect("send unknown");
    assert!(unk_resp.starts_with("ERROR: Unknown command"));

    // 10. Test Socket Permissions (0o660)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::metadata(&socket_path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o660);
    }

    // 11. Test Oversized Command Rejection
    let huge_cmd = format!("PING {}\n", "A".repeat(5000));
    let huge_res = send_command(&socket_path, &huge_cmd).await;
    assert!(huge_res.is_err() || huge_res.unwrap().contains("ERROR"));

    let _ = std::fs::remove_file(&socket_path);
}

#[tokio::test]
async fn test_ipc_reload_strikes_check_ip_and_metrics() {
    let test_dir = PathBuf::from(format!("/tmp/bannix_ipc_adv_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).unwrap();

    let sock_path = test_dir.join("bannix.sock");
    let conf_path = test_dir.join("bannix.toml");
    let log_path = test_dir.join("auth.log");
    std::fs::write(&log_path, b"").unwrap();

    let initial_toml = format!(
        r#"[daemon]
table_name = "bannix_adv_test"

[whitelist]
ips = ["127.0.0.1", "10.0.0.0/8"]

[recidive]
enabled = true

[jails.ssh]
enabled = true
log_path = "{}"
mode = "inotify"
findtime = 600
maxretry = 4
bantime = 3600
patterns = ["Failed password for"]
"#,
        log_path.display()
    );
    std::fs::write(&conf_path, &initial_toml).unwrap();

    let loaded_cfg = AppConfig::load_from_file(&conf_path).unwrap();
    let cfg = Arc::new(RwLock::new(loaded_cfg));
    let fw: Arc<Mutex<Box<dyn FirewallBackend>>> =
        Arc::new(Mutex::new(Box::new(IptablesBackend::new("bannix_adv_fw"))));
    let bans = Arc::new(RwLock::new(BanRegistry::new()));
    let subnet_tracker = Arc::new(SubnetOffenseTracker::new());
    let metrics = Arc::new(DaemonMetrics::new());

    let mut manager = JailRuntimeManager::new(
        conf_path.clone(),
        Arc::clone(&cfg),
        Arc::clone(&fw),
        Arc::clone(&bans),
        Arc::clone(&subnet_tracker),
        Arc::clone(&metrics),
        true, // dry_run
    );
    assert_eq!(manager.spawn_initial_jails(), 1);
    let runtime = Arc::new(Mutex::new(manager));

    let ctx = IpcContext {
        cfg: Arc::clone(&cfg),
        fw: Arc::clone(&fw),
        bans: Arc::clone(&bans),
        metrics: Arc::clone(&metrics),
        runtime: Some(Arc::clone(&runtime)),
        start_time: Instant::now(),
    };

    let sock_clone = sock_path.clone();
    let server_handle = tokio::spawn(async move {
        let _ = run_ipc_server_with_context(sock_clone, ctx).await;
    });

    for _ in 0..20 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    // Give async watcher a moment to arm inotify
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Append 2 failed login lines (maxretry = 4 -> should accumulate 2 strikes, not banned yet)
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        writeln!(
            f,
            "Nov  5 15:00:01 srv sshd[1]: Failed password for root from 203.0.113.77 port 22"
        )
        .unwrap();
        writeln!(
            f,
            "Nov  5 15:00:02 srv sshd[2]: Failed password for root from 203.0.113.77 port 22"
        )
        .unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. Test STRIKES & STRIKES_JSON
    let strikes_out = send_command(&sock_path, "STRIKES")
        .await
        .expect("STRIKES");
    assert!(strikes_out.contains("203.0.113.77"));
    assert!(strikes_out.contains("2/4"));

    let strikes_json = send_command(&sock_path, "STRIKES_JSON ssh")
        .await
        .expect("STRIKES_JSON");
    assert!(strikes_json.contains("\"strikes\": 2"));

    // 2. Test CHECK_IP (whitelisted vs active offender)
    let check_wl = send_command(&sock_path, "CHECK_IP 10.5.6.7")
        .await
        .expect("CHECK_IP whitelisted");
    assert!(check_wl.contains("PROTECTED (matched '10.0.0.0/8')"));

    let check_att = send_command(&sock_path, "CHECK_IP_JSON 203.0.113.77")
        .await
        .expect("CHECK_IP_JSON offender");
    assert!(check_att.contains("\"whitelisted\": false"));
    assert!(check_att.contains("\"strikes\": 2"));

    // 3. Test live RELOAD adding a second jail and updating whitelist
    let updated_toml = format!(
        r#"[daemon]
table_name = "bannix_adv_test"

[whitelist]
ips = ["127.0.0.1", "10.0.0.0/8", "192.168.0.0/16"]

[jails.ssh]
enabled = true
log_path = "{}"
mode = "inotify"
findtime = 600
maxretry = 4
bantime = 3600
patterns = ["Failed password for"]

[jails.web]
enabled = true
log_path = "{}"
mode = "inotify"
findtime = 300
maxretry = 5
bantime = 1800
patterns = ["access forbidden"]
"#,
        log_path.display(),
        log_path.display()
    );
    std::fs::write(&conf_path, &updated_toml).unwrap();

    let reload_resp = send_command(&sock_path, "RELOAD").await.expect("RELOAD");
    assert!(
        reload_resp.contains("OK: Configuration reloaded (active jails: 2, started: 1, updated: 0, stopped: 0, unchanged: 1, whitelist: 3 entries)"),
        "Unexpected reload response: {}",
        reload_resp
    );

    // 4. Test METRICS (Prometheus format)
    let metrics_out = send_command(&sock_path, "METRICS")
        .await
        .expect("METRICS");
    assert!(metrics_out.contains("# TYPE bannix_lines_scanned_total counter"));
    assert!(metrics_out.contains("bannix_config_reloads_total 1"));
    assert!(metrics_out.contains("bannix_jail_strikes_total{jail=\"ssh\"} 2"));

    runtime.lock().unwrap().shutdown_all();
    server_handle.abort();
    let _ = std::fs::remove_dir_all(&test_dir);
}
