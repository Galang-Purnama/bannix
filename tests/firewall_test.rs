use bannix::firewall::ipset::IpsetBackend;
use bannix::firewall::iptables::IptablesBackend;
use bannix::firewall::netlink::NetlinkBackend;
use bannix::firewall::{auto_detect, detect_backend, FirewallBackend, IpSubnet};
use std::net::IpAddr;

#[test]
fn test_backend_detection() {
    let nft = detect_backend("nftables", "bannix_test");
    assert_eq!(nft.name(), "nftables (Netlink)");

    let ipset = detect_backend("ipset", "bannix_test");
    assert_eq!(ipset.name(), "ipset");

    let iptables = detect_backend("iptables", "bannix_test");
    assert_eq!(iptables.name(), "iptables");

    let auto = auto_detect("bannix_test");
    assert_eq!(auto.name(), "nftables (Netlink)");
}

#[test]
fn test_iptables_backend_lifecycle() {
    let mut ipt = IptablesBackend::new("bannix_ipt_test");
    assert!(ipt.is_supported());
    assert!(ipt.init().is_ok());

    let ip1: IpAddr = "192.0.2.1".parse().unwrap();
    let ip2: IpAddr = "192.0.2.2".parse().unwrap();
    let sub: IpSubnet = IpSubnet::parse_cidr("198.51.100.0/24").unwrap();

    assert!(ipt.ban_ip(ip1, 300).is_ok());
    assert!(ipt.is_ip_banned(&ip1));
    assert!(!ipt.is_ip_banned(&ip2));
    assert_eq!(ipt.list_banned().len(), 1);

    assert!(ipt.ban_subnet(sub, 600).is_ok());
    assert_eq!(ipt.list_banned_subnets().len(), 1);
    assert!(ipt.unban_subnet(sub).is_ok());
    assert_eq!(ipt.list_banned_subnets().len(), 0);

    assert!(ipt.unban_ip(ip1).is_ok());
    assert!(!ipt.is_ip_banned(&ip1));
    assert_eq!(ipt.list_banned().len(), 0);

    assert!(ipt.cleanup().is_ok());
}

#[test]
fn test_ipset_backend_lifecycle() {
    let mut ipset = IpsetBackend::new("bannix_ipset_test");
    assert!(ipset.is_supported());
    assert!(ipset.init().is_ok());

    let ip_v4: IpAddr = "198.51.100.10".parse().unwrap();
    assert!(ipset.ban_ip(ip_v4, 60).is_ok());
    assert!(ipset.unban_ip(ip_v4).is_ok());

    let ip_v6: IpAddr = "2001:db8::10".parse().unwrap();
    assert!(ipset.ban_ip(ip_v6, 60).is_ok());
    assert!(ipset.unban_ip(ip_v6).is_ok());

    let sub_v4 = IpSubnet::parse_cidr("198.51.100.0/24").unwrap();
    assert!(ipset.ban_subnet(sub_v4, 120).is_ok());
    assert!(ipset.unban_subnet(sub_v4).is_ok());

    assert!(ipset.cleanup().is_ok());
}

#[test]
fn test_netlink_kernel_bridge_lifecycle() {
    let table = "bannix_nl_test";
    let mut nft = NetlinkBackend::new(table);

    assert!(
        nft.is_supported(),
        "Kernel netlink socket must be supported"
    );

    let init_res = nft.init();
    assert!(
        init_res.is_ok(),
        "Netlink init failed: {:?}",
        init_res.err()
    );

    // Repeated init must be idempotent and flush chains without duplicating rules
    assert!(nft.init().is_ok(), "Repeated Netlink init must succeed");
    let rules_output = std::process::Command::new("nft")
        .args(["list", "chain", "inet", table, "input"])
        .output()
        .expect("list test chain");
    let rules_str = String::from_utf8_lossy(&rules_output.stdout);
    assert_eq!(
        rules_str.matches(" drop").count(),
        2,
        "Duplicate drop rules detected: {}",
        rules_str
    );

    // Individual IPv4 & IPv6 bans
    let ip_v4: IpAddr = "198.51.100.199".parse().unwrap();
    assert!(nft.ban_ip(ip_v4, 30).is_ok());

    let ip_v6: IpAddr = "2001:db8:ffff::99".parse().unwrap();
    assert!(nft.ban_ip(ip_v6, 30).is_ok());

    // CIDR Subnet interval bans (including adjacent /24 subnets + IPv6 /64!)
    let sub_a = IpSubnet::parse_cidr("198.51.100.0/24").unwrap();
    let sub_b = IpSubnet::parse_cidr("198.51.101.0/24").unwrap();
    let sub_v6 = IpSubnet::parse_cidr("2001:db8:1234:5678::/64").unwrap();

    assert!(
        nft.ban_subnet(sub_a, 60).is_ok(),
        "Subnet ban A failed"
    );
    assert!(
        nft.ban_subnet(sub_b, 60).is_ok(),
        "Adjacent subnet ban B failed"
    );
    assert!(
        nft.ban_subnet(sub_v6, 60).is_ok(),
        "IPv6 /64 subnet ban failed"
    );

    let kernel_subs = nft.list_banned_subnets();
    assert!(
        !kernel_subs.is_empty(),
        "Kernel interval set should contain banned subnets"
    );

    assert!(nft.unban_subnet(sub_a).is_ok());
    assert!(nft.unban_subnet(sub_b).is_ok());
    assert!(nft.unban_subnet(sub_v6).is_ok());

    assert!(nft.unban_ip(ip_v4).is_ok());
    assert!(nft.unban_ip(ip_v6).is_ok());

    assert!(nft.cleanup().is_ok());
}
