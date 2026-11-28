use crate::c_ffi::{KernelEnvironment, KernelProbeBridge};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod ipset;
pub mod iptables;
pub mod netlink;

/// Normalized IPv4 or IPv6 CIDR subnet (network address with host bits masked to zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpSubnet {
    pub net: IpAddr,
    pub prefix_len: u8,
}

impl IpSubnet {
    pub fn from_ip_and_prefix(ip: IpAddr, prefix_len: u8) -> Option<Self> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                let net_u32 = u32::from(v4) & mask;
                Some(Self {
                    net: IpAddr::V4(Ipv4Addr::from(net_u32)),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    let v4_prefix = prefix_len.min(32);
                    return Self::from_ip_and_prefix(IpAddr::V4(mapped_v4), v4_prefix);
                }
                if prefix_len > 128 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let net_u128 = u128::from(v6) & mask;
                Some(Self {
                    net: IpAddr::V6(Ipv6Addr::from(net_u128)),
                    prefix_len,
                })
            }
        }
    }

    pub fn parse_cidr(value: &str) -> Option<Self> {
        let (ip_str, prefix_str) = value.trim().split_once('/')?;
        let ip: IpAddr = ip_str.trim().parse().ok()?;
        let prefix: u8 = prefix_str.trim().parse().ok()?;
        Self::from_ip_and_prefix(ip, prefix)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let candidate = match (self.net, ip) {
            (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => return false,
            },
            _ => ip,
        };
        match Self::from_ip_and_prefix(candidate, self.prefix_len) {
            Some(masked) => masked.net == self.net,
            None => false,
        }
    }

    /// Computes the exclusive upper bound address `[start, next_boundary)` for nftables rbtree interval sets.
    /// Returns `None` if the subnet extends to the maximum address space (`255.255.255.255` or `ffff:...`).
    pub fn next_boundary_ip(&self) -> Option<IpAddr> {
        match self.net {
            IpAddr::V4(v4) => {
                if self.prefix_len == 0 {
                    return None;
                }
                let step = 1u64 << (32 - self.prefix_len);
                let next = (u32::from(v4) as u64).checked_add(step)?;
                if next <= u32::MAX as u64 {
                    Some(IpAddr::V4(Ipv4Addr::from(next as u32)))
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                if self.prefix_len == 0 {
                    return None;
                }
                let host_bits = 128 - self.prefix_len;
                let step = 1u128.checked_shl(host_bits as u32)?;
                let next = u128::from(v6).checked_add(step)?;
                Some(IpAddr::V6(Ipv6Addr::from(next)))
            }
        }
    }
}

impl fmt::Display for IpSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix_len)
    }
}

pub trait FirewallBackend: Send + Sync {
    /// Initializes firewall tables, sets, chains, and rules.
    fn init(&mut self) -> Result<(), Box<dyn std::error::Error>>;

    /// Bans an IP address for `timeout_secs` seconds (0 = permanent).
    fn ban_ip(&mut self, ip: IpAddr, timeout_secs: u64) -> Result<(), Box<dyn std::error::Error>>;

    /// Unbans an IP address manually.
    fn unban_ip(&mut self, ip: IpAddr) -> Result<(), Box<dyn std::error::Error>>;

    /// Bans a CIDR subnet (e.g. `/24` IPv4 or `/64` IPv6) for `timeout_secs` seconds (0 = permanent).
    fn ban_subnet(
        &mut self,
        subnet: IpSubnet,
        timeout_secs: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _ = (subnet, timeout_secs);
        Ok(())
    }

    /// Unbans a CIDR subnet manually.
    fn unban_subnet(&mut self, subnet: IpSubnet) -> Result<(), Box<dyn std::error::Error>> {
        let _ = subnet;
        Ok(())
    }

    /// Cleans up created firewall tables/sets upon daemon exit.
    fn cleanup(&mut self) -> Result<(), Box<dyn std::error::Error>>;

    /// Tests if this backend is supported and functional in the current environment.
    fn is_supported(&mut self) -> bool;

    /// Returns human-readable name of the backend.
    fn name(&self) -> &'static str;

    /// Lists currently banned IP addresses with optional remaining seconds.
    fn list_banned(&self) -> Vec<(IpAddr, Option<u64>)>;

    /// Lists currently banned CIDR subnets with optional remaining seconds.
    fn list_banned_subnets(&self) -> Vec<(IpSubnet, Option<u64>)> {
        Vec::new()
    }
}

/// Auto-detects the best available firewall backend in order:
/// 1. nftables via Netlink (KVM, modern LXC, Docker with CAP_NET_ADMIN, Bare Metal)
/// 2. ipset (OpenVZ, Virtuozzo, restricted LXC)
/// 3. iptables (Universal fallback)
pub fn auto_detect(table_name: &str) -> Box<dyn FirewallBackend> {
    let env = KernelProbeBridge::detect_env();

    // On OpenVZ/Virtuozzo kernels, prefer ipset if nftables Netlink is unavailable
    if env != KernelEnvironment::OpenVz && KernelProbeBridge::probe_nftables_support() {
        let mut nft = netlink::NetlinkBackend::new(table_name);
        if nft.is_supported() {
            return Box::new(nft);
        }
    } else if env == KernelEnvironment::OpenVz {
        let mut ipset = ipset::IpsetBackend::new(table_name);
        if ipset.is_supported() {
            return Box::new(ipset);
        }
    }

    let mut nft = netlink::NetlinkBackend::new(table_name);
    if nft.is_supported() {
        return Box::new(nft);
    }

    let mut ipset = ipset::IpsetBackend::new(table_name);
    if ipset.is_supported() {
        return Box::new(ipset);
    }

    Box::new(iptables::IptablesBackend::new(table_name))
}

pub fn detect_backend(preferred: &str, table_name: &str) -> Box<dyn FirewallBackend> {
    match preferred {
        "nftables" => Box::new(netlink::NetlinkBackend::new(table_name)),
        "ipset" => Box::new(ipset::IpsetBackend::new(table_name)),
        "iptables" => Box::new(iptables::IptablesBackend::new(table_name)),
        _ => auto_detect(table_name),
    }
}
