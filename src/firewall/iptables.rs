use super::{FirewallBackend, IpSubnet};
use crate::c_ffi::KernelProbeBridge;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::process::Command;

pub struct IptablesBackend {
    chain_name: String,
    banned_ips: HashSet<IpAddr>,
    banned_subnets: HashMap<IpSubnet, Option<u64>>,
    initialized: bool,
    enforced_v4: bool,
    enforced_v6: bool,
}

impl IptablesBackend {
    pub fn new(table_name: &str) -> Self {
        let sanitized: String = table_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(20)
            .collect();
        let chain_name = format!(
            "BNX_{}",
            if sanitized.is_empty() {
                "FILTER"
            } else {
                &sanitized
            }
        );
        Self {
            chain_name,
            banned_ips: HashSet::new(),
            banned_subnets: HashMap::new(),
            initialized: false,
            enforced_v4: false,
            enforced_v6: false,
        }
    }

    pub fn is_ip_banned(&self, ip: &IpAddr) -> bool {
        self.banned_ips.contains(ip)
    }

    pub fn chain_name(&self) -> &str {
        &self.chain_name
    }

    fn run_ipt(bin: &str, args: &[&str]) -> bool {
        Command::new(bin)
            .arg("-w")
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn setup_chain(bin: &str, chain: &str) -> bool {
        let _ = Self::run_ipt(bin, &["-N", chain]);
        if !Self::run_ipt(bin, &["-F", chain]) {
            return false;
        }
        if !Self::run_ipt(bin, &["-C", "INPUT", "-j", chain])
            && !Self::run_ipt(bin, &["-I", "INPUT", "1", "-j", chain])
        {
            return false;
        }
        true
    }

    fn teardown_chain(bin: &str, chain: &str) {
        while Self::run_ipt(bin, &["-D", "INPUT", "-j", chain]) {}
        let _ = Self::run_ipt(bin, &["-F", chain]);
        let _ = Self::run_ipt(bin, &["-X", chain]);
    }

    fn add_drop_source(&self, target: &str, is_v6: bool) {
        if !self.initialized {
            return;
        }
        let (bin, active) = if is_v6 {
            ("ip6tables", self.enforced_v6)
        } else {
            ("iptables", self.enforced_v4)
        };
        if active && !Self::run_ipt(bin, &["-C", &self.chain_name, "-s", target, "-j", "DROP"]) {
            let _ = Self::run_ipt(bin, &["-A", &self.chain_name, "-s", target, "-j", "DROP"]);
        }
    }

    fn del_drop_source(&self, target: &str, is_v6: bool) {
        if !self.initialized {
            return;
        }
        let (bin, active) = if is_v6 {
            ("ip6tables", self.enforced_v6)
        } else {
            ("iptables", self.enforced_v4)
        };
        if active {
            while Self::run_ipt(bin, &["-D", &self.chain_name, "-s", target, "-j", "DROP"]) {}
        }
    }
}

impl FirewallBackend for IptablesBackend {
    fn is_supported(&mut self) -> bool {
        true
    }

    fn init(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if KernelProbeBridge::has_net_admin() {
            self.enforced_v4 = Self::setup_chain("iptables", &self.chain_name);
            self.enforced_v6 = Self::setup_chain("ip6tables", &self.chain_name);
        }
        self.initialized = true;
        Ok(())
    }

    fn ban_ip(&mut self, ip: IpAddr, _timeout_secs: u64) -> Result<(), Box<dyn std::error::Error>> {
        self.add_drop_source(&ip.to_string(), ip.is_ipv6());
        self.banned_ips.insert(ip);
        Ok(())
    }

    fn unban_ip(&mut self, ip: IpAddr) -> Result<(), Box<dyn std::error::Error>> {
        self.del_drop_source(&ip.to_string(), ip.is_ipv6());
        self.banned_ips.remove(&ip);
        Ok(())
    }

    fn ban_subnet(
        &mut self,
        subnet: IpSubnet,
        timeout_secs: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.add_drop_source(&subnet.to_string(), subnet.net.is_ipv6());
        self.banned_subnets.insert(
            subnet,
            if timeout_secs > 0 {
                Some(timeout_secs)
            } else {
                None
            },
        );
        Ok(())
    }

    fn unban_subnet(&mut self, subnet: IpSubnet) -> Result<(), Box<dyn std::error::Error>> {
        self.del_drop_source(&subnet.to_string(), subnet.net.is_ipv6());
        self.banned_subnets.remove(&subnet);
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.enforced_v4 {
            Self::teardown_chain("iptables", &self.chain_name);
            self.enforced_v4 = false;
        }
        if self.enforced_v6 {
            Self::teardown_chain("ip6tables", &self.chain_name);
            self.enforced_v6 = false;
        }
        self.banned_ips.clear();
        self.banned_subnets.clear();
        self.initialized = false;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "iptables"
    }

    fn list_banned(&self) -> Vec<(IpAddr, Option<u64>)> {
        self.banned_ips.iter().map(|ip| (*ip, None)).collect()
    }

    fn list_banned_subnets(&self) -> Vec<(IpSubnet, Option<u64>)> {
        self.banned_subnets.iter().map(|(s, t)| (*s, *t)).collect()
    }
}
