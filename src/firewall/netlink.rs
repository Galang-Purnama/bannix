use super::{FirewallBackend, IpSubnet};
use crate::c_ffi::RawSocketBridge;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Netlink & Netfilter Subsystem Constants
const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NLMSG_ERROR: u16 = 2;

// Netfilter Message Types
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;

// Netlink Message Flags
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;

// Netlink Attribute Nested Flag
const NLA_F_NESTED: u16 = 0x8000;

// Netfilter Protocols
const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_INET: u8 = 1;

// Table Attributes
const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;

// Chain Attributes
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;

// Hook Attributes
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

// Set Attributes
const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_ID: u16 = 10;
const NFT_SET_INTERVAL: u32 = 0x04;
const NFT_SET_TIMEOUT: u32 = 0x10;

// Set Element List Attributes
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

// Set Element Attributes
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFT_SET_ELEM_INTERVAL_END: u32 = 0x01;

// Data Attributes
const NFTA_DATA_VALUE: u16 = 1;

// Rule Attributes
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;

pub fn valid_nft_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub struct NetlinkBackend {
    table_name: String,
    set_v4: String,
    set_v6: String,
    subnet_set_v4: String,
    subnet_set_v6: String,
    chain_name: String,
    subnet_chain_name: String,
    sock_fd: Option<i32>,
    seq: u32,
    initialized: bool,
    fallback_tracker: HashMap<IpAddr, Option<u64>>,
    subnet_tracker: HashMap<IpSubnet, Option<u64>>,
}

impl NetlinkBackend {
    pub fn new(table_name: &str) -> Self {
        Self {
            table_name: table_name.to_string(),
            set_v4: "blacklist_v4".to_string(),
            set_v6: "blacklist_v6".to_string(),
            subnet_set_v4: "subnet_v4".to_string(),
            subnet_set_v6: "subnet_v6".to_string(),
            chain_name: "input".to_string(),
            subnet_chain_name: "subnet_input".to_string(),
            sock_fd: None,
            seq: 1,
            initialized: false,
            fallback_tracker: HashMap::new(),
            subnet_tracker: HashMap::new(),
        }
    }

    fn ensure_socket(&mut self) -> Result<i32, io::Error> {
        if let Some(fd) = self.sock_fd {
            return Ok(fd);
        }

        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let _ = RawSocketBridge::tune_socket_buffers(fd, 262_144, 262_144);

        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_pid = 0;
        sa.nl_groups = 0;

        let ret = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        self.sock_fd = Some(fd);
        Ok(fd)
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn drain_socket_nonblocking(fd: i32) {
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
        }
    }

    fn send_batch_checked(
        &mut self,
        messages: &[u8],
        expected_acks: usize,
        ignore_eexist: bool,
        ignore_enoent: bool,
    ) -> Result<(), io::Error> {
        let fd = self.ensure_socket()?;
        Self::drain_socket_nonblocking(fd);

        let mut batch = Vec::with_capacity(messages.len() + 40);

        let seq_begin = self.next_seq();
        Self::append_nlmsg(
            &mut batch,
            NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST,
            seq_begin,
            0,
            NFPROTO_UNSPEC,
            NFNL_SUBSYS_NFTABLES << 8,
            &[],
        );

        batch.extend_from_slice(messages);

        let seq_end = self.next_seq();
        Self::append_nlmsg(
            &mut batch,
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST,
            seq_end,
            0,
            NFPROTO_UNSPEC,
            NFNL_SUBSYS_NFTABLES << 8,
            &[],
        );

        let sent = unsafe { libc::send(fd, batch.as_ptr() as *const libc::c_void, batch.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        if expected_acks == 0 {
            return Ok(());
        }

        let mut acks_seen = 0usize;
        let mut first_err: Option<i32> = None;
        let mut recv_buf = [0u8; 8192];

        while acks_seen < expected_acks {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, 250) };
            if ready <= 0 {
                break;
            }

            let n = unsafe {
                libc::recv(
                    fd,
                    recv_buf.as_mut_ptr() as *mut libc::c_void,
                    recv_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }

            let n_usize = n as usize;
            let mut off = 0usize;
            while off + 20 <= n_usize {
                let msg_len =
                    u32::from_ne_bytes(recv_buf[off..off + 4].try_into().unwrap()) as usize;
                let msg_type = u16::from_ne_bytes(recv_buf[off + 4..off + 6].try_into().unwrap());
                if msg_len < 16 || off + msg_len > n_usize {
                    break;
                }
                if msg_type == NLMSG_ERROR && off + 20 <= n_usize {
                    let err_code =
                        i32::from_ne_bytes(recv_buf[off + 16..off + 20].try_into().unwrap());
                    acks_seen += 1;
                    if err_code < 0 {
                        let errno = -err_code;
                        let ignored = (ignore_eexist && errno == libc::EEXIST)
                            || (ignore_enoent && errno == libc::ENOENT);
                        if !ignored && first_err.is_none() {
                            first_err = Some(errno);
                        }
                    }
                }
                off += (msg_len + 3) & !3;
            }

            if first_err.is_some() {
                // Drain any remaining error messages in socket buffer
                Self::drain_socket_nonblocking(fd);
                break;
            }
        }

        if let Some(errno) = first_err {
            Err(io::Error::from_raw_os_error(errno))
        } else {
            Ok(())
        }
    }

    fn append_nla(buf: &mut Vec<u8>, nla_type: u16, data: &[u8]) {
        let payload_len = data.len();
        let total_len = 4 + payload_len;
        buf.extend_from_slice(&(total_len as u16).to_ne_bytes());
        buf.extend_from_slice(&nla_type.to_ne_bytes());
        buf.extend_from_slice(data);
        let pad = (4 - (payload_len % 4)) % 4;
        for _ in 0..pad {
            buf.push(0);
        }
    }

    fn append_nla_nested(buf: &mut Vec<u8>, nla_type: u16, nested_data: &[u8]) {
        Self::append_nla(buf, nla_type | NLA_F_NESTED, nested_data);
    }

    fn append_nla_u32(buf: &mut Vec<u8>, nla_type: u16, val: u32) {
        Self::append_nla(buf, nla_type, &val.to_be_bytes());
    }

    fn append_nla_u64(buf: &mut Vec<u8>, nla_type: u16, val: u64) {
        Self::append_nla(buf, nla_type, &val.to_be_bytes());
    }

    fn append_nla_str(buf: &mut Vec<u8>, nla_type: u16, val: &str) {
        let mut bytes = val.as_bytes().to_vec();
        bytes.push(0);
        Self::append_nla(buf, nla_type, &bytes);
    }

    #[allow(clippy::too_many_arguments)]
    fn append_nlmsg(
        buf: &mut Vec<u8>,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        seq: u32,
        pid: u32,
        nfgen_family: u8,
        res_id: u16,
        payload: &[u8],
    ) {
        let total_len = 16 + 4 + payload.len();
        buf.extend_from_slice(&(total_len as u32).to_ne_bytes());
        buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
        buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&pid.to_ne_bytes());
        buf.push(nfgen_family);
        buf.push(0); // NFNETLINK_V0
        buf.extend_from_slice(&res_id.to_be_bytes());
        buf.extend_from_slice(payload);
    }

    fn build_drop_rule_payload(
        table_name: &str,
        chain_name: &str,
        set_name: &str,
        set_id: u32,
        is_ipv6: bool,
    ) -> Vec<u8> {
        let (nfproto_byte, saddr_offset, saddr_len) = if is_ipv6 {
            (10u8, 8u32, 16u32)
        } else {
            (2u8, 12u32, 4u32)
        };

        let mut expr_meta = Vec::new();
        Self::append_nla_str(&mut expr_meta, 1, "meta");
        let mut meta_data = Vec::new();
        Self::append_nla_u32(&mut meta_data, 2, 15); // NFT_META_NFPROTO
        Self::append_nla_u32(&mut meta_data, 1, 1); // NFT_REG_1
        Self::append_nla_nested(&mut expr_meta, 2, &meta_data);

        let mut expr_cmp = Vec::new();
        Self::append_nla_str(&mut expr_cmp, 1, "cmp");
        let mut cmp_data = Vec::new();
        Self::append_nla_u32(&mut cmp_data, 1, 1); // SREG = 1
        Self::append_nla_u32(&mut cmp_data, 2, 0); // NFT_CMP_EQ
        let mut cmp_val = Vec::new();
        Self::append_nla(&mut cmp_val, 1, &[nfproto_byte, 0, 0, 0]);
        Self::append_nla_nested(&mut cmp_data, 3, &cmp_val);
        Self::append_nla_nested(&mut expr_cmp, 2, &cmp_data);

        let mut expr_payload = Vec::new();
        Self::append_nla_str(&mut expr_payload, 1, "payload");
        let mut payload_data = Vec::new();
        Self::append_nla_u32(&mut payload_data, 1, 1); // DREG = 1
        Self::append_nla_u32(&mut payload_data, 2, 1); // NETWORK_HEADER
        Self::append_nla_u32(&mut payload_data, 3, saddr_offset);
        Self::append_nla_u32(&mut payload_data, 4, saddr_len);
        Self::append_nla_nested(&mut expr_payload, 2, &payload_data);

        let mut expr_lookup = Vec::new();
        Self::append_nla_str(&mut expr_lookup, 1, "lookup");
        let mut lookup_data = Vec::new();
        Self::append_nla_u32(&mut lookup_data, 2, 1); // SREG = 1
        Self::append_nla_str(&mut lookup_data, 1, set_name);
        Self::append_nla_u32(&mut lookup_data, 4, set_id);
        Self::append_nla_nested(&mut expr_lookup, 2, &lookup_data);

        let mut expr_imm = Vec::new();
        Self::append_nla_str(&mut expr_imm, 1, "immediate");
        let mut imm_data = Vec::new();
        Self::append_nla_u32(&mut imm_data, 1, 0); // VERDICT
        let mut verdict_val = Vec::new();
        let mut verdict_data = Vec::new();
        Self::append_nla_u32(&mut verdict_data, 1, 0); // NF_DROP
        Self::append_nla_nested(&mut verdict_val, 2, &verdict_data);
        Self::append_nla_nested(&mut imm_data, 2, &verdict_val);
        Self::append_nla_nested(&mut expr_imm, 2, &imm_data);

        let mut exprs = Vec::new();
        Self::append_nla_nested(&mut exprs, 1, &expr_meta);
        Self::append_nla_nested(&mut exprs, 1, &expr_cmp);
        Self::append_nla_nested(&mut exprs, 1, &expr_payload);
        Self::append_nla_nested(&mut exprs, 1, &expr_lookup);
        Self::append_nla_nested(&mut exprs, 1, &expr_imm);

        let mut rule_payload = Vec::new();
        Self::append_nla_str(&mut rule_payload, NFTA_RULE_TABLE, table_name);
        Self::append_nla_str(&mut rule_payload, NFTA_RULE_CHAIN, chain_name);
        Self::append_nla_nested(&mut rule_payload, NFTA_RULE_EXPRESSIONS, &exprs);
        rule_payload
    }

    fn build_interval_elem_attrs(ip_bytes: &[u8], is_end: bool, timeout_secs: u64) -> Vec<u8> {
        let mut key_val = Vec::new();
        Self::append_nla(&mut key_val, NFTA_DATA_VALUE, ip_bytes);

        let mut elem_attrs = Vec::new();
        Self::append_nla_nested(&mut elem_attrs, NFTA_SET_ELEM_KEY, &key_val);
        if is_end {
            Self::append_nla_u32(
                &mut elem_attrs,
                NFTA_SET_ELEM_FLAGS,
                NFT_SET_ELEM_INTERVAL_END,
            );
        } else if timeout_secs > 0 {
            let timeout_ms = timeout_secs.saturating_mul(1000);
            Self::append_nla_u64(&mut elem_attrs, NFTA_SET_ELEM_TIMEOUT, timeout_ms);
        }
        elem_attrs
    }

    fn ensure_interval_root(&mut self, set_name: &str, zero_bytes: &[u8]) {
        let elem = Self::build_interval_elem_attrs(zero_bytes, true, 0);
        let mut elem_box = Vec::new();
        Self::append_nla_nested(&mut elem_box, 1, &elem);

        let mut payload = Vec::new();
        Self::append_nla_str(&mut payload, NFTA_SET_ELEM_LIST_TABLE, &self.table_name);
        Self::append_nla_str(&mut payload, NFTA_SET_ELEM_LIST_SET, set_name);
        Self::append_nla_nested(&mut payload, NFTA_SET_ELEM_LIST_ELEMENTS, &elem_box);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &payload,
        );
        let _ = self.send_batch_checked(&msg_buf, 1, true, false);
    }

    fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        }
    }

    fn flush_chain_if_exists(&self, chain: &str) -> Result<(), Box<dyn std::error::Error>> {
        let exists = std::process::Command::new("nft")
            .args(["list", "chain", "inet", &self.table_name, chain])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if exists {
            let status = std::process::Command::new("nft")
                .args(["flush", "chain", "inet", &self.table_name, chain])
                .status()?;
            if !status.success() {
                return Err(format!("failed to flush bannix nftables chain '{}'", chain).into());
            }
        }
        Ok(())
    }
}

impl Drop for NetlinkBackend {
    fn drop(&mut self) {
        if let Some(fd) = self.sock_fd.take() {
            unsafe { libc::close(fd) };
        }
    }
}

impl FirewallBackend for NetlinkBackend {
    fn is_supported(&mut self) -> bool {
        self.ensure_socket().is_ok()
    }

    fn init(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if !valid_nft_identifier(&self.table_name) {
            return Err("invalid nftables table name".into());
        }

        // Idempotent startup: flush bannix-owned chains while retaining blacklist & subnet sets
        self.flush_chain_if_exists(&self.chain_name)?;
        self.flush_chain_if_exists(&self.subnet_chain_name)?;

        let mut msg_buf = Vec::new();
        let mut ack_count = 0usize;

        // 1. Table: inet <table_name>
        let mut t_payload = Vec::new();
        Self::append_nla_str(&mut t_payload, NFTA_TABLE_NAME, &self.table_name);
        Self::append_nla_u32(&mut t_payload, NFTA_TABLE_FLAGS, 0);
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &t_payload,
        );
        ack_count += 1;

        // 2. Chain: input (hook input priority -150; policy accept)
        let mut hook_data = Vec::new();
        Self::append_nla_u32(&mut hook_data, NFTA_HOOK_HOOKNUM, 1);
        Self::append_nla_u32(&mut hook_data, NFTA_HOOK_PRIORITY, (-150i32) as u32);

        let mut c_payload = Vec::new();
        Self::append_nla_str(&mut c_payload, NFTA_CHAIN_TABLE, &self.table_name);
        Self::append_nla_str(&mut c_payload, NFTA_CHAIN_NAME, &self.chain_name);
        Self::append_nla_str(&mut c_payload, NFTA_CHAIN_TYPE, "filter");
        Self::append_nla_u32(&mut c_payload, NFTA_CHAIN_POLICY, 1);
        Self::append_nla_nested(&mut c_payload, NFTA_CHAIN_HOOK, &hook_data);
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &c_payload,
        );
        ack_count += 1;

        // 3. Chain: subnet_input (hook input priority -149; policy accept)
        let mut subnet_hook_data = Vec::new();
        Self::append_nla_u32(&mut subnet_hook_data, NFTA_HOOK_HOOKNUM, 1);
        Self::append_nla_u32(&mut subnet_hook_data, NFTA_HOOK_PRIORITY, (-149i32) as u32);

        let mut sc_payload = Vec::new();
        Self::append_nla_str(&mut sc_payload, NFTA_CHAIN_TABLE, &self.table_name);
        Self::append_nla_str(&mut sc_payload, NFTA_CHAIN_NAME, &self.subnet_chain_name);
        Self::append_nla_str(&mut sc_payload, NFTA_CHAIN_TYPE, "filter");
        Self::append_nla_u32(&mut sc_payload, NFTA_CHAIN_POLICY, 1);
        Self::append_nla_nested(&mut sc_payload, NFTA_CHAIN_HOOK, &subnet_hook_data);
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &sc_payload,
        );
        ack_count += 1;

        let table_name = self.table_name.clone();
        let chain_name = self.chain_name.clone();
        let subnet_chain_name = self.subnet_chain_name.clone();
        let set_v4 = self.set_v4.clone();
        let set_v6 = self.set_v6.clone();
        let subnet_set_v4 = self.subnet_set_v4.clone();
        let subnet_set_v6 = self.subnet_set_v6.clone();

        // 4. Individual IP Sets: blacklist_v4 & blacklist_v6 (flags timeout)
        for (set_name, key_type, key_len, set_id) in [
            (set_v4.as_str(), 7u32, 4u32, 1u32),
            (set_v6.as_str(), 8u32, 16u32, 2u32),
        ] {
            let mut s_payload = Vec::new();
            Self::append_nla_str(&mut s_payload, NFTA_SET_TABLE, &table_name);
            Self::append_nla_str(&mut s_payload, NFTA_SET_NAME, set_name);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_FLAGS, NFT_SET_TIMEOUT);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_KEY_TYPE, key_type);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_KEY_LEN, key_len);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_ID, set_id);
            let seq = self.next_seq();
            Self::append_nlmsg(
                &mut msg_buf,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
                seq,
                0,
                NFPROTO_INET,
                0,
                &s_payload,
            );
            ack_count += 1;
        }

        // 5. CIDR Subnet Sets: subnet_v4 & subnet_v6 (flags interval,timeout)
        for (set_name, key_type, key_len, set_id) in [
            (subnet_set_v4.as_str(), 7u32, 4u32, 3u32),
            (subnet_set_v6.as_str(), 8u32, 16u32, 4u32),
        ] {
            let mut s_payload = Vec::new();
            Self::append_nla_str(&mut s_payload, NFTA_SET_TABLE, &table_name);
            Self::append_nla_str(&mut s_payload, NFTA_SET_NAME, set_name);
            Self::append_nla_u32(
                &mut s_payload,
                NFTA_SET_FLAGS,
                NFT_SET_INTERVAL | NFT_SET_TIMEOUT,
            );
            Self::append_nla_u32(&mut s_payload, NFTA_SET_KEY_TYPE, key_type);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_KEY_LEN, key_len);
            Self::append_nla_u32(&mut s_payload, NFTA_SET_ID, set_id);
            let seq = self.next_seq();
            Self::append_nlmsg(
                &mut msg_buf,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
                seq,
                0,
                NFPROTO_INET,
                0,
                &s_payload,
            );
            ack_count += 1;
        }

        // 6. Drop rules for individual IP sets in `input` chain, and subnet sets in `subnet_input` chain
        for (chain, set_name, set_id, is_v6) in [
            (chain_name.as_str(), set_v4.as_str(), 1u32, false),
            (chain_name.as_str(), set_v6.as_str(), 2u32, true),
            (subnet_chain_name.as_str(), subnet_set_v4.as_str(), 3u32, false),
            (subnet_chain_name.as_str(), subnet_set_v6.as_str(), 4u32, true),
        ] {
            let r_payload =
                Self::build_drop_rule_payload(&table_name, chain, set_name, set_id, is_v6);
            let seq = self.next_seq();
            Self::append_nlmsg(
                &mut msg_buf,
                (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
                seq,
                0,
                NFPROTO_INET,
                0,
                &r_payload,
            );
            ack_count += 1;
        }

        self.send_batch_checked(&msg_buf, ack_count, true, false)?;

        // Seed rbtree interval root boundary (0.0.0.0 and ::) if sets are empty
        let sub4 = self.subnet_set_v4.clone();
        let sub6 = self.subnet_set_v6.clone();
        self.ensure_interval_root(&sub4, &Ipv4Addr::UNSPECIFIED.octets());
        self.ensure_interval_root(&sub6, &Ipv6Addr::UNSPECIFIED.octets());

        self.initialized = true;
        Ok(())
    }

    fn ban_ip(&mut self, ip: IpAddr, timeout_secs: u64) -> Result<(), Box<dyn std::error::Error>> {
        let (set_name, ip_bytes) = match ip {
            IpAddr::V4(v4) => (self.set_v4.clone(), v4.octets().to_vec()),
            IpAddr::V6(v6) => (self.set_v6.clone(), v6.octets().to_vec()),
        };

        let mut key_val = Vec::new();
        Self::append_nla(&mut key_val, NFTA_DATA_VALUE, &ip_bytes);

        let mut elem_attrs = Vec::new();
        Self::append_nla_nested(&mut elem_attrs, NFTA_SET_ELEM_KEY, &key_val);

        if timeout_secs > 0 {
            let timeout_ms = timeout_secs.saturating_mul(1000);
            Self::append_nla_u64(&mut elem_attrs, NFTA_SET_ELEM_TIMEOUT, timeout_ms);
        }

        let mut elem_box = Vec::new();
        Self::append_nla_nested(&mut elem_box, 1, &elem_attrs);

        let mut e_payload = Vec::new();
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_TABLE, &self.table_name);
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_SET, &set_name);
        Self::append_nla_nested(&mut e_payload, NFTA_SET_ELEM_LIST_ELEMENTS, &elem_box);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &e_payload,
        );

        self.send_batch_checked(&msg_buf, 1, true, false)?;
        self.fallback_tracker.insert(
            ip,
            if timeout_secs > 0 {
                Some(timeout_secs)
            } else {
                None
            },
        );
        Ok(())
    }

    fn unban_ip(&mut self, ip: IpAddr) -> Result<(), Box<dyn std::error::Error>> {
        let (set_name, ip_bytes) = match ip {
            IpAddr::V4(v4) => (self.set_v4.clone(), v4.octets().to_vec()),
            IpAddr::V6(v6) => (self.set_v6.clone(), v6.octets().to_vec()),
        };

        let mut key_val = Vec::new();
        Self::append_nla(&mut key_val, NFTA_DATA_VALUE, &ip_bytes);

        let mut elem_attrs = Vec::new();
        Self::append_nla_nested(&mut elem_attrs, NFTA_SET_ELEM_KEY, &key_val);

        let mut elem_box = Vec::new();
        Self::append_nla_nested(&mut elem_box, 1, &elem_attrs);

        let mut e_payload = Vec::new();
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_TABLE, &self.table_name);
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_SET, &set_name);
        Self::append_nla_nested(&mut e_payload, NFTA_SET_ELEM_LIST_ELEMENTS, &elem_box);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &e_payload,
        );

        self.send_batch_checked(&msg_buf, 1, false, true)?;
        self.fallback_tracker.remove(&ip);
        Ok(())
    }

    fn ban_subnet(
        &mut self,
        subnet: IpSubnet,
        timeout_secs: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let set_name = match subnet.net {
            IpAddr::V4(_) => self.subnet_set_v4.clone(),
            IpAddr::V6(_) => self.subnet_set_v6.clone(),
        };

        let start_bytes = Self::ip_to_bytes(subnet.net);
        let mut elem_box = Vec::new();
        let start_elem = Self::build_interval_elem_attrs(&start_bytes, false, timeout_secs);
        Self::append_nla_nested(&mut elem_box, 1, &start_elem);

        if let Some(end_ip) = subnet.next_boundary_ip() {
            let end_bytes = Self::ip_to_bytes(end_ip);
            let end_elem = Self::build_interval_elem_attrs(&end_bytes, true, 0);
            Self::append_nla_nested(&mut elem_box, 1, &end_elem);
        }

        let mut e_payload = Vec::new();
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_TABLE, &self.table_name);
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_SET, &set_name);
        Self::append_nla_nested(&mut e_payload, NFTA_SET_ELEM_LIST_ELEMENTS, &elem_box);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &e_payload,
        );

        // Fast-path: direct kernel Netlink interval insertion.
        // Fallback to `nft` interval merger if adjacent CIDR boundaries coincide in rbtree.
        if let Err(nl_err) = self.send_batch_checked(&msg_buf, 1, false, false) {
            let expr = if timeout_secs > 0 {
                format!("{{ {} timeout {}s }}", subnet, timeout_secs)
            } else {
                format!("{{ {} }}", subnet)
            };
            let status = std::process::Command::new("nft")
                .args(["add", "element", "inet", &self.table_name, &set_name, &expr])
                .status();
            match status {
                Ok(s) if s.success() => {}
                _ => return Err(Box::new(nl_err)),
            }
        }

        self.subnet_tracker.insert(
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
        let set_name = match subnet.net {
            IpAddr::V4(_) => self.subnet_set_v4.clone(),
            IpAddr::V6(_) => self.subnet_set_v6.clone(),
        };

        let start_bytes = Self::ip_to_bytes(subnet.net);
        let mut elem_box = Vec::new();
        let start_elem = Self::build_interval_elem_attrs(&start_bytes, false, 0);
        Self::append_nla_nested(&mut elem_box, 1, &start_elem);

        if let Some(end_ip) = subnet.next_boundary_ip() {
            let end_bytes = Self::ip_to_bytes(end_ip);
            let end_elem = Self::build_interval_elem_attrs(&end_bytes, true, 0);
            Self::append_nla_nested(&mut elem_box, 1, &end_elem);
        }

        let mut e_payload = Vec::new();
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_TABLE, &self.table_name);
        Self::append_nla_str(&mut e_payload, NFTA_SET_ELEM_LIST_SET, &set_name);
        Self::append_nla_nested(&mut e_payload, NFTA_SET_ELEM_LIST_ELEMENTS, &elem_box);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &e_payload,
        );

        if self.send_batch_checked(&msg_buf, 1, false, true).is_err() {
            let expr = format!("{{ {} }}", subnet);
            let _ = std::process::Command::new("nft")
                .args([
                    "delete",
                    "element",
                    "inet",
                    &self.table_name,
                    &set_name,
                    &expr,
                ])
                .status();
        }

        self.subnet_tracker.remove(&subnet);
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut t_payload = Vec::new();
        Self::append_nla_str(&mut t_payload, NFTA_TABLE_NAME, &self.table_name);

        let mut msg_buf = Vec::new();
        let seq = self.next_seq();
        Self::append_nlmsg(
            &mut msg_buf,
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            0,
            NFPROTO_INET,
            0,
            &t_payload,
        );

        self.send_batch_checked(&msg_buf, 1, false, true)?;
        self.fallback_tracker.clear();
        self.subnet_tracker.clear();
        self.initialized = false;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "nftables (Netlink)"
    }

    fn list_banned(&self) -> Vec<(IpAddr, Option<u64>)> {
        let mut results = Vec::new();
        let mut nft_success = false;

        for set in [&self.set_v4, &self.set_v6] {
            if let Ok(output) = std::process::Command::new("nft")
                .args(["-j", "list", "set", "inet", &self.table_name, set])
                .output()
            {
                if output.status.success() {
                    nft_success = true;
                    if let Ok(json) = std::str::from_utf8(&output.stdout) {
                        results.extend(parse_nft_json_elements(json));
                    }
                }
            }
        }

        if nft_success {
            results
        } else {
            self.fallback_tracker
                .iter()
                .map(|(ip, t)| (*ip, *t))
                .collect()
        }
    }

    fn list_banned_subnets(&self) -> Vec<(IpSubnet, Option<u64>)> {
        let mut results = Vec::new();
        let mut nft_success = false;

        for set in [&self.subnet_set_v4, &self.subnet_set_v6] {
            if let Ok(output) = std::process::Command::new("nft")
                .args(["-j", "list", "set", "inet", &self.table_name, set])
                .output()
            {
                if output.status.success() {
                    nft_success = true;
                    if let Ok(json) = std::str::from_utf8(&output.stdout) {
                        results.extend(parse_nft_json_subnets(json));
                    }
                }
            }
        }

        if nft_success {
            results
        } else {
            self.subnet_tracker.iter().map(|(s, t)| (*s, *t)).collect()
        }
    }
}

pub fn parse_nft_json_elements(json: &str) -> Vec<(IpAddr, Option<u64>)> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut pos = 0;
    while let Some(val_idx) = json[pos..].find("\"val\":") {
        let actual_val_idx = pos + val_idx + 6;
        let rest = &json[actual_val_idx..];
        if let Some(start_q) = rest.find('"') {
            let after_q = &rest[start_q + 1..];
            if let Some(end_q) = after_q.find('"') {
                let ip_str = &after_q[..end_q];
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let slice_len = (end_q + 120).min(after_q.len());
                    let context = &after_q[..slice_len];

                    let mut expires = None;
                    if let Some(e_idx) = context.find("\"expires\":") {
                        let num_str: String = context[e_idx + 10..]
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(e) = num_str.parse::<u64>() {
                            expires = Some(e);
                        }
                    }

                    if seen.insert(ip) {
                        results.push((ip, expires));
                    }
                }
            }
        }
        pos = actual_val_idx + 1;
    }

    if let Some(elem_idx) = json.find("\"elem\":") {
        let rest = &json[elem_idx + 7..];
        if let Some(start_arr) = rest.find('[') {
            let arr_rest = &rest[start_arr + 1..];
            if let Some(end_arr) = arr_rest.find(']') {
                let elem_content = &arr_rest[..end_arr];
                let mut p = 0;
                while let Some(q1) = elem_content[p..].find('"') {
                    let s_idx = p + q1 + 1;
                    if let Some(q2) = elem_content[s_idx..].find('"') {
                        let candidate = &elem_content[s_idx..s_idx + q2];
                        if let Ok(ip) = candidate.parse::<IpAddr>() {
                            if seen.insert(ip) {
                                results.push((ip, None));
                            }
                        }
                        p = s_idx + q2 + 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    results
}

pub fn parse_nft_json_subnets(json: &str) -> Vec<(IpSubnet, Option<u64>)> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut pos = 0;

    // Format 1: {"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "timeout": 60, "expires": 59}}
    // or {"prefix": {"addr": "198.51.100.0", "len": 24}} without timeout
    while let Some(p_idx) = json[pos..].find("\"prefix\":") {
        let actual_idx = pos + p_idx + 9;
        let rest = &json[actual_idx..];
        let window_len = rest.len().min(220);
        let window = &rest[..window_len];

        let addr_opt = window.find("\"addr\":").and_then(|a_idx| {
            let after_a = &window[a_idx + 7..];
            let q1 = after_a.find('"')?;
            let after_q1 = &after_a[q1 + 1..];
            let q2 = after_q1.find('"')?;
            after_q1[..q2].parse::<IpAddr>().ok()
        });

        let len_opt = window.find("\"len\":").and_then(|l_idx| {
            let num_str: String = window[l_idx + 6..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            num_str.parse::<u8>().ok()
        });

        if let (Some(addr), Some(prefix_len)) = (addr_opt, len_opt) {
            if let Some(subnet) = IpSubnet::from_ip_and_prefix(addr, prefix_len) {
                let mut expires = None;
                if let Some(e_idx) = window.find("\"expires\":") {
                    let num_str: String = window[e_idx + 10..]
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if let Ok(e) = num_str.parse::<u64>() {
                        expires = Some(e);
                    }
                }
                if seen.insert(subnet) {
                    results.push((subnet, expires));
                }
            }
        }
        pos = actual_idx + 1;
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nft_json_elements() {
        let json_with_timeout = r#"{"nftables": [{"set": {"family": "inet", "name": "bannix_v4", "table": "bannix", "elem": [{"elem": {"val": "198.51.100.199", "timeout": 30, "expires": 28}}]}}]}"#;
        let res1 = parse_nft_json_elements(json_with_timeout);
        assert_eq!(res1.len(), 1);
        assert_eq!(res1[0].0, "198.51.100.199".parse::<IpAddr>().unwrap());
        assert_eq!(res1[0].1, Some(28));

        let json_plain_elements = r#"{"nftables": [{"set": {"family": "inet", "name": "bannix_v4", "table": "bannix", "elem": ["198.51.100.200", "2001:db8::1"]}}]}"#;
        let res2 = parse_nft_json_elements(json_plain_elements);
        assert_eq!(res2.len(), 2);
        assert_eq!(res2[0].0, "198.51.100.200".parse::<IpAddr>().unwrap());
        assert_eq!(res2[0].1, None);
        assert_eq!(res2[1].0, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(res2[1].1, None);
    }

    #[test]
    fn test_parse_nft_json_subnets() {
        let json_subnet = r#"{"nftables": [{"set": {"family": "inet", "name": "subnet_v4", "table": "bannix_filter", "flags": ["interval", "timeout"], "elem": [{"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "timeout": 60, "expires": 59}}, {"elem": {"val": {"prefix": {"addr": "2001:db8::", "len": 64}}, "timeout": 120, "expires": 115}}]}}]}"#;
        let parsed = parse_nft_json_subnets(json_subnet);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, IpSubnet::parse_cidr("198.51.100.0/24").unwrap());
        assert_eq!(parsed[0].1, Some(59));
        assert_eq!(parsed[1].0, IpSubnet::parse_cidr("2001:db8::/64").unwrap());
        assert_eq!(parsed[1].1, Some(115));
    }
}
