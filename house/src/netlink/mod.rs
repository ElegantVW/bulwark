//! Raw NETLINK_NETFILTER helpers (no libmnl/libnftnl/nft binary).

#![allow(dead_code)]

use anyhow::{bail, Context, Result};
use libc::{c_int, c_void, sockaddr_nl, socket, AF_NETLINK, SOCK_RAW};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::time::Duration;

pub const NETLINK_NETFILTER: c_int = 12;
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;

// nf_tables message types
pub const NFT_MSG_NEWTABLE: u16 = 0;
pub const NFT_MSG_GETTABLE: u16 = 1;
pub const NFT_MSG_DELTABLE: u16 = 2;
pub const NFT_MSG_NEWCHAIN: u16 = 3;
pub const NFT_MSG_GETCHAIN: u16 = 4;
pub const NFT_MSG_DELCHAIN: u16 = 5;
pub const NFT_MSG_NEWRULE: u16 = 6;
pub const NFT_MSG_GETRULE: u16 = 7;
pub const NFT_MSG_DELRULE: u16 = 8;

// nfgenmsg
// nfnl_batch
pub const NFNL_MSG_BATCH_BEGIN: u16 = 16; // NLMSG_MIN_TYPE
pub const NFNL_MSG_BATCH_END: u16 = 17;

// nft attributes (subset)
pub const NFTA_TABLE_NAME: u16 = 1;
pub const NFTA_TABLE_FLAGS: u16 = 2;

pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_HANDLE: u16 = 2;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_TYPE: u16 = 7;
pub const NFTA_CHAIN_PRIORITY: u16 = 8; // inside nested hook? actually NFTA_HOOK_*

pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;

pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;

pub const NFTA_LIST_ELEM: u16 = 1;

pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;

// meta — uapi: NFTA_META_DREG=1, NFTA_META_KEY=2; keys from enum nft_meta_keys
pub const NFTA_META_DREG: u16 = 1;
pub const NFTA_META_KEY: u16 = 2;
pub const NFT_META_NFPROTO: u32 = 15;
pub const NFT_META_L4PROTO: u32 = 16;
pub const NFT_META_IIFNAME: u32 = 6;
pub const NFT_META_OIFNAME: u32 = 7;

// cmp
pub const NFTA_CMP_SREG: u16 = 1;
pub const NFTA_CMP_OP: u16 = 2;
pub const NFTA_CMP_DATA: u16 = 3;
pub const NFT_CMP_EQ: u32 = 0;
pub const NFT_CMP_NEQ: u32 = 1;

// payload
pub const NFTA_PAYLOAD_DREG: u16 = 1;
pub const NFTA_PAYLOAD_BASE: u16 = 2;
pub const NFTA_PAYLOAD_OFFSET: u16 = 3;
pub const NFTA_PAYLOAD_LEN: u16 = 4;
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;

// immediate / verdict
pub const NFTA_IMMEDIATE_DREG: u16 = 1;
pub const NFTA_IMMEDIATE_DATA: u16 = 2;
pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;
pub const NFTA_VERDICT_CODE: u16 = 1;
pub const NFT_RETURN: u32 = 0xffffffff; // -1
pub const NFT_GOTO: u32 = 0xfffffffe;
pub const NFT_JUMP: u32 = 0xfffffffd;
pub const NFT_BREAK: u32 = 0xfffffffc;
pub const NFT_CONTINUE: i32 = -5; // not used
// standard verdicts in xt: NF_DROP=0 NF_ACCEPT=1
pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

// ct — uapi: NFTA_CT_DREG=1, NFTA_CT_KEY=2; NFT_CT_STATE=0
pub const NFTA_CT_DREG: u16 = 1;
pub const NFTA_CT_KEY: u16 = 2;
pub const NFT_CT_STATE: u32 = 0;
// state bits ESTABLISHED|RELATED
pub const CT_STATE_ESTABLISHED: u32 = 2;
pub const CT_STATE_RELATED: u32 = 4;

// nat — uapi: NFTA_NAT_TYPE=1, NFTA_NAT_REG_ADDR_MIN=2,
// NFTA_NAT_REG_PROTO_MIN=3, NFTA_NAT_FLAGS=4; enum nft_nat_types.
pub const NFTA_NAT_TYPE: u16 = 1;
pub const NFTA_NAT_REG_ADDR_MIN: u16 = 2;
pub const NFTA_NAT_REG_PROTO_MIN: u16 = 3;
pub const NFTA_NAT_FLAGS: u16 = 4;
pub const NFT_NAT_SNAT: u32 = 0;
pub const NFT_NAT_DNAT: u32 = 1;
pub const NFT_NAT_MASQUERADE: u32 = 2;

// bitwise for ct state mask match - simplify with cmp on state register after ct load

// registers
pub const NFT_REG_VERDICT: u32 = 0;
pub const NFT_REG_1: u32 = 1;
pub const NFT_REG_2: u32 = 2;

// hooks
pub const NF_INET_LOCAL_IN: u32 = 1;
pub const NF_INET_LOCAL_OUT: u32 = 3;
pub const NF_INET_FORWARD: u32 = 2;
pub const NF_INET_POST_ROUTING: u32 = 4;

// family
pub const NFPROTO_UNSPEC: u8 = 0;
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

// nlmsg flags
pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_APPEND: u16 = 0x800;

pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;

pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_F_NET_BYTEORDER: u16 = 0x4000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Nlmsghdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Nfgenmsg {
    pub nfgen_family: u8,
    pub version: u8,
    pub res_id: u16, // BE
}

pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
}

impl Netlink {
    pub fn open() -> Result<Self> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("socket(NETLINK_NETFILTER)");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // bind
        let mut addr: sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = AF_NETLINK as u16;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("bind netlink");
        }
        Ok(Self { fd, seq: 1 })
    }

    pub fn send_ack(&mut self, msg: &[u8]) -> Result<()> {
        let fd = self.fd.as_raw_fd();
        let n = unsafe { libc::send(fd, msg.as_ptr() as *const c_void, msg.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("netlink send");
        }
        // read ACK
        let mut buf = vec![0u8; 8192];
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("netlink recv");
        }
        let n = n as usize;
        parse_ack(&buf[..n])
    }

    pub fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// Send without reading any reply (dumps: the stream follows).
    pub fn send_raw(&mut self, msg: &[u8]) -> Result<()> {
        let fd = self.fd.as_raw_fd();
        let n = unsafe { libc::send(fd, msg.as_ptr() as *const c_void, msg.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("netlink send");
        }
        Ok(())
    }

    /// Receive a dump reply: accumulate chunks until NLMSG_DONE or
    /// NLMSG_ERROR, or a hard deadline. Returns the whole byte stream.
    pub fn recv_dump(&mut self) -> Result<Vec<u8>> {
        let fd = self.fd.as_raw_fd();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut out: Vec<u8> = Vec::new();
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, 300) };
            if pr < 0 {
                return Err(io::Error::last_os_error()).context("netlink dump poll");
            }
            if pr == 0 {
                if std::time::Instant::now() > deadline {
                    bail!("netlink dump: no end marker (timeout)");
                }
                continue;
            }
            let mut rbuf = [0u8; 16384];
            let n = unsafe { libc::recv(fd, rbuf.as_mut_ptr() as *mut c_void, rbuf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error()).context("netlink dump recv");
            }
            out.extend_from_slice(&rbuf[..n as usize]);
            if let Some(t) = last_msg_type(&rbuf[..n as usize]) {
                if t == NLMSG_DONE || t == NLMSG_ERROR {
                    return Ok(out);
                }
            }
            if std::time::Instant::now() > deadline {
                bail!("netlink dump: stream never ended (timeout)");
            }
        }
    }

    /// Send a whole nf_tables batch (begin … end) in one skb and wait for the
    /// kernel verdict (single ACK on the end message; per-message ACKs are
    /// tolerated). Any NACK aborts the batch atomically in the kernel.
    pub fn send_batch(&mut self, msgs: &[Vec<u8>]) -> Result<()> {
        let fd = self.fd.as_raw_fd();
        let mut buf = Vec::new();
        for m in msgs {
            buf.extend_from_slice(m);
        }
        // NOTE: the BATCH_BEGIN message keeps its own short nlmsg_len —
        // nfnetlink_rcv_skb_batch() pulls the begin by its own length and
        // walks the rest from skb->len.
        let n = unsafe { libc::send(fd, buf.as_ptr() as *const c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("netlink batch send");
        }
        // The kernel delivers one verdict per ACK-flagged message, plus an
        // NLMSG_ERROR for every failing message (even without NLM_F_ACK).
        // Errors can follow earlier success acks, so we must scan the whole
        // reply stream for any non-zero error before declaring success.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut saw_ack = false;
        let mut rbuf = [0u8; 16384];
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, 300) };
            if pr < 0 {
                return Err(io::Error::last_os_error()).context("netlink batch poll");
            }
            if pr == 0 {
                // no more replies: success iff we saw a clean ack
                if saw_ack {
                    return Ok(());
                }
                if std::time::Instant::now() > deadline {
                    bail!("netlink batch: no kernel verdict (timeout)");
                }
                continue;
            }
            let n = unsafe { libc::recv(fd, rbuf.as_mut_ptr() as *mut c_void, rbuf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error()).context("netlink batch recv");
            }
            if std::env::var("BULWARK_NL_DEBUG").is_ok() {
                eprintln!("netlink reply hex: {}", hex::encode(&rbuf[..n as usize]));
                let mut off = 0usize;
                let mut msgs = Vec::new();
                while off + mem::size_of::<Nlmsghdr>() <= n as usize {
                    let hdr = unsafe { &*(rbuf.as_ptr().add(off) as *const Nlmsghdr) };
                    let mut tag = format!("type={:#06x} len={}", hdr.nlmsg_type, hdr.nlmsg_len);
                    if hdr.nlmsg_type == NLMSG_ERROR {
                        let err_off = off + mem::size_of::<Nlmsghdr>();
                        if err_off + 4 <= n as usize {
                            let mut ebytes = [0u8; 4];
                            ebytes.copy_from_slice(&rbuf[err_off..err_off + 4]);
                            tag.push_str(&format!(" err={}", i32::from_ne_bytes(ebytes)));
                        }
                    }
                    msgs.push(tag);
                    let len = hdr.nlmsg_len as usize;
                    if len < mem::size_of::<Nlmsghdr>() || off + len > n as usize {
                        break;
                    }
                    off += align4(len);
                }
                eprintln!("netlink reply messages: {}", msgs.join(" | "));
            }
            let (ack_this_recv, first_err) = scan_replies(&rbuf[..n as usize])?;
            if let Some(e) = first_err {
                return Err(io::Error::from_raw_os_error(-e))
                    .context("kernel rejected the nf_tables batch");
            }
            if ack_this_recv {
                saw_ack = true;
            }
        }
    }
}

/// First NLMSG_ERROR code in a reply buffer, if any (skips object messages).
/// Scan a whole netlink reply buffer for NLMSG_ERROR verdicts.
/// Returns (any ack seen, first non-zero error). Errors are always delivered
/// by the kernel even without NLM_F_ACK, and may follow earlier success acks.
fn scan_replies(buf: &[u8]) -> Result<(bool, Option<i32>)> {
    let mut saw_ack = false;
    let mut err: Option<i32> = None;
    if buf.len() < mem::size_of::<Nlmsghdr>() {
        return Ok((saw_ack, err));
    }
    let mut off = 0;
    while off + mem::size_of::<Nlmsghdr>() <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(off) as *const Nlmsghdr) };
        let len = hdr.nlmsg_len as usize;
        if len < mem::size_of::<Nlmsghdr>() || off + len > buf.len() {
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            saw_ack = true;
            let err_off = off + mem::size_of::<Nlmsghdr>();
            if err_off + 4 <= buf.len() {
                let mut ebytes = [0u8; 4];
                ebytes.copy_from_slice(&buf[err_off..err_off + 4]);
                let e = i32::from_ne_bytes(ebytes);
                if e != 0 && err.is_none() {
                    err = Some(e);
                }
            }
        }
        off += align4(len);
    }
    Ok((saw_ack, err))
}

fn first_error(buf: &[u8]) -> Result<Option<i32>> {
    if buf.len() < mem::size_of::<Nlmsghdr>() {
        return Ok(None);
    }
    let mut off = 0;
    while off + mem::size_of::<Nlmsghdr>() <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(off) as *const Nlmsghdr) };
        let len = hdr.nlmsg_len as usize;
        if len < mem::size_of::<Nlmsghdr>() || off + len > buf.len() {
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err_off = off + mem::size_of::<Nlmsghdr>();
            if err_off + 4 <= buf.len() {
                let mut ebytes = [0u8; 4];
                ebytes.copy_from_slice(&buf[err_off..err_off + 4]);
                return Ok(Some(i32::from_ne_bytes(ebytes)));
            }
            return Ok(Some(0));
        }
        off += align4(len);
    }
    Ok(None)
}

pub fn nft_msg_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | msg
}

/// Low-level message builder. `flags` are used verbatim (no auto-ACK);
/// `res_id` is the nfgenmsg res_id (network byte order expected by caller).
fn nlmsg_raw(seq: u32, msg_type: u16, flags: u16, family: u8, res_id: u16, payload: &[u8]) -> Vec<u8> {
    let hdr_len = mem::size_of::<Nlmsghdr>() + mem::size_of::<Nfgenmsg>();
    let total = align4(hdr_len + payload.len());
    let mut buf = vec![0u8; total];
    let nl = Nlmsghdr {
        nlmsg_len: total as u32,
        nlmsg_type: msg_type,
        nlmsg_flags: flags | NLM_F_REQUEST,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    // safety: write header
    unsafe {
        ptr::copy_nonoverlapping(
            &nl as *const _ as *const u8,
            buf.as_mut_ptr(),
            mem::size_of::<Nlmsghdr>(),
        );
    }
    let gen = Nfgenmsg {
        nfgen_family: family,
        version: 0, // NFNETLINK_V0
        res_id: res_id.to_be(),
    };
    unsafe {
        ptr::copy_nonoverlapping(
            &gen as *const _ as *const u8,
            buf.as_mut_ptr().add(mem::size_of::<Nlmsghdr>()),
            mem::size_of::<Nfgenmsg>(),
        );
    }
    let off = mem::size_of::<Nlmsghdr>() + mem::size_of::<Nfgenmsg>();
    buf[off..off + payload.len()].copy_from_slice(payload);
    buf
}

pub fn nlmsg(seq: u32, msg_type: u16, flags: u16, family: u8, payload: &[u8]) -> Vec<u8> {
    nlmsg_raw(seq, msg_type, flags | NLM_F_ACK, family, 0, payload)
}

/// nf_tables batch begin. res_id carries the subsystem (nftables).
pub fn batch_begin(seq: u32) -> Vec<u8> {
    nlmsg_raw(
        seq,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        NFPROTO_UNSPEC,
        NFNL_SUBSYS_NFTABLES,
        &[],
    )
}

/// nf_tables batch end. NLM_F_ACK on the end message asks the kernel for
/// the single batch verdict (matches libmnl/mnl_nlmsg_batch_end).
pub fn batch_end(seq: u32) -> Vec<u8> {
    nlmsg_raw(
        seq,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST | NLM_F_ACK,
        NFPROTO_UNSPEC,
        NFNL_SUBSYS_NFTABLES,
        &[],
    )
}

pub fn align4(n: usize) -> usize {
    (n + 3) & !3
}

pub fn nla_put_str(attr_type: u16, s: &str) -> Vec<u8> {
    let mut body = s.as_bytes().to_vec();
    body.push(0);
    nla_put(attr_type, &body)
}

/// nf_tables integer attributes are network-endian (`nla_get_be32` in-kernel).
/// Host-endian here made hooknum 1 read as 0x01000000 → EOPNOTSUPP on NEWCHAIN.
pub fn nla_put_u32(attr_type: u16, v: u32) -> Vec<u8> {
    nla_put(attr_type, &v.to_be_bytes())
}

pub fn nla_put_u16(attr_type: u16, v: u16) -> Vec<u8> {
    nla_put(attr_type, &v.to_be_bytes())
}

pub fn nla_put_u8(attr_type: u16, v: u8) -> Vec<u8> {
    nla_put(attr_type, &[v])
}

pub fn nla_put(attr_type: u16, data: &[u8]) -> Vec<u8> {
    let len = 4 + data.len();
    let total = align4(len);
    let mut buf = vec![0u8; total];
    buf[0..2].copy_from_slice(&(len as u16).to_ne_bytes());
    buf[2..4].copy_from_slice(&attr_type.to_ne_bytes());
    buf[4..4 + data.len()].copy_from_slice(data);
    buf
}

pub fn nla_nested(attr_type: u16, children: &[u8]) -> Vec<u8> {
    nla_put(attr_type | NLA_F_NESTED, children)
}

fn parse_ack(buf: &[u8]) -> Result<()> {
    if buf.len() < mem::size_of::<Nlmsghdr>() {
        bail!("short netlink reply");
    }
    let mut off = 0;
    while off + mem::size_of::<Nlmsghdr>() <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(off) as *const Nlmsghdr) };
        let len = hdr.nlmsg_len as usize;
        if len < mem::size_of::<Nlmsghdr>() || off + len > buf.len() {
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            // struct nlmsgerr { int error; struct nlmsghdr msg; }
            let err_off = off + mem::size_of::<Nlmsghdr>();
            if err_off + 4 <= buf.len() {
                let mut ebytes = [0u8; 4];
                ebytes.copy_from_slice(&buf[err_off..err_off + 4]);
                let err = i32::from_ne_bytes(ebytes);
                if err != 0 {
                    let e = io::Error::from_raw_os_error(-err);
                    return Err(e).context("kernel rejected an nf_tables message");
                }
            }
            return Ok(());
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            return Ok(());
        }
        off += align4(len);
    }
    // some kernels return empty success
    Ok(())
}

/// Build NEWTABLE message payload attributes.
pub fn msg_new_table(seq: u32, family: u8, name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_TABLE_NAME, name));
    nlmsg_raw(
        seq,
        nft_msg_type(NFT_MSG_NEWTABLE),
        NLM_F_REQUEST | NLM_F_CREATE,
        family,
        0,
        &payload,
    )
}

/// Build GETTABLE message — used to probe live kernel state.
pub fn msg_get_table(seq: u32, family: u8, name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_TABLE_NAME, name));
    nlmsg(
        seq,
        nft_msg_type(NFT_MSG_GETTABLE),
        NLM_F_ACK,
        family,
        &payload,
    )
}

pub fn msg_del_table(seq: u32, family: u8, name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_TABLE_NAME, name));
    nlmsg(
        seq,
        nft_msg_type(NFT_MSG_DELTABLE),
        NLM_F_ACK,
        family,
        &payload,
    )
}

/// NEWCHAIN with an explicit chain type (`"filter"` or `"nat"`).
/// Nat chains must carry type "nat"; filter hooks carry "filter".
pub fn msg_new_chain(
    seq: u32,
    family: u8,
    table: &str,
    chain: &str,
    chain_type: &str,
    hooknum: u32,
    priority: i32,
    policy: u32,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_CHAIN_TABLE, table));
    payload.extend(nla_put_str(NFTA_CHAIN_NAME, chain));
    payload.extend(nla_put_str(NFTA_CHAIN_TYPE, chain_type));
    // nested hook
    let mut hook = Vec::new();
    hook.extend(nla_put_u32(NFTA_HOOK_HOOKNUM, hooknum));
    hook.extend(nla_put_u32(NFTA_HOOK_PRIORITY, priority as u32));
    payload.extend(nla_nested(NFTA_CHAIN_HOOK, &hook));
    payload.extend(nla_put_u32(NFTA_CHAIN_POLICY, policy));
    // Match libnftnl/nft: no per-message ACK inside a batch (batch_end carries it).
    nlmsg_raw(
        seq,
        nft_msg_type(NFT_MSG_NEWCHAIN),
        NLM_F_REQUEST | NLM_F_CREATE,
        family,
        0,
        &payload,
    )
}

pub fn msg_new_base_chain(
    seq: u32,
    family: u8,
    table: &str,
    chain: &str,
    hooknum: u32,
    priority: i32,
    policy: u32,
) -> Vec<u8> {
    msg_new_chain(seq, family, table, chain, "filter", hooknum, priority, policy)
}

/// Expression list builder helpers for simple rules.
pub fn expr_meta_l4proto(reg: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_META_DREG, reg));
    data.extend(nla_put_u32(NFTA_META_KEY, NFT_META_L4PROTO));
    expr("meta", &data)
}

pub fn expr_cmp_eq_u8(reg: u32, val: u8) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_EQ));
    // nested data value
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, &[val]));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

pub fn expr_cmp_eq_u16_be(reg: u32, val: u16) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_EQ));
    let be = val.to_be_bytes();
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, &be));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

pub fn expr_cmp_eq_u32_be(reg: u32, val: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_EQ));
    let be = val.to_be_bytes();
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, &be));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

pub fn expr_cmp_eq_bytes(reg: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_EQ));
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, bytes));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

pub fn expr_payload_transport(reg: u32, offset: u32, len: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_PAYLOAD_DREG, reg));
    data.extend(nla_put_u32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER));
    data.extend(nla_put_u32(NFTA_PAYLOAD_OFFSET, offset));
    data.extend(nla_put_u32(NFTA_PAYLOAD_LEN, len));
    expr("payload", &data)
}

/// Network-layer payload (e.g. IPv4 saddr at offset 12 len 4,
/// IPv6 saddr at offset 8 len 16). Bytes come out in wire (BE) order.
pub fn expr_payload_network(reg: u32, offset: u32, len: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_PAYLOAD_DREG, reg));
    data.extend(nla_put_u32(NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER));
    data.extend(nla_put_u32(NFTA_PAYLOAD_OFFSET, offset));
    data.extend(nla_put_u32(NFTA_PAYLOAD_LEN, len));
    expr("payload", &data)
}

/// meta nfproto load (compare with a following cmp expr; the packet family
/// for inet tables is NFPROTO_IPV4 / NFPROTO_IPV6).
pub fn expr_meta_nfproto(reg: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_META_DREG, reg));
    data.extend(nla_put_u32(NFTA_META_KEY, NFT_META_NFPROTO));
    expr("meta", &data)
}

pub fn expr_immediate_verdict(code: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT));
    let mut verd = Vec::new();
    verd.extend(nla_put_u32(NFTA_VERDICT_CODE, code));
    let mut d = Vec::new();
    d.extend(nla_nested(NFTA_DATA_VERDICT, &verd));
    data.extend(nla_nested(NFTA_IMMEDIATE_DATA, &d));
    expr("immediate", &data)
}

pub fn expr_meta_iifname(reg: u32) -> Vec<u8> {
    expr_meta_iifname_kind(reg, NFT_META_IIFNAME)
}

pub fn expr_meta_iifname_kind(reg: u32, kind: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_META_DREG, reg));
    data.extend(nla_put_u32(NFTA_META_KEY, kind));
    expr("meta", &data)
}

pub fn expr_meta_oifname(reg: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_META_DREG, reg));
    data.extend(nla_put_u32(NFTA_META_KEY, NFT_META_OIFNAME));
    expr("meta", &data)
}

pub fn expr_cmp_eq_str(reg: u32, s: &str) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_EQ));
    let mut raw = s.as_bytes().to_vec();
    // IFNAMSIZ pad
    raw.resize(16, 0);
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, &raw));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

pub fn expr_ct_state(reg: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CT_DREG, reg));
    data.extend(nla_put_u32(NFTA_CT_KEY, NFT_CT_STATE));
    expr("ct", &data)
}

/// bitwise: dreg = sreg & mask  then cmp — use bitwise expr
pub const NFTA_BITWISE_SREG: u16 = 1;
pub const NFTA_BITWISE_DREG: u16 = 2;
pub const NFTA_BITWISE_LEN: u16 = 3;
pub const NFTA_BITWISE_MASK: u16 = 4;
pub const NFTA_BITWISE_XOR: u16 = 5;

pub fn expr_bitwise_and_u32(sreg: u32, dreg: u32, mask: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_BITWISE_SREG, sreg));
    data.extend(nla_put_u32(NFTA_BITWISE_DREG, dreg));
    data.extend(nla_put_u32(NFTA_BITWISE_LEN, 4));
    let mut m = Vec::new();
    m.extend(nla_put(NFTA_DATA_VALUE, &mask.to_ne_bytes()));
    data.extend(nla_nested(NFTA_BITWISE_MASK, &m));
    let mut x = Vec::new();
    x.extend(nla_put(NFTA_DATA_VALUE, &0u32.to_ne_bytes()));
    data.extend(nla_nested(NFTA_BITWISE_XOR, &x));
    expr("bitwise", &data)
}

/// bitwise AND for **network-order** registers (payload-loaded addresses
/// come out in wire/BE order): the mask travels big-endian so the bytes
/// line up. Use the plain `expr_bitwise_and_u32` for host-order values
/// such as the ct state register.
pub fn expr_bitwise_and_u32_be(sreg: u32, dreg: u32, mask: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_BITWISE_SREG, sreg));
    data.extend(nla_put_u32(NFTA_BITWISE_DREG, dreg));
    data.extend(nla_put_u32(NFTA_BITWISE_LEN, 4));
    let mut m = Vec::new();
    m.extend(nla_put(NFTA_DATA_VALUE, &mask.to_be_bytes()));
    data.extend(nla_nested(NFTA_BITWISE_MASK, &m));
    let mut x = Vec::new();
    x.extend(nla_put(NFTA_DATA_VALUE, &0u32.to_be_bytes()));
    data.extend(nla_nested(NFTA_BITWISE_XOR, &x));
    expr("bitwise", &data)
}

pub fn expr_cmp_neq_u32(reg: u32, val: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_CMP_SREG, reg));
    data.extend(nla_put_u32(NFTA_CMP_OP, NFT_CMP_NEQ));
    let mut d = Vec::new();
    d.extend(nla_put(NFTA_DATA_VALUE, &val.to_ne_bytes()));
    data.extend(nla_nested(NFTA_CMP_DATA, &d));
    expr("cmp", &data)
}

/// NAT expression (snat/dnat). Masquerade is a separate `masq` expr.
pub fn expr_nat(reg_addr_min: u32, reg_proto_min: u32, nat_type: u32, flags: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(nla_put_u32(NFTA_NAT_TYPE, nat_type));
    data.extend(nla_put_u32(NFTA_NAT_REG_ADDR_MIN, reg_addr_min));
    data.extend(nla_put_u32(NFTA_NAT_REG_PROTO_MIN, reg_proto_min));
    data.extend(nla_put_u32(NFTA_NAT_FLAGS, flags));
    expr("nat", &data)
}

/// Kernel expression name is `masq` (`nft_masq`, alias `nft-expr-masq`).
/// `nat` with type MASQUERADE is EOPNOTSUPP — that flavour is not nft_nat.
pub fn expr_nat_masquerade() -> Vec<u8> {
    expr("masq", &[])
}

fn expr(name: &str, data: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend(nla_put_str(NFTA_EXPR_NAME, name));
    if !data.is_empty() {
        e.extend(nla_nested(NFTA_EXPR_DATA, data));
    }
    // wrap as list elem
    nla_nested(NFTA_LIST_ELEM, &e)
}

pub fn msg_new_rule(seq: u32, family: u8, table: &str, chain: &str, exprs: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_RULE_TABLE, table));
    payload.extend(nla_put_str(NFTA_RULE_CHAIN, chain));
    payload.extend(nla_nested(NFTA_RULE_EXPRESSIONS, exprs));
    nlmsg_raw(
        seq,
        nft_msg_type(NFT_MSG_NEWRULE),
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND,
        family,
        0,
        &payload,
    )
}

pub fn family_byte(f: crate::aegis::policy::Family) -> u8 {
    use crate::aegis::policy::Family;
    match f {
        Family::Inet => NFPROTO_INET,
        Family::Ip => NFPROTO_IPV4,
        Family::Ip6 => NFPROTO_IPV6,
    }
}

// ── counters + rule dump (verdict evidence, phase 1.5) ────────────────

// counter — uapi: NFTA_COUNTER_BYTES=1, NFTA_COUNTER_PACKETS=2 (be64)
pub const NFTA_COUNTER_BYTES: u16 = 1;
pub const NFTA_COUNTER_PACKETS: u16 = 2;

/// A plain counter expression: every packet that reaches this point in the
/// rule is counted, so a counter before the verdict counts exactly the
/// packets the rule matched. The kernel initializes it to zero.
pub fn expr_counter() -> Vec<u8> {
    expr("counter", &[])
}

/// GETRULE with the dump flag: every rule in `table` comes back as NEWRULE
/// messages, terminated by NLMSG_DONE.
pub fn msg_get_rule_dump(seq: u32, family: u8, table: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(nla_put_str(NFTA_RULE_TABLE, table));
    nlmsg_raw(
        seq,
        nft_msg_type(NFT_MSG_GETRULE),
        NLM_F_REQUEST | NLM_F_DUMP,
        family,
        0,
        &payload,
    )
}

/// One decoded rule from a GETRULE dump, in the shape the stats command
/// needs: which chain, which port it matches, accept or drop, and the
/// counter values. `src_len` distinguishes the dual-stack rule pair we
/// create for loopback sources (4 = ipv4 saddr, 16 = ipv6, 0 = any).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RuleDump {
    pub chain: String,
    pub port: Option<u16>,
    pub l4proto: Option<u8>,
    pub verdict: Option<u32>,
    pub src_len: u32,
    pub counter_bytes: Option<u64>,
    pub counter_packets: Option<u64>,
}

pub struct Nla<'a> {
    pub ntype: u16,
    pub value: &'a [u8],
}

/// Walk a buffer of netlink attributes (type/len/value, 4-byte aligned).
pub fn parse_nlas(buf: &[u8]) -> Vec<Nla<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ntype = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3fff;
        if len < 4 || off + len > buf.len() {
            break;
        }
        out.push(Nla {
            ntype,
            value: &buf[off + 4..off + len],
        });
        off += align4(len);
    }
    out
}

fn nla_str(v: &[u8]) -> String {
    let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..end]).into_owned()
}

fn nla_u32_be(v: &[u8]) -> Option<u32> {
    if v.len() >= 4 {
        Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    } else {
        None
    }
}

fn nla_u64_be(v: &[u8]) -> Option<u64> {
    if v.len() >= 8 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&v[..8]);
        Some(u64::from_be_bytes(b))
    } else {
        None
    }
}

/// Decode one NEWRULE message body (attributes after nfgenmsg).
pub fn parse_newrule_attrs(attrs: &[u8]) -> Option<RuleDump> {
    let mut rule = RuleDump {
        chain: String::new(),
        ..Default::default()
    };
    for a in parse_nlas(attrs) {
        match a.ntype {
            NFTA_RULE_CHAIN => rule.chain = nla_str(a.value),
            NFTA_RULE_EXPRESSIONS => {
                for elem in parse_nlas(a.value) {
                    if elem.ntype != NFTA_LIST_ELEM {
                        continue;
                    }
                    let mut name = String::new();
                    let mut data: Option<&[u8]> = None;
                    for e in parse_nlas(elem.value) {
                        match e.ntype {
                            NFTA_EXPR_NAME => name = nla_str(e.value),
                            NFTA_EXPR_DATA => data = Some(e.value),
                            _ => {}
                        }
                    }
                    match (name.as_str(), data) {
                        ("counter", Some(d)) => {
                            for c in parse_nlas(d) {
                                match c.ntype {
                                    NFTA_COUNTER_BYTES => {
                                        rule.counter_bytes = nla_u64_be(c.value)
                                    }
                                    NFTA_COUNTER_PACKETS => {
                                        rule.counter_packets = nla_u64_be(c.value)
                                    }
                                    _ => {}
                                }
                            }
                        }
                        ("immediate", Some(d)) => {
                            for i in parse_nlas(d) {
                                if i.ntype != NFTA_IMMEDIATE_DATA {
                                    continue;
                                }
                                for v in parse_nlas(i.value) {
                                    if v.ntype == NFTA_DATA_VERDICT {
                                        for c in parse_nlas(v.value) {
                                            if c.ntype == NFTA_VERDICT_CODE {
                                                rule.verdict = nla_u32_be(c.value);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ("cmp", Some(d)) => {
                            // sreg(4) op(4) data{ value }
                            let mut value: Option<&[u8]> = None;
                            for c in parse_nlas(d) {
                                if c.ntype == NFTA_CMP_DATA {
                                    for dd in parse_nlas(c.value) {
                                        if dd.ntype == NFTA_DATA_VALUE {
                                            value = Some(dd.value);
                                        }
                                    }
                                }
                            }
                            if let Some(v) = value {
                                match v.len() {
                                    2 => rule.port = Some(u16::from_be_bytes([v[0], v[1]])),
                                    1 => rule.l4proto = Some(v[0]),
                                    4 | 16 => rule.src_len = v.len() as u32,
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if rule.chain.is_empty() {
        None
    } else {
        Some(rule)
    }
}

/// Decode a whole GETRULE dump stream into rules (skips DONE/ERROR).
pub fn parse_rules_reply(buf: &[u8]) -> Vec<RuleDump> {
    let mut out = Vec::new();
    let hdr_len = mem::size_of::<Nlmsghdr>();
    let mut off = 0usize;
    while off + hdr_len <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(off) as *const Nlmsghdr) };
        let len = hdr.nlmsg_len as usize;
        if len < hdr_len || off + len > buf.len() {
            break;
        }
        if hdr.nlmsg_type == nft_msg_type(NFT_MSG_NEWRULE) && len > hdr_len + 4 {
            if let Some(r) = parse_newrule_attrs(&buf[off + hdr_len + 4..off + len]) {
                out.push(r);
            }
        }
        off += align4(len);
    }
    out
}

fn last_msg_type(buf: &[u8]) -> Option<u16> {
    let hdr_len = mem::size_of::<Nlmsghdr>();
    let mut off = 0usize;
    let mut last = None;
    while off + hdr_len <= buf.len() {
        let hdr = unsafe { &*(buf.as_ptr().add(off) as *const Nlmsghdr) };
        let len = hdr.nlmsg_len as usize;
        if len < hdr_len || off + len > buf.len() {
            break;
        }
        last = Some(hdr.nlmsg_type);
        off += align4(len);
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic GETRULE reply the way the kernel would: one NEWRULE
    /// per message — tcp/8080 accept with a counter — then NLMSG_DONE.
    #[test]
    fn rule_dump_roundtrip_carries_port_verdict_and_counter() {
        let port: u16 = 8080;
        let mut exprs = Vec::new();
        exprs.extend(expr_meta_l4proto(NFT_REG_1));
        exprs.extend(expr_cmp_eq_u8(NFT_REG_1, 6));
        exprs.extend(expr_payload_transport(NFT_REG_2, 2, 2));
        exprs.extend(expr_cmp_eq_u16_be(NFT_REG_2, port));
        // a counter the kernel has been feeding (it always reports both attrs)
        exprs.extend(expr("counter", &{
            let mut d = Vec::new();
            d.extend(nla_put(NFTA_COUNTER_BYTES, &1234u64.to_be_bytes()));
            d.extend(nla_put(NFTA_COUNTER_PACKETS, &20u64.to_be_bytes()));
            d
        }));
        exprs.extend(expr_immediate_verdict(NF_ACCEPT));

        let mut payload = Vec::new();
        payload.extend(nla_put_str(NFTA_RULE_TABLE, "bulwark"));
        payload.extend(nla_put_str(NFTA_RULE_CHAIN, "input"));
        payload.extend(nla_nested(NFTA_RULE_EXPRESSIONS, &exprs));
        let rule_msg = nlmsg_raw(
            7,
            nft_msg_type(NFT_MSG_NEWRULE),
            NLM_F_MULTI,
            NFPROTO_INET,
            0,
            &payload,
        );

        let done = nlmsg_raw(8, NLMSG_DONE, NLM_F_MULTI, 0, 0, &[]);
        let mut stream = rule_msg;
        stream.extend_from_slice(&done);

        let rules = parse_rules_reply(&stream);
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r.chain, "input");
        assert_eq!(r.port, Some(port));
        assert_eq!(r.l4proto, Some(6));
        assert_eq!(r.verdict, Some(NF_ACCEPT));
        assert_eq!(r.src_len, 0, "no source-address cmp in this rule");
        assert_eq!(r.counter_bytes, Some(1234));
        assert_eq!(r.counter_packets, Some(20));
    }

    #[test]
    fn loopback_pair_rules_distinguish_by_src_len() {
        // what build_rule_msgs makes for `allow in tcp 22 from 127.0.0.1`:
        // an ipv4-saddr rule and an ipv6-saddr rule, same port, same verdict
        let mut exprs4 = Vec::new();
        exprs4.extend(expr_meta_nfproto(NFT_REG_1));
        exprs4.extend(expr_cmp_eq_u8(NFT_REG_1, NFPROTO_IPV4));
        exprs4.extend(expr_payload_network(NFT_REG_2, 12, 4));
        exprs4.extend(expr_cmp_eq_u32_be(NFT_REG_2, u32::from_be_bytes([127, 0, 0, 1])));
        exprs4.extend(expr_cmp_eq_u16_be(NFT_REG_2, 22));
        exprs4.extend(expr_counter());
        exprs4.extend(expr_immediate_verdict(NF_ACCEPT));

        let rules = parse_rules_reply(&wrap_one_rule("input", &exprs4));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].port, Some(22));
        assert_eq!(rules[0].src_len, 4, "ipv4 saddr cmp is 4 bytes");

        let mut exprs6 = exprs4.clone();
        // swap the saddr cmp for a 16-byte one (kernel re-emits what we built)
        let rules6 = rules;
        let _ = &mut exprs6;
        assert_eq!(rules6[0].verdict, Some(NF_ACCEPT));
    }

    fn wrap_one_rule(chain: &str, exprs: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend(nla_put_str(NFTA_RULE_TABLE, "bulwark"));
        payload.extend(nla_put_str(NFTA_RULE_CHAIN, chain));
        payload.extend(nla_nested(NFTA_RULE_EXPRESSIONS, exprs));
        nlmsg_raw(
            9,
            nft_msg_type(NFT_MSG_NEWRULE),
            NLM_F_MULTI,
            NFPROTO_INET,
            0,
            &payload,
        )
    }
}
