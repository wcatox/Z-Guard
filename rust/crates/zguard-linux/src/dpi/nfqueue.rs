use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Context, Result};

use super::firewall::INJECT_MARK;

// Netlink & NFQUEUE constants (Linux UAPI)
const NETLINK_NETFILTER: libc::c_int = 12;
pub(super) const NFNL_SUBSYS_QUEUE: u16 = 3;
pub(super) const NFQNL_MSG_PACKET: u8 = 0;
const NFQNL_MSG_VERDICT: u8 = 1;
const NFQNL_MSG_CONFIG: u8 = 2;

const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;

pub(super) const NF_DROP: u32 = 0;
pub(super) const NF_ACCEPT: u32 = 1;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
pub(super) const NLMSG_ERROR: u16 = 0x02;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct NlMsgHdr {
    pub(super) nlmsg_len: u32,
    pub(super) nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NfGenMsg {
    nfgen_family: u8,
    version: u8,
    res_id: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NfAttr {
    nla_len: u16,
    nla_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NfqnlMsgConfigCmd {
    command: u8,
    _pad: u8,
    pf: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct NfqnlMsgConfigParams {
    copy_range: u32,
    copy_mode: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NfqnlMsgVerdictHdr {
    verdict: u32,
    id: u32,
}

pub(super) const NF_GEN_MSG_SIZE: usize = size_of::<NfGenMsg>();

pub(super) fn open_nfqueue_socket(queue_num: u16) -> Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_NETLINK, NETLINK_NETFILTER)");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_pid = std::process::id();
    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error()).context("bind(AF_NETLINK)");
    }

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    send_nfq_config(fd.as_raw_fd(), queue_num, NFQNL_CFG_CMD_UNBIND, None).ok();
    send_nfq_config(fd.as_raw_fd(), queue_num, NFQNL_CFG_CMD_BIND, None)
        .context("NFQNL_CFG_CMD_BIND")?;
    send_nfq_config(fd.as_raw_fd(), queue_num, 0, Some(4096)).context("NFQNL_COPY_PACKET")?;

    Ok(fd)
}

pub(super) fn open_raw_send_socket() -> Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET, SOCK_RAW, IPPROTO_RAW)");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            (&one as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mark: libc::c_int = INJECT_MARK as libc::c_int;
    let ret = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error()).context("setsockopt(SO_MARK)");
    }
    Ok(fd)
}

fn send_nfq_config(
    fd: libc::c_int,
    queue_num: u16,
    cmd: u8,
    copy_range: Option<u32>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(64);
    buf.resize(size_of::<NlMsgHdr>() + size_of::<NfGenMsg>(), 0);

    if cmd != 0 {
        let payload = NfqnlMsgConfigCmd {
            command: cmd,
            _pad: 0,
            pf: (libc::AF_INET as u16).to_be(),
        };
        push_nla(&mut buf, NFQA_CFG_CMD, unsafe { as_bytes(&payload) });
    }
    if let Some(range) = copy_range {
        let params = NfqnlMsgConfigParams {
            copy_range: range.to_be(),
            copy_mode: NFQNL_COPY_PACKET,
        };
        push_nla(&mut buf, NFQA_CFG_PARAMS, unsafe { as_bytes(&params) });
    }

    static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);
    let seq = loop {
        let s = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        if s != 0 {
            break s;
        }
    };

    let total_len = buf.len() as u32;
    let nl = NlMsgHdr {
        nlmsg_len: total_len,
        nlmsg_type: ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG as u16),
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: seq,
        nlmsg_pid: std::process::id(),
    };
    let gen = NfGenMsg {
        nfgen_family: libc::AF_UNSPEC as u8,
        version: 0,
        res_id: queue_num.to_be(),
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            as_bytes(&nl).as_ptr(),
            buf.as_mut_ptr(),
            size_of::<NlMsgHdr>(),
        );
        std::ptr::copy_nonoverlapping(
            as_bytes(&gen).as_ptr(),
            buf.as_mut_ptr().add(size_of::<NlMsgHdr>()),
            size_of::<NfGenMsg>(),
        );
    }

    let sent = unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut ack = [0u8; 512];
    for _ in 0..16 {
        let n = unsafe { libc::recv(fd, ack.as_mut_ptr().cast(), ack.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + size_of::<NlMsgHdr>() <= n {
            let hdr =
                unsafe { std::ptr::read_unaligned(ack.as_ptr().add(offset) as *const NlMsgHdr) };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < size_of::<NlMsgHdr>() || offset.saturating_add(msg_len) > n {
                break;
            }
            if hdr.nlmsg_type == NLMSG_ERROR && hdr.nlmsg_seq == seq {
                if msg_len < size_of::<NlMsgHdr>() + size_of::<libc::c_int>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated netlink error ACK",
                    ));
                }
                let err = unsafe {
                    std::ptr::read_unaligned(
                        ack.as_ptr().add(offset + size_of::<NlMsgHdr>()) as *const libc::c_int
                    )
                };
                if err < 0 {
                    return Err(io::Error::from_raw_os_error(-err));
                }
                return Ok(());
            }
            let step = align4(msg_len);
            if step == 0 || offset.saturating_add(step) > n {
                break;
            }
            offset += step;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing netlink ACK matching nlmsg_seq",
    ))
}

pub(super) fn send_verdict(fd: libc::c_int, queue_num: u16, packet_id: u32, verdict: u32) {
    let mut buf = Vec::with_capacity(48);
    buf.resize(size_of::<NlMsgHdr>() + size_of::<NfGenMsg>(), 0);
    let vh = NfqnlMsgVerdictHdr {
        verdict: verdict.to_be(),
        id: packet_id.to_be(),
    };
    push_nla(&mut buf, NFQA_VERDICT_HDR, unsafe { as_bytes(&vh) });

    let nl = NlMsgHdr {
        nlmsg_len: buf.len() as u32,
        nlmsg_type: ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT as u16),
        nlmsg_flags: NLM_F_REQUEST,
        nlmsg_seq: 0,
        nlmsg_pid: std::process::id(),
    };
    let gen = NfGenMsg {
        nfgen_family: libc::AF_UNSPEC as u8,
        version: 0,
        res_id: queue_num.to_be(),
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            as_bytes(&nl).as_ptr(),
            buf.as_mut_ptr(),
            size_of::<NlMsgHdr>(),
        );
        std::ptr::copy_nonoverlapping(
            as_bytes(&gen).as_ptr(),
            buf.as_mut_ptr().add(size_of::<NlMsgHdr>()),
            size_of::<NfGenMsg>(),
        );
        let _ = libc::send(fd, buf.as_ptr().cast(), buf.len(), 0);
    }
}

pub(super) fn parse_packet_attrs(mut attrs: &[u8]) -> Option<(u32, &[u8])> {
    let mut pkt_id = None;
    let mut payload = None;
    while attrs.len() >= size_of::<NfAttr>() {
        let hdr = unsafe { std::ptr::read_unaligned(attrs.as_ptr() as *const NfAttr) };
        let len = hdr.nla_len as usize;
        if len < size_of::<NfAttr>() || len > attrs.len() {
            break;
        }
        let val = &attrs[size_of::<NfAttr>()..len];
        let typ = hdr.nla_type & 0x7fff;
        match typ {
            NFQA_PACKET_HDR if val.len() >= 4 => {
                pkt_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            NFQA_PAYLOAD => payload = Some(val),
            _ => {}
        }
        let step = align4(len).min(attrs.len());
        attrs = &attrs[step..];
    }
    Some((pkt_id?, payload?))
}

pub(super) fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_nla(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let len = (size_of::<NfAttr>() + data.len()) as u16;
    let hdr = NfAttr {
        nla_len: len,
        nla_type: attr_type,
    };
    buf.extend_from_slice(unsafe { as_bytes(&hdr) });
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

unsafe fn as_bytes<T: Sized>(val: &T) -> &[u8] {
    std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>())
}
