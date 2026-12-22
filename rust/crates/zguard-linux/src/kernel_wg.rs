use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use libc::{self, c_int, sa_family_t};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use zguard_core::{ObfsTransportFactory, TransportMode};

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;
const NLA_ALIGNTO: usize = 4;
const NLA_F_NESTED: u16 = 0x8000;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

const WG_GENL_NAME: &[u8] = b"wireguard\0";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
// WGDEVICE_A_PUBLIC_KEY = 4 per <uapi/linux/wireguard.h>
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8 | NLA_F_NESTED;

const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_ALLOWEDIPS: u16 = 9 | NLA_F_NESTED;

const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const NLMSG_ERROR: u16 = 2;

#[repr(C)]
struct NlMsghdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
struct GenlMsghdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn nla_align(len: usize) -> usize {
    (len + NLA_ALIGNTO - 1) & !(NLA_ALIGNTO - 1)
}

fn write_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    buf.extend_from_slice(&(NLA_HDRLEN as u16 + payload.len() as u16).to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let aligned = nla_align(buf.len());
    buf.resize(aligned, 0);
}

fn write_nla_nested_start(buf: &mut Vec<u8>, nla_type: u16) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    start
}

fn write_nla_nested_end(buf: &mut [u8], start: usize) {
    let len = buf.len() - start;
    let total_len = (len as u16).to_ne_bytes();
    buf[start..start + 2].copy_from_slice(&total_len);
}

struct NlSocket {
    fd: c_int,
}

impl NlSocket {
    fn new() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("socket NETLINK_GENERIC");
        }
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as sa_family_t;
        let ret = unsafe {
            libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if ret < 0 {
            unsafe { libc::close(fd) };
            return Err(io::Error::last_os_error()).context("bind netlink");
        }
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self { fd })
    }

    fn send(&self, buf: &[u8]) -> Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as sa_family_t;
        let ret = unsafe {
            libc::sendto(
                self.fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                0,
                &addr as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("sendto netlink");
        }
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let ret = loop {
            let mut addr_len = mem::size_of::<libc::sockaddr_nl>() as u32;
            let r = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut addr as *mut _ as *mut libc::sockaddr,
                    &mut addr_len,
                )
            };
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break r;
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("recvfrom netlink");
        }
        let ret_usize = ret as usize;
        if ret_usize > buf.len() {
            return Err(anyhow!(
                "recvfrom returned {} bytes, buffer size {}",
                ret_usize,
                buf.len()
            ));
        }
        Ok(ret_usize)
    }
}

impl Drop for NlSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

fn parse_nlattr(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    let mut offset = 0;
    while offset + NLA_HDRLEN <= data.len() {
        let nla_len = u16::from_ne_bytes([data[offset], data[offset + 1]]);
        let nla_type = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]);
        if nla_len < NLA_HDRLEN as u16 {
            break;
        }
        let nla_len_usize = nla_len as usize;
        let aligned = nla_align(nla_len_usize);
        if offset + aligned > data.len() {
            break;
        }
        let payload = &data[offset + NLA_HDRLEN..offset + nla_len_usize];
        attrs.push((nla_type, payload));
        offset += aligned;
    }
    attrs
}

fn get_wireguard_family_id(sock: &NlSocket) -> Result<u16> {
    let mut buf = Vec::new();
    let nlh_start = buf.len();
    buf.extend_from_slice(&[0u8; NLMSG_HDRLEN]);
    buf.extend_from_slice(&[0u8; GENL_HDRLEN]);
    write_nla(&mut buf, CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);

    let total_len = buf.len();
    let nlh = NlMsghdr {
        nlmsg_len: total_len as u32,
        nlmsg_type: GENL_ID_CTRL,
        nlmsg_flags: NLM_F_REQUEST,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };
    buf[nlh_start..nlh_start + NLMSG_HDRLEN].copy_from_slice(unsafe {
        std::slice::from_raw_parts(&nlh as *const _ as *const u8, NLMSG_HDRLEN)
    });

    let genl = GenlMsghdr {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    };
    buf[NLMSG_HDRLEN..NLMSG_HDRLEN + GENL_HDRLEN].copy_from_slice(unsafe {
        std::slice::from_raw_parts(&genl as *const _ as *const u8, GENL_HDRLEN)
    });

    sock.send(&buf)?;

    let mut resp = vec![0u8; 4096];
    let n = sock.recv(&mut resp)?;
    resp.truncate(n);

    if resp.len() < NLMSG_HDRLEN {
        bail!("netlink response too short");
    }
    let nlh = unsafe { std::ptr::read_unaligned(resp.as_ptr() as *const NlMsghdr) };
    if nlh.nlmsg_type == NLMSG_ERROR {
        if resp.len() < NLMSG_HDRLEN + mem::size_of::<libc::c_int>() {
            bail!("NLMSG_ERROR too short");
        }
        let err = unsafe {
            std::ptr::read_unaligned(resp[NLMSG_HDRLEN..].as_ptr() as *const libc::c_int)
        };
        if err < 0 {
            return Err(io::Error::from_raw_os_error(-err)).context("CTRL_CMD_GETFAMILY failed");
        }
        bail!("unexpected NLMSG_ERROR ACK for CTRL_CMD_GETFAMILY");
    }
    if resp.len() < NLMSG_HDRLEN + GENL_HDRLEN {
        bail!("netlink response too short for genl header");
    }

    let genl_data = &resp[NLMSG_HDRLEN + GENL_HDRLEN..];
    for (attr_type, payload) in parse_nlattr(genl_data) {
        if attr_type == CTRL_ATTR_FAMILY_ID && payload.len() >= 2 {
            return Ok(u16::from_ne_bytes([payload[0], payload[1]]));
        }
    }
    bail!("CTRL_ATTR_FAMILY_ID not found in response")
}

fn build_set_device_msg(
    family_id: u16,
    ifname: &str,
    priv_key: &[u8; 32],
    server_pub: &[u8; 32],
    proxy_port: u16,
    keepalive: u16,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let nlh_start = buf.len();
    buf.extend_from_slice(&[0u8; NLMSG_HDRLEN]);
    buf.extend_from_slice(&[0u8; GENL_HDRLEN]);

    let mut ifname_bytes = ifname.as_bytes().to_vec();
    ifname_bytes.push(0);
    write_nla(&mut buf, WGDEVICE_A_IFNAME, &ifname_bytes);
    write_nla(&mut buf, WGDEVICE_A_PRIVATE_KEY, priv_key);
    write_nla(
        &mut buf,
        WGDEVICE_A_FLAGS,
        &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes(),
    );
    write_nla(&mut buf, WGDEVICE_A_LISTEN_PORT, &0u16.to_ne_bytes());
    write_nla(&mut buf, WGDEVICE_A_FWMARK, &0u32.to_ne_bytes());

    let peers_start = write_nla_nested_start(&mut buf, WGDEVICE_A_PEERS);
    let peer_start = write_nla_nested_start(&mut buf, 1 | NLA_F_NESTED);
    write_nla(&mut buf, WGPEER_A_PUBLIC_KEY, server_pub);
    write_nla(
        &mut buf,
        WGPEER_A_FLAGS,
        &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes(),
    );

    let mut sockaddr_in: libc::sockaddr_in = unsafe { mem::zeroed() };
    sockaddr_in.sin_family = libc::AF_INET as sa_family_t;
    sockaddr_in.sin_port = proxy_port.to_be();
    sockaddr_in.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };
    let sockaddr_bytes = unsafe {
        std::slice::from_raw_parts(
            &sockaddr_in as *const _ as *const u8,
            mem::size_of::<libc::sockaddr_in>(),
        )
    };
    write_nla(&mut buf, WGPEER_A_ENDPOINT, sockaddr_bytes);
    write_nla(
        &mut buf,
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
        &keepalive.max(1).to_ne_bytes(),
    );

    let allowedips_start = write_nla_nested_start(&mut buf, WGPEER_A_ALLOWEDIPS);
    let allowedip_start = write_nla_nested_start(&mut buf, 1 | NLA_F_NESTED);
    write_nla(
        &mut buf,
        WGALLOWEDIP_A_FAMILY,
        &(libc::AF_INET as u16).to_ne_bytes(),
    );
    write_nla(&mut buf, WGALLOWEDIP_A_IPADDR, &[0u8; 4]);
    write_nla(&mut buf, WGALLOWEDIP_A_CIDR_MASK, &[0u8]);
    write_nla_nested_end(&mut buf, allowedip_start);
    write_nla_nested_end(&mut buf, allowedips_start);

    write_nla_nested_end(&mut buf, peer_start);
    write_nla_nested_end(&mut buf, peers_start);

    let total_len = buf.len();
    let nlh = NlMsghdr {
        nlmsg_len: total_len as u32,
        nlmsg_type: family_id,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 2,
        nlmsg_pid: 0,
    };
    buf[nlh_start..nlh_start + NLMSG_HDRLEN].copy_from_slice(unsafe {
        std::slice::from_raw_parts(&nlh as *const _ as *const u8, NLMSG_HDRLEN)
    });

    let genl = GenlMsghdr {
        cmd: WG_CMD_SET_DEVICE,
        version: WG_GENL_VERSION,
        reserved: 0,
    };
    buf[NLMSG_HDRLEN..NLMSG_HDRLEN + GENL_HDRLEN].copy_from_slice(unsafe {
        std::slice::from_raw_parts(&genl as *const _ as *const u8, GENL_HDRLEN)
    });

    buf
}

fn set_device(
    ifname: &str,
    priv_key: &[u8; 32],
    server_pub: &[u8; 32],
    listen_port: u16,
    keepalive: u16,
) -> Result<()> {
    let sock = NlSocket::new()?;
    let family_id = get_wireguard_family_id(&sock)?;
    let mut msg = build_set_device_msg(
        family_id,
        ifname,
        priv_key,
        server_pub,
        listen_port,
        keepalive,
    );
    let send_res = sock.send(&msg);
    zeroize_bytes(&mut msg);
    send_res?;

    let mut resp = vec![0u8; 4096];
    let n = sock.recv(&mut resp)?;
    resp.truncate(n);

    if resp.len() < NLMSG_HDRLEN {
        bail!("netlink response too short");
    }
    let nlh = unsafe { std::ptr::read_unaligned(resp.as_ptr() as *const NlMsghdr) };
    if nlh.nlmsg_type == NLMSG_ERROR {
        if resp.len() < NLMSG_HDRLEN + mem::size_of::<libc::c_int>() {
            bail!("NLMSG_ERROR too short");
        }
        let err = unsafe {
            std::ptr::read_unaligned(resp[NLMSG_HDRLEN..].as_ptr() as *const libc::c_int)
        };
        if err < 0 {
            return Err(io::Error::from_raw_os_error(-err)).context("WG_CMD_SET_DEVICE failed");
        }
    }
    Ok(())
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<()> {
    let out = std::process::Command::new(prog).args(args).output()?;
    if !out.status.success() {
        bail!(
            "{} {} failed: {}",
            prog,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub struct KernelWgConfig<'a> {
    pub ifname: &'a str,
    pub client_ip: Ipv4Addr,
    pub mtu: u16,
    pub priv_key: [u8; 32],
    pub server_pub: [u8; 32],
    pub keepalive: u16,
    pub mode: TransportMode,
    pub secret: String,
    pub obfs_data: bool,
    pub vps_endpoint: SocketAddr,
}

pub struct KernelWgDevice {
    ifname: String,
    stop_tx: watch::Sender<bool>,
    rx_task: JoinHandle<()>,
    tx_task: JoinHandle<()>,
    handshake_rx: Arc<Notify>,
    handshake_seen: Arc<AtomicBool>,
}

impl KernelWgDevice {
    pub async fn start(cfg: KernelWgConfig<'_>) -> Result<Self> {
        let KernelWgConfig {
            ifname,
            client_ip,
            mtu,
            priv_key,
            server_pub,
            keepalive,
            mode,
            secret,
            obfs_data,
            vps_endpoint,
        } = cfg;
        struct PrivKeyGuard<T: AsMut<[u8]>>(T);
        impl<T: AsMut<[u8]>> Drop for PrivKeyGuard<T> {
            fn drop(&mut self) {
                zeroize_bytes(self.0.as_mut());
            }
        }
        let mut priv_key = PrivKeyGuard(priv_key);
        let _ = run_cmd("ip", &["link", "del", "dev", ifname]);
        run_cmd("ip", &["link", "add", "dev", ifname, "type", "wireguard"])?;

        let cleanup_ifname = ifname.to_string();
        let mut success = false;
        let result: Result<Self> = async {
            run_cmd(
                "ip",
                &["link", "set", "dev", ifname, "mtu", &mtu.to_string()],
            )?;
            let _ = run_cmd("ip", &["link", "set", "dev", ifname, "txqueuelen", "128"]);
            run_cmd(
                "ip",
                &["addr", "replace", &format!("{client_ip}/24"), "dev", ifname],
            )?;
            run_cmd("ip", &["link", "set", "dev", ifname, "up"])?;
            let _ = run_cmd(
                "tc",
                &["qdisc", "replace", "dev", ifname, "root", "fq_codel"],
            );

            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            for size in [1024 * 1024, 512 * 1024, 256 * 1024] {
                if socket.set_recv_buffer_size(size).is_ok() {
                    break;
                }
            }
            for size in [1024 * 1024, 512 * 1024, 256 * 1024] {
                if socket.set_send_buffer_size(size).is_ok() {
                    break;
                }
            }
            socket.set_nonblocking(true)?;
            socket.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
            let local_udp = UdpSocket::from_std(socket.into())?;
            let local_port = local_udp.local_addr()?.port();

            let set_res = set_device(ifname, &priv_key.0, &server_pub, local_port, keepalive);
            zeroize_bytes(&mut priv_key.0);
            set_res?;

            let (obfs_send, mut obfs_recv) = ObfsTransportFactory::new(mode, secret, vps_endpoint)?
                .with_data_obfs(obfs_data)
                .bind(&UdpTransportFactoryParams {
                    addr: None,
                    port: 0,
                    fwmark: None,
                })
                .await?;

            let local_udp = Arc::new(local_udp);
            let wg_port = Arc::new(AtomicU16::new(0));
            let handshake_seen = Arc::new(AtomicBool::new(false));
            let handshake_rx = Arc::new(Notify::new());
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let local_udp_tx = local_udp.clone();
            let wg_port_tx = wg_port.clone();
            let mut stop_rx_tx = stop_rx.clone();

            let tx_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                loop {
                    tokio::select! {
                        _ = stop_rx_tx.changed() => break,
                        res = local_udp_tx.recv_from(&mut buf) => {
                            match res {
                                Ok((n, src)) => {
                                    if n == 0 {
                                        continue;
                                    }
                                    if src.ip().is_loopback() && src.port() != 0 {
                                        wg_port_tx.store(src.port(), Ordering::Release);
                                    }
                                    let pkt = Packet::copy_from(&buf[..n]);
                                    if let Err(e) = obfs_send.send_to(pkt, vps_endpoint).await {
                                        eprintln!("obfs send error (transient): {e:#}");
                                        sleep(Duration::from_millis(10)).await;
                                        continue;
                                    }
                                }
                                Err(e) => {
                                    eprintln!("local_udp recv error (transient): {e:#}");
                                    sleep(Duration::from_millis(10)).await;
                                    continue;
                                }
                            }
                        }
                    }
                }
            });

            let local_udp_rx = local_udp.clone();
            let wg_port_rx = wg_port.clone();
            let handshake_seen_rx = handshake_seen.clone();
            let handshake_rx_rx = handshake_rx.clone();

            let rx_task = tokio::spawn(async move {
                let mut pool = PacketBufPool::new(4);
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => break,
                        res = obfs_recv.recv_from(&mut pool) => {
                            match res {
                                Ok((pkt, _src)) => {
                                    let raw = pkt.as_ref();
                                    let port = wg_port_rx.load(Ordering::Acquire);
                                    if port != 0 {
                                        if raw.len() >= 32
                                            && matches!(&raw[..4], [2, 0, 0, 0] | [4, 0, 0, 0])
                                        {
                                            handshake_seen_rx.store(true, Ordering::Release);
                                            handshake_rx_rx.notify_waiters();
                                        }
                                        let dst = SocketAddr::from(([127, 0, 0, 1], port));
                                        if let Err(e) = local_udp_rx.send_to(raw, dst).await {
                                            eprintln!("local_udp send error (transient): {e:#}");
                                            sleep(Duration::from_millis(10)).await;
                                            continue;
                                        }
                                    }
                                }
                                Err(e) => {
                                    eprintln!("obfs recv error (transient): {e:#}");
                                    sleep(Duration::from_millis(10)).await;
                                    continue;
                                }
                            }
                        }
                    }
                }
            });

            success = true;
            Ok(Self {
                ifname: ifname.to_string(),
                stop_tx,
                rx_task,
                tx_task,
                handshake_rx,
                handshake_seen,
            })
        }
        .await;

        if !success {
            let _ = run_cmd("ip", &["link", "del", "dev", &cleanup_ifname]);
        }
        result
    }

    pub async fn wait_handshake(&self, server_ip: Ipv4Addr, max_wait: Duration) -> Result<()> {
        let notified = self.handshake_rx.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
        let udp = UdpSocket::from_std(socket.into())?;
        let _ = udp
            .send_to(&[0u8; 1], SocketAddr::from((server_ip, 9)))
            .await;

        if self.handshake_seen.load(Ordering::Acquire) {
            return Ok(());
        }
        let first_wait = max_wait.min(Duration::from_secs(3));
        if timeout(first_wait, &mut notified).await.is_err() {
            if self.handshake_seen.load(Ordering::Acquire) {
                return Ok(());
            }
            let rem_wait = max_wait.saturating_sub(first_wait);
            if !rem_wait.is_zero() {
                let retry_notified = self.handshake_rx.notified();
                tokio::pin!(retry_notified);
                retry_notified.as_mut().enable();
                let _ = udp
                    .send_to(&[0u8; 1], SocketAddr::from((server_ip, 9)))
                    .await;
                if self.handshake_seen.load(Ordering::Acquire) {
                    return Ok(());
                }
                let _ = timeout(rem_wait, retry_notified).await;
            }
        }
        if self.handshake_seen.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(anyhow!(
                "WireGuard handshake timeout (check secret/transport/VPS)"
            ))
        }
    }

    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        if timeout(Duration::from_secs(2), &mut self.rx_task)
            .await
            .is_err()
        {
            self.rx_task.abort();
        }
        if timeout(Duration::from_secs(2), &mut self.tx_task)
            .await
            .is_err()
        {
            self.tx_task.abort();
        }
        let _ = run_cmd("ip", &["link", "del", "dev", &self.ifname]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nla_align() {
        assert_eq!(nla_align(0), 0);
        assert_eq!(nla_align(1), 4);
        assert_eq!(nla_align(2), 4);
        assert_eq!(nla_align(3), 4);
        assert_eq!(nla_align(4), 4);
        assert_eq!(nla_align(5), 8);
        assert_eq!(nla_align(8), 8);
    }

    #[test]
    fn test_write_nla() {
        let mut buf = Vec::new();
        write_nla(&mut buf, 1, &[1, 2, 3, 4]);
        assert_eq!(buf.len(), 8);
        assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), 8);
        assert_eq!(u16::from_ne_bytes([buf[2], buf[3]]), 1);
        assert_eq!(&buf[4..8], &[1, 2, 3, 4]);
    }

    #[test]
    fn test_write_nla_nested() {
        let mut buf = Vec::new();
        let start = write_nla_nested_start(&mut buf, 7 | NLA_F_NESTED);
        write_nla(&mut buf, 1, &[1, 2]);
        write_nla_nested_end(&mut buf, start);
        assert_eq!(buf.len(), 12);
        assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), 12);
        assert_eq!(u16::from_ne_bytes([buf[2], buf[3]]), 7 | NLA_F_NESTED);
        let child = parse_nlattr(&buf[NLA_HDRLEN..]);
        assert_eq!(child, vec![(1, &[1u8, 2u8][..])]);
    }

    #[test]
    fn test_build_set_device_msg_structure() {
        let ifname = "zg0";
        let priv_key = [1u8; 32];
        let server_pub = [2u8; 32];
        let proxy_port = 12345u16;
        let keepalive = 25u16;
        let family_id = 27u16;

        let msg = build_set_device_msg(
            family_id,
            ifname,
            &priv_key,
            &server_pub,
            proxy_port,
            keepalive,
        );

        assert!(msg.len() >= NLMSG_HDRLEN + GENL_HDRLEN);
        let nlh = unsafe { std::ptr::read_unaligned(msg.as_ptr() as *const NlMsghdr) };
        assert_eq!(nlh.nlmsg_type, family_id);
        assert_eq!(nlh.nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
        let genl =
            unsafe { std::ptr::read_unaligned(msg[NLMSG_HDRLEN..].as_ptr() as *const GenlMsghdr) };
        assert_eq!(genl.cmd, WG_CMD_SET_DEVICE);
        assert_eq!(genl.version, WG_GENL_VERSION);

        let attrs = parse_nlattr(&msg[NLMSG_HDRLEN + GENL_HDRLEN..]);
        assert!(attrs
            .iter()
            .any(|(t, p)| *t == WGDEVICE_A_IFNAME && *p == b"zg0\0"));
        assert!(attrs
            .iter()
            .any(|(t, p)| *t == WGDEVICE_A_LISTEN_PORT && *p == 0u16.to_ne_bytes()));
    }

    #[test]
    fn test_parse_nlattr_malformed_truncated() {
        let data = vec![0x08, 0x00, 0x01, 0x00, 0x01, 0x02];
        let attrs = parse_nlattr(&data);
        assert!(attrs.is_empty());
    }

    #[test]
    fn test_parse_nlattr_malformed_len_too_small() {
        let data = vec![0x03, 0x00, 0x01, 0x00, 0x01, 0x02];
        let attrs = parse_nlattr(&data);
        assert!(attrs.is_empty());
    }

    #[test]
    fn test_parse_nlattr_malformed_len_exceeds_buffer() {
        let data = vec![0x20, 0x00, 0x01, 0x00, 0x01, 0x02];
        let attrs = parse_nlattr(&data);
        assert!(attrs.is_empty());
    }

    #[test]
    fn test_parse_nlattr_malformed_multiple_truncated() {
        let data = vec![
            0x08, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x00, 0x02, 0x00,
        ];
        let attrs = parse_nlattr(&data);
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].0, 1);
        assert_eq!(attrs[0].1, &[1, 2, 3, 4][..]);
    }

    #[test]
    fn test_parse_nlattr_valid_multiple() {
        let data = vec![
            0x08, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x00, 0x02, 0x00, 0x05, 0x06,
            0x07, 0x08,
        ];
        let attrs = parse_nlattr(&data);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, 1);
        assert_eq!(attrs[0].1, &[1, 2, 3, 4][..]);
        assert_eq!(attrs[1].0, 2);
        assert_eq!(attrs[1].1, &[5, 6, 7, 8][..]);
    }

    #[test]
    fn test_parse_nlattr_nested_in_parent() {
        let mut buf = Vec::new();
        let start = write_nla_nested_start(&mut buf, 7 | NLA_F_NESTED);
        write_nla(&mut buf, 1, &[1, 2]);
        write_nla_nested_end(&mut buf, start);
        let parent_attrs = parse_nlattr(&buf);
        assert_eq!(parent_attrs.len(), 1);
        assert_eq!(parent_attrs[0].0, 7 | NLA_F_NESTED);
        let child_attrs = parse_nlattr(parent_attrs[0].1);
        assert_eq!(child_attrs.len(), 1);
        assert_eq!(child_attrs[0].0, 1);
        assert_eq!(child_attrs[0].1, &[1, 2][..]);
    }
}
