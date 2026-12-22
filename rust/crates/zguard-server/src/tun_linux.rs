use std::io;
#[cfg(target_os = "linux")]
use std::sync::Arc;

use anyhow::Result;
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use zguard_core::LogBuffer;

pub const MIN_TUN_MTU: u16 = 576;
pub const MAX_TUN_MTU: u16 = 4000;

pub fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn is_valid_subnet_prefix(subnet: &str) -> bool {
    let parts: Vec<&str> = subnet.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) && part.parse::<u8>().is_ok()
    })
}

fn validate_tun_params(ifname: &str, subnet: &str, mtu: u16) -> Result<()> {
    if !is_valid_ifname(ifname) {
        anyhow::bail!("invalid TUN interface name: {ifname:?}");
    }
    if !is_valid_subnet_prefix(subnet) {
        anyhow::bail!("invalid subnet prefix: {subnet:?}");
    }
    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        anyhow::bail!("invalid TUN MTU {mtu} (expected {MIN_TUN_MTU}..={MAX_TUN_MTU})");
    }
    Ok(())
}

fn validate_net_params(tun_if: &str, wan_if: &str, subnet: &str) -> Result<()> {
    if !is_valid_ifname(tun_if) {
        anyhow::bail!("invalid TUN interface name: {tun_if:?}");
    }
    if !is_valid_ifname(wan_if) {
        anyhow::bail!("invalid WAN interface name: {wan_if:?}");
    }
    if !is_valid_subnet_prefix(subnet) {
        anyhow::bail!("invalid subnet prefix: {subnet:?}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Command;

    use anyhow::{bail, Context};
    use tokio::io::unix::AsyncFd;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    // _IOW('T', 202, int) на Linux x86_64/aarch64
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    #[derive(Clone)]
    pub struct LinuxTunTx {
        fd: Arc<AsyncFd<OwnedFd>>,
    }

    pub struct LinuxTunRx {
        fd: Arc<AsyncFd<OwnedFd>>,
        mtu: MtuWatcher,
    }

    pub fn open_tun(ifname: &str, subnet: &str, mtu: u16) -> Result<(LinuxTunTx, LinuxTunRx)> {
        validate_tun_params(ifname, subnet, mtu)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("open /dev/net/tun")?;

        let mut req = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let bytes = ifname.as_bytes();
        let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
        req.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let raw_fd = file.as_raw_fd();
        let ret = unsafe { libc::ioctl(raw_fd, TUNSETIFF as _, &mut req) };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("ioctl TUNSETIFF");
        }
        let owned = OwnedFd::from(file);

        run_cmd(
            "ip",
            &["link", "set", "dev", ifname, "mtu", &mtu.to_string()],
        )?;
        run_cmd(
            "ip",
            &["addr", "replace", &format!("{subnet}.1/24"), "dev", ifname],
        )?;
        run_cmd("ip", &["link", "set", "dev", ifname, "up"])?;
        let _ = run_cmd("ip", &["link", "set", "dev", ifname, "txqueuelen", "500"]);
        let _ = run_cmd(
            "tc",
            &["qdisc", "replace", "dev", ifname, "root", "fq_codel"],
        );

        // SAFETY: owned — только что открытый TUN fd, не зарегистрирован в другом reactor.
        let async_fd = Arc::new(
            unsafe { AsyncFd::register(owned) }
                .map_err(io::Error::from)
                .context("AsyncFd(/dev/net/tun)")?,
        );
        Ok((
            LinuxTunTx {
                fd: async_fd.clone(),
            },
            LinuxTunRx {
                fd: async_fd,
                mtu: MtuWatcher::new(mtu),
            },
        ))
    }

    impl IpSend for LinuxTunTx {
        async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
            let bytes = packet.into_bytes();
            let slice = bytes.as_ref();
            loop {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    let n = unsafe { libc::write(fd, slice.as_ptr().cast(), slice.len()) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(res) => match res {
                        Ok(n) => return Ok(n).map(|_| ()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    },
                    Err(_would_block) => continue,
                }
            }
        }
    }

    impl IpRecv for LinuxTunRx {
        async fn recv<'a>(
            &'a mut self,
            _pool: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            let mut buf = [0u8; 4096];
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) if n > 0 => {
                        if let Ok(pkt) = Packet::copy_from(&buf[..n]).try_into_ip() {
                            return Ok(std::iter::once(pkt));
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }

        fn mtu(&self) -> MtuWatcher {
            self.mtu.clone()
        }
    }

    pub fn setup_kernel_network(
        tun_if: &str,
        wan_if: &str,
        subnet: &str,
        primary_port: u16,
        alt_port: u16,
        logs: &LogBuffer,
    ) -> Result<()> {
        validate_net_params(tun_if, wan_if, subnet)?;
        let sysctls = [
            ("net.ipv4.ip_forward", "1"),
            ("net.ipv4.icmp_ratelimit", "0"),
            ("net.core.rmem_max", "26214400"),
            ("net.core.wmem_max", "26214400"),
            ("net.core.netdev_max_backlog", "16384"),
        ];
        for (k, v) in sysctls {
            let _ = Command::new("sysctl")
                .args(["-w", &format!("{k}={v}")])
                .output();
        }

        // Убираем старые таблицы от nfqws2 / wg-quick
        for tbl in ["inet zguard", "ip zguard", "ip zguard_nat"] {
            let mut args = vec!["delete", "table"];
            args.extend(tbl.split_whitespace());
            let _ = Command::new("nft").args(&args).output();
        }

        let mut script = format!(
            "add table ip zguard_nat\n\
             add chain ip zguard_nat postrouting {{ type nat hook postrouting priority 100 ; }}\n\
             add rule ip zguard_nat postrouting ip saddr {subnet}.0/24 oifname \"{wan_if}\" masquerade\n\
             add chain ip zguard_nat forward {{ type filter hook forward priority -1 ; policy accept ; }}\n\
             add rule ip zguard_nat forward iifname \"{tun_if}\" tcp flags syn tcp option maxseg size set rt mtu\n\
             add rule ip zguard_nat forward oifname \"{tun_if}\" tcp flags syn tcp option maxseg size set rt mtu\n\
             add rule ip zguard_nat forward iifname \"{tun_if}\" accept\n\
             add rule ip zguard_nat forward oifname \"{tun_if}\" accept\n"
        );

        // INPUT chain for panel port changes and ICMP
        script.push_str(&format!(
            "add chain ip zguard_nat input {{ type filter hook input priority -10 ; policy accept ; }}\n\
             add rule ip zguard_nat input udp dport {primary_port} accept\n"
        ));
        if alt_port > 0 && alt_port != primary_port {
            script.push_str(&format!(
                "add rule ip zguard_nat input udp dport {alt_port} accept\n"
            ));
        }
        script.push_str(
            "add rule ip zguard_nat input icmp type { echo-request, echo-reply } accept\n",
        );

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .context("spawn nft -f -")?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin.write_all(script.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "nftables setup failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        logs.log(format!(
            "[NET] {tun_if} ({subnet}.1/24) -> NAT {wan_if}, MSS clamp, INPUT allow UDP {primary_port}{alt} ICMP",
            alt = if alt_port > 0 && alt_port != primary_port {
                format!(", alt {alt_port}")
            } else {
                String::new()
            }
        ));
        Ok(())
    }

    pub fn teardown_kernel_network() {
        let _ = Command::new("nft")
            .args(["delete", "table", "ip", "zguard_nat"])
            .output();
        let _ = Command::new("sysctl")
            .args(["-w", "net.ipv4.icmp_echo_ignore_all=0"])
            .output();
    }

    fn run_cmd(prog: &str, args: &[&str]) -> Result<()> {
        let out = Command::new(prog).args(args).output()?;
        if !out.status.success() {
            bail!(
                "{prog} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use anyhow::bail;

    #[derive(Clone)]
    pub struct LinuxTunTx;
    pub struct LinuxTunRx {
        mtu: MtuWatcher,
    }

    pub fn open_tun(ifname: &str, subnet: &str, mtu: u16) -> Result<(LinuxTunTx, LinuxTunRx)> {
        validate_tun_params(ifname, subnet, mtu)?;
        let _ = MtuWatcher::new(mtu);
        bail!("zguard-server TUN runtime requires Linux")
    }

    impl IpSend for LinuxTunTx {
        async fn send(&mut self, _packet: Packet<Ip>) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "linux only"))
        }
    }

    impl IpRecv for LinuxTunRx {
        async fn recv<'a>(
            &'a mut self,
            _pool: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            Err::<std::iter::Empty<Packet<Ip>>, _>(io::Error::new(
                io::ErrorKind::Unsupported,
                "linux only",
            ))
        }

        fn mtu(&self) -> MtuWatcher {
            self.mtu.clone()
        }
    }

    pub fn setup_kernel_network(
        tun_if: &str,
        wan_if: &str,
        subnet: &str,
        _primary_port: u16,
        _alt_port: u16,
        _logs: &LogBuffer,
    ) -> Result<()> {
        validate_net_params(tun_if, wan_if, subnet)?;
        Ok(())
    }

    pub fn teardown_kernel_network() {}
}

pub use imp::{open_tun, setup_kernel_network, teardown_kernel_network, LinuxTunRx, LinuxTunTx};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ifname_against_nft_injection() {
        assert!(is_valid_ifname("zg0"));
        assert!(is_valid_ifname("ens3"));
        assert!(is_valid_ifname("eth0.100"));
        assert!(!is_valid_ifname(""));
        assert!(!is_valid_ifname("-bad"));
        assert!(!is_valid_ifname("eth0\"; drop"));
        assert!(!is_valid_ifname("eth0\nadd rule"));
        assert!(!is_valid_ifname("very_long_interface_name"));
    }

    #[test]
    fn validates_subnet_prefix_strictly() {
        assert!(is_valid_subnet_prefix("10.66.66"));
        assert!(is_valid_subnet_prefix("192.168.100"));
        assert!(!is_valid_subnet_prefix("10.66.66.0"));
        assert!(!is_valid_subnet_prefix("10.66.256"));
        assert!(!is_valid_subnet_prefix("10.66.66; drop"));
        assert!(!is_valid_subnet_prefix(""));
    }
}
