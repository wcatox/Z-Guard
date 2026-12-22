//! Client TUN device on Linux: `/dev/net/tun` in `IFF_TUN | IFF_NO_PI` mode.
//!
//! The gotatun side of the device is the pair of [`IpSend`]/[`IpRecv`] impls;
//! addressing, MTU and the interface state are applied with `ip`.

use std::io;

use anyhow::Result;
use gotatun::tun::MtuWatcher;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Command;
    use std::sync::Arc;

    use anyhow::{bail, Context};
    use gotatun::packet::{Ip, Packet, PacketBufPool};
    use gotatun::tun::{IpRecv, IpSend};
    use tokio::io::unix::AsyncFd;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    // _IOW('T', 202, int); MIPS flips the read/write halves of the request code.
    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    const TUNSETIFF: libc::c_ulong = 0x8004_54ca;
    #[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// Device-side transmitter: gotatun writes decapsulated packets to the TUN.
    #[derive(Clone)]
    pub struct ClientTunTx {
        fd: Arc<AsyncFd<OwnedFd>>,
    }

    /// Device-side receiver: gotatun reads the kernel routing decisions here.
    pub struct ClientTunRx {
        fd: Arc<AsyncFd<OwnedFd>>,
        mtu: MtuWatcher,
    }

    /// Create `<ifname>`, assign `address` (CIDR), set `mtu` and bring it up.
    pub fn open_tun(ifname: &str, address: &str, mtu: u16) -> Result<(ClientTunTx, ClientTunRx)> {
        if !(576..=4000).contains(&mtu) {
            bail!("invalid TUN MTU {mtu} (expected 576..=4000)");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("open /dev/net/tun (need root)")?;

        let mut req = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let name = ifname.as_bytes();
        let copy_len = name.len().min(libc::IFNAMSIZ - 1);
        req.ifr_name[..copy_len].copy_from_slice(&name[..copy_len]);

        let raw_fd = file.as_raw_fd();
        let ret = unsafe { libc::ioctl(raw_fd, TUNSETIFF as _, &mut req) };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("ioctl TUNSETIFF");
        }
        let owned = OwnedFd::from(file);

        run(
            "ip",
            &["link", "set", "dev", ifname, "mtu", &mtu.to_string()],
        )
        .context("set TUN mtu")?;
        run("ip", &["addr", "replace", address, "dev", ifname]).context("set TUN address")?;
        run("ip", &["link", "set", "dev", ifname, "up"]).context("bring TUN up")?;
        let _ = run("ip", &["link", "set", "dev", ifname, "txqueuelen", "128"]);
        let _ = Command::new("tc")
            .args(["qdisc", "replace", "dev", ifname, "root", "fq_codel"])
            .output();

        // SAFETY: `owned` is a freshly opened TUN fd, not registered in any other
        // reactor, and stays alive inside the AsyncFd.
        let async_fd = Arc::new(
            unsafe { AsyncFd::register(owned) }
                .map_err(io::Error::from)
                .context("AsyncFd(/dev/net/tun)")?,
        );

        Ok((
            ClientTunTx {
                fd: async_fd.clone(),
            },
            ClientTunRx {
                fd: async_fd,
                mtu: MtuWatcher::new(mtu),
            },
        ))
    }

    impl IpSend for ClientTunTx {
        async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
            let bytes = packet.into_bytes();
            let slice = bytes.as_ref();
            loop {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    loop {
                        // SAFETY: `slice` is valid for `slice.len()` bytes for the call.
                        let written =
                            unsafe { libc::write(fd, slice.as_ptr().cast(), slice.len()) };
                        if written < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                        return Ok(written as usize);
                    }
                }) {
                    Ok(result) => return result.map(|_| ()),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    impl IpRecv for ClientTunRx {
        async fn recv<'a>(
            &'a mut self,
            _pool: &mut PacketBufPool,
        ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
            let mut buf = [0u8; 4096];
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    loop {
                        // SAFETY: `buf` is a live 4096-byte stack buffer.
                        let read = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if read < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                        return Ok(read as usize);
                    }
                }) {
                    Ok(Ok(len)) if len > 0 => {
                        if let Ok(packet) = Packet::copy_from(&buf[..len]).try_into_ip() {
                            return Ok(std::iter::once(packet));
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_would_block) => continue,
                }
            }
        }

        fn mtu(&self) -> MtuWatcher {
            self.mtu.clone()
        }
    }

    fn run(prog: &str, args: &[&str]) -> Result<()> {
        let output = Command::new(prog).args(args).output()?;
        if !output.status.success() {
            bail!(
                "{prog} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use gotatun::packet::{Ip, Packet, PacketBufPool};
    use gotatun::tun::{IpRecv, IpSend};

    #[derive(Clone)]
    pub struct ClientTunTx;
    pub struct ClientTunRx {
        mtu: MtuWatcher,
    }

    pub fn open_tun(_ifname: &str, _address: &str, mtu: u16) -> Result<(ClientTunTx, ClientTunRx)> {
        Ok((
            ClientTunTx,
            ClientTunRx {
                mtu: MtuWatcher::new(mtu),
            },
        ))
    }

    impl IpSend for ClientTunTx {
        async fn send(&mut self, _packet: Packet<Ip>) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "linux only"))
        }
    }

    impl IpRecv for ClientTunRx {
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
}

pub use imp::{open_tun, ClientTunRx, ClientTunTx};
