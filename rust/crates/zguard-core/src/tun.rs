//! In-memory TUN replacement used by the headless CLI and tests.
//!
//! The real Windows/Android TUN devices are added in the platform layers; this
//! channel-backed implementation lets us exercise the full gotatun path
//! (handshake, rekey, transport) without drivers or administrator rights.

use std::io;

use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use tokio::sync::mpsc;

/// Host side of the channel: inject IP packets into the tunnel and read
/// decapsulated packets coming back.
pub struct HostChannel {
    to_device: mpsc::Sender<Vec<u8>>,
    from_device: mpsc::Receiver<Vec<u8>>,
}

impl HostChannel {
    /// Inject one complete IP packet (IPv4 or IPv6).
    pub async fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.to_device
            .send(packet.to_vec())
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    /// Receive one complete IP packet from the tunnel.
    pub async fn recv_ip(&mut self) -> io::Result<Vec<u8>> {
        self.from_device
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "tun channel closed"))
    }
}

/// Device-side transmitter (`IpSend`): gotatun writes decapsulated packets here.
#[derive(Clone)]
pub struct ChannelTunTx {
    tx: mpsc::Sender<Vec<u8>>,
}

/// Device-side receiver (`IpRecv`): gotatun reads outgoing packets from here.
pub struct ChannelTunRx {
    rx: mpsc::Receiver<Vec<u8>>,
    mtu: MtuWatcher,
}

/// Create a connected host/device pair.
pub fn channel(capacity: usize, mtu: u16) -> (HostChannel, ChannelTunTx, ChannelTunRx) {
    let (to_device_tx, to_device_rx) = mpsc::channel(capacity);
    let (from_device_tx, from_device_rx) = mpsc::channel(capacity);

    (
        HostChannel {
            to_device: to_device_tx,
            from_device: from_device_rx,
        },
        ChannelTunTx { tx: from_device_tx },
        ChannelTunRx {
            rx: to_device_rx,
            mtu: MtuWatcher::new(mtu),
        },
    )
}

impl IpSend for ChannelTunTx {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let bytes = packet.into_bytes();
        self.tx
            .send(bytes.as_ref().to_vec())
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

impl IpRecv for ChannelTunRx {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let bytes = self
            .rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "tun channel closed"))?;
        let packet = Packet::copy_from(bytes.as_slice())
            .try_into_ip()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(std::iter::once(packet))
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn host_and_device_channels_are_connected() {
        let (mut host, tx, mut rx) = channel(4, 1360);

        let ipv4 = vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 66, 66, 2, 10, 66, 66, 1,
        ];
        host.send_ip(&ipv4).await.unwrap();

        let mut pool = PacketBufPool::new(4);
        let mut packets = rx.recv(&mut pool).await.unwrap();
        let packet = packets.next().unwrap();

        tx.clone().send(packet).await.unwrap();
        assert_eq!(host.recv_ip().await.unwrap(), ipv4);
    }
}
