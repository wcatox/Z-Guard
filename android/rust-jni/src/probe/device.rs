use std::collections::VecDeque;

use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant as SmInstant;

/// A queue-based [`phy::Device`]. The TUN reader pushes probe packets into `inbound`;
/// after each `iface.poll`, `outbound` holds the reply frames to write back to the TUN.
pub struct TunIpDevice {
    pub(super) inbound: VecDeque<Vec<u8>>,
    pub(super) outbound: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunIpDevice {
    pub(super) fn new(mtu: u16) -> Self {
        Self {
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
            mtu: (mtu as usize).clamp(1280, 1500),
        }
    }
}

pub struct TunRxToken {
    data: Vec<u8>,
}

impl phy::RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.data)
    }
}

pub struct TunTxToken<'a> {
    out: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> phy::TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.out.push_back(buf);
        result
    }
}

impl phy::Device for TunIpDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _ts: SmInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.inbound.pop_front()?;
        Some((
            TunRxToken { data: pkt },
            TunTxToken {
                out: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _ts: SmInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            out: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
