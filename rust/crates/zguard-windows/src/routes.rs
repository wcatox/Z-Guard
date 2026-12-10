//! Windows route management through `iphlpapi` (`CreateIpForwardEntry2`).

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, IP_ADDRESS_PREFIX,
    MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{
    NlroManual, AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
};

use zguard_core::{LogBuffer, RouteSink};

/// A route added by Z-Guard, remembered for cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RouteKey {
    network: Ipv4Addr,
    prefix: u8,
    via_tun: bool,
}

/// Windows route table wrapper.
pub struct WindowsRoutes {
    tun_if_index: u32,
    lan_if_index: u32,
    lan_gateway: Ipv4Addr,
    added: Mutex<Vec<RouteKey>>,
    logs: Arc<LogBuffer>,
}

impl std::fmt::Debug for WindowsRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsRoutes")
            .field("tun_if_index", &self.tun_if_index)
            .field("lan_if_index", &self.lan_if_index)
            .field("lan_gateway", &self.lan_gateway)
            .field("added", &self.added)
            .finish_non_exhaustive()
    }
}

impl WindowsRoutes {
    pub fn new(
        tun_if_index: u32,
        lan_if_index: u32,
        lan_gateway: Ipv4Addr,
        logs: Arc<LogBuffer>,
    ) -> Self {
        Self {
            tun_if_index,
            lan_if_index,
            lan_gateway,
            added: Mutex::new(Vec::new()),
            logs,
        }
    }

    pub fn tun_if_index(&self) -> u32 {
        self.tun_if_index
    }

    pub fn count(&self) -> usize {
        self.added.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Add a route through the Wintun interface (next hop `0.0.0.0`).
    pub fn add_tun(&self, ip: Ipv4Addr, prefix: u8, label: &str) {
        self.add(ip, prefix, true, label);
    }

    /// Add a route through the physical LAN interface and its gateway.
    pub fn add_lan(&self, ip: Ipv4Addr, prefix: u8, label: &str) {
        self.add(ip, prefix, false, label);
    }

    fn add(&self, ip: Ipv4Addr, prefix: u8, via_tun: bool, label: &str) {
        let network = network_address(ip, prefix);
        let key = RouteKey {
            network,
            prefix,
            via_tun,
        };
        {
            let added = self.added.lock().unwrap_or_else(|e| e.into_inner());
            if added.contains(&key) {
                return;
            }
        }

        let (interface_index, next_hop) = if via_tun {
            (self.tun_if_index, Ipv4Addr::UNSPECIFIED)
        } else {
            (self.lan_if_index, self.lan_gateway)
        };

        let row = forward_row(interface_index, network, prefix, next_hop);
        // SAFETY: `row` is a fully initialized MIB_IPFORWARD_ROW2.
        let result = unsafe { CreateIpForwardEntry2(&row) };
        if result == NO_ERROR || result == ERROR_OBJECT_ALREADY_EXISTS {
            self.added
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(key);
            self.logs.log(format!(
                "[ROUTE] {label}: {network}/{prefix} via {}",
                if via_tun {
                    format!("tun#{}", interface_index)
                } else {
                    format!("lan#{} ({})", interface_index, self.lan_gateway)
                }
            ));
        } else {
            self.logs.log(format!(
                "[ROUTE] failed {network}/{prefix} via if#{}: error {result}",
                interface_index
            ));
        }
    }

    /// Delete every route Z-Guard added.
    pub fn cleanup(&self) {
        let routes: Vec<RouteKey> = {
            let mut added = self.added.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *added)
        };
        for route in routes {
            let (interface_index, next_hop) = if route.via_tun {
                (self.tun_if_index, Ipv4Addr::UNSPECIFIED)
            } else {
                (self.lan_if_index, self.lan_gateway)
            };
            let row = forward_row(interface_index, route.network, route.prefix, next_hop);
            // SAFETY: `row` is a fully initialized MIB_IPFORWARD_ROW2.
            let result = unsafe { DeleteIpForwardEntry2(&row) };
            if result != NO_ERROR {
                self.logs.log(format!(
                    "[ROUTE] cleanup {} /{}: error {result}",
                    route.network, route.prefix
                ));
            }
        }
    }
}

impl RouteSink for WindowsRoutes {
    fn add_route(&self, ip: Ipv4Addr, prefix_len: u8, label: &str) {
        self.add_tun(ip, prefix_len, label);
    }
}

fn forward_row(
    interface_index: u32,
    network: Ipv4Addr,
    prefix: u8,
    next_hop: Ipv4Addr,
) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: zero is a valid starting state and `InitializeIpForwardEntry`
    // fills all fields with documented defaults.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };

    row.InterfaceIndex = interface_index;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(network),
        PrefixLength: prefix,
    };
    row.NextHop = sockaddr(next_hop);
    row.SitePrefixLength = 0;
    row.Metric = 5;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row
}

fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

pub fn network_address(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let prefix = prefix.min(32);
    let mask = u32::MAX << (32 - prefix);
    Ipv4Addr::from(u32::from(ip) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_network_addresses() {
        assert_eq!(
            network_address(Ipv4Addr::new(192, 168, 1, 200), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(
            network_address(Ipv4Addr::new(10, 66, 66, 2), 32),
            Ipv4Addr::new(10, 66, 66, 2)
        );
        assert_eq!(
            network_address(Ipv4Addr::new(8, 8, 8, 8), 0),
            Ipv4Addr::UNSPECIFIED
        );
    }
}
