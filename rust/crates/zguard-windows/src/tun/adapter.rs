use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry,
    GetIpInterfaceEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};

use super::{run, system32_exe};

pub(super) fn resolve_tun_luid_index(interface: &str) -> Result<(NET_LUID_LH, u32)> {
    let wide: Vec<u16> = interface.encode_utf16().chain(Some(0)).collect();
    for _ in 0..20 {
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } == NO_ERROR {
            let mut if_index = 0u32;
            if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) } == NO_ERROR
                && if_index != 0
            {
                return Ok((luid, if_index));
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    bail!("could not resolve Wintun interface index for {interface}")
}

pub(super) fn set_address(
    luid: NET_LUID_LH,
    if_index: u32,
    interface: &str,
    address: Ipv4Addr,
) -> Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.Address = sockaddr_v4(address);
    row.OnLinkPrefixLength = 32;
    row.DadState = 4;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;

    let status = unsafe { CreateUnicastIpAddressEntry(&row) };
    if status == NO_ERROR || status == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    set_address_netsh(interface, address)
}

fn set_address_netsh(interface: &str, address: Ipv4Addr) -> Result<()> {
    run(
        system32_exe("netsh.exe"),
        &[
            "interface".into(),
            "ip".into(),
            "set".into(),
            "address".into(),
            format!("name={interface}"),
            "static".into(),
            address.to_string(),
            "255.255.255.255".into(),
            "none".into(),
        ],
    )?;
    Ok(())
}

pub(super) fn set_mtu(luid: NET_LUID_LH, if_index: u32, interface: &str, mtu: u16) -> Result<()> {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    if unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR {
        row.SitePrefixLength = 0;
        row.NlMtu = u32::from(mtu);
        if unsafe { SetIpInterfaceEntry(&mut row) } == NO_ERROR {
            return Ok(());
        }
    }
    set_mtu_netsh(interface, mtu)
}

fn set_mtu_netsh(interface: &str, mtu: u16) -> Result<()> {
    run(
        system32_exe("netsh.exe"),
        &[
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            interface.into(),
            format!("mtu={mtu}"),
            "store=active".into(),
        ],
    )?;
    Ok(())
}

fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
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
