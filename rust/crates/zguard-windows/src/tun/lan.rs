use std::net::Ipv4Addr;

use anyhow::{anyhow, bail, Context, Result};
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, FreeMibTable, GetBestInterface,
    GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use super::powershell;

const ERROR_BUFFER_OVERFLOW: u32 = 111;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetPerAdapterInfo(if_index: u32, info: *mut u8, len: *mut u32) -> u32;
}

#[repr(C)]
#[allow(dead_code)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: [u8; 16],
    ip_mask: [u8; 16],
    context: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IpPerAdapterInfo {
    autoconfig_enabled: u32,
    autoconfig_active: u32,
    current_dns_server: *mut IpAddrString,
    dns_server_list: IpAddrString,
}

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

pub fn detect_lan() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    if let Ok(info) = detect_lan_native() {
        return Ok(info);
    }
    detect_lan_powershell()
}

fn detect_lan_native() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    let mut best_if = 0u32;
    let probe_ip = u32::from_ne_bytes([1, 1, 1, 1]);
    let has_best = unsafe { GetBestInterface(probe_ip, &mut best_if) } == NO_ERROR && best_if != 0;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != NO_ERROR || table.is_null() {
        bail!("GetIpForwardTable2 failed: {status}");
    }
    let _guard = MibTableGuard(table);

    let count = unsafe { (*table).NumEntries as usize };
    if count == 0 {
        bail!("empty IPv4 forward table");
    }
    let rows: &[MIB_IPFORWARD_ROW2] =
        unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };

    let mut best_match: Option<(u32, u32, Ipv4Addr)> = None;
    let mut any_match: Option<(u32, u32, Ipv4Addr)> = None;

    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == 0 {
            continue;
        }
        if unsafe { row.NextHop.Ipv4.sin_family } != AF_INET {
            continue;
        }
        let gw = Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
        if gw.is_unspecified() {
            continue;
        }
        let Some(if_metric) = interface_metric_if_up(row.InterfaceIndex) else {
            continue;
        };
        let total_metric = row.Metric.saturating_add(if_metric);
        let cand = (total_metric, row.InterfaceIndex, gw);
        if has_best && row.InterfaceIndex == best_if && best_match.is_none_or(|c| cand.0 < c.0) {
            best_match = Some(cand);
        }
        if any_match.is_none_or(|c| cand.0 < c.0) {
            any_match = Some(cand);
        }
    }

    let (_, if_index, gateway) = best_match
        .or(any_match)
        .ok_or_else(|| anyhow!("no default IPv4 route"))?;

    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != NO_ERROR {
        bail!("ConvertInterfaceIndexToLuid failed for if#{if_index}");
    }
    let mut alias = [0u16; 260];
    if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != NO_ERROR {
        bail!("ConvertInterfaceLuidToAlias failed for if#{if_index}");
    }
    let nul = alias.iter().position(|&c| c == 0).unwrap_or(alias.len());
    let name = String::from_utf16_lossy(&alias[..nul]).trim().to_string();
    if name.is_empty() {
        bail!("empty adapter name for if#{if_index}");
    }
    Ok((name, gateway, if_index, read_adapter_dns(if_index)))
}

fn read_adapter_dns(if_index: u32) -> Option<Ipv4Addr> {
    let mut buf = vec![0u64; 256]; // 2048 bytes, 8-byte aligned for IpPerAdapterInfo
    let mut size: u32 = (buf.len() * 8) as u32;
    for _ in 0..2 {
        let status =
            unsafe { GetPerAdapterInfo(if_index, buf.as_mut_ptr().cast::<u8>(), &mut size) };
        if status == NO_ERROR {
            let total_bytes = (size as usize).min(buf.len() * 8);
            if total_bytes < std::mem::size_of::<IpPerAdapterInfo>() {
                return None;
            }
            let base = buf.as_ptr() as usize;
            let end_addr = base.saturating_add(total_bytes);
            let info = unsafe { &*(buf.as_ptr().cast::<IpPerAdapterInfo>()) };
            let mut cur: *const IpAddrString = &info.dns_server_list;
            for _ in 0..64 {
                if cur.is_null() {
                    break;
                }
                let addr = cur as usize;
                if addr < base
                    || addr.saturating_add(std::mem::size_of::<IpAddrString>()) > end_addr
                    || !addr.is_multiple_of(std::mem::align_of::<IpAddrString>())
                {
                    break;
                }
                let entry = unsafe { &*cur };
                let end = entry
                    .ip_address
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(entry.ip_address.len());
                if let Ok(s) = std::str::from_utf8(&entry.ip_address[..end]) {
                    if let Ok(ip) = s.trim().parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            return Some(ip);
                        }
                    }
                }
                cur = entry.next;
            }
            return None;
        }
        if status != ERROR_BUFFER_OVERFLOW {
            return None;
        }
        let needed = (size as usize).saturating_add(64);
        buf.resize(needed.div_ceil(8), 0);
        size = (buf.len() * 8) as u32;
    }
    None
}

fn interface_metric_if_up(if_index: u32) -> Option<u32> {
    let mut if_row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    if_row.InterfaceIndex = if_index;
    if unsafe { GetIfEntry2(&mut if_row) } != NO_ERROR {
        return None;
    }
    if if_row.OperStatus != IfOperStatusUp {
        return None;
    }
    let mut ip_row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut ip_row) };
    ip_row.Family = AF_INET;
    ip_row.InterfaceIndex = if_index;
    if unsafe { GetIpInterfaceEntry(&mut ip_row) } == NO_ERROR {
        Some(ip_row.Metric)
    } else {
        Some(0)
    }
}

fn detect_lan_powershell() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    let script = r#"$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object { $_.NextHop -ne '0.0.0.0' -and (Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).Status -eq 'Up' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; if (-not $r) { throw 'no default route' }; $a = Get-NetAdapter -InterfaceIndex $r.ifIndex; $dns = (Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '0.0.0.0' } | Select-Object -First 1; "$($a.Name)|$($r.NextHop)|$($r.ifIndex)|$dns""#;
    let output = powershell(script).context("detect LAN adapter")?;
    let parts: Vec<&str> = output.trim().split('|').collect();
    if parts.len() < 3 {
        bail!("unexpected LAN detection output: {output:?}");
    }
    let gateway: Ipv4Addr = parts[1].parse().context("parse LAN gateway")?;
    let if_index: u32 = parts[2].parse().context("parse LAN interface index")?;
    let lan_dns = parts.get(3).and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
    Ok((parts[0].to_string(), gateway, if_index, lan_dns))
}
