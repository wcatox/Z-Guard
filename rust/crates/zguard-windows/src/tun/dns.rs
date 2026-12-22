use std::ffi::c_void;
use std::net::Ipv4Addr;

use anyhow::{anyhow, Result};
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

use super::{run, system32_exe};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
const KEY_READ: u32 = 0x0002_0019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        h_key: *mut c_void,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut *mut c_void,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: *mut c_void,
        lp_value_name: *const u16,
        lp_reserved: *const u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(h_key: *mut c_void) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn ConvertInterfaceLuidToGuid(
        interface_luid: *const NET_LUID_LH,
        interface_guid: *mut WinGuid,
    ) -> u32;
}

#[repr(C)]
struct WinGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

fn validate_dns_ip(dns: &str) -> Result<()> {
    dns.parse::<std::net::IpAddr>()
        .map_err(|_| anyhow!("invalid DNS IP address: {dns}"))?;
    Ok(())
}

fn format_guid(g: &WinGuid) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

pub fn set_dns(interface: &str, dns: &str) -> Result<()> {
    validate_dns_ip(dns)?;
    let family = if dns.parse::<std::net::Ipv6Addr>().is_ok() {
        "ipv6"
    } else {
        "ip"
    };
    run(
        system32_exe("netsh.exe"),
        &[
            "interface".into(),
            family.into(),
            "set".into(),
            "dns".into(),
            format!("name={interface}"),
            "static".into(),
            dns.into(),
            "primary".into(),
        ],
    )?;
    flush_dns();
    Ok(())
}

pub fn restore_dns(interface: &str) -> Result<()> {
    run(
        system32_exe("netsh.exe"),
        &[
            "interface".into(),
            "ip".into(),
            "set".into(),
            "dns".into(),
            format!("name={interface}"),
            "source=dhcp".into(),
        ],
    )?;
    flush_dns();
    Ok(())
}

/// Restore the user's previous static DNS servers if they had any (excluding 127.0.0.1),
/// otherwise switch back to DHCP.
pub fn restore_dns_or_static(interface: &str, static_dns: &[String]) -> Result<()> {
    let valid_v4: Vec<&str> = static_dns
        .iter()
        .map(String::as_str)
        .filter(|s| {
            s.parse::<Ipv4Addr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .collect();
    let valid_v6: Vec<&str> = static_dns
        .iter()
        .map(String::as_str)
        .filter(|s| {
            s.parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .collect();
    if valid_v4.is_empty() && valid_v6.is_empty() {
        return restore_dns(interface);
    }
    if !valid_v4.is_empty() {
        set_dns(interface, valid_v4[0])?;
        for (idx, extra) in valid_v4.iter().skip(1).enumerate() {
            run(
                system32_exe("netsh.exe"),
                &[
                    "interface".into(),
                    "ip".into(),
                    "add".into(),
                    "dns".into(),
                    format!("name={interface}"),
                    (*extra).to_string(),
                    format!("index={}", idx + 2),
                ],
            )?;
        }
    } else {
        restore_dns(interface)?;
    }
    if !valid_v6.is_empty() {
        let _ = run(
            system32_exe("netsh.exe"),
            &[
                "interface".into(),
                "ipv6".into(),
                "set".into(),
                "dns".into(),
                format!("name={interface}"),
                "static".into(),
                valid_v6[0].to_string(),
            ],
        );
        for (idx, extra) in valid_v6.iter().skip(1).enumerate() {
            let _ = run(
                system32_exe("netsh.exe"),
                &[
                    "interface".into(),
                    "ipv6".into(),
                    "add".into(),
                    "dns".into(),
                    format!("name={interface}"),
                    (*extra).to_string(),
                    format!("index={}", idx + 2),
                ],
            );
        }
    }
    flush_dns();
    Ok(())
}

pub(super) fn read_static_dns_servers(if_index: u32) -> Vec<String> {
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != NO_ERROR {
        return Vec::new();
    }
    let mut guid = WinGuid {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != NO_ERROR {
        return Vec::new();
    }
    let guid_str = format_guid(&guid);
    let mut servers = read_static_dns_for_service("Tcpip", &guid_str);
    for v6 in read_static_dns_for_service("Tcpip6", &guid_str) {
        if !servers.contains(&v6) {
            servers.push(v6);
        }
    }
    servers
}

fn read_static_dns_for_service(service: &str, guid_str: &str) -> Vec<String> {
    let subkey = format!(
        "SYSTEM\\CurrentControlSet\\Services\\{service}\\Parameters\\Interfaces\\{guid_str}"
    );
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_name_w: Vec<u16> = "NameServer".encode_utf16().chain(Some(0)).collect();

    let mut hkey: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return Vec::new();
    }

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    let query_len = unsafe {
        RegQueryValueExW(
            hkey,
            val_name_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    let out = if query_len == 0
        && byte_len > 0
        && byte_len <= 16_384
        && (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ)
    {
        let mut wbuf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let mut actual = (wbuf.len() * 2) as u32;
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                val_name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                wbuf.as_mut_ptr().cast::<u8>(),
                &mut actual,
            )
        };
        if q == 0 {
            let units = (actual as usize / 2).min(wbuf.len());
            let nul = wbuf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            String::from_utf16_lossy(&wbuf[..nul])
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    unsafe { RegCloseKey(hkey) };

    out.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| {
            s.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .map(str::to_string)
        .collect()
}

pub fn flush_dns() {
    type DnsFlushFn = unsafe extern "system" fn() -> i32;
    let wide: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    let ok = unsafe {
        let module = LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            false
        } else {
            let proc = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast());
            let flushed = if proc.is_null() {
                false
            } else {
                let func: DnsFlushFn = std::mem::transmute(proc);
                func() != 0
            };
            FreeLibrary(module);
            flushed
        }
    };
    if !ok {
        let _ = run(system32_exe("ipconfig.exe"), &["/flushdns".into()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_dns_ip_accepts_valid_ipv4() {
        assert!(validate_dns_ip("1.1.1.1").is_ok());
        assert!(validate_dns_ip("8.8.8.8").is_ok());
        assert!(validate_dns_ip("10.66.66.1").is_ok());
    }

    #[test]
    fn validate_dns_ip_accepts_valid_ipv6() {
        assert!(validate_dns_ip("::1").is_ok());
        assert!(validate_dns_ip("2001:4860:4860::8888").is_ok());
    }

    #[test]
    fn validate_dns_ip_rejects_invalid() {
        assert!(validate_dns_ip("not-an-ip").is_err());
        assert!(validate_dns_ip("256.256.256.256").is_err());
        assert!(validate_dns_ip("").is_err());
        assert!(validate_dns_ip("1.1.1").is_err());
    }

    #[test]
    fn format_guid_matches_registry_layout() {
        let g = WinGuid {
            data1: 0x1234_5678,
            data2: 0x9ABC,
            data3: 0xDEF0,
            data4: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        };
        assert_eq!(format_guid(&g), "{12345678-9ABC-DEF0-1122-334455667788}");
    }
}
