//! Windows running process enumeration & per-app TCP remote IP discovery.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::Ipv4Addr;

use zguard_core::is_unsafe_ip;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const TCP_STATE_LISTEN: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub exe: String,
    pub pids: usize,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
    fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

fn snapshot_pids() -> Vec<(u32, String)> {
    let invalid = -1isize as *mut c_void;
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == invalid {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let nul = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul])
                .trim()
                .to_ascii_lowercase();
            if entry.th32_process_id != 0 && !name.is_empty() {
                result.push((entry.th32_process_id, name));
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe {
        CloseHandle(snap);
    }
    result
}

pub fn list_running_processes() -> Vec<RunningProcess> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_pid, exe) in snapshot_pids() {
        *counts.entry(exe).or_insert(0) += 1;
    }
    let mut list: Vec<RunningProcess> = counts
        .into_iter()
        .map(|(exe, pids)| RunningProcess { exe, pids })
        .collect();
    list.sort_by(|a, b| a.exe.cmp(&b.exe));
    list
}

pub fn remote_ips_for_apps(apps: &[String]) -> Vec<Ipv4Addr> {
    let targets: HashSet<String> = apps
        .iter()
        .map(|s| {
            let s = s.trim().to_ascii_lowercase();
            if s.ends_with(".exe") || s.is_empty() {
                s
            } else {
                format!("{s}.exe")
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }

    let pids: HashSet<u32> = snapshot_pids()
        .into_iter()
        .filter(|(_, name)| targets.contains(name))
        .map(|(pid, _)| pid)
        .collect();
    if pids.is_empty() {
        return Vec::new();
    }

    let mut size: u32 = 16 * 1024;
    let mut buf_u32 = vec![0u32; (size as usize).div_ceil(4)];
    for _ in 0..3 {
        let status = unsafe {
            GetExtendedTcpTable(
                buf_u32.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status == 0 {
            let byte_len = (size as usize).min(buf_u32.len() * 4);
            return parse_tcp_table(
                unsafe { std::slice::from_raw_parts(buf_u32.as_ptr().cast::<u8>(), byte_len) },
                &pids,
            );
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Vec::new();
        }
        let new_len = (size as usize).saturating_add(1024).div_ceil(4);
        buf_u32.resize(new_len, 0);
        let Ok(new_size) = u32::try_from(new_len * 4) else {
            return Vec::new();
        };
        size = new_size;
    }
    Vec::new()
}

fn parse_tcp_table(buf: &[u8], pids: &HashSet<u32>) -> Vec<Ipv4Addr> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for row in buf[4..].as_chunks::<24>().0.iter().take(count) {
        let state = u32::from_ne_bytes([row[0], row[1], row[2], row[3]]);
        if state == TCP_STATE_LISTEN {
            continue;
        }
        let pid = u32::from_ne_bytes([row[20], row[21], row[22], row[23]]);
        if !pids.contains(&pid) {
            continue;
        }
        let ip = Ipv4Addr::new(row[12], row[13], row[14], row[15]);
        if !is_unsafe_ip(Ipv4Addr::UNSPECIFIED, ip) && seen.insert(ip) {
            out.push(ip);
        }
    }
    out
}

pub fn process_for_tcp_flow(
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<String> {
    let mut size: u32 = 16 * 1024;
    let mut buf_u32 = vec![0u32; (size as usize).div_ceil(4)];
    for _ in 0..3 {
        let status = unsafe {
            GetExtendedTcpTable(
                buf_u32.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status == 0 {
            let byte_len = (size as usize).min(buf_u32.len() * 4);
            let pid = find_pid_for_flow(
                unsafe { std::slice::from_raw_parts(buf_u32.as_ptr().cast::<u8>(), byte_len) },
                local_port,
                remote_ip,
                remote_port,
            )?;
            return snapshot_pids()
                .into_iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, exe)| exe);
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let new_len = (size as usize).saturating_add(1024).div_ceil(4);
        buf_u32.resize(new_len, 0);
        let new_size = u32::try_from(new_len * 4).ok()?;
        size = new_size;
    }
    None
}

fn find_pid_for_flow(
    buf: &[u8],
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    for row in buf[4..].as_chunks::<24>().0.iter().take(count) {
        let state = u32::from_ne_bytes([row[0], row[1], row[2], row[3]]);
        if state == TCP_STATE_LISTEN {
            continue;
        }
        let lport = u16::from_be_bytes([row[8], row[9]]);
        let rip = Ipv4Addr::new(row[12], row[13], row[14], row[15]);
        let rport = u16::from_be_bytes([row[16], row[17]]);
        if lport == local_port && rip == remote_ip && rport == remote_port {
            return Some(u32::from_ne_bytes([row[20], row[21], row[22], row[23]]));
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_table_and_lists_processes() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_ne_bytes());
        buf.extend_from_slice(&5u32.to_ne_bytes());
        buf.extend_from_slice(&[192, 168, 1, 10]);
        buf.extend_from_slice(&50000u32.to_ne_bytes());
        buf.extend_from_slice(&[1, 1, 1, 1]);
        buf.extend_from_slice(&443u32.to_ne_bytes());
        buf.extend_from_slice(&42u32.to_ne_bytes());
        let mut pids = HashSet::new();
        pids.insert(42);
        assert_eq!(
            parse_tcp_table(&buf, &pids),
            vec![Ipv4Addr::new(1, 1, 1, 1)]
        );
        assert!(!list_running_processes().is_empty());
    }
}
