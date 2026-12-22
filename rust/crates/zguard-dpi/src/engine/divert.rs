use std::ffi::{c_void, CString};
use std::io;
use std::io::Write;

use anyhow::{anyhow, Context, Result};
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::{
    WinDivertClose, WinDivertFlags, WinDivertLayer, WinDivertOpen, WinDivertRecv, WinDivertSend,
    WinDivertShutdown, WinDivertShutdownMode,
};
use windows::Win32::Foundation::HANDLE;

const WINDIVERT_SYS: &[u8] = include_bytes!("../../../../assets/windivert/WinDivert64.sys");

pub(super) struct Divert {
    handle: HANDLE,
}

unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

impl Divert {
    pub(super) fn open(filter: &str) -> Result<Self> {
        let filter = CString::new(filter).context("WinDivert filter contains NUL")?;
        let handle = unsafe {
            WinDivertOpen(
                filter.as_ptr(),
                WinDivertLayer::Network,
                0,
                WinDivertFlags::new(),
            )
        };
        if handle.is_invalid() {
            return Err(anyhow!(
                "WinDivert open failed (administrator required?): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self { handle })
    }

    pub(super) fn recv(&self, buffer: &mut [u8]) -> io::Result<(u32, WINDIVERT_ADDRESS)> {
        let mut length = 0u32;
        let mut address = WINDIVERT_ADDRESS::default();
        let result = unsafe {
            WinDivertRecv(
                self.handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut length,
                &mut address,
            )
        };
        if !result.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok((length, address))
    }

    pub(super) fn send(&self, data: &[u8], address: &WINDIVERT_ADDRESS) -> io::Result<()> {
        let mut sent = 0u32;
        let result = unsafe {
            WinDivertSend(
                self.handle,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                &mut sent,
                address,
            )
        };
        if !result.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn shutdown(&self) {
        unsafe { WinDivertShutdown(self.handle, WinDivertShutdownMode::Both) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        unsafe { WinDivertClose(self.handle) };
    }
}

pub(super) fn send_original(
    divert: &Divert,
    data: &[u8],
    address: &WINDIVERT_ADDRESS,
) -> Result<()> {
    let mut injected = *address;
    injected.set_impostor(true);
    divert.send(data, &injected).map_err(Into::into)
}

pub(super) fn send_injected(
    divert: &Divert,
    address: &WINDIVERT_ADDRESS,
    data: Vec<u8>,
) -> Result<()> {
    let mut injected = *address;
    injected.set_impostor(true);
    // Mark checksums as already computed so NIC offload does not overwrite `badsum` fakes.
    injected.set_ipchecksum(true);
    injected.set_tcpchecksum(true);
    injected.set_udpchecksum(true);
    divert.send(&data, &injected).map_err(Into::into)
}

pub(super) fn ensure_driver() -> Result<()> {
    let exe = std::env::current_exe().context("current exe path")?;
    let dir = exe.parent().ok_or_else(|| anyhow!("no exe parent dir"))?;
    let target = dir.join("WinDivert64.sys");
    match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                anyhow::bail!(
                    "refusing to write WinDivert64.sys through non-regular file: {}",
                    target.display()
                );
            }
            if meta.len() == WINDIVERT_SYS.len() as u64
                && std::fs::read(&target).is_ok_and(|b| b == WINDIVERT_SYS)
            {
                return Ok(());
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("stat {}", target.display())),
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = dir.join(format!(
        "WinDivert64.sys.tmp.{}.{nanos}",
        std::process::id()
    ));
    let write_res = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("create temp {}", tmp.display()))?;
        file.write_all(WINDIVERT_SYS)
            .with_context(|| format!("write temp {}", tmp.display()))?;
        file.flush()
            .with_context(|| format!("flush {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename {} -> {}", tmp.display(), target.display()));
    }
    Ok(())
}
