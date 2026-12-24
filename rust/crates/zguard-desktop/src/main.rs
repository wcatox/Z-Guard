#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod ai_view;
#[cfg(windows)]
mod app;
#[cfg(windows)]
mod backend;
#[cfg(windows)]
mod brand_svg;
#[cfg(windows)]
mod easy_view;
#[cfg(windows)]
mod icons;
#[cfg(windows)]
mod prefs;
#[cfg(windows)]
mod theme;
#[cfg(windows)]
mod warp_store;

#[cfg(windows)]
fn main() {
    if !single_instance() {
        return;
    }
    let _ = app::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Z-Guard desktop is Windows-only");
}

#[cfg(windows)]
fn single_instance() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = OsStr::new("Global\\ZGuardDesktop")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return false;
    }
    if unsafe { GetLastError() == ERROR_ALREADY_EXISTS } {
        unsafe {
            CloseHandle(handle);
        }
        return false;
    }
    true
}
