//! Windows-only helpers shared by the CLI and the TUI.
use std::io;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// True when running elevated (required for Wintun, routes and WFP).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub const ELEVATION_HINT: &str = "Run as Administrator";

/// `--cleanup`: removes every AmneziaWG Rust WFP object (all versions, all
/// tunnel names) without starting a tunnel.
pub fn cleanup_all() -> io::Result<String> {
    let removed = super::firewall::Firewall::cleanup_all()?;
    Ok(format!("WFP cleanup: removed {removed} filter(s)"))
}
