//! Linux-only helpers shared by the CLI and the TUI.
use std::io;
use std::os::unix::fs::MetadataExt;

/// True when running as root (required for TUN, routes and resolvectl).
pub fn is_elevated() -> bool {
    // /proc/self is owned by the effective uid of this process.
    std::fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

pub const ELEVATION_HINT: &str = "Run with sudo";

/// `--cleanup`: removes bypass routes journaled by crashed runs.
pub fn cleanup_all() -> io::Result<String> {
    let mut count = 0;
    if let Ok(dir) = std::fs::read_dir("/run/amneziawg-rs") {
        for entry in dir.flatten() {
            let file = entry.file_name().to_string_lossy().to_string();
            if let Some(name) = file.strip_prefix("routes-") {
                super::cleanup_stale_routes(name);
                count += 1;
            }
        }
    }
    Ok(format!("Route cleanup: processed {count} journal(s)"))
}
