//! Capabilities and logging shared by every binding of the canonical crate.
pub use crate::library::{InterfaceConfigJson, PeerConfigJson, configs_from_json};
use std::io::Write as _;
pub const C_API_VERSION: u32 = 2;
pub const PY_API_VERSION: u32 = 2;
pub const NATIVE_WINDOWS_API_VERSION: u32 = 1;

pub fn binding_info() -> String {
    serde_json::json!({
        "crate_version": env!("CARGO_PKG_VERSION"),
        "protocol": if cfg!(feature="amnezia") {"AmneziaWG 3.1"} else {"WireGuard"},
        "c_api": if cfg!(feature="c-api") {C_API_VERSION} else {0},
        "python_api": if cfg!(feature="python") {PY_API_VERSION} else {0},
        "native_windows_api": if cfg!(all(target_os="windows",feature="native-windows")) {NATIVE_WINDOWS_API_VERSION} else {0},
        "pqc": cfg!(feature="pqc"),
        "numeric_tcp_connect": true,
        "blocking_event_wait": true,
        "raw_packet_io": true,
        "raw_rx_drop_counter": true,
    }).to_string()
}

/// Returns false if a host/native logger is already installed. Never replaces it.
pub fn init_logging(level: &str, color: bool) -> bool {
    let mut builder = env_logger::Builder::new();
    builder.parse_filters(level);
    builder.format(move |buf, record| {
        if color {
            writeln!(
                buf,
                "\x1b[38;5;141m[\x1b[0m\x1b[38;5;208mRust\x1b[0m\x1b[38;5;141m]\x1b[0m {}",
                record.args()
            )
        } else {
            writeln!(buf, "[Rust] {}", record.args())
        }
    });
    builder.try_init().is_ok()
}
