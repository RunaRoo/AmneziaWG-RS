//! Native Windows tunnel API. All exports use the Windows system ABI, including x86.
//! Calls are serialized; no Rust objects or Go callbacks cross this boundary.
use crate::core::{
    Node, config,
    device::{NativeTunDevice, TunDevice},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io,
    sync::atomic::Ordering,
    sync::{Arc, OnceLock},
};

static NODE: Mutex<Option<Arc<Node<NativeTunDevice>>>> = Mutex::new(None);
static LOGS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static LOGGER: NativeLogger = NativeLogger;
static LOG_INIT: OnceLock<()> = OnceLock::new();
struct NativeLogger;
impl log::Log for NativeLogger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info
    }
    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata()) {
            let mut q = LOGS.lock();
            if q.len() == 256 {
                q.pop_front();
            }
            // Bound messages and avoid retaining arbitrary packet payloads.
            q.push_back(
                format!("[Rust] {}: {}", r.level(), r.args())
                    .chars()
                    .take(2048)
                    .collect(),
            );
        }
    }
    fn flush(&self) {}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    command: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    config: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn uapi(n: &Node<NativeTunDevice>) -> String {
    let mut out = format!(
        "private_key={}\nlisten_port={}\n",
        hex(&STANDARD.decode(&n.iface_config.private_key).unwrap()),
        n.iface_config.listen_port.unwrap_or(0)
    );
    for e in n.peers_by_public_key.iter() {
        let p = e.value();
        out.push_str(&format!(
            "public_key={}\n",
            hex(&STANDARD.decode(&p.peer_config.public_key).unwrap())
        ));
        if let Some(psk) = &p.peer_config.preshared_key {
            out.push_str(&format!(
                "preshared_key={}\n",
                hex(&STANDARD.decode(psk).unwrap())
            ));
        }
        for ip in &p.peer_config.allowed_ips {
            out.push_str(&format!("allowed_ip={}/{}\n", ip.address, ip.prefix));
        }
        if let Some(ep) = *p.current_endpoint.read() {
            out.push_str(&format!("endpoint={ep}\n"));
        }
        // Preserve the configured range string in the Go model; UAPI only carries an integer.
        if let Some(k) = p.peer_config.persistent_keepalive {
            out.push_str(&format!("persistent_keepalive_interval={k}\n"));
        }
        let ms = p.last_handshake_time.load(Ordering::Relaxed).max(0);
        out.push_str(&format!(
            "rx_bytes={}\ntx_bytes={}\nlast_handshake_time_sec={}\nlast_handshake_time_nsec={}\n",
            p.rx_bytes.load(Ordering::Relaxed),
            p.tx_bytes.load(Ordering::Relaxed),
            ms / 1000,
            (ms % 1000) * 1_000_000
        ));
    }
    out.push_str("errno=0\n\n");
    out
}
fn dispatch(request: Request) -> io::Result<Value> {
    let mut state = NODE.lock();
    match request.command.as_str() {
        "info" => Ok(
            json!({"ok":true,"binding_info":serde_json::from_str::<Value>(&super::common::binding_info()).expect("valid capability JSON")}),
        ),
        "start" => {
            if state.is_some() {
                return Err(io::Error::other("native tunnel already started"));
            }
            if request.name.is_empty()
                || request.name.len() > 128
                || request.name.contains(['\'', '\n', '\r', '\0'])
            {
                return Err(io::Error::other("invalid tunnel name"));
            }
            let (iface, peers) = config::parse_text(&request.config)?;
            let dev = Arc::new(NativeTunDevice::new(&request.name, iface.clone())?);
            // The device rolls back addresses/routes on any startup error.
            dev.up(&peers)?;
            let n = match smol::block_on(Node::try_new(
                iface,
                peers,
                dev.clone(),
                false,
                false,
                0,
                32 * 1024 * 1024,
            )) {
                Ok(n) => n,
                Err(e) => {
                    let _ = dev.down();
                    return Err(e);
                }
            };
            smol::block_on(n.clone().start());
            *state = Some(n);
            Ok(json!({"ok":true}))
        }
        "status" => match state.as_ref() {
            Some(n) => Ok(
                json!({"ok":true, "uapi":uapi(n), "logs":LOGS.lock().drain(..).collect::<Vec<_>>()}),
            ),
            None => Err(io::Error::other("native tunnel is stopped")),
        },
        "clear" => {
            if state.is_some() {
                return Err(io::Error::other(
                    "stop the active tunnel before clearing protection",
                ));
            }
            crate::core::device::windows::firewall::Firewall::clear(&request.name)?;
            Ok(json!({"ok":true}))
        }
        "stop" | "abort" => {
            if let Some(n) = state.take() {
                if request.command == "abort" {
                    n.device.preserve_firewall();
                }
                let cleanup = n.device.down();
                n.shutdown();
                cleanup?;
            }
            Ok(json!({"ok":true, "logs":LOGS.lock().drain(..).collect::<Vec<_>>()}))
        }
        _ => Err(io::Error::other("unknown native command")),
    }
}
/// UTF-8 JSON request and response, no NUL terminator. Return response byte count.
/// Zero means invalid pointer/size/capacity. Host supplies a 4 MiB response buffer.
/// Minimum output capacity is enforced before executing side effects.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn awg_native_request(
    input: *const u8,
    len: u32,
    output: *mut u8,
    cap: u32,
) -> u32 {
    if input.is_null()
        || output.is_null()
        || len == 0
        || len > 2 * 1024 * 1024
        || cap < 4 * 1024 * 1024
    {
        return 0;
    }
    LOG_INIT.get_or_init(|| {
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Info);
        }
    });
    let result = std::panic::catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(input, len as usize) };
        let req: Request = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        dispatch(req)
    });
    let value = match result {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({"ok":false,"error":e.to_string()}),
        Err(_) => json!({"ok":false,"error":"native backend panic; stop and restart the tunnel"}),
    };
    let bytes = serde_json::to_vec(&value).unwrap_or_default();
    if bytes.len() > cap as usize {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
    }
    bytes.len() as u32
}
