use parking_lot::Mutex;
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::sync::OnceLock;

use crate::core::cryptography::Key;
use crate::library::{AwgLibrary, TcpEvent};

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap());
}

pub struct AwgProxyContext {
    library: AwgLibrary,
    pending_event: Mutex<Option<TcpEvent>>,
    event_lock: Mutex<()>,
    pending_ip: Mutex<Option<Vec<u8>>>,
}

#[repr(C)]
pub struct AwgStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: i64,
}

#[repr(C)]
pub struct TcpEventC {
    pub event_type: c_int,
    pub conn_id: u32,
}

#[repr(C)]
pub struct TcpEventV2C {
    pub event_type: c_int,
    pub conn_id: u32,
    pub data_len: usize,
}

fn set_error(message: impl AsRef<str>) {
    let clean = message.as_ref().replace('\0', " ");
    LAST_ERROR.with(|slot| {
        if let Ok(value) = CString::new(clean) {
            *slot.borrow_mut() = value;
        }
    });
}

fn ctx<'a>(ptr: *mut AwgProxyContext) -> Result<&'a AwgProxyContext, c_int> {
    if ptr.is_null() {
        set_error("null context");
        Err(-1)
    } else {
        Ok(unsafe { &*ptr })
    }
}

/// Panics must never unwind into C callers: report them via awg_last_error
/// and return the function's documented failure value instead.
fn ffi_guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            set_error("internal panic in nblib_awg (C API)");
            fallback
        }
    }
}

fn cstr(ptr: *const c_char, name: &str) -> Result<String, c_int> {
    if ptr.is_null() {
        set_error(format!("null {name}"));
        return Err(-1);
    }
    Ok(unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned())
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_init(
    iface_json: *const c_char,
    peers_json: *const c_char,
) -> *mut AwgProxyContext {
    ffi_guard(ptr::null_mut(), || {
        let iface = match cstr(iface_json, "interface JSON") {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        let peers = match cstr(peers_json, "peers JSON") {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        match AwgLibrary::from_json(&iface, &peers) {
            Ok(library) => Box::into_raw(Box::new(AwgProxyContext {
                library,
                pending_event: Mutex::new(None),
                event_lock: Mutex::new(()),
                pending_ip: Mutex::new(None),
            })),
            Err(e) => {
                set_error(e);
                ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_free(context: *mut AwgProxyContext) {
    ffi_guard((), || {
        if context.is_null() {
            return;
        }
        let boxed = unsafe { Box::from_raw(context) };
        boxed.library.shutdown();
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_send_ip_packet(
    context: *mut AwgProxyContext,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if len > 0 && data.is_null() {
            set_error("null packet buffer");
            return -1;
        }
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        match context.library.send_ip_packet(slice) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e.to_string());
                -1
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_receive_ip_packet(
    context: *mut AwgProxyContext,
    buffer: *mut u8,
    max_len: usize,
    required_out: *mut usize,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut pending = context.pending_ip.lock();
        if pending.is_none() {
            *pending = context.library.receive_ip_packet();
        }
        let Some(packet) = pending.as_ref() else {
            if !required_out.is_null() {
                unsafe {
                    *required_out = 0;
                }
            }
            return 0;
        };
        if !required_out.is_null() {
            unsafe {
                *required_out = packet.len();
            }
        }
        if packet.len() > max_len || (packet.len() > 0 && buffer.is_null()) {
            return -2;
        }
        if !packet.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            }
        }
        *pending = None;
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_connect(
    context: *mut AwgProxyContext,
    host: *const c_char,
    port: u16,
) -> u32 {
    ffi_guard(0, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let host = match cstr(host, "host") {
            Ok(v) => v,
            Err(_) => return 0,
        };
        match context.library.tcp_connect(&host, port) {
            Ok(id) => id,
            Err(e) => {
                set_error(e.to_string());
                0
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_send(
    context: *mut AwgProxyContext,
    conn_id: u32,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if len > 0 && data.is_null() {
            set_error("null TCP buffer");
            return -1;
        }
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        match context.library.tcp_send(conn_id, slice) {
            Ok(n) if n <= c_int::MAX as usize => n as c_int,
            Ok(_) => {
                set_error("TCP write length exceeds C int");
                -1
            }
            Err(e) => {
                set_error(e.to_string());
                -1
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_close(context: *mut AwgProxyContext, conn_id: u32) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        match context.library.tcp_close(conn_id) {
            Ok(()) => 0,
            Err(e) => {
                set_error(e.to_string());
                -1
            }
        }
    })
}

fn take_event(context: &AwgProxyContext) -> Option<TcpEvent> {
    context
        .pending_event
        .lock()
        .take()
        .or_else(|| context.library.poll_tcp_event())
}

fn poll_event_v2_impl(
    context: &AwgProxyContext,
    event_out: *mut TcpEventV2C,
    buffer: *mut u8,
    max_len: usize,
) -> c_int {
    if event_out.is_null() {
        set_error("null event output");
        return -1;
    }
    let Some(event) = take_event(context) else {
        return 0;
    };
    match event {
        TcpEvent::Connected(id) => {
            unsafe {
                *event_out = TcpEventV2C {
                    event_type: 0,
                    conn_id: id,
                    data_len: 0,
                };
            }
            1
        }
        TcpEvent::Closed(id) => {
            unsafe {
                *event_out = TcpEventV2C {
                    event_type: 2,
                    conn_id: id,
                    data_len: 0,
                };
            }
            1
        }
        TcpEvent::Error(id, message) => {
            set_error(message);
            unsafe {
                *event_out = TcpEventV2C {
                    event_type: 3,
                    conn_id: id,
                    data_len: 0,
                };
            }
            1
        }
        TcpEvent::Data(id, data) => {
            if max_len == 0 || buffer.is_null() {
                *context.pending_event.lock() = Some(TcpEvent::Data(id, data));
                set_error("data event requires a non-empty output buffer");
                return -2;
            }
            let copied = data.len().min(max_len);
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), buffer, copied);
            }
            if copied < data.len() {
                *context.pending_event.lock() = Some(TcpEvent::Data(id, data[copied..].to_vec()));
            }
            unsafe {
                *event_out = TcpEventV2C {
                    event_type: 1,
                    conn_id: id,
                    data_len: copied,
                };
            }
            1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_poll_event_v2(
    context: *mut AwgProxyContext,
    event_out: *mut TcpEventV2C,
    buffer: *mut u8,
    max_len: usize,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let _guard = context.event_lock.lock();
        poll_event_v2_impl(context, event_out, buffer, max_len)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_poll_event(
    context: *mut AwgProxyContext,
    event_out: *mut TcpEventC,
    buffer: *mut u8,
    max_len: usize,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if event_out.is_null() {
            set_error("null event output");
            return -1;
        }
        let _guard = context.event_lock.lock();
        let Some(event) = take_event(context) else {
            return 1;
        };
        match event {
            TcpEvent::Connected(id) => {
                unsafe {
                    *event_out = TcpEventC {
                        event_type: 0,
                        conn_id: id,
                    };
                }
                0
            }
            TcpEvent::Closed(id) => {
                unsafe {
                    *event_out = TcpEventC {
                        event_type: 2,
                        conn_id: id,
                    };
                }
                0
            }
            TcpEvent::Error(id, message) => {
                set_error(message);
                unsafe {
                    *event_out = TcpEventC {
                        event_type: 3,
                        conn_id: id,
                    };
                }
                0
            }
            TcpEvent::Data(id, data) => {
                if max_len == 0 || buffer.is_null() {
                    *context.pending_event.lock() = Some(TcpEvent::Data(id, data));
                    set_error("data event requires a non-empty output buffer");
                    return -2;
                }
                let copied = data.len().min(max_len);
                unsafe {
                    ptr::copy_nonoverlapping(data.as_ptr(), buffer, copied);
                    *event_out = TcpEventC {
                        event_type: 1,
                        conn_id: id,
                    };
                }
                if copied < data.len() {
                    *context.pending_event.lock() =
                        Some(TcpEvent::Data(id, data[copied..].to_vec()));
                }
                copied.min(c_int::MAX as usize) as c_int
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_start_socks5(context: *mut AwgProxyContext, port: u16) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        match context.library.start_socks5(&format!("127.0.0.1:{port}")) {
            Ok(addr) => addr.port() as c_int,
            Err(e) => {
                set_error(e.to_string());
                -1
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_start_socks5_at(
    context: *mut AwgProxyContext,
    bind: *const c_char,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let bind = match cstr(bind, "SOCKS bind address") {
            Ok(v) => v,
            Err(e) => return e,
        };
        match context.library.start_socks5(&bind) {
            Ok(addr) => addr.port() as c_int,
            Err(e) => {
                set_error(e.to_string());
                -1
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_get_stats(
    context: *mut AwgProxyContext,
    public_key: *const c_char,
    out: *mut AwgStats,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if out.is_null() {
            set_error("null stats output");
            return -1;
        }
        let key = match cstr(public_key, "peer public key") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let key = match Key::try_from_base64(&key) {
            Ok(v) => v,
            Err(e) => {
                set_error(e);
                return -1;
            }
        };
        let Some(peer) = context.library.node().peers_by_public_key.get(&key) else {
            return 0;
        };
        unsafe {
            (*out).rx_bytes = peer.rx_bytes.load(std::sync::atomic::Ordering::Relaxed);
            (*out).tx_bytes = peer.tx_bytes.load(std::sync::atomic::Ordering::Relaxed);
            (*out).last_handshake = peer
                .last_handshake_time
                .load(std::sync::atomic::Ordering::Relaxed);
        }
        1
    })
}

/// Static UTF-8 JSON capability string, owned by the library for process lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn awg_binding_info() -> *const c_char {
    ffi_guard(ptr::null(), || {
        static INFO: OnceLock<CString> = OnceLock::new();
        INFO.get_or_init(|| {
            CString::new(super::common::binding_info()).expect("JSON contains no NUL")
        })
        .as_ptr()
    })
}

/// 1: installed, 0: a logger was already installed, -1: invalid arguments.
#[unsafe(no_mangle)]
pub extern "C" fn awg_init_logging(level: *const c_char, color: c_int) -> c_int {
    ffi_guard(-1, || {
        let level = match cstr(level, "log level") {
            Ok(v) => v,
            Err(e) => return e,
        };
        if color != 0 && color != 1 {
            set_error("color must be 0 or 1");
            return -1;
        }
        super::common::init_logging(&level, color != 0) as c_int
    })
}

/// Numeric-only connect; never calls the operating-system DNS resolver.
#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_connect_ip(
    context: *mut AwgProxyContext,
    ip: *const c_char,
    port: u16,
) -> u32 {
    ffi_guard(0, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let ip = match cstr(ip, "IP address") {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let ip: IpAddr = match ip.parse() {
            Ok(v) => v,
            Err(_) => {
                set_error("invalid numeric IP address");
                return 0;
            }
        };
        match context.library.tcp_connect_ip(ip, port) {
            Ok(id) => id,
            Err(e) => {
                set_error(e.to_string());
                0
            }
        }
    })
}

/// Same return codes, event layout and partial-data behavior as poll_event_v2.
/// Events are serialized across legacy poll, v2 poll and timed wait calls.
#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_wait_event_v2(
    context: *mut AwgProxyContext,
    event_out: *mut TcpEventV2C,
    buffer: *mut u8,
    max_len: usize,
    timeout_ms: u32,
) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if event_out.is_null() {
            set_error("null event output");
            return -1;
        }
        let _guard = context.event_lock.lock();
        let needs_event = context.pending_event.lock().is_none();
        if needs_event {
            match context.library.wait_tcp_event(timeout_ms as u64) {
                Ok(event) => *context.pending_event.lock() = event,
                Err(e) => {
                    set_error(e.to_string());
                    return -1;
                }
            }
        }
        poll_event_v2_impl(context, event_out, buffer, max_len)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_raw_rx_dropped(context: *mut AwgProxyContext, out: *mut u64) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if out.is_null() {
            set_error("null dropped-packet output");
            return -1;
        }
        unsafe {
            *out = context.library.stats().raw_rx_dropped;
        }
        1
    })
}

/// Idempotent stop without freeing the context. Free remains required afterwards.
#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_shutdown(context: *mut AwgProxyContext) -> c_int {
    ffi_guard(-1, || {
        let context = match ctx(context) {
            Ok(v) => v,
            Err(e) => return e,
        };
        context.library.shutdown();
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> AwgProxyContext {
        AwgProxyContext {
            library: AwgLibrary::from_json(r#"{"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","addresses":["10.88.0.1/32"]}"#, "[]").unwrap(),
            pending_event: Mutex::new(None), event_lock: Mutex::new(()), pending_ip: Mutex::new(None),
        }
    }
    #[test]
    fn partial_events_survive_switching_v2_and_legacy_consumers() {
        let mut c = context();
        *c.pending_event.lock() = Some(TcpEvent::Data(42, vec![1, 2, 3, 4, 5]));
        let mut event = TcpEventV2C {
            event_type: -1,
            conn_id: 0,
            data_len: 0,
        };
        let mut first = [0u8; 2];
        assert_eq!(
            awg_proxy_poll_event_v2(&mut c, &mut event, first.as_mut_ptr(), first.len()),
            1
        );
        assert_eq!(
            (event.event_type, event.conn_id, event.data_len),
            (1, 42, 2)
        );
        let mut legacy = TcpEventC {
            event_type: -1,
            conn_id: 0,
        };
        let mut rest = [0u8; 3];
        assert_eq!(
            awg_proxy_poll_event(&mut c, &mut legacy, rest.as_mut_ptr(), rest.len()),
            3
        );
        assert_eq!((legacy.event_type, legacy.conn_id), (1, 42));
        assert_eq!(
            [first.as_slice(), rest.as_slice()].concat(),
            vec![1, 2, 3, 4, 5]
        );
        assert_eq!(
            awg_proxy_poll_event(&mut c, &mut legacy, rest.as_mut_ptr(), rest.len()),
            1
        );
        assert_eq!(
            awg_proxy_poll_event_v2(&mut c, &mut event, rest.as_mut_ptr(), rest.len()),
            0
        );
    }
    #[test]
    fn invalid_outputs_do_not_lose_pending_data() {
        let mut c = context();
        *c.pending_event.lock() = Some(TcpEvent::Data(9, vec![10, 11]));
        assert_eq!(
            awg_proxy_wait_event_v2(&mut c, ptr::null_mut(), ptr::null_mut(), 0, 0),
            -1
        );
        let mut event = TcpEventV2C {
            event_type: -1,
            conn_id: 0,
            data_len: 0,
        };
        assert_eq!(
            awg_proxy_wait_event_v2(&mut c, &mut event, ptr::null_mut(), 0, 0),
            -2
        );
        let mut data = [0u8; 2];
        assert_eq!(
            awg_proxy_wait_event_v2(&mut c, &mut event, data.as_mut_ptr(), data.len(), 0),
            1
        );
        assert_eq!(data, [10, 11]);
        assert_eq!(event.data_len, 2);
    }
}
