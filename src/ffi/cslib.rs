// C ABI and userspace proxy bridge.

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicU32, Ordering};

use smol::channel::{bounded, Receiver, Sender};

use crate::config::{InterfaceConfig, PeerConfig};
use crate::routing::Cidr;
use crate::node::Node;
use crate::device::TunDevice;
use crate::ffi::common::ChannelTunDevice;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::iface::{Interface, Config as SmolConfig, SocketSet, SocketHandle};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint, Ipv4Address};

#[derive(serde::Deserialize)]
struct InterfaceConfigJson {
    private_key: String,
    mtu: u32,
    addresses: Vec<String>,
    listen_port: Option<u16>,

    #[serde(default)] awg_jc: u32,
    #[serde(default)] awg_jmin: u32,
    #[serde(default)] awg_jmax: u32,
    #[serde(default)] awg_s1: u32,
    #[serde(default)] awg_s2: u32,
    #[serde(default)] awg_s3: u32,
    #[serde(default)] awg_s4: u32,

    awg_h1: Option<String>,
    awg_h2: Option<String>,
    awg_h3: Option<String>,
    awg_h4: Option<String>,

    awg_i1: Option<String>,
    awg_i2: Option<String>,
    awg_i3: Option<String>,
    awg_i4: Option<String>,
    awg_i5: Option<String>,
}

impl TryInto<InterfaceConfig> for InterfaceConfigJson {
    type Error = String;
    fn try_into(self) -> Result<InterfaceConfig, Self::Error> {
        Ok(InterfaceConfig {
            private_key: self.private_key,
            mtu: self.mtu,
            listen_port: self.listen_port,
            addresses: self.addresses.iter().map(|s| Cidr::from_string(s)).collect(),
            dns_servers: vec![],
            post_up: vec![],
            post_down: vec![],
            awg_jc: self.awg_jc,
            awg_jmin: self.awg_jmin,
            awg_jmax: self.awg_jmax,
            awg_s1: self.awg_s1,
            awg_s2: self.awg_s2,
            awg_s3: self.awg_s3,
            awg_s4: self.awg_s4,
            awg_h1: self.awg_h1.unwrap_or_else(|| "1-1".to_string()),
            awg_h2: self.awg_h2.unwrap_or_else(|| "2-2".to_string()),
            awg_h3: self.awg_h3.unwrap_or_else(|| "3-3".to_string()),
            awg_h4: self.awg_h4.unwrap_or_else(|| "4-4".to_string()),
            awg_i1: self.awg_i1.unwrap_or_default(),
            awg_i2: self.awg_i2.unwrap_or_default(),
            awg_i3: self.awg_i3.unwrap_or_default(),
            awg_i4: self.awg_i4.unwrap_or_default(),
            awg_i5: self.awg_i5.unwrap_or_default(),
            header_protection_key: None,
            content_padding_addition: "0".to_string(),
            rekey_after_time: "120".to_string(),
            rekey_timeout: "5".to_string(),
            reject_after_time: "180".to_string(),
            keepalive_timeout: "10".to_string(),
            max_handshake_attempts: "0".to_string(),
            infinite_handshakes: true,
            random_trailers: false,
            disable_cookies: false,
            mlkem512_private_key: None,
            mlkem768_private_key: None,
        })
    }
}

#[derive(serde::Deserialize)]
struct PeerConfigJson {
    public_key: String,
    preshared_key: Option<String>,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
}

impl TryInto<PeerConfig> for PeerConfigJson {
    type Error = String;
    fn try_into(self) -> Result<PeerConfig, Self::Error> {
        let endpoint = if let Some(ep) = &self.endpoint {
            Some(ep.parse().map_err(|_| "Invalid endpoint SocketAddr".to_string())?)
        } else { None };

        Ok(PeerConfig {
            public_key: self.public_key,
            preshared_key: self.preshared_key,
            endpoint,
            allowed_ips: self.allowed_ips.iter().map(|s| Cidr::from_string(s)).collect(),
            persistent_keepalive: None,
            persistent_keepalive_range: None,
            mlkem512_public_key: None,
            mlkem768_public_key: None,
        })
    }
}

struct SmolChannelDevice {
    rx: Receiver<Vec<u8>>,
    tx: Sender<Vec<u8>>,
    mtu: usize,
}

impl Device for SmolChannelDevice {
    type RxToken<'a> = SmolRxToken where Self: 'a;
    type TxToken<'a> = SmolTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        match self.rx.try_recv() {
            Ok(packet) => Some((SmolRxToken(packet), SmolTxToken { tx: self.tx.clone() })),
            Err(_) => None,
        }
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(SmolTxToken { tx: self.tx.clone() })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu;
        caps.medium = Medium::Ip;
        caps
    }
}

struct SmolRxToken(Vec<u8>);
impl RxToken for SmolRxToken {
    fn consume<R, F>(self, f: F) -> R where F: FnOnce(&[u8]) -> R { f(&self.0) }
}

struct SmolTxToken { tx: Sender<Vec<u8>> }
impl TxToken for SmolTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R where F: FnOnce(&mut [u8]) -> R {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);
        let _ = self.tx.try_send(buffer);
        result
    }
}

// =========================================================================
// TCP API
// =========================================================================
#[derive(Debug)]
enum TcpCommand {
    Connect { conn_id: u32, host: String, port: u16 },
    Send { conn_id: u32, data: Vec<u8> },
    Close { conn_id: u32 },
}

#[derive(Debug)]
enum TcpEvent {
    Connected(u32),
    Data(u32, Vec<u8>),
    Closed(u32),
    Error(u32, String),
}

static NEXT_CONN_ID: AtomicU32 = AtomicU32::new(1);

pub struct AwgProxyContext {
    pub app_to_lib_tx: Sender<Vec<u8>>,
    pub lib_to_app_rx: Receiver<Vec<u8>>,
    tcp_command_tx: Sender<TcpCommand>,
    tcp_event_rx: Receiver<TcpEvent>,
    node: Arc<Node<ChannelTunDevice>>,
}

// =========================================================================
// STATS (for "Connected" status in C#)
// =========================================================================
#[repr(C)]
pub struct AwgStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: i64,
}

//#[unsafe(no_mangle)]
// extern "C" fn awg_get_stats(_ctx: *mut crate::AwgContext, _pubkey_b64: *const c_char, out: *mut AwgStats) -> c_int {
//    if out.is_null() { return -1; }
//unsafe {
//        (*out).rx_bytes = 0;
//        (*out).tx_bytes = 0;
//        (*out).last_handshake = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 - 5; // simulate handshake
//    }
//    0
//}

// =========================================================================
// PROXY INIT (full smoltcp TCP stack)
// =========================================================================
#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_init(iface_json_ptr: *const c_char, peers_json_ptr: *const c_char) -> *mut AwgProxyContext {
    if iface_json_ptr.is_null() || peers_json_ptr.is_null() { return std::ptr::null_mut(); }

    let iface_json = unsafe { CStr::from_ptr(iface_json_ptr) }.to_string_lossy().into_owned();
    let peers_json = unsafe { CStr::from_ptr(peers_json_ptr) }.to_string_lossy().into_owned();

    let json_iface: InterfaceConfigJson = match serde_json::from_str(&iface_json) { Ok(c) => c, Err(_) => return std::ptr::null_mut() };
    let json_peers: Vec<PeerConfigJson> = match serde_json::from_str(&peers_json) { Ok(c) => c, Err(_) => return std::ptr::null_mut() };

    let iface_config: InterfaceConfig = match json_iface.try_into() { Ok(c) => c, Err(_) => return std::ptr::null_mut() };
    let peer_configs: Vec<PeerConfig> = match json_peers.into_iter().map(|p| p.try_into()).collect() { Ok(c) => c, Err(_) => return std::ptr::null_mut() };

    let (app_to_lib_tx, app_to_lib_rx) = bounded::<Vec<u8>>(8192);
    let (lib_to_app_tx, lib_to_app_rx) = bounded::<Vec<u8>>(8192);
    let (tcp_command_tx, tcp_command_rx) = bounded::<TcpCommand>(1024);
    let (tcp_event_tx, tcp_event_rx) = bounded::<TcpEvent>(4096);

    // Thread clones (exactly as you added)
    let thread_app_to_lib_tx = app_to_lib_tx.clone();
    let thread_lib_to_app_rx = lib_to_app_rx.clone();

    let mtu = iface_config.mtu as usize;
    let local_ip_str = iface_config.addresses.first()
        .map(|c| c.address.to_string())
        .unwrap_or_else(|| "10.0.0.2".to_string());

    let local_ip = local_ip_str.parse::<std::net::IpAddr>()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => IpAddress::from(v4),
            std::net::IpAddr::V6(v6) => IpAddress::from(v6),
        })
        .unwrap_or(IpAddress::v4(10, 0, 0, 2));

    let bridge_device = Arc::new(ChannelTunDevice {
        name: "awg-userspace".to_string(),
        mtu: mtu as u32,
        app_to_lib_rx,
        lib_to_app_tx,
    });

    let node = smol::block_on(async {
        Node::new(
            iface_config,
            peer_configs,
            bridge_device,
            false,
            false,
            4,
            32 * 1024 * 1024,
        ).await
    });
    let node_for_thread = node.clone();

    std::thread::spawn(move || {
        smol::block_on(async move {
            smol::spawn(node_for_thread.start()).detach();

            let mut device = SmolChannelDevice { rx: thread_lib_to_app_rx, tx: thread_app_to_lib_tx, mtu };

            let mut config = SmolConfig::new(smoltcp::wire::HardwareAddress::Ip);
            config.random_seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;

            let mut iface = Interface::new(config, &mut device, SmolInstant::now());
            iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(local_ip, 32)); });

            // FIXED GATEWAY (this was your compilation error)
            let gateway = match local_ip {
                IpAddress::Ipv4(ip) => {
                    let octets = ip.octets();
                    Ipv4Address::new(octets[0], octets[1], octets[2], 1)
                }
                _ => Ipv4Address::new(10, 0, 0, 1),
            };
            let _ = iface.routes_mut().add_default_ipv4_route(gateway);

            let mut sockets = SocketSet::new(vec![]);
            let mut conn_map: HashMap<u32, SocketHandle> = HashMap::new();
            let mut status_map: HashMap<u32, bool> = HashMap::new();

            loop {
                let now = SmolInstant::now();
                iface.poll(now, &mut device, &mut sockets);

                // Process commands
                while let Ok(cmd) = tcp_command_rx.try_recv() {
                    match cmd {
                        TcpCommand::Connect { conn_id, host, port } => { /* same as before */
                            if let Ok(mut addrs) = (host.as_str(), port).to_socket_addrs() {
                                if let Some(sa) = addrs.next() {
                                    let remote_ip = match sa.ip() {
                                        std::net::IpAddr::V4(v4) => IpAddress::from(v4),
                                        std::net::IpAddr::V6(v6) => IpAddress::from(v6),
                                    };
                                    let remote = IpEndpoint::new(remote_ip, sa.port());
                                    let local = IpEndpoint::new(local_ip, 49152 + (conn_id % 16383) as u16);

                                    let mut tcp = TcpSocket::new(SocketBuffer::new(vec![0u8; 65536]), SocketBuffer::new(vec![0u8; 65536]));
                                    if tcp.connect(&mut iface.context(), remote, local).is_ok() {
                                        let handle = sockets.add(tcp);
                                        conn_map.insert(conn_id, handle);
                                        status_map.insert(conn_id, false);
                                    }
                                }
                            }
                        }
                        TcpCommand::Send { conn_id, data } => {
                            if let Some(&h) = conn_map.get(&conn_id) {
                                let tcp = sockets.get_mut::<TcpSocket>(h);
                                let _ = tcp.send_slice(&data);
                            }
                        }
                        TcpCommand::Close { conn_id } => {
                            if let Some(h) = conn_map.remove(&conn_id) {
                                let tcp = sockets.get_mut::<TcpSocket>(h);
                                tcp.close();
                                status_map.remove(&conn_id);
                            }
                        }
                    }
                }

                // Poll sockets (safe version)
                let ids: Vec<u32> = conn_map.keys().cloned().collect();
                for id in ids {
                    if let Some(&h) = conn_map.get(&id) {
                        let tcp = sockets.get_mut::<TcpSocket>(h);

                        if tcp.state() == smoltcp::socket::tcp::State::Established {
                            if let Some(false) = status_map.get(&id) {
                                let _ = tcp_event_tx.try_send(TcpEvent::Connected(id));
                                status_map.insert(id, true);
                            }
                        }

                        if tcp.can_recv() {
                            let mut buf = vec![0u8; 32768];
                            if let Ok(n) = tcp.recv_slice(&mut buf) {
                                if n > 0 {
                                    buf.truncate(n);
                                    let _ = tcp_event_tx.try_send(TcpEvent::Data(id, buf));
                                }
                            }
                        }

                        if tcp.state() == smoltcp::socket::tcp::State::Closed {
                            let _ = tcp_event_tx.try_send(TcpEvent::Closed(id));
                            conn_map.remove(&id);
                            status_map.remove(&id);
                        }
                    }
                }

                smol::Timer::after(std::time::Duration::from_millis(1)).await;
            }
        });
    });

    let ctx = AwgProxyContext { app_to_lib_tx, lib_to_app_rx, tcp_command_tx, tcp_event_rx, node };
    Box::into_raw(Box::new(ctx))
}

// Proxy TCP API (C-friendly)
#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_connect(ctx: *mut AwgProxyContext, host: *const c_char, port: u16) -> u32 {
    if ctx.is_null() { return 0; }
    let context = unsafe { &*ctx };
    let host_str = unsafe { CStr::from_ptr(host) }.to_string_lossy().into_owned();
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let _ = context.tcp_command_tx.try_send(TcpCommand::Connect { conn_id, host: host_str, port });
    conn_id
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_send(ctx: *mut AwgProxyContext, conn_id: u32, data: *const u8, len: usize) -> c_int {
    if ctx.is_null() { return -1; }
    let context = unsafe { &*ctx };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    let _ = context.tcp_command_tx.try_send(TcpCommand::Send { conn_id, data: slice.to_vec() });
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_tcp_close(ctx: *mut AwgProxyContext, conn_id: u32) -> c_int {
    if ctx.is_null() { return -1; }
    let context = unsafe { &*ctx };
    let _ = context.tcp_command_tx.try_send(TcpCommand::Close { conn_id });
    0
}

#[repr(C)]
pub struct TcpEventC {
    pub event_type: c_int, // 0=connected, 1=data, 2=closed, 3=error
    pub conn_id: u32,
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_poll_event(ctx: *mut AwgProxyContext, event_out: *mut TcpEventC, buf: *mut u8, max_len: usize) -> c_int {
    if ctx.is_null() || event_out.is_null() { return -1; }
    let context = unsafe { &*ctx };

    match context.tcp_event_rx.try_recv() {
        Ok(TcpEvent::Connected(id)) => { unsafe { (*event_out).event_type = 0; (*event_out).conn_id = id; } 0 }
        Ok(TcpEvent::Data(id, data)) => {
            let len = std::cmp::min(data.len(), max_len);
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), buf, len);
                (*event_out).event_type = 1;
                (*event_out).conn_id = id;
            }
            len as c_int
        }
        Ok(TcpEvent::Closed(id)) => { unsafe { (*event_out).event_type = 2; (*event_out).conn_id = id; } 0 }
        Ok(TcpEvent::Error(id, _)) => { unsafe { (*event_out).event_type = 3; (*event_out).conn_id = id; } 0 }
        Err(_) => 1, // no event
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_free(ctx: *mut AwgProxyContext) {
    if !ctx.is_null() { unsafe { let _ = Box::from_raw(ctx); } }
}

#[unsafe(no_mangle)]
pub extern "C" fn awg_proxy_start_socks5(_ctx: *mut AwgProxyContext, _port: u16) -> c_int {
    0 // stub – implement full SOCKS5 in C# using the TCP API above (easiest)
}