// src/pylib.rs
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};
use pyo3::exceptions::PyValueError;
use pyo3::Bound;

use smol::channel::{bounded, Receiver, Sender};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicU32, Ordering};
use std::io::Write;                     

use crate::config::{InterfaceConfig, PeerConfig};
use crate::routing::Cidr;
use crate::node::Node;
use crate::cryptography::Key;
use crate::ffi::common::ChannelTunDevice;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::iface::{Interface, Config as SmolConfig, SocketSet, SocketHandle};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};

// =========================================================================
// Python-facing configuration structs
// =========================================================================
#[derive(serde::Deserialize)]
struct PyInterfaceConfig {
    private_key: String,
    mtu: u32,
    addresses: Vec<String>,
    listen_port: Option<u16>,
    awg_jc: u32,
    awg_jmin: u32,
    awg_jmax: u32,
    awg_s1: u32,
    awg_s2: u32,
    awg_s3: u32,
    awg_s4: u32,
    awg_h1: String,
    awg_h2: String,
    awg_h3: String,
    awg_h4: String,
    awg_i1: String,
    awg_i2: String,
    awg_i3: String,
    awg_i4: String,
    awg_i5: String,
}

impl TryInto<InterfaceConfig> for PyInterfaceConfig {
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
            awg_h1: self.awg_h1,
            awg_h2: self.awg_h2,
            awg_h3: self.awg_h3,
            awg_h4: self.awg_h4,
            awg_i1: self.awg_i1,
            awg_i2: self.awg_i2,
            awg_i3: self.awg_i3,
            awg_i4: self.awg_i4,
            awg_i5: self.awg_i5,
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
struct PyPeerConfig {
    public_key: String,
    preshared_key: Option<String>,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
}

impl TryInto<PeerConfig> for PyPeerConfig {
    type Error = String;
    fn try_into(self) -> Result<PeerConfig, Self::Error> {
        let endpoint = if let Some(ep) = &self.endpoint {
            Some(ep.parse().map_err(|_| "Invalid endpoint SocketAddr")?)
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

// =========================================================================
// 2. SMOLTCP DEVICE
// =========================================================================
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
// 3. TCP API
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

#[pyclass]
pub struct PyAmneziaNode {
    app_to_lib_tx: Sender<Vec<u8>>,
    lib_to_app_rx: Receiver<Vec<u8>>,
    tcp_command_tx: Sender<TcpCommand>,
    tcp_event_rx: Receiver<TcpEvent>,
    node: Arc<Node<ChannelTunDevice>>,
}

#[pymethods]
impl PyAmneziaNode {
    #[new]
    fn new(iface_json: &str, peers_json: &str) -> PyResult<Self> {
        // Fixed logger with milliseconds
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
            .format(|buf, record| {
                writeln!(
                    buf,
                    "[{}] {}: {}",
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
                    record.level(),
                    record.args()
                )
            })
            .init();

        let py_iface: PyInterfaceConfig = serde_json::from_str(iface_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let py_peers: Vec<PyPeerConfig> = serde_json::from_str(peers_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;

        let iface_config: InterfaceConfig = py_iface.try_into().map_err(PyValueError::new_err)?;
        let peer_configs: Vec<PeerConfig> = py_peers.into_iter()
            .map(|p| p.try_into())
            .collect::<Result<Vec<_>, _>>()
            .map_err(PyValueError::new_err)?;

        let (app_to_lib_tx, app_to_lib_rx) = bounded::<Vec<u8>>(8192);
        let (lib_to_app_tx, lib_to_app_rx) = bounded::<Vec<u8>>(8192);
        let (tcp_command_tx, tcp_command_rx) = bounded::<TcpCommand>(1024);
        let (tcp_event_tx, tcp_event_rx) = bounded::<TcpEvent>(4096);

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

        let local_ip_clone = local_ip;
        let node_instance = smol::block_on(async {
            Node::new(iface_config, peer_configs, bridge_device, false, true, 1, 32 * 1024 * 1024).await
        });

        let node_for_thread = node_instance.clone();
        let node_for_struct = node_instance.clone();

        std::thread::spawn(move || {
            smol::block_on(async move {
                log::info!("[Rust] Node Thread: Spawning AmneziaWG worker...");
                smol::spawn(node_for_thread.start()).detach();

                log::info!("[Rust] Node Thread: Initializing smoltcp stack (IP: {})", local_ip_clone);

                let mut device = SmolChannelDevice { rx: thread_lib_to_app_rx, tx: thread_app_to_lib_tx, mtu };

                let mut config = SmolConfig::new(smoltcp::wire::HardwareAddress::Ip);
                config.random_seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;

                let mut iface = Interface::new(config, &mut device, SmolInstant::now());
                iface.update_ip_addrs(|addrs| { let _ = addrs.push(IpCidr::new(local_ip_clone, 32)); });

                // DYNAMIC GATEWAY FIX (10.68.13.6 → 10.68.13.1) – FIXED FOR COMPILATION
                let gateway = match local_ip_clone {
                    IpAddress::Ipv4(ip) => {
                        let octets = ip.octets();  // Safe method – works on all smoltcp versions
                        Ipv4Address::new(octets[0], octets[1], octets[2], 1)
                    }
                    IpAddress::Ipv6(_) => Ipv4Address::new(10, 0, 0, 1), // fallback for IPv6
                };

                if let Err(e) = iface.routes_mut().add_default_ipv4_route(gateway) {
                    log::warn!("[Rust] Failed to add default route: {:?}", e);
                } else {
                    log::info!("[Rust] Default route added successfully (0.0.0.0/0 via {:?})", gateway);
                }

                let mut sockets = SocketSet::new(vec![]);
                let mut conn_map: HashMap<u32, SocketHandle> = HashMap::new();
                let mut status_map: HashMap<u32, bool> = HashMap::new();

                loop {
                    let now = SmolInstant::now();
                    iface.poll(now, &mut device, &mut sockets);
                    let mut cx = iface.context();

                    // === Process Commands ===
                    while let Ok(cmd) = tcp_command_rx.try_recv() {
                        match cmd {
                            TcpCommand::Connect { conn_id, host, port } => {
                                log::debug!("[Rust] Connect Command: {}:{} (ID {})", host, port, conn_id);
                                if let Ok(mut addrs) = (host.as_str(), port).to_socket_addrs() {
                                    if let Some(sa) = addrs.next() {
                                        let remote_ip = match sa.ip() {
                                            std::net::IpAddr::V4(v4) => IpAddress::from(v4),
                                            std::net::IpAddr::V6(v6) => IpAddress::from(v6),
                                        };
                                        let remote = IpEndpoint::new(remote_ip, sa.port());
                                        let local_port = 49152 + (conn_id % 16383) as u16;
                                        let local = IpEndpoint::new(local_ip_clone, local_port);

                                        let mut tcp = TcpSocket::new(
                                            SocketBuffer::new(vec![0u8; 256 * 1024]),
                                            SocketBuffer::new(vec![0u8; 256 * 1024]),
                                        );

                                        if tcp.connect(&mut cx, remote, local).is_ok() {
                                            let handle = sockets.add(tcp);
                                            conn_map.insert(conn_id, handle);
                                            status_map.insert(conn_id, false);
                                        } else {
                                            let _ = tcp_event_tx.try_send(TcpEvent::Error(conn_id, "socket connect fail".into()));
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

                    // === Poll Sockets for Events/Data ===
                    let ids: Vec<u32> = conn_map.keys().cloned().collect();
                    for id in ids {
                        let h = conn_map[&id];
                        let tcp = sockets.get_mut::<TcpSocket>(h);

                        if tcp.state() == smoltcp::socket::tcp::State::Established {
                            if let Some(false) = status_map.get(&id) {
                                log::debug!("[Rust] Socket Established: ID {}", id);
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
                            log::debug!("[Rust] Socket Closed: ID {}", id);
                            let _ = tcp_event_tx.try_send(TcpEvent::Closed(id));
                            conn_map.remove(&id);
                            status_map.remove(&id);
                        }
                    }

                    smol::Timer::after(std::time::Duration::from_millis(1)).await;
                }
            });
        });

        Ok(Self {
            app_to_lib_tx,
            lib_to_app_rx,
            tcp_command_tx,
            tcp_event_rx,
            node: node_for_struct,
        })
    }

    // === ALL OTHER METHODS (unchanged and already correct) ===
    fn get_peer_stats(&self, public_key_b64: &str) -> PyResult<Option<(u64, u64, i64)>> {
        if let Some(key) = Key::try_from_base64(public_key_b64).ok() {
            if let Some(peer) = self.node.peers_by_public_key.get(&key) {
                let rx = peer.rx_bytes.load(Ordering::Relaxed);
                let tx = peer.tx_bytes.load(Ordering::Relaxed);
                let hs = peer.last_handshake_time.load(Ordering::Relaxed);
                return Ok(Some((rx, tx, hs)));
            }
        }
        Ok(None)
    }

    fn send_ip_packet(&self, packet: &[u8]) -> PyResult<()> {
        let _ = self.app_to_lib_tx.try_send(packet.to_vec());
        Ok(())
    }

    fn receive_ip_packet<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        match self.lib_to_app_rx.try_recv() {
            Ok(packet) => Some(PyBytes::new(py, &packet)),
            Err(_) => None,
        }
    }

    fn tcp_connect(&self, host: String, port: u16) -> PyResult<u32> {
        let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        let _ = self.tcp_command_tx.try_send(TcpCommand::Connect { conn_id, host, port });
        Ok(conn_id)
    }

    fn tcp_send(&self, conn_id: u32, data: &[u8]) -> PyResult<()> {
        let _ = self.tcp_command_tx.try_send(TcpCommand::Send { conn_id, data: data.to_vec() });
        Ok(())
    }

    fn tcp_close(&self, conn_id: u32) -> PyResult<()> {
        let _ = self.tcp_command_tx.try_send(TcpCommand::Close { conn_id });
        Ok(())
    }

    fn poll_tcp_event<'py>(&self, py: Python<'py>) -> PyResult<Option<(String, u32, Option<Bound<'py, PyBytes>>)>> {
        match self.tcp_event_rx.try_recv() {
            Ok(TcpEvent::Connected(id)) => Ok(Some(("connected".to_string(), id, None))),
            Ok(TcpEvent::Data(id, data)) => Ok(Some(("data".to_string(), id, Some(PyBytes::new(py, &data))))),
            Ok(TcpEvent::Closed(id)) => Ok(Some(("closed".to_string(), id, None))),
            Ok(TcpEvent::Error(id, msg)) => Ok(Some(("error".to_string(), id, Some(PyBytes::new(py, msg.as_bytes()))))),
            Err(_) => Ok(None),
        }
    }
}

#[pymodule]
fn nblib_awg(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyAmneziaNode>()?;
    Ok(())
}