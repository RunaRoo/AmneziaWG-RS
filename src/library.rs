use async_trait::async_trait;
use parking_lot::Mutex;
use serde::Deserialize;
use smol::channel::{Receiver, Sender, TrySendError, bounded};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::core::config::{self, InterfaceConfig, PeerConfig};
use crate::core::device::TunDevice;
use crate::core::node::Node;
use crate::core::routing::Cidr;

const PACKET_QUEUE: usize = 1024;
const COMMAND_QUEUE: usize = 1024;
const EVENT_QUEUE: usize = 1024;
const TCP_BUFFER: usize = 256 * 1024;
const TCP_PENDING_LIMIT: usize = 4 * 1024 * 1024;
const TCP_READ_CHUNK: usize = 64 * 1024;
const RAW_OVERFLOW_WARN_INTERVAL: u64 = 1024;

static NEXT_CONN_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone)]
pub enum TcpEvent {
    Connected(u32),
    Data(u32, Vec<u8>),
    Closed(u32),
    Error(u32, String),
}

#[derive(Debug)]
enum TcpCommand {
    Connect {
        conn_id: u32,
        remote: SocketAddr,
        event_tx: Option<Sender<TcpEvent>>,
    },
    Send {
        conn_id: u32,
        data: Vec<u8>,
    },
    Close {
        conn_id: u32,
    },
}

#[derive(Default, Debug, Clone, Copy)]
pub struct LibraryStats {
    pub raw_rx_dropped: u64,
}

pub struct AwgLibrary {
    inner: Arc<LibraryInner>,
}

struct LibraryInner {
    app_to_lib_tx: Sender<Vec<u8>>,
    raw_ip_rx: Receiver<Vec<u8>>,
    tcp_command_tx: Sender<TcpCommand>,
    tcp_event_rx: Receiver<TcpEvent>,
    node: Arc<Node<LibraryTunDevice>>,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
    socks_workers: Mutex<Vec<JoinHandle<()>>>,
    raw_rx_dropped: Arc<AtomicU64>,
}

impl Clone for AwgLibrary {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

#[derive(Deserialize)]
pub struct InterfaceConfigJson {
    pub private_key: String,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub addresses: Vec<String>,
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub awg_jc: u32,
    #[serde(default)]
    pub awg_jmin: u32,
    #[serde(default)]
    pub awg_jmax: u32,
    #[serde(default)]
    pub awg_s1: u32,
    #[serde(default)]
    pub awg_s2: u32,
    #[serde(default)]
    pub awg_s3: u32,
    #[serde(default)]
    pub awg_s4: u32,
    pub awg_h1: Option<String>,
    pub awg_h2: Option<String>,
    pub awg_h3: Option<String>,
    pub awg_h4: Option<String>,
    pub awg_i1: Option<String>,
    pub awg_i2: Option<String>,
    pub awg_i3: Option<String>,
    pub awg_i4: Option<String>,
    pub awg_i5: Option<String>,
    pub header_protection_key: Option<String>,
    pub content_padding_addition: Option<String>,
    pub rekey_after_time: Option<String>,
    pub rekey_timeout: Option<String>,
    pub reject_after_time: Option<String>,
    pub keepalive_timeout: Option<String>,
    pub max_handshake_attempts: Option<String>,
    pub infinite_handshakes: Option<bool>,
    pub random_trailers: Option<bool>,
    pub disable_cookies: Option<bool>,
    pub mlkem512_private_key: Option<String>,
    pub mlkem768_private_key: Option<String>,
}

#[derive(Deserialize)]
pub struct PeerConfigJson {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u32>,
    pub persistent_keepalive_range: Option<String>,
    pub mlkem512_public_key: Option<String>,
    pub mlkem768_public_key: Option<String>,
}

fn default_mtu() -> u32 {
    1420
}

impl TryFrom<InterfaceConfigJson> for InterfaceConfig {
    type Error = String;

    fn try_from(value: InterfaceConfigJson) -> Result<Self, Self::Error> {
        let addresses = value
            .addresses
            .iter()
            .map(|v| Cidr::try_from_string(v))
            .collect::<Result<Vec<_>, _>>()?;
        let dns_servers = value
            .dns_servers
            .iter()
            .map(|v| {
                v.parse::<IpAddr>()
                    .map_err(|_| format!("invalid DNS address: {v}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(InterfaceConfig {
            private_key: value.private_key,
            addresses,
            listen_port: value.listen_port,
            dns_servers,
            post_up: Vec::new(),
            post_down: Vec::new(),
            mtu: value.mtu,
            awg_jc: value.awg_jc,
            awg_jmin: value.awg_jmin,
            awg_jmax: value.awg_jmax,
            awg_s1: value.awg_s1,
            awg_s2: value.awg_s2,
            awg_s3: value.awg_s3,
            awg_s4: value.awg_s4,
            awg_h1: value.awg_h1.unwrap_or_else(|| "1-1".into()),
            awg_h2: value.awg_h2.unwrap_or_else(|| "2-2".into()),
            awg_h3: value.awg_h3.unwrap_or_else(|| "3-3".into()),
            awg_h4: value.awg_h4.unwrap_or_else(|| "4-4".into()),
            awg_i1: value.awg_i1.unwrap_or_default(),
            awg_i2: value.awg_i2.unwrap_or_default(),
            awg_i3: value.awg_i3.unwrap_or_default(),
            awg_i4: value.awg_i4.unwrap_or_default(),
            awg_i5: value.awg_i5.unwrap_or_default(),
            header_protection_key: value.header_protection_key,
            content_padding_addition: value.content_padding_addition.unwrap_or_else(|| "0".into()),
            rekey_after_time: value.rekey_after_time.unwrap_or_else(|| "120".into()),
            rekey_timeout: value.rekey_timeout.unwrap_or_else(|| "5".into()),
            reject_after_time: value.reject_after_time.unwrap_or_else(|| "180".into()),
            keepalive_timeout: value.keepalive_timeout.unwrap_or_else(|| "10".into()),
            max_handshake_attempts: value.max_handshake_attempts.unwrap_or_else(|| "0".into()),
            infinite_handshakes: value.infinite_handshakes.unwrap_or(true),
            random_trailers: value.random_trailers.unwrap_or(false),
            disable_cookies: value.disable_cookies.unwrap_or(false),
            mlkem512_private_key: value.mlkem512_private_key,
            mlkem768_private_key: value.mlkem768_private_key,
        })
    }
}

impl TryFrom<PeerConfigJson> for PeerConfig {
    type Error = String;

    fn try_from(value: PeerConfigJson) -> Result<Self, Self::Error> {
        let endpoint = value
            .endpoint
            .map(|v| {
                v.parse::<SocketAddr>()
                    .or_else(|_| {
                        v.to_socket_addrs().and_then(|mut it| {
                            it.next().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::AddrNotAvailable,
                                    "endpoint did not resolve",
                                )
                            })
                        })
                    })
                    .map_err(|e| e.to_string())
            })
            .transpose()?;
        let allowed_ips = value
            .allowed_ips
            .iter()
            .map(|v| Cidr::try_from_string(v))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PeerConfig {
            public_key: value.public_key,
            preshared_key: value.preshared_key,
            allowed_ips,
            endpoint,
            persistent_keepalive: value.persistent_keepalive,
            persistent_keepalive_range: value.persistent_keepalive_range,
            mlkem512_public_key: value.mlkem512_public_key,
            mlkem768_public_key: value.mlkem768_public_key,
        })
    }
}

pub fn configs_from_json(
    iface_json: &str,
    peers_json: &str,
) -> Result<(InterfaceConfig, Vec<PeerConfig>), String> {
    let iface = InterfaceConfig::try_from(
        serde_json::from_str::<InterfaceConfigJson>(iface_json).map_err(|e| e.to_string())?,
    )?;
    let peers = serde_json::from_str::<Vec<PeerConfigJson>>(peers_json)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(PeerConfig::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    config::validate(&iface, &peers).map_err(|e| e.to_string())?;
    Ok((iface, peers))
}

pub struct LibraryTunDevice {
    name: String,
    mtu: u32,
    app_to_lib_rx: Receiver<Vec<u8>>,
    decrypted_tx: Sender<Vec<u8>>,
}

#[async_trait]
impl TunDevice for LibraryTunDevice {
    fn name(&self) -> &str {
        &self.name
    }
    fn mtu(&self) -> u32 {
        self.mtu
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self
            .app_to_lib_rx
            .recv()
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "library TUN closed"))?;
        if packet.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet exceeds TUN buffer",
            ));
        }
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn write(&self, buf: &[u8]) -> io::Result<()> {
        self.decrypted_tx
            .send(buf.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "library receive path closed"))
    }

    fn up(&self, _peers: &[PeerConfig]) -> io::Result<()> {
        Ok(())
    }
    fn down(&self) -> io::Result<()> {
        Ok(())
    }
    fn run_command(&self, _command: &str) -> io::Result<()> {
        Ok(())
    }
}

struct SmolChannelDevice {
    rx: Receiver<Vec<u8>>,
    tx: Sender<Vec<u8>>,
    mtu: usize,
}

impl Device for SmolChannelDevice {
    type RxToken<'a>
        = SmolRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = SmolTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.try_recv().ok().map(|packet| {
            (
                SmolRxToken(packet),
                SmolTxToken {
                    tx: self.tx.clone(),
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(SmolTxToken {
            tx: self.tx.clone(),
        })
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
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct SmolTxToken {
    tx: Sender<Vec<u8>>,
}
impl TxToken for SmolTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        let _ = self.tx.send_blocking(packet);
        result
    }
}

struct ConnectionState {
    handle: SocketHandle,
    local_port: u16,
    connected: bool,
    closing: bool,
    pending_write: VecDeque<Vec<u8>>,
    write_offset: usize,
    pending_bytes: usize,
    pending_event: Option<TcpEvent>,
    event_tx: Option<Sender<TcpEvent>>,
}

impl AwgLibrary {
    pub fn from_json(iface_json: &str, peers_json: &str) -> Result<Self, String> {
        let (iface, peers) = configs_from_json(iface_json, peers_json)?;
        smol::block_on(Self::new(iface, peers)).map_err(|e| e.to_string())
    }

    pub async fn new(iface: InterfaceConfig, peers: Vec<PeerConfig>) -> io::Result<Self> {
        config::validate(&iface, &peers)?;
        let (app_to_lib_tx, app_to_lib_rx) = bounded(PACKET_QUEUE);
        let (decrypted_tx, decrypted_rx) = bounded(PACKET_QUEUE);
        let (raw_ip_tx, raw_ip_rx) = bounded(PACKET_QUEUE);
        let (smol_rx_tx, smol_rx) = bounded(PACKET_QUEUE);
        let (tcp_command_tx, tcp_command_rx) = bounded(COMMAND_QUEUE);
        let (tcp_event_tx, tcp_event_rx) = bounded(EVENT_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let raw_rx_dropped = Arc::new(AtomicU64::new(0));

        let device = Arc::new(LibraryTunDevice {
            name: "awg-userspace".into(),
            mtu: iface.mtu,
            app_to_lib_rx,
            decrypted_tx,
        });
        let node = Node::try_new(
            iface.clone(),
            peers,
            device,
            false,
            false,
            0,
            32 * 1024 * 1024,
        )
        .await?;
        smol::spawn(node.clone().start()).detach();

        let worker_stop = stop.clone();
        let worker_drops = raw_rx_dropped.clone();
        let worker_app_to_lib_tx = app_to_lib_tx.clone();
        let worker = std::thread::Builder::new()
            .name("awg-library-netstack".into())
            .spawn(move || {
                run_netstack(
                    iface,
                    decrypted_rx,
                    raw_ip_tx,
                    smol_rx_tx,
                    smol_rx,
                    worker_app_to_lib_tx,
                    tcp_command_rx,
                    tcp_event_tx,
                    worker_stop,
                    worker_drops,
                );
            })?;

        Ok(Self {
            inner: Arc::new(LibraryInner {
                app_to_lib_tx,
                raw_ip_rx,
                tcp_command_tx,
                tcp_event_rx,
                node,
                stop,
                worker: Mutex::new(Some(worker)),
                socks_workers: Mutex::new(Vec::new()),
                raw_rx_dropped,
            }),
        })
    }

    pub fn send_ip_packet(&self, packet: &[u8]) -> io::Result<()> {
        self.inner
            .app_to_lib_tx
            .send_blocking(packet.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "library stopped"))
    }

    pub fn receive_ip_packet(&self) -> Option<Vec<u8>> {
        self.inner.raw_ip_rx.try_recv().ok()
    }

    pub fn tcp_connect(&self, host: &str, port: u16) -> io::Result<u32> {
        let remote = (host, port).to_socket_addrs()?.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "host did not resolve")
        })?;
        self.tcp_connect_remote(remote, None)
    }

    /// Connect to a numeric IP without invoking the host resolver.
    ///
    /// This is the preferred entry point for proxy frontends that implement
    /// their own DNS policy (for example DNS/DoH through the AWG tunnel).
    pub fn tcp_connect_ip(&self, ip: IpAddr, port: u16) -> io::Result<u32> {
        self.tcp_connect_remote(SocketAddr::new(ip, port), None)
    }

    fn tcp_connect_remote(
        &self,
        remote: SocketAddr,
        event_tx: Option<Sender<TcpEvent>>,
    ) -> io::Result<u32> {
        let conn_id = next_connection_id();
        self.inner
            .tcp_command_tx
            .send_blocking(TcpCommand::Connect {
                conn_id,
                remote,
                event_tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP engine stopped"))?;
        Ok(conn_id)
    }

    pub fn tcp_send(&self, conn_id: u32, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.inner
            .tcp_command_tx
            .send_blocking(TcpCommand::Send {
                conn_id,
                data: data.to_vec(),
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP engine stopped"))?;
        Ok(data.len())
    }

    pub fn tcp_close(&self, conn_id: u32) -> io::Result<()> {
        self.inner
            .tcp_command_tx
            .send_blocking(TcpCommand::Close { conn_id })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP engine stopped"))
    }

    pub fn poll_tcp_event(&self) -> Option<TcpEvent> {
        self.inner.tcp_event_rx.try_recv().ok()
    }

    /// Wait on the event channel without a busy polling loop. Shutdown wakes waiters.
    /// A zero timeout is nonblocking. An unrepresentable deadline is an error.
    pub fn wait_tcp_event(&self, timeout_ms: u64) -> io::Result<Option<TcpEvent>> {
        if timeout_ms == 0 {
            return Ok(self.poll_tcp_event());
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "event timeout is too large")
            })?;
        Ok(smol::block_on(smol::future::or(
            async { self.inner.tcp_event_rx.recv().await.ok() },
            async {
                smol::Timer::at(deadline).await;
                None
            },
        )))
    }

    pub fn stats(&self) -> LibraryStats {
        LibraryStats {
            raw_rx_dropped: self.inner.raw_rx_dropped.load(Ordering::Relaxed),
        }
    }

    pub fn start_socks5(&self, bind: &str) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        let runtime = self.clone();
        let stop = self.inner.stop.clone();
        let worker = std::thread::Builder::new()
            .name("awg-socks5".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let rt = runtime.clone();
                            let client_stop = stop.clone();
                            let _ = std::thread::Builder::new()
                                .name("awg-socks5-client".into())
                                .spawn(move || {
                                    let _ = handle_socks_client(rt, stream, client_stop);
                                });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20))
                        }
                        Err(_) => break,
                    }
                }
            })?;
        self.inner.socks_workers.lock().push(worker);
        Ok(local)
    }

    pub fn shutdown(&self) {
        if self.inner.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.tcp_event_rx.close();
        self.inner.node.shutdown();
        self.inner.tcp_command_tx.close();
        self.inner.app_to_lib_tx.close();
        if let Some(worker) = self.inner.worker.lock().take() {
            let _ = worker.join();
        }
        for worker in self.inner.socks_workers.lock().drain(..) {
            let _ = worker.join();
        }
    }

    pub fn node(&self) -> &Arc<Node<LibraryTunDevice>> {
        &self.inner.node
    }
}

impl Drop for AwgLibrary {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.shutdown();
        }
    }
}

fn next_connection_id() -> u32 {
    loop {
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn run_netstack(
    iface_config: InterfaceConfig,
    decrypted_rx: Receiver<Vec<u8>>,
    raw_ip_tx: Sender<Vec<u8>>,
    smol_rx_tx: Sender<Vec<u8>>,
    smol_rx: Receiver<Vec<u8>>,
    app_to_lib_tx: Sender<Vec<u8>>,
    tcp_command_rx: Receiver<TcpCommand>,
    tcp_event_tx: Sender<TcpEvent>,
    stop: Arc<AtomicBool>,
    raw_rx_dropped: Arc<AtomicU64>,
) {
    let mtu = iface_config.mtu as usize;
    let mut device = SmolChannelDevice {
        rx: smol_rx,
        tx: app_to_lib_tx,
        mtu,
    };
    let mut smol_config = SmolConfig::new(HardwareAddress::Ip);
    smol_config.random_seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos() as u64;
    let mut iface = Interface::new(smol_config, &mut device, SmolInstant::now());

    let mut local_v4 = None;
    let mut local_v6 = None;
    iface.update_ip_addrs(|addrs| {
        for cidr in &iface_config.addresses {
            match cidr.address {
                IpAddr::V4(ip) if local_v4.is_none() => {
                    local_v4 = Some(ip);
                    let _ = addrs.push(IpCidr::new(IpAddress::from(ip), cidr.prefix));
                }
                IpAddr::V6(ip) if local_v6.is_none() => {
                    local_v6 = Some(ip);
                    let _ = addrs.push(IpCidr::new(IpAddress::from(ip), cidr.prefix));
                }
                _ => {}
            }
        }
    });
    if let Some(ip) = local_v4 {
        let octets = ip.octets();
        let gateway = Ipv4Address::new(
            octets[0],
            octets[1],
            octets[2],
            if octets[3] == 1 { 2 } else { 1 },
        );
        let _ = iface.routes_mut().add_default_ipv4_route(gateway);
    }
    if let Some(ip) = local_v6 {
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::from(ip.octets()));
    }

    let mut sockets = SocketSet::new(Vec::new());
    let mut connections: HashMap<u32, ConnectionState> = HashMap::new();
    let mut used_ports = HashSet::new();
    let mut closed_ids = Vec::new();
    let mut pending_internal = None;

    while !stop.load(Ordering::Acquire) {
        if let Some(packet) = pending_internal.take() {
            match smol_rx_tx.try_send(packet) {
                Ok(()) => {}
                Err(TrySendError::Full(packet)) => pending_internal = Some(packet),
                Err(TrySendError::Closed(_)) => break,
            }
        }
        if pending_internal.is_none() {
            while let Ok(packet) = decrypted_rx.try_recv() {
                if is_internal_tcp_packet(&packet, &used_ports) {
                    match smol_rx_tx.try_send(packet) {
                        Ok(()) => {}
                        Err(TrySendError::Full(packet)) => {
                            pending_internal = Some(packet);
                            break;
                        }
                        Err(TrySendError::Closed(_)) => break,
                    }
                } else if let Err(TrySendError::Full(_)) = raw_ip_tx.try_send(packet) {
                    let dropped = raw_rx_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                    if dropped % RAW_OVERFLOW_WARN_INTERVAL == 0 {
                        log::warn!("raw-IP receive queue overflow: {} packets dropped", dropped);
                    }
                }
            }
        }

        while let Ok(command) = tcp_command_rx.try_recv() {
            match command {
                TcpCommand::Connect {
                    conn_id,
                    remote,
                    event_tx,
                } => {
                    let Some(local_ip) = select_local_ip(remote.ip(), local_v4, local_v6) else {
                        emit_direct(
                            &tcp_event_tx,
                            event_tx.as_ref(),
                            TcpEvent::Error(conn_id, "no local address for remote family".into()),
                        );
                        continue;
                    };
                    let Some(local_port) = allocate_port(&mut used_ports) else {
                        emit_direct(
                            &tcp_event_tx,
                            event_tx.as_ref(),
                            TcpEvent::Error(conn_id, "no ephemeral TCP ports available".into()),
                        );
                        continue;
                    };
                    let mut tcp = TcpSocket::new(
                        SocketBuffer::new(vec![0; TCP_BUFFER]),
                        SocketBuffer::new(vec![0; TCP_BUFFER]),
                    );
                    let remote_ep = IpEndpoint::new(ip_to_smol(remote.ip()), remote.port());
                    let local_ep = IpEndpoint::new(ip_to_smol(local_ip), local_port);
                    match tcp.connect(&mut iface.context(), remote_ep, local_ep) {
                        Ok(()) => {
                            let handle = sockets.add(tcp);
                            connections.insert(
                                conn_id,
                                ConnectionState {
                                    handle,
                                    local_port,
                                    connected: false,
                                    closing: false,
                                    pending_write: VecDeque::new(),
                                    write_offset: 0,
                                    pending_bytes: 0,
                                    pending_event: None,
                                    event_tx,
                                },
                            );
                        }
                        Err(e) => {
                            used_ports.remove(&local_port);
                            emit_direct(
                                &tcp_event_tx,
                                event_tx.as_ref(),
                                TcpEvent::Error(conn_id, format!("connect failed: {e:?}")),
                            );
                        }
                    }
                }
                TcpCommand::Send { conn_id, data } => {
                    if let Some(state) = connections.get_mut(&conn_id) {
                        if state.pending_bytes.saturating_add(data.len()) > TCP_PENDING_LIMIT {
                            set_pending_event(
                                state,
                                &tcp_event_tx,
                                TcpEvent::Error(conn_id, "TCP pending-write limit reached".into()),
                            );
                        } else {
                            state.pending_bytes += data.len();
                            state.pending_write.push_back(data);
                        }
                    }
                }
                TcpCommand::Close { conn_id } => {
                    if let Some(state) = connections.get_mut(&conn_id) {
                        sockets.get_mut::<TcpSocket>(state.handle).close();
                        state.closing = true;
                    }
                }
            }
        }

        iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        closed_ids.clear();

        for (&conn_id, state) in connections.iter_mut() {
            flush_pending_event(state, &tcp_event_tx);
            let tcp = sockets.get_mut::<TcpSocket>(state.handle);

            if tcp.state() == TcpState::Established && !state.connected {
                state.connected = true;
                set_pending_event(state, &tcp_event_tx, TcpEvent::Connected(conn_id));
            }

            while tcp.can_send() {
                let Some(front) = state.pending_write.front() else {
                    break;
                };
                let remaining = &front[state.write_offset..];
                if remaining.is_empty() {
                    break;
                }
                match tcp.send_slice(remaining) {
                    Ok(0) => break,
                    Ok(n) => {
                        state.write_offset += n;
                        state.pending_bytes = state.pending_bytes.saturating_sub(n);
                        if state.write_offset == front.len() {
                            state.pending_write.pop_front();
                            state.write_offset = 0;
                        }
                    }
                    Err(_) => break,
                }
            }

            if state.pending_event.is_none() && tcp.can_recv() {
                let mut buf = vec![0u8; TCP_READ_CHUNK];
                if let Ok(n) = tcp.recv_slice(&mut buf) {
                    if n > 0 {
                        buf.truncate(n);
                        set_pending_event(state, &tcp_event_tx, TcpEvent::Data(conn_id, buf));
                    }
                }
            }

            if tcp.state() == TcpState::Closed {
                if !state.closing {
                    state.closing = true;
                }
                if state.pending_event.is_none() {
                    if emit_event(state, &tcp_event_tx, TcpEvent::Closed(conn_id)) {
                        closed_ids.push(conn_id);
                    }
                }
            }
        }

        for id in closed_ids.drain(..) {
            if let Some(state) = connections.remove(&id) {
                used_ports.remove(&state.local_port);
                let _ = sockets.remove(state.handle);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    for (_, state) in connections.drain() {
        let _ = sockets.remove(state.handle);
    }
}

fn select_local_ip(
    remote: IpAddr,
    local_v4: Option<std::net::Ipv4Addr>,
    local_v6: Option<std::net::Ipv6Addr>,
) -> Option<IpAddr> {
    match remote {
        IpAddr::V4(_) => local_v4.map(IpAddr::V4),
        IpAddr::V6(_) => local_v6.map(IpAddr::V6),
    }
}

fn ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::from(v4),
        IpAddr::V6(v6) => IpAddress::from(v6),
    }
}

fn allocate_port(used: &mut HashSet<u16>) -> Option<u16> {
    let start = 49152u16.saturating_add((NEXT_CONN_ID.load(Ordering::Relaxed) % 16384) as u16);
    for offset in 0..16384u32 {
        let port = 49152 + ((start as u32 - 49152 + offset) % 16384) as u16;
        if used.insert(port) {
            return Some(port);
        }
    }
    None
}

fn is_internal_tcp_packet(packet: &[u8], ports: &HashSet<u16>) -> bool {
    if packet.is_empty() {
        return false;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 24 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 4 || packet[9] != 6 {
                return false;
            }
            let dst = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            ports.contains(&dst)
        }
        6 if packet.len() >= 44 && packet[6] == 6 => {
            let dst = u16::from_be_bytes([packet[42], packet[43]]);
            ports.contains(&dst)
        }
        _ => false,
    }
}

fn emit_direct(global: &Sender<TcpEvent>, private: Option<&Sender<TcpEvent>>, event: TcpEvent) {
    if let Some(tx) = private {
        let _ = tx.try_send(event);
    } else {
        let _ = global.try_send(event);
    }
}

fn emit_event(state: &ConnectionState, global: &Sender<TcpEvent>, event: TcpEvent) -> bool {
    let result = if let Some(tx) = state.event_tx.as_ref() {
        tx.try_send(event)
    } else {
        global.try_send(event)
    };
    result.is_ok()
}

fn set_pending_event(state: &mut ConnectionState, global: &Sender<TcpEvent>, event: TcpEvent) {
    if state.pending_event.is_some() {
        return;
    }
    let result = if let Some(tx) = state.event_tx.as_ref() {
        tx.try_send(event)
    } else {
        global.try_send(event)
    };
    if let Err(TrySendError::Full(event)) = result {
        state.pending_event = Some(event);
    }
}

fn flush_pending_event(state: &mut ConnectionState, global: &Sender<TcpEvent>) {
    let Some(event) = state.pending_event.take() else {
        return;
    };
    let result = if let Some(tx) = state.event_tx.as_ref() {
        tx.try_send(event)
    } else {
        global.try_send(event)
    };
    if let Err(TrySendError::Full(event)) = result {
        state.pending_event = Some(event);
    }
}

fn handle_socks_client(
    runtime: AwgLibrary,
    mut stream: TcpStream,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut header = [0u8; 2];
    read_exact_retry(&mut stream, &mut header, &stop)?;
    if header[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS version"));
    }
    let mut methods = vec![0u8; header[1] as usize];
    read_exact_retry(&mut stream, &mut methods, &stop)?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff])?;
        return Ok(());
    }
    stream.write_all(&[5, 0])?;

    let mut request = [0u8; 4];
    read_exact_retry(&mut stream, &mut request, &stop)?;
    if request[0] != 5 {
        return Ok(());
    }
    if request[1] != 1 {
        socks_reply(&mut stream, 0x07)?;
        return Ok(());
    }

    let host = match request[3] {
        1 => {
            let mut b = [0u8; 4];
            read_exact_retry(&mut stream, &mut b, &stop)?;
            IpAddr::V4(b.into()).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            read_exact_retry(&mut stream, &mut len, &stop)?;
            let mut b = vec![0u8; len[0] as usize];
            read_exact_retry(&mut stream, &mut b, &stop)?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SOCKS hostname"))?
        }
        4 => {
            let mut b = [0u8; 16];
            read_exact_retry(&mut stream, &mut b, &stop)?;
            IpAddr::V6(b.into()).to_string()
        }
        _ => {
            socks_reply(&mut stream, 0x08)?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    read_exact_retry(&mut stream, &mut port_bytes, &stop)?;
    let port = u16::from_be_bytes(port_bytes);
    let remote = match (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
    {
        Some(v) => v,
        None => {
            socks_reply(&mut stream, 0x04)?;
            return Ok(());
        }
    };
    let (event_tx, event_rx) = bounded::<TcpEvent>(32);
    let conn_id = runtime.tcp_connect_remote(remote, Some(event_tx))?;

    loop {
        if stop.load(Ordering::Acquire) {
            let _ = runtime.tcp_close(conn_id);
            return Ok(());
        }
        match event_rx.recv_blocking() {
            Ok(TcpEvent::Connected(id)) if id == conn_id => {
                socks_reply(&mut stream, 0)?;
                break;
            }
            Ok(TcpEvent::Error(id, _)) if id == conn_id => {
                socks_reply(&mut stream, 0x05)?;
                return Ok(());
            }
            Ok(TcpEvent::Closed(id)) if id == conn_id => {
                socks_reply(&mut stream, 0x05)?;
                return Ok(());
            }
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
    }

    let mut read_buf = vec![0u8; TCP_READ_CHUNK];
    while !stop.load(Ordering::Acquire) {
        match stream.read(&mut read_buf) {
            Ok(0) => {
                let _ = runtime.tcp_close(conn_id);
                break;
            }
            Ok(n) => {
                runtime.tcp_send(conn_id, &read_buf[..n])?;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => {
                let _ = runtime.tcp_close(conn_id);
                return Err(e);
            }
        }
        while let Ok(event) = event_rx.try_recv() {
            match event {
                TcpEvent::Data(id, data) if id == conn_id => stream.write_all(&data)?,
                TcpEvent::Closed(id) if id == conn_id => return Ok(()),
                TcpEvent::Error(id, _) if id == conn_id => return Ok(()),
                _ => {}
            }
        }
    }
    Ok(())
}

fn read_exact_retry(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    stop: &AtomicBool,
) -> io::Result<()> {
    while !buf.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown"));
        }
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "SOCKS client closed",
                ));
            }
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn socks_reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}
