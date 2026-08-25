// Node runtime: UDP/TUN I/O, routing, bounded handshake admission, and hot reload.

use super::config::*;
use super::cryptography::*;
use super::device::*;
use super::message::*;
use super::noise::*;
use super::peer::*;
use super::routing::*;
use super::utils::*;

#[cfg(feature = "amnezia")]
use super::amnezia::*;

use bytes::Bytes;
use dashmap::DashMap;
use log::{debug, info, trace, warn};
use moka::sync::Cache;
use rand::rngs::OsRng;
use rand::Rng;
use smol::channel::{bounded, Receiver, Sender};
use smol::net::UdpSocket;
use smol::{Async, Timer};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, AtomicU32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_UDP_PACKET: usize = 65535;
const DEFAULT_TTL_SECS: u64 = 300;

// How long a pending (unconfirmed) session ID is kept before cleanup.
const PENDING_SESSION_TIMEOUT_MS: i64 = 30_000;

#[derive(Debug, Default)]
pub struct ReloadReport {
    pub added: usize,
    pub removed: usize,
    pub replaced: usize,
    pub unchanged: usize,
}

pub struct Node<D: TunDevice + 'static> {
    pub iface_config: InterfaceConfig,
    pub(crate) device: Arc<D>,
    pub peers_by_public_key: Arc<DashMap<Key, Arc<Peer<D>>>>,

    // session_index → (peer, registered_at_ms)
    sessions: DashMap<u32, (Weak<Peer<D>>, i64)>,

    route_cache: Cache<IpAddr, Arc<Peer<D>>>,
    routing_table: RoutingTable<Arc<Peer<D>>>,
    pub(crate) server_private_key: Key,
    pub(crate) server_public_key: Key,
    pub(crate) cookie_generator: CookieGenerator,

    udp_sockets: Vec<UdpSocket>,
    handshake_tx: Sender<(HandshakeInitiationMessage, SocketAddr)>,
    handshake_rx: Receiver<(HandshakeInitiationMessage, SocketAddr)>,

    print_stats: bool,
    log_ips: bool,

    #[cfg(feature = "amnezia")]
    pub(crate) amnezia_config: AmneziaConfig,

    num_udp_workers: usize,

    handshakes_in_last_sec: AtomicUsize,
    handshake_window_second: AtomicI64,
    handshakes_total: AtomicU64,
    pub(crate) cps_counter: AtomicU32,
    udp_send_cursor: AtomicUsize,
    started: AtomicBool,
}

impl<D: TunDevice + 'static> Node<D> {
    pub async fn new(
        iface_config: InterfaceConfig,
        mut peer_configs: Vec<PeerConfig>,
        device: Arc<D>,
        print_stats: bool,
        log_ips: bool,
        user_packet_workers: usize,
        _user_buffer_bytes: u64, // kept for CLI compat, no longer used
    ) -> Arc<Self> {
        let private_key = Key::try_from_base64(&iface_config.private_key).expect("Invalid Private Key");
        let public_key = private_to_public_key(&private_key);
        let cookie_generator = CookieGenerator::new(public_key.clone());

        let routing_table = RoutingTable::<Arc<Peer<D>>>::new();
        let peers_map = Arc::new(DashMap::new());

        #[cfg(feature = "amnezia")]
        let amnezia_config = AmneziaConfig::from_interface(&iface_config);

        let auto_workers = ((num_cpus::get() as f64) * 0.75).clamp(4.0, 32.0) as usize;
        let num_workers = if user_packet_workers > 0 { user_packet_workers } else { auto_workers };

        let route_cache = Cache::builder()
            .max_capacity(80_000)
            .time_to_live(Duration::from_secs(DEFAULT_TTL_SECS))
            .build();

        let udp_sockets = create_reuseport_sockets(
            iface_config.listen_port.unwrap_or(0),
            num_workers,
        ).expect("Failed to bind REUSEPORT sockets");

        info!("1.0.0 ready | {} UDP sockets (REUSEPORT) | bounded control/data crypto",
              num_workers);

        let (handshake_tx, handshake_rx) = bounded(512);

        let self_arc = Arc::new(Self {
            iface_config,
            device,
            peers_by_public_key: peers_map.clone(),
            sessions: DashMap::new(),
            route_cache,
            routing_table,
            server_private_key: private_key,
            server_public_key: public_key,
            cookie_generator,
            udp_sockets,
            handshake_tx,
            handshake_rx,
            print_stats,
            log_ips,
            #[cfg(feature = "amnezia")]
            amnezia_config,
            num_udp_workers: num_workers,
            handshakes_in_last_sec: AtomicUsize::new(0),
            handshake_window_second: AtomicI64::new(0),
            handshakes_total: AtomicU64::new(0),
            cps_counter: AtomicU32::new(0),
            udp_send_cursor: AtomicUsize::new(0),
            started: AtomicBool::new(false),
        });

        for peer_config in peer_configs.drain(..) {
            let peer = Peer::new(self_arc.clone(), peer_config);
            self_arc.peers_by_public_key.insert(peer.public_key.clone(), peer.clone());
            for allowed in &peer.peer_config.allowed_ips {
                self_arc.routing_table.insert(allowed, peer.clone());
            }
            peer.start_initial_handshake();
        }

        self_arc
    }

    pub fn reload_peers(
        self: &Arc<Self>,
        new_iface: &InterfaceConfig,
        peer_configs: Vec<PeerConfig>,
    ) -> io::Result<ReloadReport> {
        if new_iface != &self.iface_config {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface-level configuration changed; restart required",
            ));
        }

        let route_snapshot = peer_configs.clone();
        let mut desired: HashMap<String, PeerConfig> = HashMap::with_capacity(peer_configs.len());
        for cfg in peer_configs {
            if desired.insert(cfg.public_key.clone(), cfg).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Peer.PublicKey in reloaded configuration",
                ));
            }
        }

        let existing: Vec<(Key, Arc<Peer<D>>)> = self
            .peers_by_public_key
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        let old_route_snapshot: Vec<PeerConfig> = existing
            .iter()
            .map(|(_, peer)| peer.peer_config.clone())
            .collect();
        self.device.reload_routes(&old_route_snapshot, &route_snapshot)?;

        let mut report = ReloadReport::default();
        let mut new_peers = Vec::new();
        let mut removed_keys = HashSet::new();

        for (key, peer) in existing {
            match desired.remove(&peer.peer_config.public_key) {
                Some(cfg) if cfg == peer.peer_config => {
                    report.unchanged += 1;
                }
                Some(cfg) => {
                    self.peers_by_public_key.remove(&key);
                    self.remove_sessions_for_peer(&key);
                    peer.shutdown();
                    removed_keys.insert(key.clone());

                    let replacement = Peer::new(self.clone(), cfg);
                    self.peers_by_public_key
                        .insert(replacement.public_key.clone(), replacement.clone());
                    new_peers.push(replacement);
                    report.replaced += 1;
                }
                None => {
                    self.peers_by_public_key.remove(&key);
                    self.remove_sessions_for_peer(&key);
                    peer.shutdown();
                    removed_keys.insert(key);
                    report.removed += 1;
                }
            }
        }

        for (_, cfg) in desired {
            let peer = Peer::new(self.clone(), cfg);
            self.peers_by_public_key
                .insert(peer.public_key.clone(), peer.clone());
            new_peers.push(peer);
            report.added += 1;
        }

        self.routing_table.clear();
        self.route_cache.invalidate_all();
        for entry in self.peers_by_public_key.iter() {
            let peer = entry.value().clone();
            for allowed in &peer.peer_config.allowed_ips {
                self.routing_table.insert(allowed, peer.clone());
            }
        }

        for peer in new_peers {
            peer.start_initial_handshake();
        }

        if !removed_keys.is_empty() {
            debug!("Hot reload retired {} peer identities", removed_keys.len());
        }
        Ok(report)
    }

    fn remove_sessions_for_peer(&self, public_key: &Key) {
        let stale: Vec<u32> = self
            .sessions
            .iter()
            .filter_map(|entry| {
                let (peer, _) = entry.value();
                match peer.upgrade() {
                    Some(peer) if &peer.public_key == public_key => Some(*entry.key()),
                    None => Some(*entry.key()),
                    _ => None,
                }
            })
            .collect();
        for id in stale {
            self.sessions.remove(&id);
        }
    }

    pub async fn start(self: Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            debug!("Node::start ignored: worker set is already running");
            return;
        }

        let handshake_workers = control_crypto_parallelism().clamp(1, 8);
        for id in 0..handshake_workers {
            let node = self.clone();
            let rx = self.handshake_rx.clone();
            smol::spawn(async move {
                while let Ok((msg, sender)) = rx.recv().await {
                    node.handle_unknown_initiation(msg, sender).await;
                }
                debug!("Handshake dispatcher {} stopped", id + 1);
            }).detach();
        }

        // UDP receiver loops — one per socket
        for (id, socket) in self.udp_sockets.iter().cloned().enumerate() {
            let node = self.clone();
            smol::spawn(async move {
                node.udp_receiver_loop(socket, id + 1).await;
            }).detach();
        }

        // TUN reader
        smol::spawn(self.clone().tun_reader()).detach();

        // Session cleanup sweeper
        smol::spawn(self.clone().session_cleanup_loop()).detach();

        // Stats dumper (optional)
        if self.print_stats {
            smol::spawn(self.clone().stats_dumper()).detach();
        }
    }

    fn now_ms(&self) -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
    }

    //Now non-blocking UDP
    async fn udp_receiver_loop(self: Arc<Self>, socket: UdpSocket, worker_id: usize) {
        // Reuse one maximum-size receive buffer per socket. Copying the actual
        // datagram (normally ~1.5 KB) is much more cheaper
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((n, sender)) if n >= 4 => {
                    let raw = Bytes::copy_from_slice(&buf[..n]);
                    self.dispatch_packet(raw, sender, worker_id);
                }
                Ok(_) => { /* too short, drop */ }
                Err(e) => {
                    warn!("Worker {} recv_from error: {}", worker_id, e);
                }
            }
        }
    }

    //Sync packet dispatch
    fn dispatch_packet(self: &Arc<Self>, raw: Bytes, sender: SocketAddr, worker_id: usize) {
        let mut msg = if raw.len() >= 4 {
            self.try_parse_standard(&raw)
        } else {
            None
        };

        #[cfg(feature = "amnezia")]
        if msg.is_none() {
            msg = self.try_parse_obfuscated_packet(&raw);
        }

        let Some(mut m) = msg else { return; };

        let mut routed_peer = self.find_peer_for_message(&m);

        #[cfg(feature = "amnezia")]
        if routed_peer.is_none() && !matches!(m, Message::HandshakeInitiation(_)) {
            if let Some(amnezia_msg) = self.try_parse_obfuscated_packet(&raw) {
                let amnezia_peer = self.find_peer_for_message(&amnezia_msg);
                if amnezia_peer.is_some() {
                    m = amnezia_msg;
                    routed_peer = amnezia_peer;
                }
            }
        }

        // Log (cheap, no allocation unless enabled)
        match &m {
            Message::HandshakeInitiation(_) => {
                if self.log_ips {
                    info!("W{} Handshake Init from {}", worker_id, sender);
                } else {
                    info!("W{} Handshake Init", worker_id);
                }
            }
            Message::HandshakeResponse(_) => {
                debug!("W{} Handshake Response", worker_id);
            }
            Message::CookieReply(_) => info!("W{} Cookie Reply", worker_id),
            Message::Data(_) => trace!("W{} Data from {}", worker_id, sender),
        }

        // Response / CookieReply / Data → session table lookup, no crypto needed.
        if let Some(peer) = routed_peer {
            #[cfg(feature = "amnezia")]
            peer.observe_udp_size(raw.len());
            peer.on_udp_packet(m, sender);
            return;
        }

        // HandshakeInitiation → spawn crypto task.
        if let Message::HandshakeInitiation(m_init) = m {
            if self.handshake_tx.try_send((m_init, sender)).is_err() {
                debug!("Handshake admission queue full; dropping initiation");
            }
        }
    }

    // Handshake crypto runs on a SPAWNED TASK.
    // The receiver is never blocked. 
    async fn handle_unknown_initiation(&self, m: HandshakeInitiationMessage, sender: SocketAddr) {
        // MAC1 is cheap and keyed by the server public key. Verify it before
        // spending X25519/AEAD work on unknown initiations; otherwise
        // unauthenticated junk can burn the bounded crypto pool.
        let mac1_key = hash(&[LABEL_MAC1, &self.server_public_key.0]);
        if !constant_time_equals(&mac(&mac1_key, &[&m.bytes_for_macs()]), &m.mac1) {
            return;
        }

        self.record_handshake();

        let server_private = self.server_private_key.clone();
        let server_public = self.server_public_key.clone();

        let result = crypto_async(move || -> Option<(Key, HandshakeState, HandshakeInitiationMessage)> {
            let mut state = HandshakeState::new(
                hash(&[PROTOCOL_NAME]),
                hash(&[&hash(&[PROTOCOL_NAME])[..], IDENTIFIER]),
            );
            state.mix_hash(&server_public.0);
            state.mix_hash(&m.unencrypted_ephemeral.0);
            state.chaining_key = kdf1(&state.chaining_key, &m.unencrypted_ephemeral.0);

            let shared1 = x25519(&server_private, &m.unencrypted_ephemeral);
            let (ck1, key1) = kdf2(&state.chaining_key, &shared1);
            state.chaining_key = ck1;

            let decrypted = chacha20_poly1305_decrypt(&key1, 0, &m.encrypted_static, &state.hash)?;
            let initiator_key = Key(decrypted);
            state.mix_hash(&m.encrypted_static);

            Some((initiator_key, state, m))
        }).await;

        let Some((initiator_key, state, m_init)) = result else {
            return;
        };

        if let Some(peer) = self.peers_by_public_key.get(&initiator_key) {
            peer.on_verified_initiation(m_init, state, sender).await;
        }
    }

    //Now zero-copy reader
    async fn tun_reader(self: Arc<Self>) {
        let mut buf = vec![0u8; (self.device.mtu() as usize).saturating_add(256).max(2048)];
        loop {
            match self.device.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let packet = Bytes::copy_from_slice(&buf[..n]);

                    if let Some(dest) = IPPacketUtils::get_destination_address(&packet) {
                        if let Some(peer) = self.route_cache.get(&dest) {
                            peer.on_tun_packet(packet);
                            continue;
                        }
                        if let Some(peer) = self.routing_table.find_best_match(dest) {
                            self.route_cache.insert(dest, peer.clone());
                            peer.on_tun_packet(packet);
                        }
                    }
                }
                _ => { /* read error or 0 bytes — retry */ }
            }
        }
    }

    async fn session_cleanup_loop(self: Arc<Self>) {
        loop {
            Timer::after(Duration::from_secs(60)).await;
            let now = self.now_ms();
            let mut stale = Vec::new();

            for entry in self.sessions.iter() {
                let (session_id, (peer_ref, registered_at)) = (entry.key(), entry.value());

                if now - registered_at < PENDING_SESSION_TIMEOUT_MS {
                    continue;
                }

                let is_active = peer_ref
                    .upgrade()
                    .map_or(false, |peer| peer.has_active_session(*session_id));

                if !is_active {
                    stale.push(*session_id);
                }
            }

            if !stale.is_empty() {
                debug!("Session cleanup: removing {} stale session IDs", stale.len());
                for id in stale {
                    self.sessions.remove(&id);
                }
            }
        }
    }

    // Stats output 2 file
    async fn stats_dumper(self: Arc<Self>) {
        let stats_path = format!("stats.{}.txt", self.device.name());
        let mut last_total = self.handshakes_total.load(Ordering::Relaxed);
        let mut last_sample = Self::current_unix_second();

        loop {
            Timer::after(Duration::from_secs(10)).await;

            let now_sample = Self::current_unix_second();
            let total = self.handshakes_total.load(Ordering::Relaxed);
            let elapsed = (now_sample - last_sample).max(1) as f64;
            let current_load = total.saturating_sub(last_total) as f64 / elapsed;
            last_total = total;
            last_sample = now_sample;
            let (load_one, _, _) = get_loadavg();

            let mut sb = String::new();
            sb.push_str(&format!("WireGuard-W-RS 1.0.0 — {}\n", self.device.name()));
            sb.push_str(&format!("UDP Workers : {} (REUSEPORT)\n", self.num_udp_workers));
            sb.push_str(&format!("Sessions    : {} active\n", self.sessions.len()));
            sb.push_str(&format!("CPU Load    : {:.2} | Handshake Rate : {:.1}/sec\n\n",
                load_one, current_load));

            for entry in self.peers_by_public_key.iter() {
                let peer = entry.value();
                sb.push_str("[Peer]\n");
                sb.push_str(&format!("PublicKey = {}\n", peer.public_key.to_base64()));

                let endpoint_str = peer.current_endpoint.read()
                    .as_ref()
                    .map(|ep| ep.to_string())
                    .unwrap_or_else(|| "Unknown".to_string());
                sb.push_str(&format!("Endpoint = {}\n", endpoint_str));

                let rx = peer.rx_bytes.load(Ordering::Relaxed);
                let tx = peer.tx_bytes.load(Ordering::Relaxed);
                sb.push_str(&format!("Transfer = {} received, {} sent\n",
                    human_bytes(rx), human_bytes(tx)));

                let last_hs = peer.last_handshake_time.load(Ordering::Relaxed);
                let hs_str = if last_hs > 0 {
                    format!("{} ms ago", self.now_ms() - last_hs)
                } else {
                    "None".to_string()
                };
                sb.push_str(&format!("LastHandshake = {}\n\n", hs_str));
            }

            if let Ok(mut file) = File::create(&stats_path) {
                let _ = file.write_all(sb.as_bytes());
            }
        }
    }

    // =========================================================================
    // Packet parsing
    // =========================================================================
    fn try_parse_standard(&self, raw: &Bytes) -> Option<Message> {
        if raw.len() < 4 {
            return None;
        }

        let header = u32::from_le_bytes(raw[..4].try_into().ok()?);
        match header {
            1 if raw.len() >= 148 =>
                Some(Message::HandshakeInitiation(HandshakeInitiationMessage::from_bytes(raw))),
            2 if raw.len() == 92 =>
                Some(Message::HandshakeResponse(HandshakeResponseMessage::from_bytes(raw))),
            3 if raw.len() == 64 =>
                Some(Message::CookieReply(CookieReplyMessage::from_bytes(raw))),
            4 if raw.len() >= 32 =>
                Some(Message::Data(DataMessage::from_bytes(raw))),
            _ => None,
        }
    }

    #[cfg(feature = "amnezia")]
    fn try_parse_obfuscated_packet(&self, raw: &Bytes) -> Option<Message> {
        let decoded = self.amnezia_config.decode(raw)?;
        match decoded.kind {
            AwgKind::Initiation => Some(Message::HandshakeInitiation(HandshakeInitiationMessage::from_bytes(&decoded.message))),
            AwgKind::Response => Some(Message::HandshakeResponse(HandshakeResponseMessage::from_bytes(&decoded.message))),
            AwgKind::Cookie => Some(Message::CookieReply(CookieReplyMessage::from_bytes(&decoded.message))),
            AwgKind::Transport => Some(Message::Data(DataMessage::from_bytes(&decoded.message))),
        }
    }

    #[cfg(not(feature = "amnezia"))]
    fn try_parse_obfuscated_packet(&self, _: &Bytes) -> Option<Message> { None }

    pub async fn send_udp_packet(&self, data: Bytes, destination: SocketAddr) {
        let idx = self.udp_send_cursor.fetch_add(1, Ordering::Relaxed) % self.udp_sockets.len();
        let _ = self.udp_sockets[idx].send_to(&data, destination).await;
    }

    fn find_peer_for_message(&self, msg: &Message) -> Option<Arc<Peer<D>>> {
        let idx = match msg {
            Message::HandshakeResponse(m) => m.receiver_index,
            Message::CookieReply(m) => m.receiver_index,
            Message::Data(m) => m.receiver_index,
            _ => return None,
        };
        self.get_peer_by_session(idx)
    }

    fn get_peer_by_session(&self, session_index: u32) -> Option<Arc<Peer<D>>> {
        self.sessions
            .get(&session_index)
            .and_then(|entry| entry.value().0.upgrade())
    }

    pub fn register_session(&self, session_index: u32, public_key: &Key) {
        let Some(peer) = self.peers_by_public_key.get(public_key).map(|p| p.value().clone()) else {
            debug!("Cannot register session {} before peer registration", session_index);
            return;
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        self.sessions.insert(session_index, (Arc::downgrade(&peer), now));
    }

    pub fn remove_session(&self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    pub fn find_available_index(&self) -> u32 {
        let mut rng = OsRng;
        loop {
            let index = rng.gen_range(1..u32::MAX);
            if !self.sessions.contains_key(&index) { return index; }
        }
    }

    fn current_unix_second() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs() as i64
    }

    fn refresh_handshake_window(&self) {
        let now = Self::current_unix_second();
        let old = self.handshake_window_second.load(Ordering::Relaxed);

        if old != now
            && self.handshake_window_second
                .compare_exchange(old, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.handshakes_in_last_sec.store(0, Ordering::Relaxed);
        }
    }

    pub fn record_handshake(&self) {
        self.refresh_handshake_window();
        self.handshakes_in_last_sec.fetch_add(1, Ordering::Relaxed);
        self.handshakes_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn is_under_load(&self) -> bool {
        self.refresh_handshake_window();
        self.handshakes_in_last_sec.load(Ordering::Relaxed) > 50
    }

    pub fn validate_packet_source(&self, source_ip: IpAddr, peer: &Peer<D>) -> bool {
        peer.peer_config.allowed_ips.iter().any(|cidr| {
            match (source_ip, cidr.address) {
                (IpAddr::V4(s), IpAddr::V4(n)) => {
                    if cidr.prefix == 0 { return true; }
                    let mask = u32::MAX.checked_shl(32 - cidr.prefix as u32).unwrap_or(0);
                    (u32::from(s) & mask) == (u32::from(n) & mask)
                }
                (IpAddr::V6(s), IpAddr::V6(n)) => {
                    let s_oct = s.octets();
                    let n_oct = n.octets();
                    let full_bytes = cidr.prefix as usize / 8;
                    let remaining_bits = cidr.prefix as usize % 8;
                    if s_oct[..full_bytes] != n_oct[..full_bytes] { return false; }
                    if remaining_bits > 0 {
                        let mask = 0xFFu8 << (8 - remaining_bits);
                        (s_oct[full_bytes] & mask) == (n_oct[full_bytes] & mask)
                    } else { true }
                }
                _ => false
            }
        })
    }

    pub fn decrypt_cookie(&self, msg: &CookieReplyMessage, mac1: &Bytes, pub_key: &Key) -> Option<Bytes> {
        let cookie_key = Key(hash(&[LABEL_COOKIE, &pub_key.0]));
        xchacha20_poly1305_decrypt(&cookie_key, &msg.nonce, &msg.encrypted_cookie, mac1)
    }
}

// REUSEPORT socket creation
fn create_reuseport_sockets(port: u16, count: usize) -> Result<Vec<UdpSocket>, std::io::Error> {
    let mut sockets = Vec::with_capacity(count);
    let mut bind_port = port;

    for _ in 0..count {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        {
            sock.set_reuse_port(true)?;
        }

        sock.bind(&socket2::SockAddr::from(std::net::SocketAddr::from(([0, 0, 0, 0], bind_port))))?;

        if bind_port == 0 {
            bind_port = sock.local_addr()?
                .as_socket()
                .map(|addr| addr.port())
                .ok_or_else(|| std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "UDP socket did not have an IPv4 socket address",
                ))?;
        }

        let std_socket: std::net::UdpSocket = sock.into();
        let async_socket = Async::new(std_socket)?;
        let smol_socket: UdpSocket = async_socket.into();
        sockets.push(smol_socket);
    }
    Ok(sockets)
}
