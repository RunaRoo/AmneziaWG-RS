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
use log::{debug, error, info, trace, warn};
use moka::sync::Cache;
use parking_lot::Mutex;
use rand::Rng;
use rand::rngs::OsRng;
use smol::channel::{Receiver, Sender, bounded};
use smol::net::UdpSocket;
use smol::{Async, Timer};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_UDP_PACKET: usize = 65535;
const ROUTE_CACHE_CAPACITY: u64 = 32_768;

// How long a pending (unconfirmed) session ID is kept before cleanup.
const PENDING_SESSION_TIMEOUT_MS: i64 = 30_000;
const HANDSHAKE_QUEUE_CAPACITY: usize = 512;
const HANDSHAKE_LOAD_THRESHOLD: usize = 64;

#[derive(Clone)]
enum HandshakeAdmission {
    Initiation(HandshakeInitiationMessage, SocketAddr),
    Response(HandshakeResponseMessage, SocketAddr),
}

struct TokenBucket {
    tokens: f64,
    updated: Instant,
}

struct SourceRateLimiter {
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

impl SourceRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        const RATE: f64 = 20.0;
        const BURST: f64 = 5.0;
        let now = Instant::now();
        let mut buckets = self.buckets.lock();
        if buckets.len() > 8192 {
            buckets
                .retain(|_, bucket| now.duration_since(bucket.updated) < Duration::from_secs(180));
        }
        let bucket = buckets.entry(ip).or_insert(TokenBucket {
            tokens: BURST,
            updated: now,
        });
        let elapsed = now.duration_since(bucket.updated).as_secs_f64();
        bucket.updated = now;
        bucket.tokens = (bucket.tokens + elapsed * RATE).min(BURST);
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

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

    route_cache: Cache<IpAddr, Weak<Peer<D>>>,
    routing_table: RoutingTable<Arc<Peer<D>>>,
    pub(crate) server_private_key: Key,
    pub(crate) server_public_key: Key,
    pub(crate) cookie_checker: CookieChecker,

    udp_sockets_v4: Vec<UdpSocket>,
    udp_sockets_v6: Vec<UdpSocket>,
    handshake_tx: Sender<HandshakeAdmission>,
    handshake_rx: Receiver<HandshakeAdmission>,

    print_stats: bool,
    log_ips: bool,

    #[cfg(feature = "amnezia")]
    pub(crate) amnezia_config: AmneziaConfig,

    /// Interface ML-KEM private key, parsed once (zeroized on drop by ml-kem).
    #[cfg(feature = "pqc")]
    pqc_decap: Option<Arc<crate::core::pqc::PqcDecapsulator>>,

    num_udp_workers: usize,

    handshake_pending: AtomicUsize,
    under_load_until: AtomicI64,
    handshakes_total: AtomicU64,
    source_rate_limiter: SourceRateLimiter,
    pub(crate) cps_counter: AtomicU32,
    udp_send_cursor: AtomicUsize,
    started: AtomicBool,
    stopped: AtomicBool,
}

impl<D: TunDevice + 'static> Node<D> {
    pub async fn new(
        iface_config: InterfaceConfig,
        peer_configs: Vec<PeerConfig>,
        device: Arc<D>,
        print_stats: bool,
        log_ips: bool,
        user_packet_workers: usize,
        user_buffer_bytes: u64,
    ) -> Arc<Self> {
        Self::try_new(
            iface_config,
            peer_configs,
            device,
            print_stats,
            log_ips,
            user_packet_workers,
            user_buffer_bytes,
        )
        .await
        .expect("failed to initialize WireGuard node")
    }

    pub async fn try_new(
        iface_config: InterfaceConfig,
        peer_configs: Vec<PeerConfig>,
        device: Arc<D>,
        print_stats: bool,
        log_ips: bool,
        user_packet_workers: usize,
        user_buffer_bytes: u64,
    ) -> io::Result<Arc<Self>> {
        validate(&iface_config, &peer_configs)?;
        let private_key = Key::try_from_base64(&iface_config.private_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let public_key = private_to_public_key(&private_key);
        let cookie_checker = CookieChecker::new(public_key.clone());
        #[cfg(feature = "pqc")]
        let pqc_decap = crate::core::pqc::PqcDecapsulator::from_keys(
            iface_config.mlkem512_private_key.as_deref(),
            iface_config.mlkem768_private_key.as_deref(),
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Interface ML-KEM key: {e}"),
            )
        })?
        .map(Arc::new);
        #[cfg(feature = "pqc")]
        if let Some(decap) = &pqc_decap {
            let pqc_peers = peer_configs
                .iter()
                .filter(|p| p.mlkem512_public_key.is_some() || p.mlkem768_public_key.is_some())
                .count();
            log::info!(
                "PQC: {} hybrid handshake for {pqc_peers}/{} peer(s); initiations are {} bytes before AWG padding",
                decap.name(),
                peer_configs.len(),
                148 + decap.extension_len()
            );
        }
        let routing_table = RoutingTable::<Arc<Peer<D>>>::new();
        let peers_map = Arc::new(DashMap::new());

        #[cfg(feature = "amnezia")]
        let amnezia_config = AmneziaConfig::from_interface(&iface_config);

        let auto_workers = ((num_cpus::get() as f64) * 0.75).clamp(2.0, 32.0) as usize;
        let requested_workers = if user_packet_workers > 0 {
            user_packet_workers
        } else {
            auto_workers
        };
        #[cfg(target_os = "windows")]
        let num_workers = 1usize;
        #[cfg(not(target_os = "windows"))]
        let num_workers = requested_workers;
        #[cfg(target_os = "windows")]
        if requested_workers > 1 {
            debug!(
                "Windows uses one UDP socket per address family; crypto workers remain parallel"
            );
        }
        let route_cache: Cache<IpAddr, Weak<Peer<D>>> =
            Cache::builder().max_capacity(ROUTE_CACHE_CAPACITY).build();
        let buffer_budget = if user_buffer_bytes == 0 {
            (get_total_ram() / 64).clamp(8 * 1024 * 1024, 256 * 1024 * 1024)
        } else {
            user_buffer_bytes
        };
        let socket_buffer_target = (buffer_budget / (num_workers.max(1) as u64 * 4))
            .clamp(64 * 1024, 4 * 1024 * 1024) as usize;
        let (udp_sockets_v4, udp_sockets_v6) = create_reuseport_socket_groups(
            iface_config.listen_port.unwrap_or(0),
            num_workers,
            socket_buffer_target,
        )?;
        debug!("UDP socket buffer target: {} bytes", socket_buffer_target);
        if udp_sockets_v4.is_empty() && udp_sockets_v6.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no UDP address family available",
            ));
        }

        let (handshake_tx, handshake_rx) = bounded(HANDSHAKE_QUEUE_CAPACITY);
        let self_arc = Arc::new(Self {
            iface_config,
            device,
            peers_by_public_key: peers_map,
            sessions: DashMap::new(),
            route_cache,
            routing_table,
            server_private_key: private_key,
            server_public_key: public_key,
            #[cfg(feature = "pqc")]
            pqc_decap,
            cookie_checker,
            udp_sockets_v4,
            udp_sockets_v6,
            handshake_tx,
            handshake_rx,
            print_stats,
            log_ips,
            #[cfg(feature = "amnezia")]
            amnezia_config,
            num_udp_workers: num_workers,
            handshake_pending: AtomicUsize::new(0),
            under_load_until: AtomicI64::new(0),
            handshakes_total: AtomicU64::new(0),
            source_rate_limiter: SourceRateLimiter::new(),
            cps_counter: AtomicU32::new(0),
            udp_send_cursor: AtomicUsize::new(0),
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        for peer_config in peer_configs {
            let peer = Peer::new(self_arc.clone(), peer_config);
            self_arc
                .peers_by_public_key
                .insert(peer.public_key.clone(), peer.clone());
            for allowed in &peer.peer_config.allowed_ips {
                self_arc.routing_table.insert(allowed, peer.clone());
            }
        }

        info!(
            "{} ready | {} IPv4 + {} IPv6 UDP sockets | bounded control/data crypto",
            env!("CARGO_PKG_VERSION"),
            self_arc.udp_sockets_v4.len(),
            self_arc.udp_sockets_v6.len()
        );
        Ok(self_arc)
    }

    pub fn reload_peers(
        self: &Arc<Self>,
        new_iface: &InterfaceConfig,
        peer_configs: Vec<PeerConfig>,
    ) -> io::Result<ReloadReport> {
        validate(new_iface, &peer_configs)?;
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
        self.device
            .reload_routes(&old_route_snapshot, &route_snapshot)?;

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

        if self.started.load(Ordering::Acquire) && !self.stopped.load(Ordering::Relaxed) {
            for peer in new_peers {
                peer.start_initial_handshake();
            }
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
        if self.started.swap(true, Ordering::AcqRel) || self.stopped.load(Ordering::Acquire) {
            return;
        }

        for entry in self.peers_by_public_key.iter() {
            entry.value().start_initial_handshake();
        }

        let handshake_workers = control_crypto_parallelism().clamp(1, 8);
        for _ in 0..handshake_workers {
            let node = self.clone();
            let rx = self.handshake_rx.clone();
            smol::spawn(async move {
                while !node.stopped.load(Ordering::Acquire) {
                    let Ok(admission) = rx.recv().await else {
                        break;
                    };
                    node.handshake_pending.fetch_sub(1, Ordering::AcqRel);
                    node.handle_handshake_admission(admission).await;
                }
            })
            .detach();
        }

        for (id, socket) in self.udp_sockets_v4.iter().cloned().enumerate() {
            let node = self.clone();
            smol::spawn(async move { node.udp_receiver_loop(socket, id + 1).await }).detach();
        }
        let base = self.udp_sockets_v4.len();
        for (id, socket) in self.udp_sockets_v6.iter().cloned().enumerate() {
            let node = self.clone();
            smol::spawn(async move { node.udp_receiver_loop(socket, base + id + 1).await })
                .detach();
        }

        smol::spawn(self.clone().tun_reader()).detach();
        smol::spawn(self.clone().session_cleanup_loop()).detach();
        if self.print_stats {
            smol::spawn(self.clone().stats_dumper()).detach();
        }
    }

    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.handshake_tx.close();
        let peers: Vec<Arc<Peer<D>>> = self
            .peers_by_public_key
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        for peer in &peers {
            peer.shutdown();
        }
        self.sessions.clear();
        self.route_cache.invalidate_all();
        self.routing_table.clear();
        self.peers_by_public_key.clear();
        if let Err(e) = self.device.down() {
            error!("Interface shutdown reported an error: {e}");
        }
    }

    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis() as i64
    }

    fn current_unix_second() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs() as i64
    }

    async fn udp_receiver_loop(self: Arc<Self>, socket: UdpSocket, worker_id: usize) {
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        while !self.stopped.load(Ordering::Acquire) {
            let recv = async { socket.recv_from(&mut buf).await.map(Some) };
            let timeout = async {
                Timer::after(Duration::from_millis(250)).await;
                Ok::<Option<(usize, SocketAddr)>, io::Error>(None)
            };
            match smol::future::or(recv, timeout).await {
                Ok(Some((n, sender))) if n >= 4 => {
                    self.dispatch_packet(Bytes::copy_from_slice(&buf[..n]), sender, worker_id);
                }
                Ok(_) => {}
                Err(e) if !self.stopped.load(Ordering::Acquire) => {
                    warn!("Worker {} recv_from error: {}", worker_id, e);
                }
                Err(_) => break,
            }
        }
    }

    fn dispatch_packet(self: &Arc<Self>, raw: Bytes, sender: SocketAddr, worker_id: usize) {
        let mut msg = self.try_parse_standard(&raw);
        #[cfg(feature = "amnezia")]
        if msg.is_none() {
            msg = self.try_parse_obfuscated_packet(&raw);
        }
        let Some(mut message) = msg else { return };

        let mut routed_peer = self.find_peer_for_message(&message);
        #[cfg(feature = "amnezia")]
        if routed_peer.is_none() && !matches!(message, Message::HandshakeInitiation(_)) {
            if let Some(decoded) = self.try_parse_obfuscated_packet(&raw) {
                if let Some(peer) = self.find_peer_for_message(&decoded) {
                    message = decoded;
                    routed_peer = Some(peer);
                }
            }
        }

        match &message {
            Message::HandshakeInitiation(_) if self.log_ips => {
                info!("W{} Handshake Init from {}", worker_id, sender)
            }
            Message::HandshakeInitiation(_) => info!("W{} Handshake Init", worker_id),
            Message::HandshakeResponse(_) => debug!("W{} Handshake Response", worker_id),
            Message::CookieReply(_) => debug!("W{} Cookie Reply", worker_id),
            Message::Data(_) => trace!("W{} Data from {}", worker_id, sender),
        }

        match message {
            Message::HandshakeInitiation(msg) => {
                self.enqueue_handshake(HandshakeAdmission::Initiation(msg, sender))
            }
            Message::HandshakeResponse(msg) => {
                self.enqueue_handshake(HandshakeAdmission::Response(msg, sender))
            }
            other => {
                if let Some(peer) = routed_peer {
                    #[cfg(feature = "amnezia")]
                    peer.observe_udp_size(raw.len());
                    peer.on_udp_packet(other, sender);
                }
            }
        }
    }

    fn enqueue_handshake(&self, admission: HandshakeAdmission) {
        let pending = self.handshake_pending.fetch_add(1, Ordering::AcqRel) + 1;
        if pending >= HANDSHAKE_LOAD_THRESHOLD {
            self.under_load_until
                .store(self.now_ms() + 1_000, Ordering::Release);
        }
        if self.handshake_tx.try_send(admission).is_err() {
            self.handshake_pending.fetch_sub(1, Ordering::AcqRel);
            self.under_load_until
                .store(self.now_ms() + 1_000, Ordering::Release);
        }
    }

    async fn handle_handshake_admission(&self, admission: HandshakeAdmission) {
        let source = match &admission {
            HandshakeAdmission::Initiation(_, sender) | HandshakeAdmission::Response(_, sender) => {
                *sender
            }
        };
        let src_bytes = endpoint_cookie_bytes(source);
        let valid_mac1 = match &admission {
            HandshakeAdmission::Initiation(msg, _) => {
                self.cookie_checker.check_mac1_initiation(msg)
            }
            HandshakeAdmission::Response(msg, _) => self.cookie_checker.check_mac1_response(msg),
        };
        if !valid_mac1 {
            return;
        }

        self.handshakes_total.fetch_add(1, Ordering::Relaxed);
        if !self.iface_config.disable_cookies && self.is_under_load() {
            let valid_mac2 = match &admission {
                HandshakeAdmission::Initiation(msg, _) => {
                    self.cookie_checker.check_mac2_initiation(msg, &src_bytes)
                }
                HandshakeAdmission::Response(msg, _) => {
                    self.cookie_checker.check_mac2_response(msg, &src_bytes)
                }
            };
            if !valid_mac2 {
                let challenge = match &admission {
                    HandshakeAdmission::Initiation(msg, _) => {
                        self.cookie_checker
                            .create_reply(msg.sender_index, &msg.mac1, &src_bytes)
                    }
                    HandshakeAdmission::Response(msg, _) => {
                        self.cookie_checker
                            .create_reply(msg.sender_index, &msg.mac1, &src_bytes)
                    }
                };
                if let Some(reply) = challenge {
                    self.send_cookie_challenge(reply, source).await;
                }
                return;
            }
            if !self.source_rate_limiter.allow(source.ip()) {
                return;
            }
        }

        match admission {
            HandshakeAdmission::Initiation(msg, sender) => {
                self.handle_unknown_initiation(msg, sender).await
            }
            HandshakeAdmission::Response(msg, sender) => {
                if let Some(peer) = self.get_peer_by_session(msg.receiver_index) {
                    peer.on_udp_packet(Message::HandshakeResponse(msg), sender);
                }
            }
        }
    }

    async fn send_cookie_challenge(&self, mut reply: CookieReplyMessage, target: SocketAddr) {
        #[cfg(not(feature = "amnezia"))]
        self.send_udp_packet(reply.to_bytes(), target).await;
        #[cfg(feature = "amnezia")]
        {
            reply.wire_header = self.amnezia_config.random_header(&self.amnezia_config.h3);
            let packet =
                self.amnezia_config
                    .encode(AwgKind::Cookie, reply.to_bytes(), DEFAULT_UDP_WINDOW);
            self.send_udp_packet(packet, target).await;
        }
    }

    #[cfg(feature = "pqc")]
    pub(crate) fn pqc_decapsulator(&self) -> Option<Arc<crate::core::pqc::PqcDecapsulator>> {
        self.pqc_decap.clone()
    }

    async fn handle_unknown_initiation(&self, m: HandshakeInitiationMessage, sender: SocketAddr) {
        let server_private = self.server_private_key.clone();
        let server_public = self.server_public_key.clone();
        let result = crypto_control_async(
            move || -> Option<(Key, HandshakeState, HandshakeInitiationMessage)> {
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
                let decrypted =
                    chacha20_poly1305_decrypt(&key1, 0, &m.encrypted_static, &state.hash)?;
                let initiator_key = Key(decrypted);
                state.mix_hash(&m.encrypted_static);
                Some((initiator_key, state, m))
            },
        )
        .await;

        let Some((initiator_key, state, msg)) = result else {
            return;
        };
        if let Some(peer) = self.peers_by_public_key.get(&initiator_key) {
            peer.on_verified_initiation(msg, state, sender).await;
        }
    }

    async fn tun_reader(self: Arc<Self>) {
        let mut buf = vec![0u8; (self.device.mtu() as usize).saturating_add(256).max(2048)];
        while !self.stopped.load(Ordering::Acquire) {
            let read = async { self.device.read(&mut buf).await.map(Some) };
            let timeout = async {
                Timer::after(Duration::from_millis(250)).await;
                Ok::<Option<usize>, io::Error>(None)
            };
            match smol::future::or(read, timeout).await {
                Ok(Some(n)) if n > 0 => {
                    let packet = Bytes::copy_from_slice(&buf[..n]);
                    if let Some(dest) = IPPacketUtils::get_destination_address(&packet) {
                        if let Some(peer) =
                            self.route_cache.get(&dest).and_then(|peer| peer.upgrade())
                        {
                            peer.on_tun_packet(packet);
                            continue;
                        }
                        if let Some(peer) = self.routing_table.find_best_match(dest) {
                            self.route_cache.insert(dest, Arc::downgrade(&peer));
                            peer.on_tun_packet(packet);
                        }
                    }
                }
                Ok(_) => {}
                Err(_) if self.stopped.load(Ordering::Acquire) => break,
                Err(_) => {}
            }
        }
    }

    async fn session_cleanup_loop(self: Arc<Self>) {
        while !self.stopped.load(Ordering::Acquire) {
            Timer::after(Duration::from_secs(60)).await;
            if self.stopped.load(Ordering::Acquire) {
                break;
            }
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
                debug!(
                    "Session cleanup: removing {} stale session IDs",
                    stale.len()
                );
                for id in stale {
                    self.sessions.remove(&id);
                }
            }
        }
    }

    async fn stats_dumper(self: Arc<Self>) {
        let stats_path = format!("stats.{}.txt", self.device.name());
        let mut last_total = self.handshakes_total.load(Ordering::Relaxed);
        let mut last_sample = Self::current_unix_second();

        while !self.stopped.load(Ordering::Acquire) {
            Timer::after(Duration::from_secs(10)).await;
            if self.stopped.load(Ordering::Acquire) {
                break;
            }

            let now_sample = Self::current_unix_second();
            let total = self.handshakes_total.load(Ordering::Relaxed);
            let elapsed = (now_sample - last_sample).max(1) as f64;
            let current_load = total.saturating_sub(last_total) as f64 / elapsed;
            last_total = total;
            last_sample = now_sample;
            let (load_one, _, _) = get_loadavg();

            let mut sb = String::new();
            sb.push_str(&format!(
                "WireGuard-W-RS {} — {}\n",
                env!("CARGO_PKG_VERSION"),
                self.device.name()
            ));
            sb.push_str(&format!(
                "UDP Workers : {} (REUSEPORT)\n",
                self.num_udp_workers
            ));
            sb.push_str(&format!("Sessions    : {} active\n", self.sessions.len()));
            sb.push_str(&format!(
                "CPU Load    : {:.2} | Handshake Rate : {:.1}/sec\n\n",
                load_one, current_load
            ));

            for entry in self.peers_by_public_key.iter() {
                let peer = entry.value();
                sb.push_str("[Peer]\n");
                sb.push_str(&format!("PublicKey = {}\n", peer.public_key.to_base64()));

                let endpoint_str = peer
                    .current_endpoint
                    .read()
                    .as_ref()
                    .map(|ep| ep.to_string())
                    .unwrap_or_else(|| "Unknown".to_string());
                sb.push_str(&format!("Endpoint = {}\n", endpoint_str));

                let rx = peer.rx_bytes.load(Ordering::Relaxed);
                let tx = peer.tx_bytes.load(Ordering::Relaxed);
                sb.push_str(&format!(
                    "Transfer = {} received, {} sent\n",
                    human_bytes(rx),
                    human_bytes(tx)
                ));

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

    fn try_parse_standard(&self, raw: &Bytes) -> Option<Message> {
        Message::from_bytes(raw.clone())
    }

    #[cfg(feature = "amnezia")]
    fn try_parse_obfuscated_packet(&self, raw: &Bytes) -> Option<Message> {
        let decoded = self.amnezia_config.decode(raw)?;
        match decoded.kind {
            AwgKind::Initiation => HandshakeInitiationMessage::from_bytes(decoded.message)
                .map(Message::HandshakeInitiation),
            AwgKind::Response => HandshakeResponseMessage::from_bytes(decoded.message)
                .map(Message::HandshakeResponse),
            AwgKind::Cookie => {
                CookieReplyMessage::from_bytes(decoded.message).map(Message::CookieReply)
            }
            AwgKind::Transport => DataMessage::from_bytes(decoded.message).map(Message::Data),
        }
    }

    #[cfg(not(feature = "amnezia"))]
    fn try_parse_obfuscated_packet(&self, _: &Bytes) -> Option<Message> {
        None
    }

    pub async fn send_udp_packet(&self, data: Bytes, destination: SocketAddr) {
        let sockets = if destination.is_ipv4() {
            &self.udp_sockets_v4
        } else {
            &self.udp_sockets_v6
        };
        if sockets.is_empty() {
            return;
        }
        let idx = self.udp_send_cursor.fetch_add(1, Ordering::Relaxed) % sockets.len();
        let _ = sockets[idx].send_to(&data, destination).await;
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
        let Some(peer) = self
            .peers_by_public_key
            .get(public_key)
            .map(|p| p.value().clone())
        else {
            debug!(
                "Cannot register session {} before peer registration",
                session_index
            );
            return;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        self.sessions
            .insert(session_index, (Arc::downgrade(&peer), now));
    }

    pub fn remove_session(&self, session_id: u32) {
        self.sessions.remove(&session_id);
    }

    pub fn find_available_index(&self) -> u32 {
        let mut rng = OsRng;
        loop {
            let index = rng.gen_range(1..u32::MAX);
            if !self.sessions.contains_key(&index) {
                return index;
            }
        }
    }

    pub fn record_handshake(&self) {
        self.handshakes_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn is_under_load(&self) -> bool {
        let now = self.now_ms();
        if self.handshake_pending.load(Ordering::Acquire) >= HANDSHAKE_LOAD_THRESHOLD {
            self.under_load_until.store(now + 1_000, Ordering::Release);
            return true;
        }
        self.under_load_until.load(Ordering::Acquire) > now
    }

    pub fn validate_packet_source(&self, source_ip: IpAddr, peer: &Peer<D>) -> bool {
        peer.peer_config
            .allowed_ips
            .iter()
            .any(|cidr| match (source_ip, cidr.address) {
                (IpAddr::V4(s), IpAddr::V4(n)) => {
                    if cidr.prefix == 0 {
                        return true;
                    }
                    let mask = u32::MAX.checked_shl(32 - cidr.prefix as u32).unwrap_or(0);
                    (u32::from(s) & mask) == (u32::from(n) & mask)
                }
                (IpAddr::V6(s), IpAddr::V6(n)) => {
                    let s_oct = s.octets();
                    let n_oct = n.octets();
                    let full_bytes = cidr.prefix as usize / 8;
                    let remaining_bits = cidr.prefix as usize % 8;
                    if s_oct[..full_bytes] != n_oct[..full_bytes] {
                        return false;
                    }
                    if remaining_bits > 0 {
                        let mask = 0xFFu8 << (8 - remaining_bits);
                        (s_oct[full_bytes] & mask) == (n_oct[full_bytes] & mask)
                    } else {
                        true
                    }
                }
                _ => false,
            })
    }
}

fn endpoint_cookie_bytes(endpoint: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(if endpoint.is_ipv4() { 6 } else { 18 });
    match endpoint.ip() {
        std::net::IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
    }
    out.extend_from_slice(&endpoint.port().to_le_bytes());
    out
}

fn create_reuseport_socket_groups(
    port: u16,
    count: usize,
    socket_buffer_bytes: usize,
) -> io::Result<(Vec<UdpSocket>, Vec<UdpSocket>)> {
    let v4_result =
        create_reuseport_sockets(socket2::Domain::IPV4, port, count, socket_buffer_bytes);
    let (v4, actual_port) = match v4_result {
        Ok(pair) => pair,
        Err(_) => {
            let (v6, _) =
                create_reuseport_sockets(socket2::Domain::IPV6, port, count, socket_buffer_bytes)?;
            return Ok((Vec::new(), v6));
        }
    };
    let v6 = create_reuseport_sockets(
        socket2::Domain::IPV6,
        actual_port,
        count,
        socket_buffer_bytes,
    )
    .map(|pair| pair.0)
    .unwrap_or_default();
    Ok((v4, v6))
}

fn create_reuseport_sockets(
    domain: socket2::Domain,
    port: u16,
    count: usize,
    socket_buffer_bytes: usize,
) -> io::Result<(Vec<UdpSocket>, u16)> {
    let mut sockets = Vec::with_capacity(count);
    let mut bind_port = port;
    for _ in 0..count.max(1) {
        let sock =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        sock.set_reuse_port(true)?;
        let _ = sock.set_recv_buffer_size(socket_buffer_bytes);
        let _ = sock.set_send_buffer_size(socket_buffer_bytes);
        if domain == socket2::Domain::IPV6 {
            let _ = sock.set_only_v6(true);
        }
        let addr = if domain == socket2::Domain::IPV4 {
            SocketAddr::from(([0, 0, 0, 0], bind_port))
        } else {
            SocketAddr::from(([0u16; 8], bind_port))
        };
        sock.bind(&socket2::SockAddr::from(addr))?;
        if bind_port == 0 {
            bind_port = sock
                .local_addr()?
                .as_socket()
                .map(|addr| addr.port())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UDP socket has no socket address",
                    )
                })?;
        }
        let std_socket: std::net::UdpSocket = sock.into();
        let async_socket = Async::new(std_socket)?;
        sockets.push(async_socket.into());
    }
    Ok((sockets, bind_port))
}
