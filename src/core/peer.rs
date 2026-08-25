use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use log::{debug, error, info, warn};
use parking_lot::{RwLock, Mutex};
use rand::rngs::OsRng;
use rand::Rng;
use rand::RngCore;
use smol::channel::{bounded, Receiver, Sender, TrySendError};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};

use crate::core::config::PeerConfig;
use crate::core::cryptography::*;
use crate::core::device::TunDevice;
use crate::core::message::*;
use crate::core::node::Node;
use crate::core::noise::*;
use crate::core::utils::*;

#[cfg(feature = "amnezia")]
use crate::core::amnezia::AwgKind;

pub const REKEY_AFTER_TIME_MS: i64 = 120_000;
pub const REJECT_AFTER_TIME_MS: i64 = 180_000;
pub const REKEY_ATTEMPT_TIME_MS: i64 = 90_000;
pub const REKEY_TIMEOUT_MS: i64 = 5_000;
pub const KEEPALIVE_TIMEOUT_MS: i64 = 10_000;
pub const MAX_QUEUE_SIZE: usize = 1024;
#[cfg(feature = "amnezia")]
const DEFAULT_AWG_UDP_WINDOW: usize = 500;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_millis() as i64
}

pub struct KeyPair {
    pub send_key: Key,
    pub recv_key: Key,
    pub remote_index: u32,
    pub local_index: u32,
    pub created_at: i64,
    pub tx_nonce: AtomicU64,
    pub rx_replay_filter: ReplayFilter,
    pub last_packet_sent_timestamp: AtomicI64,
}

impl KeyPair {
    #[inline]
    pub fn reserve_nonce(&self) -> u64 {
        self.tx_nonce.fetch_add(1, Ordering::SeqCst)
    }

    pub async fn encrypt_data_with_nonce(&self, packet: Bytes, nonce: u64) -> Option<DataMessage> {
        let key = self.send_key.clone();

        let encrypted = crypto_data_async(move || {
            chacha20_poly1305_encrypt(&key, nonce, &packet, &[])
        }).await?;

        self.last_packet_sent_timestamp.store(now_ms(), Ordering::SeqCst);
        Some(DataMessage {
            receiver_index: self.remote_index,
            counter: nonce,
            encrypted_data: encrypted,
            wire_header: 4,
        })
    }

    pub async fn encrypt_data_owned(&self, packet: Bytes) -> Option<DataMessage> {
        let nonce = self.reserve_nonce();
        self.encrypt_data_with_nonce(packet, nonce).await
    }

    pub async fn encrypt_data(&self, packet: &[u8]) -> Option<DataMessage> {
        self.encrypt_data_owned(Bytes::copy_from_slice(packet)).await
    }

    pub async fn decrypt_data(&self, message: DataMessage) -> Option<Bytes> {
        if !self.rx_replay_filter.check(message.counter) {
            return None;
        }

        let key = self.recv_key.clone();
        let counter = message.counter;
        let data = message.encrypted_data;

        // crypto_async → rayon pool
        let decrypted = crypto_data_async(move || {
            chacha20_poly1305_decrypt(&key, counter, &data, &[])
        }).await?;

        if !self.rx_replay_filter.commit(counter) {
            return None;
        }

        Some(decrypted)
    }
}

// Replay filter. `check` is read-only; `commit` mutates only after AEAD auth.
pub struct ReplayFilter {
    max_seq: AtomicI64,
    window: RwLock<bitvec::prelude::BitVec<u8, bitvec::prelude::Lsb0>>,
}

impl ReplayFilter {
    pub fn new() -> Self {
        Self {
            max_seq: AtomicI64::new(-1),
            window: RwLock::new(bitvec::bitvec![u8, bitvec::prelude::Lsb0; 0; WINDOW_SIZE]),
        }
    }

    pub fn check(&self, seq: u64) -> bool {
        if seq > i64::MAX as u64 {
            return false;
        }

        let seq_i64 = seq as i64;
        let guard = self.window.read();
        let max = self.max_seq.load(Ordering::SeqCst);

        if seq_i64 > max {
            return true;
        }

        let diff = max - seq_i64;
        if diff >= WINDOW_SIZE as i64 {
            return false;
        }

        let idx = (seq % WINDOW_SIZE as u64) as usize;
        guard.get(idx).as_deref() != Some(&true)
    }

    pub fn commit(&self, seq: u64) -> bool {
        if seq > i64::MAX as u64 {
            return false;
        }

        let seq_i64 = seq as i64;
        let mut guard = self.window.write();
        let max = self.max_seq.load(Ordering::SeqCst);

        if seq_i64 > max {
            let diff = seq_i64 - max;
            if diff >= WINDOW_SIZE as i64 {
                guard.fill(false);
            } else {
                for i in 1..=diff {
                    let idx = ((max + i) % WINDOW_SIZE as i64) as usize;
                    guard.set(idx, false);
                }
            }
            self.max_seq.store(seq_i64, Ordering::SeqCst);
            let idx = (seq % WINDOW_SIZE as u64) as usize;
            guard.set(idx, true);
            true
        } else {
            let diff = max - seq_i64;
            if diff >= WINDOW_SIZE as i64 { return false; }
            let idx = (seq % WINDOW_SIZE as u64) as usize;
            if guard.get(idx).as_deref() == Some(&true) { return false; }
            guard.set(idx, true);
            true
        }
    }
}

pub struct Peer<D: TunDevice + 'static> {
    pub public_key: Key,
    pub current_endpoint: RwLock<Option<SocketAddr>>,           // 
    pub(crate) current_key_pair: ArcSwap<Option<Arc<KeyPair>>>,
    pub(crate) next_key_pair: ArcSwap<Option<Arc<KeyPair>>>,
    handshake_secrets: RwLock<Option<HandshakeSecrets>>,        // 
    last_initiation_message: RwLock<Option<HandshakeInitiationMessage>>,
    latest_remote_initiation_timestamp: RwLock<Option<Bytes>>,
    last_handshake_sent_timestamp: AtomicI64,
    is_handshake_in_progress: AtomicBool,
    handshake_attempts: AtomicU32,
    max_handshake_attempts: u32,
    infinite_handshakes: bool,
    stopped: AtomicBool,

    // Two channels: handshake (priority) + regular mailbox
    handshake_tx: Sender<HandshakeEvent>,
    mailbox: Sender<PeerEvent>,
    outbound_queue: Sender<Bytes>,
    timer_wake: Sender<()>,
    packet_queue: Mutex<VecDeque<Bytes>>,

    node: Arc<Node<D>>,
    pub peer_config: PeerConfig,
    last_activity: AtomicI64,
    keepalive_timeout_ms: i64,
    rekey_after_time_ms: i64,
    rekey_timeout_ms: i64,
    reject_after_time_ms: i64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub last_handshake_time: AtomicI64,
    last_packet_received_timestamp: AtomicI64,
    noise: Noise,
    #[cfg(feature = "amnezia")]
    udp_window: AtomicU64,
}

fn configured_max_handshake_attempts(value: &str) -> u32 {
    // 0 means infinite. For a range, use its upper bound as the hard safety cap.
    //TODO: Shall it be default??
    value
        .split_once('-')
        .map(|(_, max)| max.trim())
        .unwrap_or(value.trim())
        .parse::<u32>()
        .unwrap_or(0)
}

fn sample_seconds_ms(value: &str, default_secs: u32) -> i64 {
    let (min, max) = if let Some((a, b)) = value.split_once('-') {
        match (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
            (Ok(min), Ok(max)) => (min, max),
            _ => (default_secs, default_secs),
        }
    } else {
        let v = value.trim().parse::<u32>().unwrap_or(default_secs);
        (v, v)
    };
    let secs = if min >= max { min } else { OsRng.gen_range(min..=max) };
    secs as i64 * 1000
}

fn sample_persistent_keepalive_ms(config: &PeerConfig) -> i64 {
    if let Some(range) = config.persistent_keepalive_range.as_deref() {
        return sample_seconds_ms(range, 0);
    }
    config.persistent_keepalive.unwrap_or(0) as i64 * 1000
}

impl<D: TunDevice + 'static> PartialEq for Peer<D> {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

// notTODO: Prioritise regular traffic??
//mmm, maybe this is bad idea, ROLL BACK
// Events — separated into handshake (priority) and regular
pub enum HandshakeEvent {
    VerifiedInitiation(HandshakeInitiationMessage, HandshakeState, SocketAddr),
    InboundInitiation(HandshakeInitiationMessage, SocketAddr),
    InboundResponse(HandshakeResponseMessage, SocketAddr),
    CookieReply(CookieReplyMessage),
    InitHandshake,
}

pub enum PeerEvent {
    Data(DataMessage, SocketAddr),
    Tick,
}

impl<D: TunDevice + 'static> Peer<D> {
    pub fn new(node: Arc<Node<D>>, peer_config: PeerConfig) -> Arc<Self> {
        let remote_public = Key::from_base64(&peer_config.public_key);
        let psk = peer_config.preshared_key.as_ref().map(|s| Key::from_base64(s));
        let noise = Noise::new(node.server_private_key.clone(), remote_public.clone(), psk);

        let (handshake_tx, handshake_rx) = bounded(64);   // priority channel
        let (mailbox_tx, mailbox_rx) = bounded(1024);
        let (outbound_tx, outbound_rx) = bounded::<Bytes>(2048);
        let (timer_wake_tx, timer_wake_rx) = bounded::<()>(1);
        let keepalive_timeout = sample_persistent_keepalive_ms(&peer_config);
        let rekey_after_time_ms = sample_seconds_ms(&node.iface_config.rekey_after_time, 120);
        let rekey_timeout_ms = sample_seconds_ms(&node.iface_config.rekey_timeout, 5);
        let reject_after_time_ms = sample_seconds_ms(&node.iface_config.reject_after_time, 180);

        let peer = Arc::new(Self {
            public_key: remote_public,
            current_endpoint: RwLock::new(peer_config.endpoint),
            current_key_pair: ArcSwap::from_pointee(None),
            next_key_pair: ArcSwap::from_pointee(None),
            handshake_secrets: RwLock::new(None),
            last_initiation_message: RwLock::new(None),
            latest_remote_initiation_timestamp: RwLock::new(None),
            last_handshake_sent_timestamp: AtomicI64::new(0),
            is_handshake_in_progress: AtomicBool::new(false),
            handshake_attempts: AtomicU32::new(0),
            max_handshake_attempts: configured_max_handshake_attempts(&node.iface_config.max_handshake_attempts),
            infinite_handshakes: node.iface_config.infinite_handshakes,
            stopped: AtomicBool::new(false),
            handshake_tx,
            mailbox: mailbox_tx,
            outbound_queue: outbound_tx,
            timer_wake: timer_wake_tx,
            packet_queue: Mutex::new(VecDeque::with_capacity(MAX_QUEUE_SIZE)),
            node,
            peer_config: peer_config.clone(),
            last_activity: AtomicI64::new(now_ms()),
            keepalive_timeout_ms: keepalive_timeout,
            rekey_after_time_ms,
            rekey_timeout_ms,
            reject_after_time_ms,
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            last_handshake_time: AtomicI64::new(0),
            last_packet_received_timestamp: AtomicI64::new(0),
            noise,
            #[cfg(feature = "amnezia")]
            udp_window: AtomicU64::new(DEFAULT_AWG_UDP_WINDOW as u64),
        });

        let peer_clone = peer.clone();
        smol::spawn(async move { peer_clone.actor_loop(handshake_rx, mailbox_rx).await }).detach();

        let peer_clone = peer.clone();
        smol::spawn(async move { peer_clone.outbound_loop(outbound_rx).await }).detach();

        let peer_clone = peer.clone();
        smol::spawn(async move { peer_clone.timer_loop(timer_wake_rx).await }).detach();

        peer
    }

    pub fn start_initial_handshake(&self) {
        if self.peer_config.endpoint.is_some() && !self.stopped.load(Ordering::Relaxed) {
            let _ = self.handshake_tx.try_send(HandshakeEvent::InitHandshake);
            self.wake_timer();
        }
    }

    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.handshake_tx.close();
        self.mailbox.close();
        self.outbound_queue.close();
        self.timer_wake.close();
        self.current_key_pair.store(Arc::new(None));
        self.next_key_pair.store(Arc::new(None));
        self.handshake_secrets.write().take();
        self.packet_queue.lock().clear();
    }

    // =========================================================================
    // Public dispatch methods — called from node.rs
    // =========================================================================

    #[cfg(feature = "amnezia")]
    pub fn observe_udp_size(&self, size: usize) {
        let size = size as u64;
        let mut current = self.udp_window.load(Ordering::Relaxed);
        while size > current {
            match self.udp_window.compare_exchange_weak(
                current,
                size,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Called for UDP messages from node.rs.
    pub fn on_udp_packet(&self, message: Message, sender: SocketAddr) {
        if self.stopped.load(Ordering::Relaxed) { return; }
        match message {
            // Handshake messages go to the priority channel with bounded wait.
            Message::HandshakeInitiation(m) => {
                self.enqueue_handshake_event(
                    HandshakeEvent::InboundInitiation(m, sender),
                    "inbound initiation",
                );
            }
            Message::HandshakeResponse(m) => {
                self.enqueue_handshake_event(
                    HandshakeEvent::InboundResponse(m, sender),
                    "handshake response",
                );
            }
            Message::CookieReply(m) => {
                self.enqueue_handshake_event(
                    HandshakeEvent::CookieReply(m),
                    "cookie reply",
                );
            }
            //use index, instead of ip
            Message::Data(m) => {
                let _ = self.mailbox.try_send(PeerEvent::Data(m, sender));
            }
        }
    }

    fn enqueue_handshake_event(&self, event: HandshakeEvent, label: &'static str) {
        match self.handshake_tx.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                debug!("Handshake channel full, dropping {}", label);
            }
            Err(TrySendError::Closed(_)) => {
                warn!("Handshake channel closed, dropping {}", label);
            }
        }
    }

    async fn send_handshake_event_with_timeout(
        tx: Sender<HandshakeEvent>,
        event: HandshakeEvent,
        label: &'static str,
        timeout_ms: u64,
    ) {
        let send_fut = tx.send(event);
        let timeout = smol::Timer::after(Duration::from_millis(timeout_ms));
        smol::future::or(
            async {
                if send_fut.await.is_err() {
                    warn!("Handshake channel closed, dropping {}", label);
                }
            },
            async {
                timeout.await;
                warn!("Handshake channel full, dropping {}", label);
            },
        ).await;
    }

    /// Server-side verified initiation — send with timeout, NOT try_send.
    pub async fn on_verified_initiation(
        &self,
        msg: HandshakeInitiationMessage,
        pre_state: HandshakeState,
        sender: SocketAddr,
    ) {
        let event = HandshakeEvent::VerifiedInitiation(msg, pre_state, sender);
        Self::send_handshake_event_with_timeout(
            self.handshake_tx.clone(),
            event,
            "verified initiation",
            200,
        ).await;
    }

    pub fn on_tun_packet(&self, packet: Bytes) {
        if self.stopped.load(Ordering::Relaxed) { return; }
        if self.outbound_queue.try_send(packet).is_err() {
            debug!("Outbound queue full, packet dropped");
        }
    }

    pub async fn tick_async(&self) {
        let send_fut = self.mailbox.send(PeerEvent::Tick);
        let timeout = smol::Timer::after(Duration::from_millis(100));
        smol::future::or(
            async { let _ = send_fut.await; },
            async { timeout.await; },
        ).await;
    }

    /// Check if this peer has an active key pair using the given session ID.
    /// Used by the session cleanup sweeper in node.rs.
    pub fn has_active_session(&self, session_id: u32) -> bool {
        if let Some(kp) = (**self.current_key_pair.load()).as_ref() {
            if kp.local_index == session_id { return true; }
        }
        if let Some(kp) = (**self.next_key_pair.load()).as_ref() {
            if kp.local_index == session_id { return true; }
        }
        // Also check pending handshake secrets
        if let Some(secrets) = self.handshake_secrets.read().as_ref() {
            if secrets.local_index == session_id { return true; }
        }
        false
    }

    // UTILS

    fn update_endpoint(&self, sender: SocketAddr) {
        let mut guard = self.current_endpoint.write(); // parking_lot — never poisons
        if *guard != Some(sender) {
            info!("Peer Roaming: Endpoint updated to {}", sender);
            *guard = Some(sender);
            drop(guard);
            self.wake_timer();
        }
    }

    pub fn queue_packet(&self, packet: Bytes) {
        let mut queue = self.packet_queue.lock(); // parking_lot — never poisons
        if queue.len() >= MAX_QUEUE_SIZE {
            queue.pop_front();
        }
        queue.push_back(packet);
    }

    pub async fn flush_queue(&self) {
        let packets: Vec<Bytes> = {
            let mut queue = self.packet_queue.lock();
            if queue.is_empty() { return; }
            queue.drain(..).collect()
        };

        for packet in packets {
            match self.outbound_queue.try_send(packet) {
                Ok(()) => {}
                Err(TrySendError::Full(packet)) => {
                    self.queue_packet(packet);
                    break;
                }
                Err(TrySendError::Closed(_)) => break,
            }
        }
    }

    fn wake_timer(&self) {
        let _ = self.timer_wake.try_send(());
    }

    fn next_timer_delay(&self) -> Duration {
        let now = now_ms();
        let mut next_ms = 60_000i64;
        let endpoint_known = self.current_endpoint.read().is_some();
        let last_hs = self.last_handshake_sent_timestamp.load(Ordering::Relaxed);

        if endpoint_known {
            if self.is_handshake_in_progress.load(Ordering::Relaxed) {
                next_ms = next_ms.min((last_hs + self.rekey_timeout_ms - now).max(0));
            } else if (**self.current_key_pair.load()).is_none() {
                next_ms = next_ms.min((last_hs + self.rekey_timeout_ms - now).max(0));
            }
        }

        if let Some(kp) = (**self.current_key_pair.load()).clone() {
            next_ms = next_ms.min((kp.created_at + self.rekey_after_time_ms - now).max(0));
            next_ms = next_ms.min((kp.created_at + self.reject_after_time_ms - now).max(0));
            if self.keepalive_timeout_ms > 0 && endpoint_known {
                let last_sent = kp.last_packet_sent_timestamp.load(Ordering::Relaxed);
                let keepalive_base = if last_sent > 0 { last_sent } else { kp.created_at };
                next_ms = next_ms.min((keepalive_base + self.keepalive_timeout_ms - now).max(0));
            }
        }

        Duration::from_millis(next_ms.clamp(10, 60_000) as u64)
    }

    async fn timer_loop(&self, wake_rx: Receiver<()>) {
        while !self.stopped.load(Ordering::Relaxed) {
            let delay = self.next_timer_delay();
            let woke = smol::future::or(
                async {
                    smol::Timer::after(delay).await;
                    false
                },
                async {
                    let _ = wake_rx.recv().await;
                    true
                },
            ).await;
            if self.stopped.load(Ordering::Relaxed) { break; }
            if woke {
                continue;
            }
            match self.mailbox.try_send(PeerEvent::Tick) {
                Ok(()) | Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Closed(_)) => break,
            }
        }
    }

    async fn actor_loop(&self, hs_rx: Receiver<HandshakeEvent>, mail_rx: Receiver<PeerEvent>) {
        loop {
            // Phase 1: drain all pending handshake events (priority)
            while let Ok(event) = hs_rx.try_recv() {
                if let Err(e) = self.handle_handshake_event(event).await {
                    error!("Peer handshake error: {}", e);
                }
            }

            // Phase 2: wait for either a handshake event OR a mailbox event
            let result = smol::future::or(
                async {
                    let event = hs_rx.recv().await.ok()?;
                    Some(ActorWork::Handshake(event))
                },
                async {
                    let event = mail_rx.recv().await.ok()?;
                    Some(ActorWork::Regular(event))
                },
            ).await;

            match result {
                Some(ActorWork::Handshake(event)) => {
                    if let Err(e) = self.handle_handshake_event(event).await {
                        error!("Peer handshake error: {}", e);
                    }
                }
                Some(ActorWork::Regular(event)) => {
                    if let Err(e) = self.handle_regular_event(event).await {
                        error!("Peer actor error: {}", e);
                    }
                }
                None => break, // both channels closed
            }
        }
    }

    async fn handle_handshake_event(&self, event: HandshakeEvent) -> Result<(), Box<dyn std::error::Error>> {
        match event {
            HandshakeEvent::VerifiedInitiation(msg, state, sender) => {
                self.handle_verified_initiation(msg, state, sender).await
            }
            HandshakeEvent::InboundInitiation(msg, sender) => {
                self.on_handshake_initiation_legacy(msg, sender).await
            }
            HandshakeEvent::InboundResponse(msg, sender) => {
                self.on_handshake_response(msg, sender).await
            }
            HandshakeEvent::CookieReply(msg) => {
                self.on_cookie_reply(msg).await
            }
            HandshakeEvent::InitHandshake => {
                self.initiate_handshake().await;
                Ok(())
            }
        }
    }

    async fn handle_regular_event(&self, event: PeerEvent) -> Result<(), Box<dyn std::error::Error>> {
        match event {
            PeerEvent::Data(msg, sender) => self.on_data_message(msg, sender).await,
            PeerEvent::Tick => self.handle_tick_internal().await,
        }
    }

    async fn outbound_loop(&self, rx: Receiver<Bytes>) {
        type Completion = (u64, Option<DataMessage>, SocketAddr, usize);
        enum Work {
            Packet(Option<Bytes>),
            Completion(Option<Completion>),
        }

        let max_in_flight = data_crypto_parallelism().clamp(2, 16);
        let (done_tx, done_rx) = bounded::<Completion>(max_in_flight);
        let mut in_flight = 0usize;
        let mut dispatch_seq = 0u64;
        let mut send_seq = 0u64;
        let mut reorder: BTreeMap<u64, (Option<DataMessage>, SocketAddr, usize)> = BTreeMap::new();
        let mut input_closed = false;
        let mut last_handshake_check = 0i64;

        loop {
            while let Some((msg, target, original_len)) = reorder.remove(&send_seq) {
                if let Some(msg) = msg {
                    self.tx_bytes.fetch_add(original_len as u64, Ordering::Relaxed);
                    self.send_data_packet(msg, target).await;
                    self.wake_timer();
                }
                send_seq = send_seq.wrapping_add(1);
                in_flight = in_flight.saturating_sub(1);
            }

            if input_closed && in_flight == 0 {
                break;
            }

            let work = if in_flight >= max_in_flight || input_closed {
                Work::Completion(done_rx.recv().await.ok())
            } else if in_flight == 0 {
                Work::Packet(rx.recv().await.ok())
            } else {
                smol::future::or(
                    async { Work::Completion(done_rx.recv().await.ok()) },
                    async { Work::Packet(rx.recv().await.ok()) },
                ).await
            };

            match work {
                Work::Completion(Some((seq, msg, target, original_len))) => {
                    reorder.insert(seq, (msg, target, original_len));
                }
                Work::Completion(None) => {
                    if input_closed { break; }
                }
                Work::Packet(None) => {
                    input_closed = true;
                }
                Work::Packet(Some(packet)) => {
                    let now = now_ms();
                    if now - last_handshake_check > 1000 {
                        if self.should_initiate_handshake() {
                            Self::send_handshake_event_with_timeout(
                                self.handshake_tx.clone(),
                                HandshakeEvent::InitHandshake,
                                "init handshake",
                                100,
                            ).await;
                        }
                        last_handshake_check = now;
                    }

                    let current_kp = (**self.current_key_pair.load()).clone();
                    let endpoint = *self.current_endpoint.read();
                    let (Some(kp), Some(target)) = (current_kp, endpoint) else {
                        self.queue_packet(packet);
                        continue;
                    };

                    let seq = dispatch_seq;
                    dispatch_seq = dispatch_seq.wrapping_add(1);
                    let original_len = packet.len();
                    #[cfg(feature = "amnezia")]
                    let packet = self.node.amnezia_config.prepare_transport_plaintext(
                        packet,
                        self.udp_window.load(Ordering::Relaxed) as usize,
                    );
                    let nonce = kp.reserve_nonce();
                    in_flight += 1;
                    let tx = done_tx.clone();
                    smol::spawn(async move {
                        let encrypted = kp.encrypt_data_with_nonce(packet, nonce).await;
                        let _ = tx.send((seq, encrypted, target, original_len)).await;
                    }).detach();
                }
            }
        }
    }

    // ====================== AMNEZIA OBFUSCATION ======================
    // SCREW DPI! NOW 3.1
    #[cfg(feature = "amnezia")]
    async fn send_cps_packets(&self, endpoint: SocketAddr) {
        let am = &self.node.amnezia_config;
        let signatures: [&str; 5] = [&am.i1, &am.i2, &am.i3, &am.i4, &am.i5];
        for sig in signatures {
            if sig.is_empty() { continue; }
            let payload = self.parse_cps_string(sig);
            if !payload.is_empty() {
                let _ = self.node.send_udp_packet(payload.into(), endpoint).await;
            }
        }
    }

    #[cfg(feature = "amnezia")]
    fn parse_cps_string(&self, sig: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chars = sig.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '<' {
                let mut tag = String::new();
                while let Some(&next) = chars.peek() {
                    if next == '>' { chars.next(); break; }
                    tag.push(chars.next().unwrap());
                }
                let tag = tag.trim();
                if tag.starts_with("b ") || tag.starts_with('b') {
                    let hex = tag[1..].trim().trim_start_matches("0x");
                    if let Ok(bytes) = (0..hex.len()).step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i+2], 16))
                        .collect::<Result<Vec<u8>, _>>() {
                        out.extend(bytes);
                    }
                } else if tag == "c" {
                    let c_val = self.node.cps_counter.fetch_add(1, Ordering::Relaxed);
                    out.extend_from_slice(&c_val.to_be_bytes());
                } else if tag == "t" {
                    let t_val = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as u32;
                    out.extend_from_slice(&t_val.to_be_bytes());
                } else if tag.starts_with("r ") || tag.starts_with('r') {
                    if let Ok(len) = tag[1..].trim().parse::<usize>() {
                        let mut rnd = vec![0u8; len.min(1000)];
                        OsRng.fill_bytes(&mut rnd);
                        out.extend(rnd);
                    }
                } else if tag.starts_with("rc ") || tag == "rc" {
                    let len = tag.trim_start_matches("rc").trim().parse::<usize>().unwrap_or(10).min(1000);
                    let alphanum = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                    for _ in 0..len {
                        let idx = OsRng.gen_range(0..alphanum.len());
                        out.push(alphanum[idx]);
                    }
                } else if tag.starts_with("rd ") || tag == "rd" {
                    let len = tag.trim_start_matches("rd").trim().parse::<usize>().unwrap_or(10).min(1000);
                    for _ in 0..len {
                        let digit = OsRng.gen_range(b'0'..=b'9');
                        out.push(digit);
                    }
                }
            }
        }
        out
    }

    #[cfg(feature = "amnezia")]
    async fn send_junk_packets(&self, endpoint: SocketAddr) {
        let am = &self.node.amnezia_config;
        for _ in 0..am.jc {
            let len = if am.jmin == am.jmax { am.jmin } else { OsRng.gen_range(am.jmin..=am.jmax) };
            let mut junk = vec![0u8; len];
            OsRng.fill_bytes(&mut junk);
            let _ = self.node.send_udp_packet(junk.into(), endpoint).await;
        }
    }

    #[cfg(feature = "amnezia")]
    async fn send_awg_message(&self, kind: AwgKind, payload: Bytes, target: SocketAddr) {
        let window = self.udp_window.load(Ordering::Relaxed) as usize;
        let packet = self.node.amnezia_config.encode(kind, payload, window);
        self.observe_udp_size(packet.len());
        self.node.send_udp_packet(packet, target).await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_handshake_initiation(&self, msg: HandshakeInitiationMessage, endpoint: SocketAddr) {
        self.send_awg_message(AwgKind::Initiation, msg.to_bytes(), endpoint).await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_handshake_response(&self, msg: HandshakeResponseMessage, endpoint: SocketAddr) {
        self.send_awg_message(AwgKind::Response, msg.to_bytes(), endpoint).await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_cookie(&self, mut msg: CookieReplyMessage, endpoint: SocketAddr) {
        if msg.wire_header == 3 {
            msg.wire_header = self.node.amnezia_config.random_header(&self.node.amnezia_config.h3);
        }
        self.send_awg_message(AwgKind::Cookie, msg.to_bytes(), endpoint).await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_data(&self, mut msg: DataMessage, target: SocketAddr) {
        msg.wire_header = self.node.amnezia_config.random_header(&self.node.amnezia_config.h4);
        self.send_awg_message(AwgKind::Transport, msg.to_bytes(), target).await;
    }

    async fn send_data_packet(&self, msg: DataMessage, target: SocketAddr) {
        #[cfg(not(feature = "amnezia"))]
        { self.node.send_udp_packet(msg.to_bytes(), target).await; }
        #[cfg(feature = "amnezia")]
        { self.send_obfuscated_data(msg, target).await; }
    }

    // HANDSHAKE LOGIC 
    // TODO: TEST ML-KEM
    // TODO 2: Implement same mechanic on Kotlin APP on success

    #[cfg(feature = "pqc")]
    async fn mix_responder_pqc(
        &self,
        msg: &HandshakeInitiationMessage,
        state: &mut HandshakeState,
    ) -> Result<(), crate::core::pqc::PqcError> {
        use crate::core::pqc::{
            ciphertext_from_extension, decapsulate_ml512, decapsulate_ml768,
            MLKEM512_CIPHERTEXT_LEN, MLKEM768_CIPHERTEXT_LEN,
        };

        let (ciphertext, shared) = if self.peer_config.mlkem512_public_key.is_some() {
            let private_key = self
                .node
                .iface_config
                .mlkem512_private_key
                .clone()
                .ok_or(crate::core::pqc::PqcError::InvalidKey)?;
            let ciphertext = ciphertext_from_extension(&msg.extension, MLKEM512_CIPHERTEXT_LEN)?;
            let ct_for_crypto = ciphertext.clone();
            let shared = crypto_control_async(move || decapsulate_ml512(&private_key, &ct_for_crypto)).await?;
            (ciphertext, shared)
        } else if self.peer_config.mlkem768_public_key.is_some() {
            let private_key = self
                .node
                .iface_config
                .mlkem768_private_key
                .clone()
                .ok_or(crate::core::pqc::PqcError::InvalidKey)?;
            let ciphertext = ciphertext_from_extension(&msg.extension, MLKEM768_CIPHERTEXT_LEN)?;
            let ct_for_crypto = ciphertext.clone();
            let shared = crypto_control_async(move || decapsulate_ml768(&private_key, &ct_for_crypto)).await?;
            (ciphertext, shared)
        } else {
            return Ok(());
        };

        state.hash = hash(&[&state.hash[..], b"ML-KEM", &ciphertext]);
        state.chaining_key = kdf1(&state.chaining_key, &shared);
        Ok(())
    }

    #[cfg(not(feature = "pqc"))]
    async fn mix_responder_pqc(
        &self,
        _msg: &HandshakeInitiationMessage,
        _state: &mut HandshakeState,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn handle_verified_initiation(
        &self,
        msg: HandshakeInitiationMessage,
        state: HandshakeState,
        sender: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mac1_key = hash(&[LABEL_MAC1, &self.node.server_public_key.0]);
        if !constant_time_equals(&mac(&mac1_key, &[&msg.bytes_for_macs()]), &msg.mac1) {
            return Ok(());
        }

        if self.is_handshake_in_progress.load(Ordering::SeqCst) {
            if self.node.server_public_key.0.as_ref() > self.public_key.0.as_ref() {
                info!("Handshake Collision: accepting theirs.");
                self.is_handshake_in_progress.store(false, Ordering::SeqCst);
            } else {
                return Ok(());
            }
        }

        if !self.node.iface_config.disable_cookies && self.node.is_under_load() {
            let address = sender.to_string();
            if !self.node.cookie_generator.consume_cookie(&msg, address.as_bytes()) {
                if let Some(reply) = self.node.cookie_generator.create_cookie_reply(&msg, address.as_bytes()) {
                    self.send_cookie_reply(reply, sender).await;
                }
                return Ok(());
            }
        }

        // timestamp decrypt on crypto_async (rayon), not smol::unblock
        let server_private = self.node.server_private_key.clone();
        let peer_public = self.public_key.clone();
        let ck = state.chaining_key.clone();
        let hs = state.hash.clone();
        let enc_ts = msg.encrypted_timestamp.clone();

        let ts_result = crypto_async(move || -> Option<(Bytes, Bytes, Bytes)> {
            let shared2 = x25519(&server_private, &peer_public);
            let (ck2, key2) = kdf2(&ck, &shared2);
            let timestamp = chacha20_poly1305_decrypt(&key2, 0, &enc_ts, &hs)?;
            let new_hs = hash(&[&hs[..], &enc_ts]);
            Some((ck2, new_hs, timestamp))
        }).await;

        let Some((final_ck, final_hs, timestamp)) = ts_result else {
            warn!("Timestamp decrypt failed from {}", sender);
            return Ok(());
        };
        if !self.accept_remote_timestamp(&timestamp) {
            warn!("Rejected replayed handshake initiation from {}", sender);
            return Ok(());
        }

        let mut final_state = HandshakeState { chaining_key: final_ck, hash: final_hs };
        if let Err(e) = self.mix_responder_pqc(&msg, &mut final_state).await {
            warn!("PQC-Error from {}: {}", sender, e);
            return Ok(());
        }
        self.update_endpoint(sender);
        self.send_handshake_response_from_state(&final_state, &msg, sender).await?;
        Ok(())
    }

    async fn on_handshake_initiation_legacy(&self, msg: HandshakeInitiationMessage, sender: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        let mac1_key = hash(&[LABEL_MAC1, &self.node.server_public_key.0]);
        if !constant_time_equals(&mac(&mac1_key, &[&msg.bytes_for_macs()]), &msg.mac1) {
            return Ok(());
        }

        self.node.record_handshake();

        if self.is_handshake_in_progress.load(Ordering::SeqCst) {
            if self.node.server_public_key.0.as_ref() > self.public_key.0.as_ref() {
                info!("Handshake Collision: accepting theirs.");
                self.is_handshake_in_progress.store(false, Ordering::SeqCst);
            } else {
                return Ok(());
            }
        }

        if !self.node.iface_config.disable_cookies && self.node.is_under_load() {
            let address = sender.to_string();
            if !self.node.cookie_generator.consume_cookie(&msg, address.as_bytes()) {
                if let Some(reply) = self.node.cookie_generator.create_cookie_reply(&msg, address.as_bytes()) {
                    self.send_cookie_reply(reply, sender).await;
                }
                return Ok(());
            }
        }

        let (state, err) = self.validate_and_decrypt_initiation(&msg);
        if let Some(state) = state {
            self.update_endpoint(sender);
            self.send_handshake_response_from_state(&state, &msg, sender).await?;
        } else {
            warn!("Invalid initiation from {}: {}", sender, err.unwrap_or("unknown".to_string()));
        }
        Ok(())
    }

    fn validate_and_decrypt_initiation(&self, msg: &HandshakeInitiationMessage) -> (Option<HandshakeState>, Option<String>) {
        let mut state = HandshakeState::new(hash(&[PROTOCOL_NAME]), hash(&[&hash(&[PROTOCOL_NAME])[..], IDENTIFIER]));
        state.mix_hash(&self.node.server_public_key.0);
        state.mix_hash(&msg.unencrypted_ephemeral.0);
        state.chaining_key = kdf1(&state.chaining_key, &msg.unencrypted_ephemeral.0);
        let shared1 = x25519(&self.node.server_private_key, &msg.unencrypted_ephemeral);
        let (ck1, key1) = kdf2(&state.chaining_key, &shared1);
        state.chaining_key = ck1;
        let decrypted_static = chacha20_poly1305_decrypt(&key1, 0, &msg.encrypted_static, &state.hash);
        if let Some(dec) = decrypted_static {
            if !constant_time_equals(&dec, &self.public_key.0) { return (None, Some("Wrong static key".to_string())); }
            state.mix_hash(&msg.encrypted_static);
            let shared2 = x25519(&self.node.server_private_key, &self.public_key);
            let (ck2, key2) = kdf2(&state.chaining_key, &shared2);
            state.chaining_key = ck2;
            let timestamp = chacha20_poly1305_decrypt(&key2, 0, &msg.encrypted_timestamp, &state.hash);
            let Some(timestamp) = timestamp else { return (None, Some("Decryption failed (Timestamp)".to_string())); };
            if !self.accept_remote_timestamp(&timestamp) { return (None, Some("Replayed initiation timestamp".to_string())); }
            state.mix_hash(&msg.encrypted_timestamp);
            (Some(state), None)
        } else {
            (None, Some("Decryption failed (Static)".to_string()))
        }
    }

    async fn send_cookie_reply(&self, msg: CookieReplyMessage, target: SocketAddr) {
        #[cfg(not(feature = "amnezia"))]
        { self.node.send_udp_packet(msg.to_bytes(), target).await; }
        #[cfg(feature = "amnezia")]
        { self.send_obfuscated_cookie(msg, target).await; }
    }

    async fn send_handshake_response_from_state(
        &self,
        state: &HandshakeState,
        msg: &HandshakeInitiationMessage,
        sender: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut ck = state.chaining_key.clone();
        let mut hs = state.hash.clone();

        let (ephemeral_private, ephemeral_public) = generate_keypair();
        hs = hash(&[&hs[..], &ephemeral_public.0]);
        ck = kdf1(&ck, &ephemeral_public.0);

        let shared1 = x25519(&ephemeral_private, &msg.unencrypted_ephemeral);
        ck = kdf1(&ck, &shared1);

        let shared2 = x25519(&ephemeral_private, &self.public_key);
        ck = kdf1(&ck, &shared2);

        let psk = self.noise.preshared_key.as_ref().map(|k| k.0.clone()).unwrap_or(Bytes::from(vec![0; 32]));
        let (ck3, tau, k) = kdf3(&ck, &psk);
        ck = ck3;
        hs = hash(&[&hs[..], &tau.0]);

        let encrypted_nothing = chacha20_poly1305_encrypt(&k, 0, &[], &hs).ok_or("Encryption failed")?;

        let local_index = self.node.find_available_index();
        self.node.register_session(local_index, &self.public_key);

        #[cfg(feature = "amnezia")]
        let wire_header = self.node.amnezia_config.random_header(&self.node.amnezia_config.h2);
        #[cfg(not(feature = "amnezia"))]
        let wire_header = 2u32;

        let mut response = HandshakeResponseMessage {
            sender_index: local_index,
            receiver_index: msg.sender_index,
            unencrypted_ephemeral: ephemeral_public,
            encrypted_nothing: Bytes::from(encrypted_nothing),
            mac1: Bytes::from(vec![0; 16]),
            mac2: Bytes::from(vec![0; 16]),
            wire_header,
        };

        let (recv_key_bytes, send_key) = kdf2(&ck, &Bytes::new());

        let key_pair = KeyPair {
            send_key,
            recv_key: Key(recv_key_bytes),
            remote_index: msg.sender_index,
            local_index,
            created_at: now_ms(),
            tx_nonce: AtomicU64::new(0),
            rx_replay_filter: ReplayFilter::new(),
            last_packet_sent_timestamp: AtomicI64::new(0),
        };

        self.next_key_pair.store(Arc::new(Some(Arc::new(key_pair))));

        let secrets = HandshakeSecrets {
            chaining_key: ck,
            hash: hs,
            ephemeral_private: Key(Bytes::new()),
            local_index,
            remote_ephemeral: Some(msg.unencrypted_ephemeral.clone()),
            remote_index: msg.sender_index,
            remote_static: self.public_key.clone(),
        };

        {
            let mut guard = self.handshake_secrets.write(); // parking_lot — never poisons
            // Clean up old pending session before replacing
            if let Some(old) = guard.as_ref() {
                self.node.remove_session(old.local_index);
            }
            *guard = Some(secrets);
        }

        self.update_handshake_time();

        let mac1_key = hash(&[LABEL_MAC1, &self.public_key.0]);
        response.mac1 = mac(&mac1_key, &[&response.bytes_for_macs()]);

        #[cfg(not(feature = "amnezia"))]
        { self.node.send_udp_packet(response.to_bytes(), sender).await; }
        #[cfg(feature = "amnezia")]
        { self.send_obfuscated_handshake_response(response, sender).await; }

        if (**self.current_key_pair.load()).is_none() {
            self.rotate_keys();
            self.flush_queue().await;
        }
        Ok(())
    }

    async fn on_data_message(&self, msg: DataMessage, sender: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        let current = (**self.current_key_pair.load()).clone();
        let next = (**self.next_key_pair.load()).clone();

        let matching_kp = if let Some(cur) = &current {
            if msg.receiver_index == cur.local_index { Some(cur.clone()) }
            else if let Some(nxt) = &next {
                if msg.receiver_index == nxt.local_index { Some(nxt.clone()) } else { None }
            } else { None }
        } else {
            next.as_ref().filter(|n| msg.receiver_index == n.local_index).cloned()
        };

        if let Some(kp) = matching_kp {
            if let Some(decrypted) = kp.decrypt_data(msg).await {
                self.last_packet_received_timestamp.store(now_ms(), Ordering::Relaxed);
                self.update_endpoint(sender);
                self.wake_timer();
                #[cfg(feature = "amnezia")]
                let decrypted = match self.node.amnezia_config.transport_content_length(&decrypted) {
                    Some(len) => decrypted.slice(..len),
                    None => return Ok(()),
                };
                if !decrypted.is_empty() {
                    self.rx_bytes.fetch_add(decrypted.len() as u64, Ordering::Relaxed);
                    if let Some(source_ip) = IPPacketUtils::get_source_address(&decrypted) {
                        if self.node.validate_packet_source(source_ip, self) {
                            let _ = self.node.device.write(&decrypted).await;
                        }
                    }
                }

                let is_next = next.as_ref().map_or(false, |n| n.local_index == kp.local_index);
                if is_next {
                    if let Some(old) = current { self.node.remove_session(old.local_index); }
                    self.current_key_pair.store(Arc::new(Some(kp)));
                    self.next_key_pair.store(Arc::new(None));
                }
            }
        }
        Ok(())
    }

    fn accept_remote_timestamp(&self, timestamp: &Bytes) -> bool {
        let mut latest = self.latest_remote_initiation_timestamp.write();
        if let Some(previous) = latest.as_ref() {
            if timestamp.as_ref() <= previous.as_ref() {
                return false;
            }
        }
        *latest = Some(timestamp.clone());
        true
    }

    fn update_handshake_time(&self) {
        self.last_handshake_time.store(now_ms(), Ordering::Relaxed);
    }

    async fn initiate_handshake(&self) {
        if self.stopped.load(Ordering::Relaxed) || self.peer_config.endpoint.is_none() { return; }
        if !self.infinite_handshakes && self.max_handshake_attempts > 0 {
            let attempts = self.handshake_attempts.load(Ordering::Relaxed);
            if attempts >= self.max_handshake_attempts {
                debug!("Handshake attempt limit reached for peer {}", self.public_key.to_base64());
                return;
            }
        }

        let target = self.current_endpoint.read().clone(); // parking_lot
        let Some(target) = target else { return; };

        let now = now_ms();
        if self.is_handshake_in_progress.load(Ordering::SeqCst) && (now - self.last_handshake_sent_timestamp.load(Ordering::SeqCst) < self.rekey_timeout_ms) {
            return;
        }

        self.last_handshake_sent_timestamp.store(now, Ordering::SeqCst);
        self.is_handshake_in_progress.store(true, Ordering::SeqCst);
        self.wake_timer();
        if !self.infinite_handshakes {
            self.handshake_attempts.fetch_add(1, Ordering::Relaxed);
        }

        let local_index = self.node.find_available_index();
        self.node.register_session(local_index, &self.public_key);

        let (mut msg, mut secrets) = match self.noise.create_handshake_initiation(local_index) {
            Some(v) => v,
            None => {
                self.is_handshake_in_progress.store(false, Ordering::SeqCst);
                // Clean up the session ID we just registered
                self.node.remove_session(local_index);
                return;
            }
        };

        #[cfg(feature = "pqc")]
        {
            use crate::core::pqc::{encapsulate_ml512, encapsulate_ml768, encode_extension};
            let result = if let Some(public_key) = self.peer_config.mlkem512_public_key.clone() {
                Some(crypto_control_async(move || encapsulate_ml512(&public_key)).await)
            } else if let Some(public_key) = self.peer_config.mlkem768_public_key.clone() {
                Some(crypto_control_async(move || encapsulate_ml768(&public_key)).await)
            } else {
                None
            };
            if let Some(result) = result {
                let (ciphertext, shared) = match result {
                    Ok(value) => value,
                    Err(e) => {
                        warn!("PQC-Error: {}", e);
                        self.is_handshake_in_progress.store(false, Ordering::SeqCst);
                        self.node.remove_session(local_index);
                        return;
                    }
                };
                msg.extension = encode_extension(&ciphertext);
                Noise::mix_pqc(&mut secrets, &ciphertext, &shared);
            }
        }

        #[cfg(feature = "amnezia")]
        { msg.wire_header = self.node.amnezia_config.random_header(&self.node.amnezia_config.h1); }
        #[cfg(not(feature = "amnezia"))]
        { msg.wire_header = 1; }

        let old_pending = self.handshake_secrets.write().replace(secrets);
        if let Some(old) = old_pending {
            self.node.remove_session(old.local_index);
        }

        info!("Sending Handshake Initiation to {}", target);

        let mac1_key = hash(&[LABEL_MAC1, &self.public_key.0]);
        msg.mac1 = mac(&mac1_key, &[&msg.bytes_for_mac1()]);
        *self.last_initiation_message.write() = Some(msg.clone());

        #[cfg(not(feature = "amnezia"))]
        { self.node.send_udp_packet(msg.to_bytes(), target).await; }

        #[cfg(feature = "amnezia")]
        {
            self.send_cps_packets(target).await;
            if self.node.amnezia_config.jc > 0 {
                self.send_junk_packets(target).await;
            }
            self.send_obfuscated_handshake_initiation(msg, target).await;
        }
    }

    fn rotate_keys(&self) {
        if let Some(next) = (**self.next_key_pair.load()).clone() {
            let current = (**self.current_key_pair.load()).clone();
            if let Some(old) = current {
                self.node.remove_session(old.local_index);
            }
            self.current_key_pair.store(Arc::new(Some(next)));
            self.next_key_pair.store(Arc::new(None));
        }
    }

    fn should_initiate_handshake(&self) -> bool {
        if self.peer_config.endpoint.is_none() { return false; }
        if self.is_handshake_in_progress.load(Ordering::SeqCst) { return false; }
        let now = now_ms();
        let elapsed = now - self.last_handshake_sent_timestamp.load(Ordering::SeqCst);
        if elapsed < self.rekey_timeout_ms { return false; }

        let current_kp = (**self.current_key_pair.load()).clone();
        if current_kp.is_none() { return true; }
        let kp = current_kp.unwrap();

        if (now - kp.created_at) > self.rekey_after_time_ms { return true; }
        let last_sent = kp.last_packet_sent_timestamp.load(Ordering::Relaxed);
        let last_rcv = self.last_packet_received_timestamp.load(Ordering::Relaxed);
        if last_sent > 0 && (now - last_sent < 60_000) && (now - last_rcv > REKEY_ATTEMPT_TIME_MS) { return true; }
        false
    }

    fn should_send_keepalive(&self) -> bool {
        if self.keepalive_timeout_ms <= 0 || self.peer_config.endpoint.is_none() { return false; }
        if (**self.current_key_pair.load()).is_none() { return false; }
        let now = now_ms();
        let kp = (**self.current_key_pair.load()).clone().unwrap();
        let elapsed_sent = now - kp.last_packet_sent_timestamp.load(Ordering::SeqCst);
        elapsed_sent > self.keepalive_timeout_ms
    }

    async fn send_keepalive(&self) {
        let current = (**self.current_key_pair.load()).clone();
        let endpoint = self.current_endpoint.read().clone();
        if let (Some(kp), Some(target)) = (current, endpoint) {
            if let Some(enc) = kp.encrypt_data(&[]).await {
                self.send_data_packet(enc, target).await;
            }
        }
    }

    async fn handle_tick_internal(&self) -> Result<(), Box<dyn std::error::Error>> {
        let now = now_ms();

        if self.is_handshake_in_progress.load(Ordering::SeqCst)
            && (now - self.last_handshake_sent_timestamp.load(Ordering::SeqCst) >= self.rekey_timeout_ms)
        {
            debug!("Handshake retry deadline reached");
            self.is_handshake_in_progress.store(false, Ordering::SeqCst);
        }

        let current = (**self.current_key_pair.load()).clone();
        if let Some(kp) = current {
            if (now - kp.created_at) > self.reject_after_time_ms {
                info!("Session expired.");
                self.node.remove_session(kp.local_index);
                self.current_key_pair.store(Arc::new(None));
            }
        }

        if self.should_initiate_handshake() { self.initiate_handshake().await; }
        if self.should_send_keepalive() { self.send_keepalive().await; }

        Ok(())
    }

    async fn on_handshake_response(&self, msg: HandshakeResponseMessage, sender: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        let mac1_key = hash(&[LABEL_MAC1, &self.node.server_public_key.0]);
        if !constant_time_equals(&mac(&mac1_key, &[&msg.bytes_for_macs()]), &msg.mac1) {
            return Ok(());
        }
        let secrets_opt = self.handshake_secrets.read().clone();
        if let Some(secrets) = secrets_opt {
            if let Some(kp) = self.noise.consume_handshake_response(&secrets, &msg) {
                self.update_endpoint(sender);
                info!("Handshake Completed! Session ID: {}", kp.local_index);
                self.node.register_session(kp.local_index, &self.public_key);

                self.next_key_pair.store(Arc::new(Some(Arc::new(kp))));
                self.rotate_keys();
                self.is_handshake_in_progress.store(false, Ordering::SeqCst);
                self.handshake_attempts.store(0, Ordering::Relaxed);
                self.update_handshake_time();
                self.wake_timer();
                self.flush_queue().await;
            }
        }
        Ok(())
    }

    async fn on_cookie_reply(&self, msg: CookieReplyMessage) -> Result<(), Box<dyn std::error::Error>> {
        let last_init = self.last_initiation_message.read().clone();
        let Some(mut last) = last_init else { return Ok(()); };
        if msg.receiver_index != last.sender_index { return Ok(()); }
        let Some(cookie) = self.node.decrypt_cookie(&msg, &last.mac1, &self.public_key) else {
            return Ok(());
        };
        let Some(target) = *self.current_endpoint.read() else { return Ok(()); };

        // A cookie challenge authenticates the already-pending initiation. Reuse
        // the same Noise/PQ transcript and only add MAC2; generating a fresh
        // initiation here wastes crypto and can invalidate the pending response.
        last.mac2 = mac(&cookie, &[&last.bytes_for_mac2()]);
        *self.last_initiation_message.write() = Some(last.clone());
        self.last_handshake_sent_timestamp.store(now_ms(), Ordering::SeqCst);
        self.is_handshake_in_progress.store(true, Ordering::SeqCst);
        self.wake_timer();

        #[cfg(not(feature = "amnezia"))]
        { self.node.send_udp_packet(last.to_bytes(), target).await; }

        #[cfg(feature = "amnezia")]
        {
            self.send_cps_packets(target).await;
            if self.node.amnezia_config.jc > 0 {
                self.send_junk_packets(target).await;
            }
            self.send_obfuscated_handshake_initiation(last, target).await;
        }
        Ok(())
    }
}

enum ActorWork {
    Handshake(HandshakeEvent),
    Regular(PeerEvent),
}
