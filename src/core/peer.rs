use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use log::{debug, error, info, warn};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use rand::RngCore;
use rand::rngs::OsRng;
use smol::channel::{Receiver, Sender, TrySendError, bounded};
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
pub const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);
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
        self.tx_nonce.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn encrypt_data_with_nonce(&self, packet: Bytes, nonce: u64) -> Option<DataMessage> {
        if nonce >= REJECT_AFTER_MESSAGES {
            return None;
        }
        let key = self.send_key.clone();

        let encrypted =
            crypto_data_async(move || chacha20_poly1305_encrypt(&key, nonce, &packet, &[])).await?;

        self.last_packet_sent_timestamp
            .store(now_ms(), Ordering::Relaxed);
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
        self.encrypt_data_owned(Bytes::copy_from_slice(packet))
            .await
    }

    pub async fn decrypt_data_uncommitted(&self, message: DataMessage) -> Option<Bytes> {
        if !self.rx_replay_filter.check(message.counter) {
            return None;
        }
        let key = self.recv_key.clone();
        let counter = message.counter;
        let data = message.encrypted_data;
        crypto_data_async(move || chacha20_poly1305_decrypt(&key, counter, &data, &[])).await
    }
}

// Replay filter. `check` is read-only; `commit` mutates only after AEAD auth.
//
// Word-based sliding window (WireGuard kernel style): the bitmap is a ring of
// u64 words and advancing clears whole words instead of single bits. The ring
// has one spare word so the full WINDOW_SIZE (2048) stays exact.
const REPLAY_WORDS: usize = WINDOW_SIZE / 64 + 1;

struct ReplayWindow {
    max: i64,
    bits: [u64; REPLAY_WORDS],
}

pub struct ReplayFilter {
    inner: Mutex<ReplayWindow>,
}

impl Default for ReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayFilter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ReplayWindow {
                max: -1,
                bits: [0; REPLAY_WORDS],
            }),
        }
    }

    #[inline]
    fn slot(seq: u64) -> (usize, u64) {
        (((seq >> 6) as usize) % REPLAY_WORDS, 1u64 << (seq & 63))
    }

    pub fn check(&self, seq: u64) -> bool {
        if seq > i64::MAX as u64 {
            return false;
        }
        let w = self.inner.lock();
        let seq_i64 = seq as i64;
        if seq_i64 > w.max {
            return true;
        }
        if w.max - seq_i64 >= WINDOW_SIZE as i64 {
            return false;
        }
        let (word, bit) = Self::slot(seq);
        w.bits[word] & bit == 0
    }

    pub fn commit(&self, seq: u64) -> bool {
        if seq > i64::MAX as u64 {
            return false;
        }
        let mut w = self.inner.lock();
        let seq_i64 = seq as i64;
        if seq_i64 > w.max {
            let new_block = seq >> 6;
            if w.max < 0 {
                w.bits = [0; REPLAY_WORDS];
            } else {
                let old_block = (w.max as u64) >> 6;
                let advance = (new_block - old_block).min(REPLAY_WORDS as u64);
                for i in 1..=advance {
                    w.bits[((old_block + i) as usize) % REPLAY_WORDS] = 0;
                }
            }
            w.max = seq_i64;
            let (word, bit) = Self::slot(seq);
            w.bits[word] |= bit;
            return true;
        }
        if w.max - seq_i64 >= WINDOW_SIZE as i64 {
            return false;
        }
        let (word, bit) = Self::slot(seq);
        if w.bits[word] & bit != 0 {
            return false;
        }
        w.bits[word] |= bit;
        true
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    #[test]
    fn accepts_in_order_and_rejects_duplicates() {
        let f = ReplayFilter::new();
        for s in 0..5000u64 {
            assert!(f.check(s) && f.commit(s));
            assert!(!f.check(s) && !f.commit(s));
        }
    }

    #[test]
    fn window_edges_are_exact() {
        let f = ReplayFilter::new();
        assert!(f.commit(5000));
        // Within the window and unseen: accepted once.
        let oldest = 5000 - (WINDOW_SIZE as u64 - 1);
        assert!(f.commit(oldest));
        assert!(!f.commit(oldest));
        // Just outside the window.
        assert!(!f.check(5000 - WINDOW_SIZE as u64));
    }

    #[test]
    fn reordered_packets_and_large_jumps() {
        let f = ReplayFilter::new();
        for s in (0..200u64).rev() {
            assert!(f.commit(s * 3 + 1000), "seq {}", s * 3 + 1000);
        }
        assert!(f.commit(1_000_000));
        assert!(!f.commit(1000));
        // Stale bits of the old block must not survive the jump.
        assert!(f.commit(1_000_000 - 1));
        assert!(f.commit(1_000_000 - 2047));
    }

    #[test]
    fn ring_reuse_never_accepts_a_replay() {
        // A seen sequence close to the window edge must stay rejected while
        // max advances inside the same ring slot range.
        let f = ReplayFilter::new();
        assert!(f.commit(60));
        for s in 61..=(60 + WINDOW_SIZE as u64 - 1) {
            assert!(f.commit(s));
            assert!(!f.check(60), "replay of 60 accepted at max={s}");
        }
    }
}

struct InboundCompletion {
    key_pair: Arc<KeyPair>,
    counter: u64,
    decrypted: Option<Bytes>,
    sender: SocketAddr,
}

pub struct Peer<D: TunDevice + 'static> {
    pub public_key: Key,
    pub current_endpoint: RwLock<Option<SocketAddr>>,
    pub(crate) current_key_pair: ArcSwap<Option<Arc<KeyPair>>>,
    pub(crate) next_key_pair: ArcSwap<Option<Arc<KeyPair>>>,
    handshake_secrets: RwLock<Option<HandshakeSecrets>>,
    last_initiation_message: RwLock<Option<HandshakeInitiationMessage>>,
    latest_remote_initiation_timestamp: RwLock<Option<Bytes>>,
    last_handshake_sent_timestamp: AtomicI64,
    is_handshake_in_progress: AtomicBool,
    handshake_attempts: AtomicU32,
    max_handshake_attempts: u32,
    infinite_handshakes: bool,
    stopped: AtomicBool,

    handshake_tx: Sender<HandshakeEvent>,
    mailbox: Sender<PeerEvent>,
    outbound_queue: Sender<Bytes>,
    timer_wake: Sender<()>,
    packet_queue: Mutex<VecDeque<Bytes>>,

    node: Arc<Node<D>>,
    pub peer_config: PeerConfig,
    /// Parsed ML-KEM public key of this peer (parsed once, not per handshake).
    #[cfg(feature = "pqc")]
    pqc: PeerPqc,
    /// ML-KEM initiations sent since the last completed handshake. Counted
    /// independently of `handshake_attempts`, which stays 0 with the default
    /// `InfiniteHandshakes = true`.
    #[cfg(feature = "pqc")]
    pqc_unanswered: AtomicU32,
    pqc_mismatch_warned: AtomicBool,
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
    cookie_generator: CookieGenerator,
    inbound_dispatch_seq: AtomicU64,
    inbound_complete_seq: AtomicU64,
    inbound_reorder: Mutex<BTreeMap<u64, InboundCompletion>>,
    #[cfg(feature = "amnezia")]
    udp_window: AtomicU64,
}

fn configured_max_handshake_attempts(value: &str) -> u32 {
    // 0 means infinite. For a range, use its upper bound as the hard safety cap.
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
    let secs = if min >= max {
        min
    } else {
        OsRng.gen_range(min..=max)
    };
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

enum HandshakeEvent {
    VerifiedInitiation(HandshakeInitiationMessage, HandshakeState, SocketAddr),
    InboundResponse(HandshakeResponseMessage, SocketAddr),
    CookieReply(CookieReplyMessage),
    InitHandshake,
}

enum PeerEvent {
    Data(DataMessage, SocketAddr),
    DataDone(u64, InboundCompletion),
    Tick,
}

/// Unanswered ML-KEM initiations before the one-shot configuration hint.
#[cfg(feature = "pqc")]
const PQC_UNANSWERED_WARN: u32 = 3;

#[cfg(feature = "pqc")]
enum PeerPqc {
    Disabled,
    Enabled(Arc<crate::core::pqc::PqcEncapsulator>),
    /// Key present but unparsable: never fall back to classic handshakes.
    Invalid,
}

impl<D: TunDevice + 'static> Peer<D> {
    pub fn new(node: Arc<Node<D>>, peer_config: PeerConfig) -> Arc<Self> {
        #[cfg(feature = "pqc")]
        let pqc = match crate::core::pqc::PqcEncapsulator::from_keys(
            peer_config.mlkem512_public_key.as_deref(),
            peer_config.mlkem768_public_key.as_deref(),
        ) {
            Ok(Some(k)) => PeerPqc::Enabled(Arc::new(k)),
            Ok(None) => PeerPqc::Disabled,
            Err(e) => {
                error!(
                    "Peer {}: invalid ML-KEM public key ({e}); handshakes disabled",
                    peer_config.public_key
                );
                PeerPqc::Invalid
            }
        };
        let remote_public = Key::from_base64(&peer_config.public_key);
        let psk = peer_config
            .preshared_key
            .as_ref()
            .map(|s| Key::from_base64(s));
        let noise = Noise::new(node.server_private_key.clone(), remote_public.clone(), psk);

        let (handshake_tx, handshake_rx) = bounded(64);
        let (mailbox_tx, mailbox_rx) = bounded(1024);
        let (outbound_tx, outbound_rx) = bounded::<Bytes>(2048);
        let (timer_wake_tx, timer_wake_rx) = bounded::<()>(1);
        let keepalive_timeout = sample_persistent_keepalive_ms(&peer_config);
        let rekey_after_time_ms = sample_seconds_ms(&node.iface_config.rekey_after_time, 120);
        let rekey_timeout_ms = sample_seconds_ms(&node.iface_config.rekey_timeout, 5);
        let reject_after_time_ms = sample_seconds_ms(&node.iface_config.reject_after_time, 180);

        let cookie_generator = CookieGenerator::new(remote_public.clone());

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
            max_handshake_attempts: configured_max_handshake_attempts(
                &node.iface_config.max_handshake_attempts,
            ),
            infinite_handshakes: node.iface_config.infinite_handshakes,
            stopped: AtomicBool::new(false),
            handshake_tx,
            mailbox: mailbox_tx,
            outbound_queue: outbound_tx,
            timer_wake: timer_wake_tx,
            packet_queue: Mutex::new(VecDeque::with_capacity(MAX_QUEUE_SIZE)),
            node,
            peer_config: peer_config.clone(),
            #[cfg(feature = "pqc")]
            pqc,
            #[cfg(feature = "pqc")]
            pqc_unanswered: AtomicU32::new(0),
            pqc_mismatch_warned: AtomicBool::new(false),
            last_activity: AtomicI64::new(now_ms()),
            keepalive_timeout_ms: keepalive_timeout,
            rekey_after_time_ms,
            rekey_timeout_ms,
            reject_after_time_ms,
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            last_handshake_time: AtomicI64::new(0),
            last_packet_received_timestamp: AtomicI64::new(0),
            cookie_generator,
            noise,
            inbound_dispatch_seq: AtomicU64::new(0),
            inbound_complete_seq: AtomicU64::new(0),
            inbound_reorder: Mutex::new(BTreeMap::new()),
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
        if self.stopped.swap(true, Ordering::AcqRel) {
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

    pub fn on_udp_packet(&self, message: Message, sender: SocketAddr) {
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }
        match message {
            // Initiations are always authenticated by Node::handle_unknown_initiation
            // and arrive as VerifiedInitiation; a raw one here is ignored.
            Message::HandshakeInitiation(_) => {}
            Message::HandshakeResponse(m) => {
                self.enqueue_handshake_event(
                    HandshakeEvent::InboundResponse(m, sender),
                    "handshake response",
                );
            }
            Message::CookieReply(m) => {
                self.enqueue_handshake_event(HandshakeEvent::CookieReply(m), "cookie reply");
            }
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
        )
        .await;
    }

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
        )
        .await;
    }

    pub fn on_tun_packet(&self, packet: Bytes) {
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }
        if self.outbound_queue.try_send(packet).is_err() {
            debug!("Outbound queue full, packet dropped");
        }
    }

    pub async fn tick_async(&self) {
        let send_fut = self.mailbox.send(PeerEvent::Tick);
        let timeout = smol::Timer::after(Duration::from_millis(100));
        smol::future::or(
            async {
                let _ = send_fut.await;
            },
            async {
                timeout.await;
            },
        )
        .await;
    }

    pub fn has_active_session(&self, session_id: u32) -> bool {
        if let Some(kp) = (**self.current_key_pair.load()).as_ref() {
            if kp.local_index == session_id {
                return true;
            }
        }
        if let Some(kp) = (**self.next_key_pair.load()).as_ref() {
            if kp.local_index == session_id {
                return true;
            }
        }
        if let Some(secrets) = self.handshake_secrets.read().as_ref() {
            if secrets.local_index == session_id {
                return true;
            }
        }
        false
    }

    fn update_endpoint(&self, sender: SocketAddr) {
        if *self.current_endpoint.read() == Some(sender) {
            return;
        }
        if let Err(e) = self.node.device.protect_endpoint(sender.ip()) {
            warn!("Peer roaming route protection failed for {}: {}", sender, e);
            return;
        }
        let mut guard = self.current_endpoint.write();
        if *guard != Some(sender) {
            info!("Peer Roaming: Endpoint updated to {}", sender);
            *guard = Some(sender);
            drop(guard);
            self.wake_timer();
        }
    }

    pub fn queue_packet(&self, packet: Bytes) {
        let mut queue = self.packet_queue.lock();
        if queue.len() >= MAX_QUEUE_SIZE {
            queue.pop_front();
        }
        queue.push_back(packet);
    }

    pub async fn flush_queue(&self) {
        let packets: Vec<Bytes> = {
            let mut queue = self.packet_queue.lock();
            if queue.is_empty() {
                return;
            }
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
                let keepalive_base = if last_sent > 0 {
                    last_sent
                } else {
                    kp.created_at
                };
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
            )
            .await;
            if self.stopped.load(Ordering::Relaxed) {
                break;
            }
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
            while let Ok(event) = hs_rx.try_recv() {
                if let Err(e) = self.handle_handshake_event(event).await {
                    error!("Peer handshake error: {}", e);
                }
            }

            let result = smol::future::or(
                async {
                    let event = hs_rx.recv().await.ok()?;
                    Some(ActorWork::Handshake(event))
                },
                async {
                    let event = mail_rx.recv().await.ok()?;
                    Some(ActorWork::Regular(event))
                },
            )
            .await;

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
                None => break,
            }
        }
    }

    async fn handle_handshake_event(
        &self,
        event: HandshakeEvent,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match event {
            HandshakeEvent::VerifiedInitiation(msg, state, sender) => {
                self.handle_verified_initiation(msg, state, sender).await
            }
            HandshakeEvent::InboundResponse(msg, sender) => {
                self.on_handshake_response(msg, sender).await
            }
            HandshakeEvent::CookieReply(msg) => self.on_cookie_reply(msg).await,
            HandshakeEvent::InitHandshake => {
                self.initiate_handshake().await;
                Ok(())
            }
        }
    }

    async fn handle_regular_event(
        &self,
        event: PeerEvent,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match event {
            PeerEvent::Data(msg, sender) => {
                self.start_data_decrypt(msg, sender);
                Ok(())
            }
            PeerEvent::DataDone(seq, completion) => self.finish_data_decrypt(seq, completion).await,
            PeerEvent::Tick => self.handle_tick_internal().await,
        }
    }

    async fn outbound_loop(&self, rx: Receiver<Bytes>) {
        type Completion = (u64, Option<Bytes>, SocketAddr, usize);
        enum Work {
            Packet(Option<Bytes>),
            Completion(Option<Completion>),
        }

        let max_in_flight = data_crypto_parallelism().saturating_mul(2).clamp(2, 64);
        let (done_tx, done_rx) = bounded::<Completion>(max_in_flight);
        let mut in_flight = 0usize;
        let mut dispatch_seq = 0u64;
        let mut send_seq = 0u64;
        let mut reorder: BTreeMap<u64, (Option<Bytes>, SocketAddr, usize)> = BTreeMap::new();
        let mut input_closed = false;
        let mut last_handshake_check = 0i64;

        loop {
            while let Some((msg, target, original_len)) = reorder.remove(&send_seq) {
                if let Some(msg) = msg {
                    self.tx_bytes
                        .fetch_add(original_len as u64, Ordering::Relaxed);
                    self.send_wire_data_packet(msg, target).await;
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
                )
                .await
            };

            match work {
                Work::Completion(Some((seq, msg, target, original_len))) => {
                    reorder.insert(seq, (msg, target, original_len));
                }
                Work::Completion(None) => {
                    if input_closed {
                        break;
                    }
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
                            )
                            .await;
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
                    #[cfg(feature = "amnezia")]
                    let wire_header = self
                        .node
                        .amnezia_config
                        .random_header(&self.node.amnezia_config.h4);
                    #[cfg(not(feature = "amnezia"))]
                    let wire_header = 4;
                    in_flight += 1;
                    let tx = done_tx.clone();
                    crypto_data_submit(move || {
                        let encrypted = if nonce >= REJECT_AFTER_MESSAGES {
                            None
                        } else {
                            chacha20_poly1305_encrypt_transport(
                                &kp.send_key,
                                nonce,
                                kp.remote_index,
                                wire_header,
                                &packet,
                            )
                            .map(|wire_packet| {
                                kp.last_packet_sent_timestamp
                                    .store(now_ms(), Ordering::Relaxed);
                                wire_packet
                            })
                        };
                        let _ = tx.send_blocking((seq, encrypted, target, original_len));
                    })
                    .await;
                }
            }
        }
    }

    #[cfg(feature = "amnezia")]
    async fn send_cps_packets(&self, endpoint: SocketAddr) {
        let am = &self.node.amnezia_config;
        let signatures: [&str; 5] = [&am.i1, &am.i2, &am.i3, &am.i4, &am.i5];
        for sig in signatures {
            if sig.is_empty() {
                continue;
            }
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
                    if next == '>' {
                        chars.next();
                        break;
                    }
                    tag.push(chars.next().unwrap());
                }
                let tag = tag.trim();
                if tag.starts_with("b ") || tag.starts_with('b') {
                    let hex = tag[1..].trim().trim_start_matches("0x");
                    if let Ok(bytes) = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                        .collect::<Result<Vec<u8>, _>>()
                    {
                        out.extend(bytes);
                    }
                } else if tag == "c" {
                    let c_val = self.node.cps_counter.fetch_add(1, Ordering::Relaxed);
                    out.extend_from_slice(&c_val.to_be_bytes());
                } else if tag == "t" {
                    let t_val = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as u32;
                    out.extend_from_slice(&t_val.to_be_bytes());
                } else if tag.starts_with("r ") || tag.starts_with('r') {
                    if let Ok(len) = tag[1..].trim().parse::<usize>() {
                        let mut rnd = vec![0u8; len.min(1000)];
                        OsRng.fill_bytes(&mut rnd);
                        out.extend(rnd);
                    }
                } else if tag.starts_with("rc ") || tag == "rc" {
                    let len = tag
                        .trim_start_matches("rc")
                        .trim()
                        .parse::<usize>()
                        .unwrap_or(10)
                        .min(1000);
                    let alphanum =
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                    for _ in 0..len {
                        let idx = OsRng.gen_range(0..alphanum.len());
                        out.push(alphanum[idx]);
                    }
                } else if tag.starts_with("rd ") || tag == "rd" {
                    let len = tag
                        .trim_start_matches("rd")
                        .trim()
                        .parse::<usize>()
                        .unwrap_or(10)
                        .min(1000);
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
            let len = if am.jmin == am.jmax {
                am.jmin
            } else {
                OsRng.gen_range(am.jmin..=am.jmax)
            };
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
    async fn send_obfuscated_handshake_initiation(
        &self,
        msg: HandshakeInitiationMessage,
        endpoint: SocketAddr,
    ) {
        self.send_awg_message(AwgKind::Initiation, msg.to_bytes(), endpoint)
            .await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_handshake_response(
        &self,
        msg: HandshakeResponseMessage,
        endpoint: SocketAddr,
    ) {
        self.send_awg_message(AwgKind::Response, msg.to_bytes(), endpoint)
            .await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_cookie(&self, mut msg: CookieReplyMessage, endpoint: SocketAddr) {
        if msg.wire_header == 3 {
            msg.wire_header = self
                .node
                .amnezia_config
                .random_header(&self.node.amnezia_config.h3);
        }
        self.send_awg_message(AwgKind::Cookie, msg.to_bytes(), endpoint)
            .await;
    }

    #[cfg(feature = "amnezia")]
    async fn send_obfuscated_data(&self, mut msg: DataMessage, target: SocketAddr) {
        msg.wire_header = self
            .node
            .amnezia_config
            .random_header(&self.node.amnezia_config.h4);
        self.send_awg_message(AwgKind::Transport, msg.to_bytes(), target)
            .await;
    }

    async fn send_data_packet(&self, msg: DataMessage, target: SocketAddr) {
        #[cfg(not(feature = "amnezia"))]
        {
            self.node.send_udp_packet(msg.to_bytes(), target).await;
        }
        #[cfg(feature = "amnezia")]
        {
            self.send_obfuscated_data(msg, target).await;
        }
    }

    async fn send_wire_data_packet(&self, packet: Bytes, target: SocketAddr) {
        #[cfg(not(feature = "amnezia"))]
        {
            self.node.send_udp_packet(packet, target).await;
        }
        #[cfg(feature = "amnezia")]
        {
            self.send_awg_message(AwgKind::Transport, packet, target)
                .await;
        }
    }

    /// Responder: which ML-KEM ciphertext (if any) this initiation must carry.
    /// Err(()) = reject (mismatch already logged).
    fn responder_pqc_ciphertext(
        &self,
        msg: &HandshakeInitiationMessage,
        sender: SocketAddr,
    ) -> Result<Option<Bytes>, ()> {
        let expects = self.peer_config.mlkem512_public_key.is_some()
            || self.peer_config.mlkem768_public_key.is_some();
        if !expects {
            if !msg.extension.is_empty() {
                self.warn_pqc_mismatch(&format!(
                    "{sender} sends an ML-KEM ciphertext, but this peer has no MLKEM512/768PublicKey configured"
                ));
                return Err(());
            }
            return Ok(None);
        }
        #[cfg(feature = "pqc")]
        {
            let Some(decap) = self.node.pqc_decapsulator() else {
                self.warn_pqc_mismatch(
                    "peer expects ML-KEM but the interface has no usable ML-KEM private key",
                );
                return Err(());
            };
            if msg.extension.is_empty() {
                self.warn_pqc_mismatch(&format!(
                    "{sender} sent a classic initiation, but ML-KEM is required for this peer (downgrade refused)"
                ));
                return Err(());
            }
            match crate::core::pqc::ciphertext_from_extension(
                &msg.extension,
                decap.ciphertext_len(),
            ) {
                Ok(ct) => Ok(Some(ct)),
                Err(e) => {
                    self.warn_pqc_mismatch(&format!(
                        "{sender}: {e} (interface uses {})",
                        decap.name()
                    ));
                    Err(())
                }
            }
        }
        #[cfg(not(feature = "pqc"))]
        {
            let _ = sender;
            Err(())
        }
    }

    /// ML-KEM variant used towards this peer, if any.
    #[cfg(feature = "pqc")]
    fn pqc_name(&self) -> Option<&'static str> {
        match &self.pqc {
            PeerPqc::Enabled(enc) => Some(enc.name()),
            _ => None,
        }
    }

    fn warn_pqc_mismatch(&self, text: &str) {
        if !self.pqc_mismatch_warned.swap(true, Ordering::Relaxed) {
            warn!("PQC: {text}");
        } else {
            debug!("PQC: {text}");
        }
    }

    async fn handle_verified_initiation(
        &self,
        msg: HandshakeInitiationMessage,
        state: HandshakeState,
        sender: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.is_handshake_in_progress.load(Ordering::Acquire) {
            if self.node.server_public_key.0.as_ref() > self.public_key.0.as_ref() {
                info!("Handshake Collision: accepting theirs.");
                self.is_handshake_in_progress
                    .store(false, Ordering::Release);
            } else {
                return Ok(());
            }
        }

        let Ok(pqc_ct) = self.responder_pqc_ciphertext(&msg, sender) else {
            return Ok(());
        };

        // The ML-KEM ciphertext is bound into the hash *before* the timestamp
        // AEAD, so a modified ciphertext fails authentication here (cheap)
        // instead of consuming the replay timestamp.
        let server_private = self.node.server_private_key.clone();
        let peer_public = self.public_key.clone();
        let ck = state.chaining_key.clone();
        let hs = match &pqc_ct {
            Some(ct) => Noise::mix_pqc_ciphertext(&state.hash, ct),
            None => state.hash.clone(),
        };
        let enc_ts = msg.encrypted_timestamp.clone();

        let ts_result = crypto_async(move || -> Option<(Bytes, Bytes, Bytes)> {
            let shared2 = x25519(&server_private, &peer_public);
            let (ck2, key2) = kdf2(&ck, &shared2);
            let timestamp = chacha20_poly1305_decrypt(&key2, 0, &enc_ts, &hs)?;
            let new_hs = hash(&[&hs[..], &enc_ts]);
            Some((ck2, new_hs, timestamp))
        })
        .await;

        let Some((mut final_ck, final_hs, timestamp)) = ts_result else {
            if pqc_ct.is_some() {
                self.warn_pqc_mismatch(&format!(
                    "initiation from {sender} failed authentication; check the ML-KEM keys on both sides (the 1.0.0 PQC prototype is not wire-compatible)"
                ));
            } else {
                warn!("Timestamp decrypt failed from {}", sender);
            }
            return Ok(());
        };
        if !self.is_fresh_remote_timestamp(&timestamp) {
            warn!("Rejected replayed handshake initiation from {}", sender);
            return Ok(());
        }

        #[cfg(feature = "pqc")]
        if let Some(ct) = pqc_ct {
            let Some(decap) = self.node.pqc_decapsulator() else {
                return Ok(());
            };
            let shared = match crypto_control_async(move || decap.decapsulate(&ct)).await {
                Ok(v) => v,
                Err(e) => {
                    warn!("PQC-Error from {}: {}", sender, e);
                    return Ok(());
                }
            };
            final_ck = Noise::mix_pqc_secret(&final_ck, shared.as_slice());
        }
        #[cfg(not(feature = "pqc"))]
        let _ = &mut final_ck;

        // Commit the replay timestamp only after every check succeeded.
        self.commit_remote_timestamp(timestamp);

        let final_state = HandshakeState {
            chaining_key: final_ck,
            hash: final_hs,
        };
        self.update_endpoint(sender);
        self.send_handshake_response_from_state(&final_state, &msg, sender)
            .await?;
        Ok(())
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

        let psk = self
            .noise
            .preshared_key
            .as_ref()
            .map(|k| k.0.clone())
            .unwrap_or(Bytes::from(vec![0; 32]));
        let (ck3, tau, k) = kdf3(&ck, &psk);
        ck = ck3;
        hs = hash(&[&hs[..], &tau.0]);

        let encrypted_nothing =
            chacha20_poly1305_encrypt(&k, 0, &[], &hs).ok_or("Encryption failed")?;

        let local_index = self.node.find_available_index();
        self.node.register_session(local_index, &self.public_key);

        #[cfg(feature = "amnezia")]
        let wire_header = self
            .node
            .amnezia_config
            .random_header(&self.node.amnezia_config.h2);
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
            let mut guard = self.handshake_secrets.write();
            if let Some(old) = guard.as_ref() {
                self.node.remove_session(old.local_index);
            }
            *guard = Some(secrets);
        }

        self.update_handshake_time();

        self.cookie_generator.add_macs_response(&mut response);

        #[cfg(not(feature = "amnezia"))]
        {
            self.node.send_udp_packet(response.to_bytes(), sender).await;
        }
        #[cfg(feature = "amnezia")]
        {
            self.send_obfuscated_handshake_response(response, sender)
                .await;
        }

        if (**self.current_key_pair.load()).is_none() {
            self.rotate_keys();
            self.flush_queue().await;
        }
        Ok(())
    }

    fn select_key_pair(&self, receiver_index: u32) -> Option<Arc<KeyPair>> {
        let current = (**self.current_key_pair.load()).clone();
        if let Some(kp) = current {
            if kp.local_index == receiver_index {
                return Some(kp);
            }
        }
        let next = (**self.next_key_pair.load()).clone();
        next.filter(|kp| kp.local_index == receiver_index)
    }

    fn start_data_decrypt(&self, msg: DataMessage, sender: SocketAddr) {
        let Some(kp) = self.select_key_pair(msg.receiver_index) else {
            return;
        };
        let seq = self.inbound_dispatch_seq.fetch_add(1, Ordering::Relaxed);
        let counter = msg.counter;
        let mailbox = self.mailbox.clone();
        smol::spawn(async move {
            let decrypted = kp.decrypt_data_uncommitted(msg).await;
            let completion = InboundCompletion {
                key_pair: kp,
                counter,
                decrypted,
                sender,
            };
            let _ = mailbox.send(PeerEvent::DataDone(seq, completion)).await;
        })
        .detach();
    }

    async fn finish_data_decrypt(
        &self,
        seq: u64,
        completion: InboundCompletion,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.inbound_reorder.lock().insert(seq, completion);

        loop {
            let item = {
                let mut reorder = self.inbound_reorder.lock();
                let next = self.inbound_complete_seq.load(Ordering::Relaxed);
                let Some(item) = reorder.remove(&next) else {
                    break;
                };
                self.inbound_complete_seq
                    .store(next.wrapping_add(1), Ordering::Relaxed);
                item
            };

            let active = self
                .select_key_pair(item.key_pair.local_index)
                .map_or(false, |kp| Arc::ptr_eq(&kp, &item.key_pair));
            if !active {
                continue;
            }
            let Some(mut decrypted) = item.decrypted else {
                continue;
            };
            if !item.key_pair.rx_replay_filter.commit(item.counter) {
                continue;
            }

            self.last_packet_received_timestamp
                .store(now_ms(), Ordering::Relaxed);
            self.update_endpoint(item.sender);
            self.wake_timer();
            #[cfg(feature = "amnezia")]
            {
                let Some(len) = self
                    .node
                    .amnezia_config
                    .transport_content_length(&decrypted)
                else {
                    continue;
                };
                decrypted = decrypted.slice(..len);
            }
            if decrypted.is_empty() {
                continue;
            }
            let Some(source_ip) = IPPacketUtils::get_source_address(&decrypted) else {
                continue;
            };
            if !self.node.validate_packet_source(source_ip, self) {
                continue;
            }

            self.rx_bytes
                .fetch_add(decrypted.len() as u64, Ordering::Relaxed);
            let _ = self.node.device.write(&decrypted).await;

            let is_next = (**self.next_key_pair.load())
                .as_ref()
                .map_or(false, |kp| Arc::ptr_eq(kp, &item.key_pair));
            if is_next {
                if let Some(old) = (**self.current_key_pair.load()).clone() {
                    self.node.remove_session(old.local_index);
                }
                self.current_key_pair
                    .store(Arc::new(Some(item.key_pair.clone())));
                self.next_key_pair.store(Arc::new(None));
            }
        }
        Ok(())
    }

    /// Handshakes of one peer are serialized by its actor, so check-then-commit
    /// cannot race with another initiation of the same peer.
    fn is_fresh_remote_timestamp(&self, timestamp: &Bytes) -> bool {
        self.latest_remote_initiation_timestamp
            .read()
            .as_ref()
            .is_none_or(|previous| timestamp.as_ref() > previous.as_ref())
    }

    fn commit_remote_timestamp(&self, timestamp: Bytes) {
        let mut latest = self.latest_remote_initiation_timestamp.write();
        if latest
            .as_ref()
            .is_none_or(|previous| timestamp.as_ref() > previous.as_ref())
        {
            *latest = Some(timestamp);
        }
    }

    fn update_handshake_time(&self) {
        self.last_handshake_time.store(now_ms(), Ordering::Relaxed);
    }

    async fn initiate_handshake(&self) {
        if self.stopped.load(Ordering::Relaxed) || self.peer_config.endpoint.is_none() {
            return;
        }
        if !self.infinite_handshakes && self.max_handshake_attempts > 0 {
            let attempts = self.handshake_attempts.load(Ordering::Relaxed);
            if attempts >= self.max_handshake_attempts {
                debug!(
                    "Handshake attempt limit reached for peer {}",
                    self.public_key.to_base64()
                );
                return;
            }
        }

        let target = self.current_endpoint.read().clone();
        let Some(target) = target else {
            return;
        };

        let now = now_ms();
        if self.is_handshake_in_progress.load(Ordering::Acquire)
            && (now - self.last_handshake_sent_timestamp.load(Ordering::Acquire)
                < self.rekey_timeout_ms)
        {
            return;
        }

        self.last_handshake_sent_timestamp
            .store(now, Ordering::Release);
        self.is_handshake_in_progress.store(true, Ordering::Release);
        self.wake_timer();
        if !self.infinite_handshakes {
            self.handshake_attempts.fetch_add(1, Ordering::Relaxed);
        }

        let local_index = self.node.find_available_index();
        self.node.register_session(local_index, &self.public_key);

        // PQC: encapsulate first, so the ciphertext is authenticated by the
        // timestamp AEAD inside create_handshake_initiation.
        #[cfg(feature = "pqc")]
        let pqc = match &self.pqc {
            PeerPqc::Disabled => None,
            PeerPqc::Enabled(enc) => {
                let enc = enc.clone();
                let (ct, shared) = crypto_control_async(move || enc.encapsulate()).await;
                Some((ct, shared))
            }
            PeerPqc::Invalid => {
                self.is_handshake_in_progress
                    .store(false, Ordering::Release);
                self.node.remove_session(local_index);
                return;
            }
        };
        #[cfg(feature = "pqc")]
        let pqc_ct = pqc.as_ref().map(|(ct, _)| ct.as_ref());
        #[cfg(not(feature = "pqc"))]
        let pqc_ct: Option<&[u8]> = None;

        let (mut msg, secrets) = match self.noise.create_handshake_initiation(local_index, pqc_ct) {
            Some(v) => v,
            None => {
                self.is_handshake_in_progress
                    .store(false, Ordering::Release);
                self.node.remove_session(local_index);
                return;
            }
        };

        #[cfg(feature = "pqc")]
        let secrets = {
            let mut secrets = secrets;
            if let Some((ct, shared)) = pqc {
                msg.extension = crate::core::pqc::encode_extension(&ct);
                secrets.chaining_key =
                    Noise::mix_pqc_secret(&secrets.chaining_key, shared.as_slice());
                if self.pqc_unanswered.fetch_add(1, Ordering::Relaxed) + 1 == PQC_UNANSWERED_WARN {
                    self.warn_pqc_mismatch(&format!(
                        "no {} handshake response after {PQC_UNANSWERED_WARN} initiations; check that the responder has this peer's ML-KEM public key and runs AmneziaWG-RS 1.0.1 or newer",
                        self.pqc_name().unwrap_or("ML-KEM")
                    ));
                }
            }
            secrets
        };

        #[cfg(feature = "amnezia")]
        {
            msg.wire_header = self
                .node
                .amnezia_config
                .random_header(&self.node.amnezia_config.h1);
        }
        #[cfg(not(feature = "amnezia"))]
        {
            msg.wire_header = 1;
        }

        let old_pending = self.handshake_secrets.write().replace(secrets);
        if let Some(old) = old_pending {
            self.node.remove_session(old.local_index);
        }

        info!("Sending Handshake Initiation to {}", target);

        self.cookie_generator.add_macs_initiation(&mut msg);
        *self.last_initiation_message.write() = Some(msg.clone());

        #[cfg(not(feature = "amnezia"))]
        {
            self.node.send_udp_packet(msg.to_bytes(), target).await;
        }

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
        if self.peer_config.endpoint.is_none() {
            return false;
        }
        if self.is_handshake_in_progress.load(Ordering::Acquire) {
            return false;
        }
        let now = now_ms();
        let elapsed = now - self.last_handshake_sent_timestamp.load(Ordering::Acquire);
        if elapsed < self.rekey_timeout_ms {
            return false;
        }

        let Some(kp) = (**self.current_key_pair.load()).clone() else {
            return true;
        };

        if (now - kp.created_at) > self.rekey_after_time_ms {
            return true;
        }
        if kp.tx_nonce.load(Ordering::Relaxed) >= REKEY_AFTER_MESSAGES {
            return true;
        }
        let last_sent = kp.last_packet_sent_timestamp.load(Ordering::Relaxed);
        let last_rcv = self.last_packet_received_timestamp.load(Ordering::Relaxed);
        if last_sent > 0 && (now - last_sent < 60_000) && (now - last_rcv > REKEY_ATTEMPT_TIME_MS) {
            return true;
        }
        false
    }

    fn should_send_keepalive(&self) -> bool {
        if self.keepalive_timeout_ms <= 0 || self.peer_config.endpoint.is_none() {
            return false;
        }
        // Single load: the key pair can be rotated/expired between two loads.
        let Some(kp) = (**self.current_key_pair.load()).clone() else {
            return false;
        };
        let now = now_ms();
        let elapsed_sent = now - kp.last_packet_sent_timestamp.load(Ordering::Relaxed);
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

        if self.is_handshake_in_progress.load(Ordering::Acquire)
            && (now - self.last_handshake_sent_timestamp.load(Ordering::Acquire)
                >= self.rekey_timeout_ms)
        {
            debug!("Handshake retry deadline reached");
            self.is_handshake_in_progress
                .store(false, Ordering::Release);
        }

        let current = (**self.current_key_pair.load()).clone();
        if let Some(kp) = current {
            if (now - kp.created_at) > self.reject_after_time_ms
                || kp.tx_nonce.load(Ordering::Relaxed) >= REJECT_AFTER_MESSAGES
            {
                info!("Session expired.");
                self.node.remove_session(kp.local_index);
                self.current_key_pair.store(Arc::new(None));
            }
        }

        if self.should_initiate_handshake() {
            self.initiate_handshake().await;
        }
        if self.should_send_keepalive() {
            self.send_keepalive().await;
        }

        Ok(())
    }

    async fn on_handshake_response(
        &self,
        msg: HandshakeResponseMessage,
        sender: SocketAddr,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !self.node.cookie_checker.check_mac1_response(&msg) {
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
                self.is_handshake_in_progress
                    .store(false, Ordering::Release);
                self.handshake_attempts.store(0, Ordering::Relaxed);
                #[cfg(feature = "pqc")]
                self.pqc_unanswered.store(0, Ordering::Relaxed);
                // Re-arm the one-shot PQC warning: a later mismatch is news.
                self.pqc_mismatch_warned.store(false, Ordering::Relaxed);
                self.update_handshake_time();
                self.wake_timer();
                self.flush_queue().await;
            }
        }
        Ok(())
    }

    async fn on_cookie_reply(
        &self,
        msg: CookieReplyMessage,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !self.cookie_generator.consume_reply(&msg) {
            return Ok(());
        }
        let Some(target) = *self.current_endpoint.read() else {
            return Ok(());
        };
        let last_init = self.last_initiation_message.read().clone();
        if let Some(mut last) = last_init {
            if msg.receiver_index == last.sender_index {
                self.cookie_generator.add_macs_initiation(&mut last);
                *self.last_initiation_message.write() = Some(last.clone());
                self.last_handshake_sent_timestamp
                    .store(now_ms(), Ordering::Relaxed);
                self.is_handshake_in_progress.store(true, Ordering::Release);
                self.wake_timer();
                #[cfg(not(feature = "amnezia"))]
                self.node.send_udp_packet(last.to_bytes(), target).await;
                #[cfg(feature = "amnezia")]
                {
                    self.send_cps_packets(target).await;
                    if self.node.amnezia_config.jc > 0 {
                        self.send_junk_packets(target).await;
                    }
                    self.send_obfuscated_handshake_initiation(last, target)
                        .await;
                }
                return Ok(());
            }
        }
        self.enqueue_handshake_event(HandshakeEvent::InitHandshake, "cookie retry");
        Ok(())
    }
}

enum ActorWork {
    Handshake(HandshakeEvent),
    Regular(PeerEvent),
}
