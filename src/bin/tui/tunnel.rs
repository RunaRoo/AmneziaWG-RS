//! One tunnel at a time, running on its own thread; the UI only polls state.
use nblib_awg::core::config::parse_text;
use nblib_awg::core::device::{NativeTunDevice, TunDevice};
use nblib_awg::core::node::Node;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type AwgNode = Node<NativeTunDevice>;

#[derive(Clone, PartialEq)]
pub enum Phase {
    Starting,
    Up,
    Stopping,
    Failed(String),
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub rx: u64,
    pub tx: u64,
    pub last_handshake_ms: i64,
    pub endpoint: Option<SocketAddr>,
    pub peers: usize,
}

struct Shared {
    phase: Mutex<Phase>,
    node: Mutex<Option<Arc<AwgNode>>>,
}

pub struct Tunnel {
    pub name: String,
    pub since: Instant,
    shared: Arc<Shared>,
    stop: smol::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
    last: Option<(Instant, u64, u64)>,
    pub rx_rate: VecDeque<u64>,
    pub tx_rate: VecDeque<u64>,
    pub snapshot: Snapshot,
}

pub const HISTORY: usize = 240;

impl Tunnel {
    /// Starts asynchronously; watch `phase()`.
    pub fn start(name: String, text: String) -> Self {
        let shared = Arc::new(Shared {
            phase: Mutex::new(Phase::Starting),
            node: Mutex::new(None),
        });
        let (stop, stop_rx) = smol::channel::bounded::<()>(1);
        let thread_shared = shared.clone();
        let thread_name = name.clone();
        let thread = std::thread::Builder::new()
            .name(format!("tunnel-{name}"))
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run(thread_name, text, thread_shared.clone(), stop_rx)
                }));
                if outcome.is_err() {
                    log::error!("Tunnel thread panicked");
                    *thread_shared.phase.lock() = Phase::Failed("internal panic".into());
                }
            })
            .ok();
        if thread.is_none() {
            *shared.phase.lock() = Phase::Failed("cannot start tunnel thread".into());
        }
        Self {
            name,
            since: Instant::now(),
            shared,
            stop,
            thread,
            last: None,
            rx_rate: VecDeque::from(vec![0; HISTORY]),
            tx_rate: VecDeque::from(vec![0; HISTORY]),
            snapshot: Snapshot::default(),
        }
    }

    pub fn phase(&self) -> Phase {
        self.shared.phase.lock().clone()
    }

    /// Requests a graceful stop (WFP removed first, then routes/DNS).
    pub fn request_stop(&self) {
        let mut phase = self.shared.phase.lock();
        if matches!(*phase, Phase::Starting | Phase::Up) {
            *phase = Phase::Stopping;
        }
        drop(phase);
        let _ = self.stop.try_send(());
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }

    /// Joins the worker thread, at most `timeout`.
    pub fn join(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !self.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        if self.is_finished() {
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// Refreshes counters and rate history; call about every 250 ms.
    pub fn sample(&mut self) {
        let node = self.shared.node.lock().clone();
        let Some(node) = node else { return };
        let mut snap = Snapshot::default();
        for entry in node.peers_by_public_key.iter() {
            let peer = entry.value();
            snap.peers += 1;
            snap.rx += peer.rx_bytes.load(Ordering::Relaxed);
            snap.tx += peer.tx_bytes.load(Ordering::Relaxed);
            snap.last_handshake_ms = snap
                .last_handshake_ms
                .max(peer.last_handshake_time.load(Ordering::Relaxed));
            if snap.endpoint.is_none() {
                snap.endpoint = *peer.current_endpoint.read();
            }
        }
        let now = Instant::now();
        if let Some((t, rx, tx)) = self.last {
            let secs = now.duration_since(t).as_secs_f64().max(0.001);
            push(
                &mut self.rx_rate,
                (snap.rx.saturating_sub(rx) as f64 / secs) as u64,
            );
            push(
                &mut self.tx_rate,
                (snap.tx.saturating_sub(tx) as f64 / secs) as u64,
            );
        }
        self.last = Some((now, snap.rx, snap.tx));
        self.snapshot = snap;
    }
}

fn push(q: &mut VecDeque<u64>, v: u64) {
    if q.len() >= HISTORY {
        q.pop_front();
    }
    q.push_back(v);
}

fn run(name: String, text: String, shared: Arc<Shared>, stop: smol::channel::Receiver<()>) {
    smol::block_on(async move {
        let started = async {
            let (iface, peers) = parse_text(&text).map_err(|e| format!("config: {e}"))?;
            let device = Arc::new(
                NativeTunDevice::new(&name, iface.clone()).map_err(|e| format!("adapter: {e}"))?,
            );
            // On failure `device` is dropped here and its Drop rolls everything back.
            device.up(&peers).map_err(|e| format!("up: {e}"))?;
            let node = Node::new(iface, peers, device.clone(), false, false, 0, 0).await;
            node.clone().start().await;
            Ok::<_, String>(node)
        }
        .await;
        match started {
            Ok(node) => {
                *shared.node.lock() = Some(node.clone());
                {
                    let mut phase = shared.phase.lock();
                    if *phase == Phase::Starting {
                        *phase = Phase::Up;
                    }
                }
                log::info!("Tunnel {name} is up");
                let _ = stop.recv().await;
                *shared.phase.lock() = Phase::Stopping;
                log::info!("Stopping tunnel {name}...");
                node.shutdown();
                *shared.node.lock() = None;
                log::info!("Tunnel {name} stopped");
            }
            Err(e) => {
                log::error!("Tunnel {name} failed: {e}");
                *shared.phase.lock() = Phase::Failed(e);
            }
        }
    });
}

pub fn human_bytes(v: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut f = v as f64;
    let mut i = 0;
    while f >= 1024.0 && i < U.len() - 1 {
        f /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{v} B")
    } else {
        format!("{f:.1} {}", U[i])
    }
}

pub fn ago(ms: i64) -> String {
    if ms <= 0 {
        return "never".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let s = ((now - ms) / 1000).max(0);
    match s {
        0..=59 => format!("{s}s ago"),
        60..=3599 => format!("{}m {}s ago", s / 60, s % 60),
        _ => format!("{}h {}m ago", s / 3600, (s % 3600) / 60),
    }
}
