use bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{LazyLock, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageType {
    HandshakeInitiation = 1,
    HandshakeResponse = 2,
    CookieReply = 3,
    Data = 4,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(MessageType::HandshakeInitiation),
            2 => Some(MessageType::HandshakeResponse),
            3 => Some(MessageType::CookieReply),
            4 => Some(MessageType::Data),
            _ => None,
        }
    }
}

pub const PROTOCOL_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const LABEL_COOKIE: &[u8] = b"cookie--";
pub const WINDOW_SIZE: usize = 2048;

pub fn constant_time_equals(a: &Bytes, b: &Bytes) -> bool {
    if a.len() != b.len() {
        false
    } else {
        a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
            == 0
    }
}

pub struct IPPacketUtils;

impl IPPacketUtils {
    pub fn get_destination_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }
        let version = (packet[0] >> 4) as u8;
        match version {
            4 if packet.len() >= 20 => {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&packet[16..20]);
                Some(IpAddr::V4(Ipv4Addr::from(ip)))
            }
            6 if packet.len() >= 40 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&packet[24..40]);
                Some(IpAddr::V6(Ipv6Addr::from(ip)))
            }
            _ => None,
        }
    }

    pub fn get_source_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }
        let version = (packet[0] >> 4) as u8;
        match version {
            4 if packet.len() >= 20 => {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&packet[12..16]);
                Some(IpAddr::V4(Ipv4Addr::from(ip)))
            }
            6 if packet.len() >= 40 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&packet[8..24]);
                Some(IpAddr::V6(Ipv6Addr::from(ip)))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct CryptoThreadConfig {
    control: usize,
    data: usize,
}

static CRYPTO_THREAD_CONFIG: OnceLock<CryptoThreadConfig> = OnceLock::new();

pub fn configure_crypto_workers(total_threads: usize) -> bool {
    if total_threads == 0 {
        return true;
    }
    let total = total_threads.max(2);
    let control = (total / 4).clamp(1, 4);
    let data = total.saturating_sub(control).max(1);
    CRYPTO_THREAD_CONFIG
        .set(CryptoThreadConfig { control, data })
        .is_ok()
}

fn crypto_thread_config() -> CryptoThreadConfig {
    *CRYPTO_THREAD_CONFIG.get_or_init(|| {
        let total = num_cpus::get().max(2);
        let control = (total / 4).clamp(1, 4);
        let data = total.saturating_sub(control).max(1);
        CryptoThreadConfig { control, data }
    })
}

pub fn control_crypto_parallelism() -> usize {
    crypto_thread_config().control
}

pub fn data_crypto_parallelism() -> usize {
    crypto_thread_config().data
}

use smol::channel::{Receiver, Sender, bounded};

struct CryptoExecutor {
    pool: rayon::ThreadPool,
    permit_tx: Sender<()>,
    permit_rx: Receiver<()>,
}

impl CryptoExecutor {
    fn new(name: &'static str, threads: usize, backlog: usize) -> Self {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads.max(1))
            .thread_name(move |idx| format!("{name}-{idx}"))
            .build()
            .expect("failed to create crypto thread pool");
        let capacity = backlog.max(threads.max(1));
        let (permit_tx, permit_rx) = bounded(capacity);
        for _ in 0..capacity {
            permit_tx
                .send_blocking(())
                .expect("failed to seed crypto permits");
        }
        Self {
            pool,
            permit_tx,
            permit_rx,
        }
    }

    async fn run<F, T>(&self, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.permit_rx.recv().await.expect("crypto executor closed");
        let permit_tx = self.permit_tx.clone();
        let (tx, rx) = bounded(1);
        self.pool.spawn(move || {
            let result = f();
            let _ = tx.send_blocking(result);
            let _ = permit_tx.send_blocking(());
        });
        rx.recv().await.expect("crypto worker panicked")
    }

    async fn submit<F>(&self, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.permit_rx.recv().await.expect("crypto executor closed");
        let permit_tx = self.permit_tx.clone();
        self.pool.spawn(move || {
            f();
            let _ = permit_tx.send_blocking(());
        });
    }
}

static CONTROL_CRYPTO: LazyLock<CryptoExecutor> = LazyLock::new(|| {
    let threads = control_crypto_parallelism();
    CryptoExecutor::new("crypto-control", threads, threads * 32)
});

static DATA_CRYPTO: LazyLock<CryptoExecutor> = LazyLock::new(|| {
    let threads = data_crypto_parallelism();
    CryptoExecutor::new("crypto-data", threads, threads * 64)
});

pub async fn crypto_control_async<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    CONTROL_CRYPTO.run(f).await
}

pub async fn crypto_data_async<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    DATA_CRYPTO.run(f).await
}

pub async fn crypto_data_submit<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    DATA_CRYPTO.submit(f).await
}

pub async fn crypto_async<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    crypto_control_async(f).await
}

pub fn get_total_ram() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|content| {
            content
                .lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| kb * 1024)
        })
        .unwrap_or(8u64 * 1024 * 1024 * 1024)
}

pub fn get_loadavg() -> (f64, f64, f64) {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            let parts: Vec<&str> = s.split_whitespace().collect();
            if parts.len() >= 3 {
                Some((
                    parts[0].parse().unwrap_or(0.0),
                    parts[1].parse().unwrap_or(0.0),
                    parts[2].parse().unwrap_or(0.0),
                ))
            } else {
                None
            }
        })
        .unwrap_or((0.0, 0.0, 0.0))
}

pub fn human_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes < KB {
        format!("{} B", bytes)
    } else if bytes < MB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else if bytes < GB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    }
}
