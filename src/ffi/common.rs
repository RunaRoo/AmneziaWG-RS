// Shared FFI support
use smol::channel::{Receiver, Sender};
use std::io;
use async_trait::async_trait;
use crate::core::device::TunDevice;
use crate::core::config::{InterfaceConfig, PeerConfig};
use crate::core::routing::Cidr;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;

#[derive(serde::Deserialize)]
pub struct InterfaceConfigJson {
    pub private_key: String,
    pub mtu: u32,
    pub addresses: Vec<String>,
    pub listen_port: Option<u16>,

    #[serde(default)] pub awg_jc: u32,
    #[serde(default)] pub awg_jmin: u32,
    #[serde(default)] pub awg_jmax: u32,
    #[serde(default)] pub awg_s1: u32,
    #[serde(default)] pub awg_s2: u32,
    #[serde(default)] pub awg_s3: u32,
    #[serde(default)] pub awg_s4: u32,

    pub awg_h1: Option<String>,
    pub awg_h2: Option<String>,
    pub awg_h3: Option<String>,
    pub awg_h4: Option<String>,

    pub awg_i1: Option<String>,
    pub awg_i2: Option<String>,
    pub awg_i3: Option<String>,
    pub awg_i4: Option<String>,
    pub awg_i5: Option<String>,
}

impl TryInto<InterfaceConfig> for InterfaceConfigJson {
    type Error = String;
    fn try_into(self) -> Result<InterfaceConfig, Self::Error> {
        Ok(InterfaceConfig {
            private_key: self.private_key,
            mtu: self.mtu,
            listen_port: self.listen_port,
            addresses: self.addresses.iter().map(|s| Cidr::try_from_string(s)).collect::<Result<Vec<_>, _>>()?,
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
pub struct PeerConfigJson {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
}

impl TryInto<PeerConfig> for PeerConfigJson {
    type Error = String;
    fn try_into(self) -> Result<PeerConfig, Self::Error> {
        let endpoint = self.endpoint.map(|ep| ep.parse().map_err(|_| format!("invalid endpoint: {ep}"))).transpose()?;
        Ok(PeerConfig {
            public_key: self.public_key,
            preshared_key: self.preshared_key,
            endpoint,
            allowed_ips: self.allowed_ips.iter().map(|s| Cidr::try_from_string(s)).collect::<Result<Vec<_>, _>>()?,
            persistent_keepalive: None,
            persistent_keepalive_range: None,
            mlkem512_public_key: None,
            mlkem768_public_key: None,
        })
    }
}

// ================================================
// ChannelTunDevice (used by both Python & C#)
// ================================================
pub struct ChannelTunDevice {
    pub name: String,
    pub mtu: u32,
    pub app_to_lib_rx: Receiver<Vec<u8>>,
    pub lib_to_app_tx: Sender<Vec<u8>>,
}

#[async_trait]
impl TunDevice for ChannelTunDevice {
    fn name(&self) -> &str { &self.name }
    fn mtu(&self) -> u32 { self.mtu }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.app_to_lib_rx.recv().await {
            Ok(packet) => {
                let len = std::cmp::min(packet.len(), buf.len());
                buf[..len].copy_from_slice(&packet[..len]);
                Ok(len)
            }
            Err(_) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
        }
    }

    async fn write(&self, buf: &[u8]) -> io::Result<()> {
        let _ = self.lib_to_app_tx.try_send(buf.to_vec());
        Ok(())
    }

    fn up(&self, _peers: &[PeerConfig]) -> io::Result<()> { Ok(()) }
    fn down(&self) -> io::Result<()> { Ok(()) }
    fn run_command(&self, _cmd: &str) -> io::Result<()> { Ok(()) }
}

// ================================================
// SmolTCP Device (shared)
// ================================================
pub struct SmolChannelDevice {
    pub rx: Receiver<Vec<u8>>,
    pub tx: Sender<Vec<u8>>,
    pub mtu: usize,
}

impl Device for SmolChannelDevice {
    type RxToken<'a> = SmolRxToken where Self: 'a;
    type TxToken<'a> = SmolTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.try_recv().ok().map(|p| (SmolRxToken(p), SmolTxToken { tx: self.tx.clone() }))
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

pub struct SmolRxToken(pub Vec<u8>);
impl RxToken for SmolRxToken {
    fn consume<R, F>(self, f: F) -> R where F: FnOnce(&[u8]) -> R { f(&self.0) }
}

pub struct SmolTxToken { pub tx: Sender<Vec<u8>> }
impl TxToken for SmolTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R where F: FnOnce(&mut [u8]) -> R {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);
        let _ = self.tx.try_send(buffer);
        result
    }
}