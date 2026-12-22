pub mod dns;
use async_trait::async_trait;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::config::PeerConfig;

#[async_trait]
pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;
    fn mtu(&self) -> u32;
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    async fn write(&self, buf: &[u8]) -> io::Result<()>;
    fn up(&self, peers: &[PeerConfig]) -> io::Result<()>;
    fn down(&self) -> io::Result<()>;
    fn run_command(&self, command: &str) -> io::Result<()>;
    fn protect_endpoint(&self, _endpoint: IpAddr) -> io::Result<()> {
        Ok(())
    }
    fn reload_routes(
        &self,
        _old_peers: &[PeerConfig],
        _new_peers: &[PeerConfig],
    ) -> io::Result<()> {
        Ok(())
    }
}

#[async_trait]
impl<T: TunDevice + ?Sized> TunDevice for Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }
    fn mtu(&self) -> u32 {
        (**self).mtu()
    }
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read(buf).await
    }
    async fn write(&self, buf: &[u8]) -> io::Result<()> {
        (**self).write(buf).await
    }
    fn up(&self, peers: &[PeerConfig]) -> io::Result<()> {
        (**self).up(peers)
    }
    fn down(&self) -> io::Result<()> {
        (**self).down()
    }
    fn run_command(&self, command: &str) -> io::Result<()> {
        (**self).run_command(command)
    }
    fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> {
        (**self).protect_endpoint(endpoint)
    }
    fn reload_routes(&self, old_peers: &[PeerConfig], new_peers: &[PeerConfig]) -> io::Result<()> {
        (**self).reload_routes(old_peers, new_peers)
    }
}

pub(crate) fn system_route_set(peers: &[PeerConfig]) -> HashSet<(IpAddr, u8)> {
    let mut routes = HashSet::new();
    for peer in peers {
        for cidr in &peer.allowed_ips {
            match (cidr.address, cidr.prefix) {
                (IpAddr::V4(addr), 0) if addr.is_unspecified() => {
                    routes.insert((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1));
                    routes.insert((IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1));
                }
                (IpAddr::V6(addr), 0) if addr.is_unspecified() => {
                    routes.insert((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1));
                    routes.insert((
                        IpAddr::V6(Ipv6Addr::from(
                            0x8000_0000_0000_0000_0000_0000_0000_0000u128,
                        )),
                        1,
                    ));
                }
                (address, prefix) => {
                    routes.insert((address, prefix));
                }
            }
        }
    }
    routes
}

pub(crate) fn endpoint_set(peers: &[PeerConfig]) -> HashSet<IpAddr> {
    peers
        .iter()
        .filter_map(|peer| peer.endpoint.map(|endpoint| endpoint.ip()))
        .collect()
}

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::{LinuxTunDevice, platform};
#[cfg(target_os = "windows")]
pub use windows::WindowsTunDevice;
#[cfg(target_os = "windows")]
pub use windows::platform;

#[cfg(target_os = "linux")]
pub type NativeTunDevice = LinuxTunDevice;
#[cfg(target_os = "windows")]
pub type NativeTunDevice = WindowsTunDevice;
