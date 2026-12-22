use super::{TunDevice, endpoint_set, system_route_set};
use crate::config::{InterfaceConfig, PeerConfig};
use async_trait::async_trait;
use log::{debug, error, info, warn};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::env;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use wintun_bindings::{Adapter, Packet, Session, Wintun};

pub mod firewall;
pub mod platform;

const WINTUN_RING_CAPACITY: u32 = 8 * 1024 * 1024;

#[derive(Clone, Debug)]
struct NativeRoute {
    interface_index: u32,
    next_hop: IpAddr,
}

pub struct WindowsTunDevice {
    name: String,
    firewall: Mutex<Option<firewall::Firewall>>,
    mtu: u32,
    config: InterfaceConfig,
    _wintun: Wintun,
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    interface_index: u32,
    original_mtu: Option<usize>,
    rx: smol::channel::Receiver<Packet>,
    reader: Mutex<Option<JoinHandle<()>>>,
    write_lock: Mutex<()>,
    stopped: Arc<AtomicBool>,
    preserve_policy: AtomicBool,
    baseline_v4: Option<NativeRoute>,
    baseline_v6: Option<NativeRoute>,
    bypass_routes: Mutex<HashMap<IpAddr, NativeRoute>>,
    tunnel_routes: Mutex<HashMap<(IpAddr, u8), NativeRoute>>,
}

impl WindowsTunDevice {
    pub fn new(name: &str, config: InterfaceConfig) -> io::Result<Self> {
        let wintun = load_wintun()?;
        let (adapter, created) = match Adapter::open(&wintun, name) {
            Ok(adapter) => (adapter, false),
            Err(_) => (
                Adapter::create(&wintun, name, "AmneziaWG-RS", None).map_err(wintun_error)?,
                true,
            ),
        };
        let interface_index = adapter.get_adapter_index().map_err(wintun_error)?;
        let original_mtu = adapter.get_mtu().ok();
        let baseline_v4 = find_best_route(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))).ok();
        let baseline_v6 = find_best_route(IpAddr::V6(std::net::Ipv6Addr::from(
            0x2606_4700_4700_0000_0000_0000_0000_1111u128,
        )))
        .ok();
        let session = adapter
            .start_session(WINTUN_RING_CAPACITY)
            .map_err(wintun_error)?;
        let (tx, rx) = smol::channel::bounded::<Packet>(1024);
        let stopped = Arc::new(AtomicBool::new(false));
        let reader_session = session.clone();
        let reader_stopped = stopped.clone();
        let reader = thread::Builder::new()
            .name(format!("{name}-wintun-rx"))
            .spawn(move || {
                while !reader_stopped.load(Ordering::Acquire) {
                    let packet = match reader_session.receive_blocking() {
                        Ok(packet) => packet,
                        Err(_) => break,
                    };
                    if smol::block_on(tx.send(packet)).is_err() {
                        break;
                    }
                }
            })?;

        info!(
            "{} Wintun adapter: {} (ifIndex={})",
            if created { "Created" } else { "Opened" },
            name,
            interface_index
        );
        Ok(Self {
            name: name.to_string(),
            firewall: Mutex::new(None),
            mtu: config.mtu,
            config,
            _wintun: wintun,
            adapter,
            session,
            interface_index,
            original_mtu,
            rx,
            reader: Mutex::new(Some(reader)),
            write_lock: Mutex::new(()),
            stopped,
            preserve_policy: AtomicBool::new(false),
            baseline_v4,
            baseline_v6,
            bypass_routes: Mutex::new(HashMap::new()),
            tunnel_routes: Mutex::new(HashMap::new()),
        })
    }

    pub fn preserve_firewall(&self) {
        self.preserve_policy.store(true, Ordering::Release);
    }

    fn execute_hooks(&self, hooks: &[String], phase: &str) {
        for hook in hooks {
            info!("Executing {} hook: {}", phase, hook);
            if let Err(e) = self.run_windows_command(hook) {
                warn!("Failed to execute {} hook '{}': {}", phase, hook, e);
            }
        }
    }

    fn run_windows_command(&self, command: &str) -> io::Result<()> {
        let output = Command::new("cmd.exe")
            .args(["/d", "/s", "/c", command])
            .env("WG_INTERFACE", &self.name)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    fn configure_addresses(&self) -> io::Result<()> {
        for address in &self.config.addresses {
            let script = format!(
                "$ErrorActionPreference='Stop'; Get-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; New-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -PrefixLength {} -PolicyStore ActiveStore -ErrorAction Stop | Out-Null",
                self.interface_index,
                address.address,
                self.interface_index,
                address.address,
                address.prefix
            );
            run_powershell(&script)?;
        }
        Ok(())
    }

    fn cleanup_addresses(&self) {
        for address in &self.config.addresses {
            let script = format!(
                "Get-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue",
                self.interface_index, address.address
            );
            let _ = run_powershell(&script);
        }
    }

    fn cleanup_dns(&self) {
        if !self.config.dns_servers.is_empty() {
            let script = format!(
                "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses -ErrorAction SilentlyContinue",
                self.interface_index
            );
            let _ = run_powershell(&script);
        }
    }

    fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> {
        if self.config.dns_servers.contains(&endpoint) {
            return Err(io::Error::other(
                "DNS server cannot also be an outer tunnel endpoint",
            ));
        }
        if self.bypass_routes.lock().contains_key(&endpoint) {
            return Ok(());
        }
        let prefix = host_prefix(endpoint);
        if route_exists_outside(&prefix, self.interface_index)? {
            return Ok(());
        }
        let selected = find_best_route(endpoint)
            .ok()
            .filter(|route| route.interface_index != self.interface_index);
        let route = selected
            .or_else(|| match endpoint {
                IpAddr::V4(_) => self.baseline_v4.clone(),
                IpAddr::V6(_) => self.baseline_v6.clone(),
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no physical route to {endpoint}"),
                )
            })?;
        if add_windows_route(&prefix, &route, 1)? {
            self.bypass_routes.lock().insert(endpoint, route);
        }
        Ok(())
    }

    fn unprotect_endpoint(&self, endpoint: IpAddr) {
        if let Some(route) = self.bypass_routes.lock().remove(&endpoint) {
            let _ = remove_windows_route(&host_prefix(endpoint), &route);
        }
    }

    fn cleanup_bypass_routes(&self) {
        let routes: Vec<_> = self.bypass_routes.lock().drain().collect();
        for (endpoint, route) in routes {
            let _ = remove_windows_route(&host_prefix(endpoint), &route);
        }
    }

    fn install_tunnel_route(&self, address: IpAddr, prefix: u8) -> io::Result<()> {
        let key = (address, prefix);
        if self.tunnel_routes.lock().contains_key(&key) {
            return Ok(());
        }
        let next_hop = if address.is_ipv4() {
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        };
        let route = NativeRoute {
            interface_index: self.interface_index,
            next_hop,
        };
        if add_windows_route(&format!("{address}/{prefix}"), &route, 5)? {
            self.tunnel_routes.lock().insert(key, route);
        }
        Ok(())
    }

    fn remove_tunnel_route(&self, address: IpAddr, prefix: u8) {
        if let Some(route) = self.tunnel_routes.lock().remove(&(address, prefix)) {
            let _ = remove_windows_route(&format!("{address}/{prefix}"), &route);
        }
    }

    fn cleanup_tunnel_routes(&self) {
        let routes: Vec<_> = self.tunnel_routes.lock().drain().collect();
        for ((address, prefix), route) in routes {
            let _ = remove_windows_route(&format!("{address}/{prefix}"), &route);
        }
    }
}

#[async_trait]
impl TunDevice for WindowsTunDevice {
    fn name(&self) -> &str {
        &self.name
    }
    fn mtu(&self) -> u32 {
        self.mtu
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet =
            self.rx.recv().await.map_err(|_| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "Wintun session closed")
            })?;
        let bytes = packet.bytes();
        if bytes.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Wintun packet exceeds read buffer",
            ));
        }
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }

    async fn write(&self, buf: &[u8]) -> io::Result<()> {
        if buf.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds Wintun maximum size",
            ));
        }
        let _guard = self.write_lock.lock();
        let mut packet = self
            .session
            .allocate_send_packet(buf.len() as u16)
            .map_err(wintun_error)?;
        packet.bytes_mut().copy_from_slice(buf);
        self.session.send_packet(packet);
        Ok(())
    }

    fn up(&self, peers: &[PeerConfig]) -> io::Result<()> {
        info!("Bringing up Wintun interface {}", self.name);
        super::dns::validate_routes(&self.config.dns_servers, peers)?;
        let full_tunnel = peers
            .iter()
            .any(|p| p.allowed_ips.iter().any(|c| c.prefix == 0));
        // A panic inside WFP code must become a logged error, never a silent abort.
        let installed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            firewall::Firewall::install(
                &self.name,
                self.interface_index,
                &self.config.dns_servers,
                full_tunnel,
            )
        }))
        .unwrap_or_else(|_| Err(io::Error::other("panic while installing WFP policy")));
        match installed {
            Ok(policy) => *self.firewall.lock() = policy,
            Err(e) => {
                error!("WFP policy install failed: {e}");
                return Err(e);
            }
        }
        self.adapter
            .set_mtu(self.mtu as usize)
            .map_err(wintun_error)?;
        self.configure_addresses()?;
        if !self.config.dns_servers.is_empty() {
            self.adapter
                .set_dns_servers(&self.config.dns_servers)
                .map_err(wintun_error)?;
        }

        for endpoint in endpoint_set(peers) {
            self.protect_endpoint(endpoint)?;
        }
        for (address, prefix) in system_route_set(peers) {
            debug!(
                "Adding route: {address}/{prefix} ifIndex={}",
                self.interface_index
            );
            self.install_tunnel_route(address, prefix)?;
        }
        for &dns in &self.config.dns_servers {
            self.install_tunnel_route(dns, if dns.is_ipv4() { 32 } else { 128 })?;
        }
        self.execute_hooks(&self.config.post_up, "PostUp");
        Ok(())
    }

    fn down(&self) -> io::Result<()> {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        info!("Bringing down Wintun interface {}", self.name);
        // Remove WFP enforcement FIRST: nothing below (hooks, PowerShell,
        // joining the reader) may block it. Errors are logged, never fatal.
        let policy = self.firewall.lock().take();
        if let Some(policy) = policy {
            if self.preserve_policy.load(Ordering::Acquire) {
                firewall::Firewall::preserve(&self.name, policy);
            } else if let Err(e) = policy.release() {
                error!("WFP policy removal reported: {e}");
            }
        }
        self.execute_hooks(&self.config.post_down, "PostDown");
        self.cleanup_tunnel_routes();
        self.cleanup_bypass_routes();
        self.cleanup_dns();
        self.cleanup_addresses();
        if let Some(mtu) = self.original_mtu {
            let _ = self.adapter.set_mtu(mtu);
        }
        let _ = self.rx.close();
        while self.rx.try_recv().is_ok() {}
        let _ = self.session.shutdown();
        if let Some(reader) = self.reader.lock().take() {
            let _ = reader.join();
        }
        Ok(())
    }

    fn reload_routes(&self, old_peers: &[PeerConfig], new_peers: &[PeerConfig]) -> io::Result<()> {
        super::dns::validate_routes(&self.config.dns_servers, new_peers)?;
        let old_endpoints = endpoint_set(old_peers);
        let new_endpoints = endpoint_set(new_peers);
        for endpoint in new_endpoints.difference(&old_endpoints) {
            self.protect_endpoint(*endpoint)?;
        }

        let old_routes = system_route_set(old_peers);
        let new_routes = system_route_set(new_peers);
        for &(address, prefix) in new_routes.difference(&old_routes) {
            self.install_tunnel_route(address, prefix)?;
        }
        for &(address, prefix) in old_routes.difference(&new_routes) {
            if !self.config.dns_servers.contains(&address)
                || prefix != if address.is_ipv4() { 32 } else { 128 }
            {
                self.remove_tunnel_route(address, prefix);
            }
        }
        for endpoint in old_endpoints.difference(&new_endpoints) {
            self.unprotect_endpoint(*endpoint);
        }
        Ok(())
    }

    fn run_command(&self, command: &str) -> io::Result<()> {
        self.run_windows_command(command)
    }

    fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> {
        WindowsTunDevice::protect_endpoint(self, endpoint)
    }
}

impl Drop for WindowsTunDevice {
    fn drop(&mut self) {
        let _ = self.down();
    }
}

fn wintun_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, error.to_string())
}

fn load_wintun() -> io::Result<Wintun> {
    if let Ok(path) = env::var("WINTUN_DLL") {
        return unsafe { wintun_bindings::load_from_path(path) }.map_err(wintun_error);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join("wintun.dll");
            if candidate.exists() {
                return unsafe { wintun_bindings::load_from_path(candidate) }.map_err(wintun_error);
            }
        }
    }
    unsafe { wintun_bindings::load_from_path(PathBuf::from("wintun.dll")) }.map_err(wintun_error)
}

fn host_prefix(address: IpAddr) -> String {
    format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 })
}

fn powershell_capture(script: &str) -> io::Result<String> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(io::Error::new(
            io::ErrorKind::Other,
            if stderr.is_empty() {
                "PowerShell command failed".into()
            } else {
                stderr
            },
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn run_powershell(script: &str) -> io::Result<()> {
    powershell_capture(script).map(|_| ())
}

fn find_best_route(address: IpAddr) -> io::Result<NativeRoute> {
    let script = format!(
        "$ErrorActionPreference='Stop'; $x=@(Find-NetRoute -RemoteIPAddress '{}' -ErrorAction Stop); $r=$x | Where-Object {{$_.DestinationPrefix}} | Select-Object -First 1; if($null -eq $r){{exit 3}}; Write-Output (\"$($r.InterfaceIndex)|$($r.NextHop)\")",
        address
    );
    let output = powershell_capture(&script)?;
    let (index, next_hop) = output
        .lines()
        .last()
        .unwrap_or("")
        .split_once('|')
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected Find-NetRoute output: {output}"),
            )
        })?;
    Ok(NativeRoute {
        interface_index: index
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid interface index"))?,
        next_hop: next_hop
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid next hop"))?,
    })
}

fn route_exists_outside(prefix: &str, tunnel_index: u32) -> io::Result<bool> {
    let script = format!(
        "$r=Get-NetRoute -DestinationPrefix '{}' -ErrorAction SilentlyContinue | Where-Object {{$_.InterfaceIndex -ne {}}} | Select-Object -First 1; if($null -eq $r){{Write-Output '0'}}else{{Write-Output '1'}}",
        prefix, tunnel_index
    );
    Ok(powershell_capture(&script)?.lines().last() == Some("1"))
}

fn route_exists(prefix: &str, route: &NativeRoute) -> io::Result<bool> {
    let script = format!(
        "$r=Get-NetRoute -DestinationPrefix '{}' -InterfaceIndex {} -ErrorAction SilentlyContinue | Where-Object {{$_.NextHop -eq '{}'}} | Select-Object -First 1; if($null -eq $r){{Write-Output '0'}}else{{Write-Output '1'}}",
        prefix, route.interface_index, route.next_hop
    );
    Ok(powershell_capture(&script)?.lines().last() == Some("1"))
}

fn add_windows_route(prefix: &str, route: &NativeRoute, metric: u32) -> io::Result<bool> {
    if route_exists(prefix, route)? {
        return Ok(false);
    }
    let script = format!(
        "$ErrorActionPreference='Stop'; New-NetRoute -DestinationPrefix '{}' -InterfaceIndex {} -NextHop '{}' -RouteMetric {} -PolicyStore ActiveStore -ErrorAction Stop | Out-Null",
        prefix, route.interface_index, route.next_hop, metric
    );
    run_powershell(&script)?;
    Ok(true)
}

fn remove_windows_route(prefix: &str, route: &NativeRoute) -> io::Result<()> {
    let script = format!(
        "Get-NetRoute -DestinationPrefix '{}' -InterfaceIndex {} -ErrorAction SilentlyContinue | Where-Object {{$_.NextHop -eq '{}'}} | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue",
        prefix, route.interface_index, route.next_hop
    );
    run_powershell(&script)
}
