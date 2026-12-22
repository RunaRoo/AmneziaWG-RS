pub mod platform;
use super::{TunDevice, endpoint_set, system_route_set};
use crate::config::{InterfaceConfig, PeerConfig};
use async_trait::async_trait;
use libc::{IFF_NO_PI, IFF_TUN, IFNAMSIZ, O_NONBLOCK, O_RDWR, c_char, c_short, c_ulong};
use log::{debug, info, warn};
use parking_lot::Mutex;
use smol::Async;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem;
use std::net::IpAddr;
use std::os::unix::io::FromRawFd;
use std::process::Command;

const TUNSETIFF: c_ulong = 0x400454ca;

#[repr(C)]
struct ifreq {
    ifr_name: [u8; IFNAMSIZ],
    ifr_flags: c_short,
}

#[derive(Clone, Debug)]
struct NativeRoute {
    gateway: Option<IpAddr>,
    device: String,
}

pub struct LinuxTunDevice {
    file: Async<File>,
    name: String,
    mtu: u32,
    config: InterfaceConfig,
    baseline_v4: Option<NativeRoute>,
    baseline_v6: Option<NativeRoute>,
    bypass_routes: Mutex<HashMap<IpAddr, NativeRoute>>,
    tunnel_routes: Mutex<HashSet<(IpAddr, u8)>>,
    dns_applied: std::sync::atomic::AtomicBool,
}

impl LinuxTunDevice {
    pub fn new(name: &str, config: InterfaceConfig) -> io::Result<Self> {
        let baseline_v4 = query_route_for(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))).ok();
        let baseline_v6 = query_route_for(IpAddr::V6(std::net::Ipv6Addr::from(
            0x2606_4700_4700_0000_0000_0000_0000_1111u128,
        )))
        .ok();
        // Undo bypass routes left behind by a crashed/killed previous run.
        cleanup_stale_routes(name);
        let (file, actual_name) = create_tun_interface(name)?;
        let async_file = Async::new(file)?;
        info!("Created TUN device: {}", actual_name);
        Ok(Self {
            file: async_file,
            name: actual_name,
            mtu: config.mtu,
            config,
            baseline_v4,
            baseline_v6,
            bypass_routes: Mutex::new(HashMap::new()),
            tunnel_routes: Mutex::new(HashSet::new()),
            dns_applied: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn execute_hooks(&self, hooks: &[String], phase: &str) {
        for hook in hooks {
            info!("Executing {} hook: {}", phase, hook);
            if let Err(e) = self.run_shell_command(hook) {
                warn!("Failed to execute {} hook '{}': {}", phase, hook, e);
            }
        }
    }

    fn run_shell_command(&self, cmd: &str) -> io::Result<()> {
        let output = Command::new("sh")
            .arg("-c")
            .arg(cmd)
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

    fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> {
        if self.bypass_routes.lock().contains_key(&endpoint) {
            return Ok(());
        }
        let prefix = host_prefix(endpoint);
        if exact_route_exists_outside(&prefix, &self.name)? {
            return Ok(());
        }
        let selected = query_route_for(endpoint)
            .ok()
            .filter(|route| route.device != self.name);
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
        install_route(&prefix, &route)?;
        self.bypass_routes.lock().insert(endpoint, route);
        self.save_route_journal();
        Ok(())
    }

    fn unprotect_endpoint(&self, endpoint: IpAddr) {
        let route = self.bypass_routes.lock().remove(&endpoint);
        if let Some(route) = route {
            let _ = remove_route(&host_prefix(endpoint), &route);
            self.save_route_journal();
        }
    }

    fn cleanup_bypass_routes(&self) {
        let routes: Vec<_> = self.bypass_routes.lock().drain().collect();
        for (endpoint, route) in routes {
            let _ = remove_route(&host_prefix(endpoint), &route);
        }
    }

    fn install_tunnel_route(&self, address: IpAddr, prefix: u8) -> io::Result<()> {
        let target = format!("{address}/{prefix}");
        let family = if address.is_ipv6() { "-6 " } else { "" };
        self.run_shell_command(&format!(
            "ip {family}route replace {target} dev {}",
            self.name
        ))?;
        self.tunnel_routes.lock().insert((address, prefix));
        Ok(())
    }

    fn remove_tunnel_route(&self, address: IpAddr, prefix: u8) {
        let target = format!("{address}/{prefix}");
        let family = if address.is_ipv6() { "-6 " } else { "" };
        let _ = self.run_shell_command(&format!("ip {family}route del {target} dev {}", self.name));
        self.tunnel_routes.lock().remove(&(address, prefix));
    }

    fn cleanup_tunnel_routes(&self) {
        let routes: Vec<_> = self.tunnel_routes.lock().drain().collect();
        for (address, prefix) in routes {
            let target = format!("{address}/{prefix}");
            let family = if address.is_ipv6() { "-6 " } else { "" };
            let _ =
                self.run_shell_command(&format!("ip {family}route del {target} dev {}", self.name));
        }
    }
}

#[async_trait]
impl TunDevice for LinuxTunDevice {
    fn name(&self) -> &str {
        &self.name
    }
    fn mtu(&self) -> u32 {
        self.mtu
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.file
            .read_with(|f| {
                let mut f_ref = f;
                f_ref.read(buf)
            })
            .await
    }

    async fn write(&self, buf: &[u8]) -> io::Result<()> {
        self.file
            .write_with(|f| {
                let mut f_ref = f;
                f_ref.write(buf)
            })
            .await
            .map(|_| ())
    }

    fn up(&self, peers: &[PeerConfig]) -> io::Result<()> {
        info!("Bringing up interface {}", self.name);
        if let Err(e) = self.up_inner(peers) {
            warn!("Interface setup failed, rolling back: {e}");
            self.rollback_network();
            return Err(e);
        }
        self.execute_hooks(&self.config.post_up, "PostUp");
        Ok(())
    }

    fn down(&self) -> io::Result<()> {
        info!("Bringing down interface {}", self.name);
        self.execute_hooks(&self.config.post_down, "PostDown");
        self.rollback_network();
        let _ = self.run_shell_command(&format!("ip link set dev {} down", self.name));
        Ok(())
    }

    fn reload_routes(&self, old_peers: &[PeerConfig], new_peers: &[PeerConfig]) -> io::Result<()> {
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
            self.remove_tunnel_route(address, prefix);
        }
        for endpoint in old_endpoints.difference(&new_endpoints) {
            self.unprotect_endpoint(*endpoint);
        }
        Ok(())
    }

    fn run_command(&self, command: &str) -> io::Result<()> {
        self.run_shell_command(command)
    }

    fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> {
        LinuxTunDevice::protect_endpoint(self, endpoint)
    }
}

impl LinuxTunDevice {
    fn up_inner(&self, peers: &[PeerConfig]) -> io::Result<()> {
        // Non-fatal on Linux (DNS= was ignored in 1.0.0): an unsafe DNS
        // set-up is reported and simply not applied.
        let dns_ok = match super::dns::validate_routes(&self.config.dns_servers, peers) {
            Ok(()) => true,
            Err(e) => {
                warn!("DNS= not applied: {e}");
                false
            }
        };
        for addr in &self.config.addresses {
            self.run_shell_command(&format!(
                "ip address add {}/{} dev {}",
                addr.address, addr.prefix, self.name
            ))?;
        }
        self.run_shell_command(&format!("ip link set dev {} mtu {}", self.name, self.mtu))?;
        self.run_shell_command(&format!("ip link set dev {} up", self.name))?;

        for endpoint in endpoint_set(peers) {
            self.protect_endpoint(endpoint)?;
        }
        for (address, prefix) in system_route_set(peers) {
            debug!("Adding route: {address}/{prefix} dev {}", self.name);
            self.install_tunnel_route(address, prefix)?;
        }
        if dns_ok {
            for &dns in &self.config.dns_servers {
                self.install_tunnel_route(dns, if dns.is_ipv4() { 32 } else { 128 })?;
            }
            self.apply_dns();
        }
        Ok(())
    }

    /// Per-link DNS through systemd-resolved. `~.` routes every query to the
    /// tunnel link. The setting belongs to our TUN link only and disappears
    /// with it (also after a crash). /etc/resolv.conf is never edited.
    fn apply_dns(&self) {
        if self.config.dns_servers.is_empty() {
            return;
        }
        let servers: Vec<String> = self
            .config
            .dns_servers
            .iter()
            .map(|ip| ip.to_string())
            .collect();
        let dns = Command::new("resolvectl")
            .arg("dns")
            .arg(&self.name)
            .args(&servers)
            .output();
        match dns {
            Ok(out) if out.status.success() => {
                self.dns_applied
                    .store(true, std::sync::atomic::Ordering::Release);
                let _ = Command::new("resolvectl")
                    .args(["domain", &self.name, "~."])
                    .output();
                let _ = Command::new("resolvectl")
                    .args(["default-route", &self.name, "yes"])
                    .output();
                info!(
                    "DNS for {} set via systemd-resolved: {}",
                    self.name,
                    servers.join(", ")
                );
            }
            Ok(out) => warn!(
                "DNS= not applied (resolvectl failed: {}); system resolver unchanged",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(_) => warn!(
                "DNS= not applied: systemd-resolved (resolvectl) not found; system resolver unchanged"
            ),
        }
    }

    fn revert_dns(&self) {
        if self
            .dns_applied
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            let _ = Command::new("resolvectl")
                .args(["revert", &self.name])
                .output();
        }
    }

    fn rollback_network(&self) {
        self.revert_dns();
        self.cleanup_tunnel_routes();
        self.cleanup_bypass_routes();
        self.save_route_journal();
    }

    fn save_route_journal(&self) {
        let path = journal_path(&self.name);
        let lines: Vec<String> = self
            .bypass_routes
            .lock()
            .iter()
            .map(|(endpoint, route)| {
                format!(
                    "{}|{}|{}",
                    host_prefix(*endpoint),
                    route.device,
                    route.gateway.map(|g| g.to_string()).unwrap_or_default()
                )
            })
            .collect();
        let result = if lines.is_empty() {
            std::fs::remove_file(&path).or_else(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
        } else {
            path.parent()
                .map(std::fs::create_dir_all)
                .transpose()
                .and_then(|_| std::fs::write(&path, lines.join("\n")))
        };
        if let Err(e) = result {
            debug!("Route journal {}: {e}", path.display());
        }
    }
}

/// /run is tmpfs: the journal never outlives a reboot.
fn journal_path(name: &str) -> std::path::PathBuf {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    std::path::PathBuf::from("/run/amneziawg-rs").join(format!("routes-{safe}"))
}

fn cleanup_stale_routes(name: &str) {
    let path = journal_path(name);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.split('|');
        let (Some(prefix), Some(device), Some(gateway)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let route = NativeRoute {
            gateway: gateway.parse().ok(),
            device: device.to_string(),
        };
        info!("Removing stale route {prefix} from a previous run");
        let _ = remove_route(prefix, &route);
    }
    let _ = std::fs::remove_file(&path);
}

impl Drop for LinuxTunDevice {
    fn drop(&mut self) {
        self.rollback_network();
    }
}

fn host_prefix(address: IpAddr) -> String {
    format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 })
}

fn route_family_arg(address: IpAddr) -> &'static str {
    if address.is_ipv4() { "-4" } else { "-6" }
}

fn parse_route(line: &str) -> io::Result<NativeRoute> {
    let parts: Vec<_> = line.split_whitespace().collect();
    let device = parts
        .windows(2)
        .find(|w| w[0] == "dev")
        .map(|w| w[1].to_string())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "route has no device"))?;
    let gateway = parts
        .windows(2)
        .find(|w| w[0] == "via")
        .and_then(|w| w[1].parse().ok());
    Ok(NativeRoute { gateway, device })
}

fn query_route_for(address: IpAddr) -> io::Result<NativeRoute> {
    let output = Command::new("ip")
        .args([
            route_family_arg(address),
            "route",
            "get",
            &address.to_string(),
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    let line = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    parse_route(&line)
}

fn exact_route_exists_outside(prefix: &str, tunnel: &str) -> io::Result<bool> {
    let address: IpAddr = prefix
        .split('/')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid route prefix"))?;
    let output = Command::new("ip")
        .args([route_family_arg(address), "route", "show", "exact", prefix])
        .output()?;
    if !output.status.success() {
        return Ok(false);
    }
    Ok(String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        parse_route(line)
            .map(|route| route.device != tunnel)
            .unwrap_or(false)
    }))
}

fn install_route(prefix: &str, route: &NativeRoute) -> io::Result<()> {
    let address: IpAddr = prefix
        .split('/')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid route prefix"))?;
    let mut args = vec![
        route_family_arg(address).to_string(),
        "route".into(),
        "replace".into(),
        prefix.into(),
    ];
    if let Some(gateway) = route.gateway {
        args.extend(["via".into(), gateway.to_string()]);
    }
    args.extend(["dev".into(), route.device.clone()]);
    let output = Command::new("ip").args(&args).output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    Ok(())
}

fn remove_route(prefix: &str, route: &NativeRoute) -> io::Result<()> {
    let address: IpAddr = prefix
        .split('/')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid route prefix"))?;
    let mut args = vec![
        route_family_arg(address).to_string(),
        "route".into(),
        "del".into(),
        prefix.into(),
    ];
    if let Some(gateway) = route.gateway {
        args.extend(["via".into(), gateway.to_string()]);
    }
    args.extend(["dev".into(), route.device.clone()]);
    let _ = Command::new("ip").args(&args).output()?;
    Ok(())
}

fn create_tun_interface(name: &str) -> io::Result<(File, String)> {
    let path = CString::new("/dev/net/tun").expect("CString::new failed");
    let fd = unsafe { libc::open(path.as_ptr(), O_RDWR | O_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifr: ifreq = unsafe { mem::zeroed() };
    ifr.ifr_flags = (IFF_TUN | IFF_NO_PI) as c_short;
    let name_bytes = name.as_bytes();
    if name_bytes.len() >= IFNAMSIZ {
        unsafe { libc::close(fd) };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Interface name too long",
        ));
    }
    for (i, &byte) in name_bytes.iter().enumerate() {
        ifr.ifr_name[i] = byte;
    }

    let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
    if res < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let actual_name = unsafe {
        CStr::from_ptr(ifr.ifr_name.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned()
    };
    let file = unsafe { File::from_raw_fd(fd) };
    Ok((file, actual_name))
}
