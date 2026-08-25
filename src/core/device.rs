// src/device.rs
use async_trait::async_trait;
use log::{debug, info, warn};
use std::io;
use std::sync::Arc;
use std::process::Command;

use crate::config::{InterfaceConfig, PeerConfig};

// =========================================================================
// 1. TRAIT DEFINITION
// =========================================================================

//Manual tun handling
//We might use "tun" crate here
//

#[async_trait]
pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;
    fn mtu(&self) -> u32;

    /// Reads a packet from the TUN interface.
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Writes a packet to the TUN interface.
    async fn write(&self, buf: &[u8]) -> io::Result<()>;

    /// Brings the interface UP, assigns IP, and adds routes.
    fn up(&self, peers: &[PeerConfig]) -> io::Result<()>;

    /// Brings the interface DOWN.
    fn down(&self) -> io::Result<()>;

    /// Executes a shell command (Required for hooks).
    fn run_command(&self, command: &str) -> io::Result<()>;

    /// Refreshes OS routes after a live peer reload. Userspace devices may
    /// leave this as a no-op because routing is handled by the embedding app.
    fn reload_routes(&self, _old_peers: &[PeerConfig], _new_peers: &[PeerConfig]) -> io::Result<()> {
        Ok(())
    }
}

// Implement TunDevice for Arc<T> automatically.
#[async_trait]
impl<T: TunDevice + ?Sized> TunDevice for Arc<T> {
    fn name(&self) -> &str { (**self).name() }
    fn mtu(&self) -> u32 { (**self).mtu() }
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> { (**self).read(buf).await }
    async fn write(&self, buf: &[u8]) -> io::Result<()> { (**self).write(buf).await }
    fn up(&self, peers: &[PeerConfig]) -> io::Result<()> { (**self).up(peers) }
    fn down(&self) -> io::Result<()> { (**self).down() }
    fn run_command(&self, command: &str) -> io::Result<()> { (**self).run_command(command) }
    fn reload_routes(&self, old_peers: &[PeerConfig], new_peers: &[PeerConfig]) -> io::Result<()> {
        (**self).reload_routes(old_peers, new_peers)
    }
}

// =========================================================================
// 2. LINUX IMPLEMENTATION
// =========================================================================

#[cfg(target_os = "linux")]
pub use linux::LinuxTunDevice;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use smol::Async;
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::os::unix::io::FromRawFd;
    use libc::{c_char, c_short, c_ulong, IFF_TUN, IFF_NO_PI, O_RDWR, O_NONBLOCK, IFNAMSIZ};
    use std::mem;
    use std::collections::HashSet;

    // Use qualified paths for Read/Write to avoid conflicts with AsyncReadExt
    use std::io::{Read, Write};

    const TUNSETIFF: c_ulong = 0x400454ca;

    #[repr(C)]
    struct ifreq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: c_short,
    }

    pub struct LinuxTunDevice {
        file: Async<File>,
        name: String,
        mtu: u32,
        config: InterfaceConfig,
    }

    impl LinuxTunDevice {
        pub fn new(name: &str, config: InterfaceConfig) -> io::Result<Self> {
            let (file, actual_name) = create_tun_interface(name)?;

            // Async::new works on Linux because File implements AsFd
            let async_file = Async::new(file)?;

            info!("Created TUN device: {}", actual_name);

            Ok(Self {
                file: async_file,
                name: actual_name,
                mtu: config.mtu,
                config,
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
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Command failed: {}", stderr.trim()),
                ));
            }
            Ok(())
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
            // FIX: Use read_with to read via shared reference (&self)
            // On Linux, &File implements Read, so we can read without &mut self.file
            self.file.read_with(|f| {
                let mut f_ref = f; // Create a mutable reference to the shared ref
                f_ref.read(buf)
            }).await
        }

        async fn write(&self, buf: &[u8]) -> io::Result<()> {
            // FIX: Use write_with for shared reference writing
            self.file.write_with(|f| {
                let mut f_ref = f;
                f_ref.write(buf)
            }).await.map(|_| ())
        }

        fn up(&self, peers: &[PeerConfig]) -> io::Result<()> {
            info!("Bringing up interface {}", self.name);

            for addr in &self.config.addresses {
                info!("Assigning address {}/{} to {}", addr.address, addr.prefix, self.name);
                self.run_shell_command(&format!(
                    "ip address add {}/{} dev {}",
                    addr.address, addr.prefix, self.name
                ))?;
            }

            self.run_shell_command(&format!("ip link set dev {} mtu {}", self.name, self.mtu))?;
            self.run_shell_command(&format!("ip link set dev {} up", self.name))?;

            info!("Adding routes for {} peers...", peers.len());
            for peer in peers {
                for allowed in &peer.allowed_ips {
                    let route_target = format!("{}/{}", allowed.address, allowed.prefix);
                    debug!("Adding route: {} dev {}", route_target, self.name);
                    let family = if allowed.address.is_ipv6() { "-6 " } else { "" };
                    let _ = self.run_shell_command(&format!(
                        "ip {}route replace {} dev {}",
                        family, route_target, self.name
                    ));
                }
            }

            self.execute_hooks(&self.config.post_up, "PostUp");
            Ok(())
        }

        fn down(&self) -> io::Result<()> {
            info!("Bringing down interface {}", self.name);
            self.execute_hooks(&self.config.post_down, "PostDown");
            let _ = self.run_shell_command(&format!("ip link set dev {} down", self.name));
            Ok(())
        }

        fn reload_routes(&self, old_peers: &[PeerConfig], new_peers: &[PeerConfig]) -> io::Result<()> {
            fn routes(peers: &[PeerConfig]) -> HashSet<String> {
                peers
                    .iter()
                    .flat_map(|peer| peer.allowed_ips.iter())
                    .map(|cidr| format!("{}/{}", cidr.address, cidr.prefix))
                    .collect()
            }

            let old_routes = routes(old_peers);
            let new_routes = routes(new_peers);

            // Install/replace new routes first. If that fails, the old routing
            // remains usable and Node can reject the reload without disconnecting
            // existing peers. Retire removed routes only after additions succeed.
            for route in new_routes.difference(&old_routes) {
                let family = if route.contains(':') { "-6 " } else { "" };
                self.run_shell_command(&format!(
                    "ip {}route replace {} dev {}", family, route, self.name
                ))?;
            }
            for route in old_routes.difference(&new_routes) {
                let family = if route.contains(':') { "-6 " } else { "" };
                let _ = self.run_shell_command(&format!(
                    "ip {}route del {} dev {}", family, route, self.name
                ));
            }
            Ok(())
        }

        fn run_command(&self, command: &str) -> io::Result<()> {
            self.run_shell_command(command)
        }
    }

    fn create_tun_interface(name: &str) -> io::Result<(File, String)> {
        let path = CString::new("/dev/net/tun").expect("CString::new failed");

        // Open the clone device
        let fd = unsafe { libc::open(path.as_ptr(), O_RDWR | O_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Prepare ifreq structure
        let mut ifr: ifreq = unsafe { mem::zeroed() };
        ifr.ifr_flags = (IFF_TUN | IFF_NO_PI) as c_short;

        let name_bytes = name.as_bytes();
        if name_bytes.len() >= IFNAMSIZ {
            unsafe { libc::close(fd) }; // Don't forget to close fd on error
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Interface name too long"));
        }

        // Copy name bytes safely
        for (i, &byte) in name_bytes.iter().enumerate() {
            ifr.ifr_name[i] = byte;
        }

        //let res = unsafe { libc::ioctl(fd, TUNSETIFF as libc::c_int, &mut ifr) };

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

        // Wrap raw fd in File
        let file = unsafe { File::from_raw_fd(fd) };

        Ok((file, actual_name))
    }
}

