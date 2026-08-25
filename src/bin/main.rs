// Wireguard-W-RS 1.0.0 CLI entry point.

use nblib_awg::core::config::parse;
use nblib_awg::core::device::{TunDevice, LinuxTunDevice};
use nblib_awg::core::node::Node;
use nblib_awg::core::cryptography::{generate_keypair, Key, private_to_public_key};
use nblib_awg::core::utils::{configure_crypto_workers, control_crypto_parallelism, data_crypto_parallelism};

use std::env;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::fs::{File, OpenOptions};

use log::{error, info, warn, LevelFilter};

//Catch any panic/crash
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // ── Timestamp 
        let now = chrono::Local::now();
        let ts  = now.format("%Y-%m-%d_%H-%M-%S").to_string();  // safe for filenames
        let ts_human = now.format("%Y-%m-%d %H:%M:%S").to_string();

        // Decode panic location and message 
        let location = info.location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown location>".to_string());

        // payload() is &dyn Any — try the two common forms
        let message: String = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "(non-string panic payload)".to_string()
        };

        // Capture backtrace 
        unsafe {
            std::env::set_var("RUST_BACKTRACE", "full");
        }
        let backtrace = std::backtrace::Backtrace::capture();
        let backtrace_str = format!("{backtrace}");

        // Build crash summary 
        let crash_text = format!(
            "!!!CRASH REPORT — WireGuard-W-RS\n\
             ═══════════════════════════════════════════════════════════════\n\
             Timestamp : {ts_human}\n\
             Location  : {location}\n\
             Message   : {message}\n\
             ═══════════════════════════════════════════════════════════════\n\
             \n\
             This file was written by the panic hook before the process exited.\n\
             See STACKTRACE_{ts}.txt for the full call stack.\n\
             \n\
             Tip: re-run with RUST_BACKTRACE=full for maximum detail,\n\
             or build with debug symbols (remove --release) for line numbers.\n",
        );

        // Write !!!CRASH_<timestamp>.txt 
        let crash_filename = format!("!!!CRASH_{ts}.txt");
        match File::create(&crash_filename) {
            Ok(mut f) => {
                let _ = f.write_all(crash_text.as_bytes());
                let _ = f.flush();
                // Print to stderr so it's visible in journald / console even if
                // the log file isn't open yet.
                eprintln!("\n[PANIC] Crash report written to: {crash_filename}");
            }
            Err(e) => {
                eprintln!("[PANIC] Could not write crash file '{crash_filename}': {e}");
            }
        }

        // Write STACKTRACE_<timestamp>.txt
        let stack_filename = format!("STACKTRACE_{ts}.txt");
        let stack_header = format!(
            "STACKTRACE — WireGuard-W-RS\n\
             ═══════════════════════════════════════════════════════════════\n\
             Timestamp : {ts_human}\n\
             Panic at  : {location}\n\
             Message   : {message}\n\
             ═══════════════════════════════════════════════════════════════\n\n",
        );

        match File::create(&stack_filename) {
            Ok(mut f) => {
                let _ = f.write_all(stack_header.as_bytes());

                if backtrace_str.trim().is_empty()
                    || backtrace_str.contains("disabled backtrace")
                    || backtrace_str.contains("unsupported")
                {
                    let hint = "Backtrace not available.\n\
                                Rebuild with debug symbols or set RUST_BACKTRACE=full.\n";
                    let _ = f.write_all(hint.as_bytes());
                } else {
                    let _ = f.write_all(backtrace_str.as_bytes());
                }

                let _ = f.flush();
                eprintln!("[PANIC] Stack trace written to:  {stack_filename}");
            }
            Err(e) => {
                eprintln!("[PANIC] Could not write stack trace file '{stack_filename}': {e}");
                eprintln!("{backtrace_str}");
            }
        }

        eprintln!("[PANIC] {info}");

    }));
}

struct TeeWriter {
    file: Option<Arc<Mutex<File>>>,
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let stdout_len = std::io::stdout().write(buf)?;
        if let Some(file_mutex) = &self.file {
            if let Ok(mut f) = file_mutex.lock() {
                let _ = f.write_all(buf);
            }
        }
        Ok(stdout_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        if let Some(file_mutex) = &self.file {
            if let Ok(mut f) = file_mutex.lock() {
                let _ = f.flush();
            }
        }
        Ok(())
    }
}


fn parse_buffer_size(s: &str) -> u64 {
    let lower = s.to_lowercase();
    let cleaned: String = lower.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
    let num: f64 = cleaned.parse().unwrap_or(32.0);

    if lower.contains('g') {
        (num * 1024.0 * 1024.0 * 1024.0) as u64
    } else if lower.contains('m') {
        (num * 1024.0 * 1024.0) as u64
    } else if lower.contains('k') {
        (num * 1024.0) as u64
    } else {
        (num * 1024.0 * 1024.0) as u64
    }
}

fn file_fingerprint(path: &std::path::Path) -> std::io::Result<u64> {
    let bytes = std::fs::read(path)?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    Ok(hasher.finish())
}


fn main() -> std::io::Result<()> {
    //Hooks loading first
    install_panic_hook();

    let args: Vec<String> = env::args().collect();

    let mut config_path = "wg0.conf".to_string();
    let mut log_level = LevelFilter::Info;
    let mut log_file_path: Option<String> = None;
    let mut print_stats = false;
    let mut log_ips = false;
    let mut hot_reload = false;

    let mut packet_workers: usize = 0;
    let mut thread_budget: usize = 0;
    let mut buffer_size: u64 = 0;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--gen-ml512-keypair" => {
                #[cfg(feature = "pqc")]
                {
                    use nblib_awg::core::pqc::generate_ml512_keypair;
                    let pair = generate_ml512_keypair();
                    println!("MLKEM512PrivateKey = {}", pair.private_key);
                    println!("MLKEM512PublicKey = {}", pair.public_key);
                    return Ok(());
                }
                #[cfg(not(feature = "pqc"))]
                {
                    eprintln!("ML-KEM support is not compiled in. Rebuild with --features pqc.");
                    std::process::exit(2);
                }
            }
            "--gen-ml768-keypair" => {
                #[cfg(feature = "pqc")]
                {
                    use nblib_awg::core::pqc::generate_ml768_keypair;
                    let pair = generate_ml768_keypair();
                    println!("MLKEM768PrivateKey = {}", pair.private_key);
                    println!("MLKEM768PublicKey = {}", pair.public_key);
                    return Ok(());
                }
                #[cfg(not(feature = "pqc"))]
                {
                    eprintln!("ML-KEM support is not compiled in. Rebuild with --features pqc.");
                    std::process::exit(2);
                }
            }
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            "--log-level" => {
                if i + 1 < args.len() {
                    log_level = match args[i + 1].to_lowercase().as_str() {
                        "error" => LevelFilter::Error,
                        "warn"  => LevelFilter::Warn,
                        "info"  => LevelFilter::Info,
                        "debug" => LevelFilter::Debug,
                        "trace" => LevelFilter::Trace,
                        _       => LevelFilter::Info,
                    };
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--log-to-file" => {
                if i + 1 < args.len() {
                    log_file_path = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--print-stats" => {
                print_stats = true;
                i += 1;
            }
            "--log-ips" => {
                log_ips = true;
                i += 1;
            }
            "--hot-reload" => {
                hot_reload = true;
                i += 1;
            }
            "--packet-workers" => {
                if i + 1 < args.len() {
                    packet_workers = args[i + 1].parse().unwrap_or(0);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--threads" => {
                if i + 1 < args.len() {
                    thread_budget = args[i + 1].parse().unwrap_or(0);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--buffer-size" => {
                if i + 1 < args.len() {
                    buffer_size = parse_buffer_size(&args[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            cmd if !cmd.starts_with('-') => {
                match cmd {
                    "genkey" | "genpsk" => {
                        let (priv_key, _) = generate_keypair();
                        println!("{}", priv_key.to_base64());
                        return Ok(());
                    }
                    "pubkey" => {
                        let mut input = String::new();
                        std::io::stdin().read_line(&mut input)?;
                        let trimmed = input.trim();
                        if let Ok(priv_key) = Key::try_from_base64(trimmed) {
                            let pub_key = private_to_public_key(&priv_key);
                            println!("{}", pub_key.to_base64());
                        } else {
                            eprintln!("Invalid private key format");
                            std::process::exit(1);
                        }
                        return Ok(());
                    }
                    _ => {
                        config_path = cmd.to_string();
                        i += 1;
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    // Logger 
    let log_file = if let Some(path) = log_file_path {
        Some(Arc::new(Mutex::new(
            OpenOptions::new().create(true).append(true).open(path)?,
        )))
    } else {
        None
    };

    let logger = Box::new(TeeWriter { file: log_file });

    env_logger::Builder::new()
        .filter_level(log_level)
        .format(|buf, record| {
            let emoji = match record.level() {
                log::Level::Error => "❌",
                log::Level::Warn  => "⚠️",
                log::Level::Info  => "🚀",
                log::Level::Debug => "🔍",
                log::Level::Trace => "📍",
            };
            writeln!(
                buf,
                "[{}] {} {}: {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                emoji,
                record.level(),
                record.args()
            )
        })
        .target(env_logger::Target::Pipe(logger))
        .init();

    info!("🌟 WireGuard-W-RS 1.0.0 — WireGuard / AmneziaWG 3.1");
    //info!("Panic hook  : active (!!!CRASH_*.txt + STACKTRACE_*.txt on crash)");
    let cpu_budget = if thread_budget > 0 { thread_budget.max(3) } else { num_cpus::get().max(3) };
    let async_workers = (cpu_budget / 4).clamp(1, 4);
    let crypto_budget = cpu_budget.saturating_sub(async_workers).max(2);
    let _ = configure_crypto_workers(crypto_budget);

    info!("UDP workers : {} (0=auto) | thread budget: {} ({} async + {} control + {} data) | Log IPs: {}",
          if packet_workers == 0 { "auto".to_string() } else { packet_workers.to_string() },
          cpu_budget,
          async_workers,
          control_crypto_parallelism(),
          data_crypto_parallelism(),
          if log_ips { "enabled" } else { "disabled" });

    // Drive smol's global executor from a small I/O worker set. CPU-heavy work
    for n in 0..async_workers {
        std::thread::Builder::new()
            .name(format!("smol-io-{}", n))
            .spawn(move || smol::block_on(std::future::pending::<()>()))
            .expect("failed to start async worker");
    }

    // Start node 
    smol::block_on(async {
        let path_obj = std::path::Path::new(&config_path);
        let interface_name = path_obj
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wg0")
            .to_string();

        if !path_obj.exists() {
            error!("Configuration file not found: {}", config_path);
            print_help();
            return Ok(());
        }

        let (iface_config, peer_configs) = match parse(path_obj) {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to parse configuration: {}", e);
                return Ok(());
            }
        };

        let device = Arc::new(LinuxTunDevice::new(&interface_name, iface_config.clone())?);
        device.up(&peer_configs)?;

        let node = Node::new(
            iface_config,
            peer_configs,
            device.clone(),
            print_stats,
            log_ips,
            packet_workers,
            buffer_size,
        ).await;

        node.clone().start().await;

        if hot_reload {
            let reload_node = node.clone();
            let reload_path = std::path::PathBuf::from(&config_path);
            smol::spawn(async move {
                let mut last_seen = file_fingerprint(&reload_path).ok();
                loop {
                    smol::Timer::after(std::time::Duration::from_millis(500)).await;
                    let fingerprint = match file_fingerprint(&reload_path) {
                        Ok(value) => value,
                        Err(e) => {
                            warn!("Hot reload cannot read {}: {}", reload_path.display(), e);
                            continue;
                        }
                    };
                    if last_seen == Some(fingerprint) {
                        continue;
                    }
                    last_seen = Some(fingerprint);
                    match parse(&reload_path) {
                        Ok((new_iface, new_peers)) => {
                            match reload_node.reload_peers(&new_iface, new_peers) {
                                Ok(report) => info!(
                                    "Hot reload applied: {} added, {} removed, {} replaced, {} unchanged",
                                    report.added, report.removed, report.replaced, report.unchanged
                                ),
                                Err(e) => warn!("Hot reload rejected: {}", e),
                            }
                        }
                        Err(e) => warn!("Hot reload ignored invalid configuration: {}", e),
                    }
                }
            }).detach();
            info!("Hot reload enabled for {} (peer-level changes)", config_path);
        }

        let (ctrlc_tx, ctrlc_rx) = smol::channel::bounded(1);
        ctrlc::set_handler(move || {
            let _ = ctrlc_tx.try_send(());
        }).expect("Error setting Ctrl-C handler");

        info!("✅ Interface {} is active and listening. Press Ctrl+C to stop.", device.name());
        let _ = ctrlc_rx.recv().await;

        info!("Shutting down gracefully...");
        let _ = device.down();
        Ok::<(), std::io::Error>(())
    })
}

fn print_help() {
    println!("🌟 WireGuard-W-RS 1.0.0 — AmneziaWG / WireGuard Rust Server");
    println!();
    println!("Usage: wireguard-w-rs [OPTIONS] [CONFIG_FILE]");
    println!();
    println!("Options:");
    println!("  --gen-ml512-keypair     Generate ML-KEM-512 keypair (requires pqc feature)");
    println!("  --gen-ml768-keypair     Generate ML-KEM-768 keypair (requires pqc feature)");
    println!("  --packet-workers <N>     UDP receive sockets (0 = auto)");
    println!("  --threads <N>            Total async/crypto worker budget (minimum 3)");
    println!("  --buffer-size <SIZE>     Memory pool (e.g. 32G, 512m, 0 = auto)");
    println!("  --print-stats            Dump stats every 10s to stats.<iface>.txt");
    println!("  --log-ips                Print client IP on every handshake");
    println!("  --hot-reload             Reload peer changes when config file changes");
    println!("  --log-level <LEVEL>      error | warn | info | debug | trace");
    println!("  --log-to-file <PATH>     Log to file + stdout");
    println!("  -h, --help               Show this help");
    println!();
    println!("Commands:");
    println!("  genkey                   Generate private key");
    println!("  genpsk                   Generate preshared key");
    println!("  pubkey                   Read private key from stdin and print public key");
    println!("Example:");
    println!("  ./wireguard-w-rs wg0.conf --threads 12 --packet-workers 8 --hot-reload --print-stats");
}
