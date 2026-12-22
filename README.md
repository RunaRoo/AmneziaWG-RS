# 🦀 Wireguard-W-RS

A high-performance, library-first Rust implementation of WireGuard® and AmneziaWG.

Wireguard-W-RS 1.0.1 focuses on protocol correctness, efficient multi-peer operation, AmneziaWG 3.1 support, reusable library interfaces, native Linux and Windows tunnels, and hardened hybrid ML-KEM handshakes. See [CHANGELOG.md](CHANGELOG.md) for everything that changed since 1.0.0.

## ✨ Key Features

- **Pure Rust core** with a native CLI frontend for **Linux and Windows** (Wintun).
- **Terminal application** `amneziawg-rs-tui` for Linux and Windows: mouse-driven, one tunnel at a time, config editor, key generation, live statistics.
- **WireGuard protocol** with NoiseIK, cookies, replay protection, routing, roaming, and rekeying.
- **AmneziaWG 3.1 configuration** including S1-S4, H1-H4 ranges, Jc/Jmin/Jmax, I1-I5, Header Protection, ContentPaddingAddition, randomized timers, RandomTrailers, and DisableCookies.
- **Library-first build**: Rust `rlib`, C-compatible `cdylib`, optional Python bindings, and a Windows native tunnel ABI.
- **Hybrid ML-KEM**: ML-KEM-512 and ML-KEM-768 (FIPS 203) handshakes, **on by default** behind the `pqc` feature. The ciphertext is authenticated, no silent downgrade, and keys are validated and zeroized.
- **DNS leak protection**: WFP DNS policy on Windows (dynamic session, removed automatically when the process exits) and per-link systemd-resolved DNS on Linux.
- **smol-based asynchronous core** with bounded queues and parallel cryptographic workers.
- **Observability** with runtime logging and optional statistics output.

## 🛠️ Building

Standard build (CLI, AmneziaWG and ML-KEM are default features):

```bash
cargo build --locked --release
```

Classic-only build without ML-KEM:

```bash
cargo build --locked --release --no-default-features --features cli,amnezia
```

Terminal application:

```bash
cargo build --locked --release --features tui
```

Python bindings:

```bash
cargo build --locked --release --features amnezia,python
```

C ABI:

```bash
cargo build --locked --release --features amnezia,c-api
```

Windows native tunnel ABI:

```bash
cargo build --locked --release --no-default-features --features awg,c-api,native-windows
```

The `python` and `native-windows` features include `c-api`. Existing feature names and aliases (`awg`, `amnezia`, `csharp`, `cli`, `pqc`) are still accepted.

## Standard WireGuard configuration

```ini
[Interface]
PrivateKey = YOUR_SERVER_PRIVATE_KEY
ListenPort = 51820
Address = 10.0.0.1/24
MTU = 1420

[Peer]
PublicKey = CLIENT_PUBLIC_KEY
AllowedIPs = 10.0.0.2/32
PersistentKeepalive = 25
```

## AmneziaWG 3.1 configuration

```ini
[Interface]
PrivateKey = YOUR_SERVER_PRIVATE_KEY
ListenPort = 51820
Address = 10.0.0.1/24
MTU = 1420

Jc = 4
Jmin = 40
Jmax = 70
S1 = 32
S2 = 32
S3 = 32
S4 = 32
H1 = 1000000-2000000
H2 = 2000001-3000000
H3 = 3000001-4000000
H4 = 4000001-5000000
HeaderProtectionKey = SHARED_32_BYTE_BASE64_KEY
ContentPaddingAddition = 0-64
RekeyAfterTime = 105-145
RekeyTimeout = 4-7
RejectAfterTime = 170-190
KeepaliveTimeout = 8-14
InfiniteHandshakes = true
MaxHandshakeAttempts = 0
RandomTrailers = true
DisableCookies = false

[Peer]
PublicKey = CLIENT_PUBLIC_KEY
AllowedIPs = 10.0.0.2/32
PersistentKeepalive = 20-30
```

When `HeaderProtectionKey` is configured, `S1`, `S2`, `S3`, and `S4` must each be at least 12 bytes.

## 🔐 ML-KEM (hybrid post-quantum handshake)

ML-KEM is optional, is enabled by key presence, and is compiled in by default.

ML-KEM-512:

```ini
[Interface]
MLKEM512PrivateKey = SERVER_MLKEM512_PRIVATE_KEY

[Peer]
MLKEM512PublicKey = CLIENT_MLKEM512_PUBLIC_KEY
```

ML-KEM-768:

```ini
[Interface]
MLKEM768PrivateKey = SERVER_MLKEM768_PRIVATE_KEY

[Peer]
MLKEM768PublicKey = CLIENT_MLKEM768_PUBLIC_KEY
```

Configure the keys on **both** sides: each interface has its own ML-KEM private key and lists the matching public key of every ML-KEM peer.

ML-KEM-512 and ML-KEM-768 cannot be mixed on the same interface. Classical peers may coexist with ML-KEM peers. A peer configured with an ML-KEM public key requires ML-KEM and does not silently downgrade.

Generate ML-KEM keys with:

```bash
./wireguard-w-rs --gen-ml512-keypair
./wireguard-w-rs --gen-ml768-keypair
```

How it works:

- The initiator encapsulates to the responder's ML-KEM public key. The ciphertext is mixed into the handshake hash **before** the timestamp AEAD, so it is authenticated. MAC1/MAC2 cover it too.
- The responder decapsulates only after the timestamp has verified, and it records the anti-replay timestamp only after decapsulation succeeds. A tampered packet cannot burn a valid timestamp.
- The 32-byte ML-KEM shared secret is mixed into the chaining key, so the handshake response and all transport keys depend on X25519 **and** ML-KEM. A wrong ML-KEM key never yields a session.
- Keys are parsed once at start and validated with the FIPS 203 checks. Private keys and shared secrets are zeroized.
- What it protects: recorded traffic against a future quantum attacker ("harvest now, decrypt later"). Peer authentication and identity hiding stay classical (X25519), as in WireGuard.

> ⚠️ **1.0.1 is not wire-compatible with the 1.0.0 ML-KEM prototype.** Upgrade both sides of a PQC tunnel together. Classic WireGuard/AmneziaWG peers are not affected.

An initiation is 918 bytes with ML-KEM-512 or 1238 bytes with ML-KEM-768, plus S1 padding. On tight MTUs, choose ML-KEM-512.

## 🚀 Usage

```text
wireguard-w-rs [OPTIONS] [CONFIG_FILE]
```

Common options:

```text
--threads <N>
--packet-workers <N>
--buffer-size <SIZE>
--print-stats
--log-ips
--hot-reload
--log-level <LEVEL>
--log-to-file <PATH>
--cleanup
-h, --help
```

WireGuard utility commands:

```text
genkey
genpsk
pubkey
```

Example:

```bash
./wireguard-w-rs /etc/wireguard/wg0.conf --threads 12 --packet-workers 8 --hot-reload --print-stats
```

With `--hot-reload`, peer-level edits are applied without restarting the interface. Peer additions, removals, endpoint changes, AllowedIPs, preshared keys, keepalive values, and peer ML-KEM keys are reloadable. On Linux, AllowedIPs changes also refresh kernel routes. Interface-level cryptographic or socket changes are rejected and require a restart.

`InfiniteHandshakes = true` is the default. A peer with an endpoint keeps sending handshake initiations at the configured `RekeyTimeout` interval until a session succeeds. To use a finite retry cap, set `InfiniteHandshakes = false` together with a positive `MaxHandshakeAttempts`.

`--cleanup` removes leftover firewall and route state from crashed runs and exits without starting a tunnel. On Windows it removes every "AmneziaWG Rust" WFP object and must run as Administrator.

## 🪟 Native tunnels and DNS

Windows (Wintun, run as Administrator):

- Routes are temporary (ActiveStore) and never persistent (`route -p`).
- When `DNS=` is set, or the tunnel is full-tunnel, WFP blocks DNS outside the tunnel. The policy lives in a **dynamic** WFP session, so Windows removes it when the process stops, fails, crashes or is killed. It never survives a reboot.
- At start, leftovers from earlier runs are removed first, and the policy is installed in one idempotent transaction. On stop, the policy is removed before anything else. A second Ctrl+C exits at once.
- DNS is set on the Wintun adapter only. The DNS settings of other adapters are never modified.

Linux:

- With systemd-resolved, `DNS=` is applied to the TUN link only and reverted on stop. `/etc/resolv.conf` is never edited.
- A failed start rolls back its completed steps. Bypass routes are journaled in `/run/amneziawg-rs/` and cleaned up at the next start.

macOS is not supported for the native CLI/TUI.

## 🖥️ Terminal application

`amneziawg-rs-tui` (build with `--features tui`) runs one tunnel at a time and keeps all data in `data/` next to the executable: `configs/*.conf`, `settings.json`, `state.json` and `logs/`. Run it as Administrator or root.

- Mouse (click, hover, wheel) and keyboard: ↑↓ select, Enter connect/disconnect, `n` new, `i` import, `e` edit, `r` rename, `d` delete, `s` settings, `l` log pane, `c` cleanup, `q` quit.
- New tunnel: generates an X25519 key pair (optionally ML-KEM-512/768) and writes a template config.
- Editor with highlighting and validation by the core parser (Ctrl+S). Ctrl+K clears the editor so you can paste a full config.
- Import `.conf` or `.zip` files by path or by drag and drop. In a zip, valid configs are imported and malformed ones are skipped.
- Live card: status, uptime, handshake age, endpoint, totals, in/out sparklines, PQC and AWG parameters.

## 📚 Library

Wireguard-W-RS is designed to be embedded as a library: Rust (`AwgLibrary`), C ABI (feature `c-api`) and Python (`nblib_awg`, feature `python`).

| Capability | C API | Python API |
| --- | --- | --- |
| Build/version/capabilities | `awg_binding_info` | `binding_info` |
| Shared logging initialization | `awg_init_logging` | `init_logging` |
| Numeric TCP connection; no host DNS | `awg_proxy_tcp_connect_ip` | `tcp_connect_ip` |
| Legacy hostname-capable connection | `awg_proxy_tcp_connect` | `tcp_connect` |
| Nonblocking events | `awg_proxy_poll_event_v2` | `poll_tcp_event` |
| Timed, channel-based event wait | `awg_proxy_wait_event_v2` | `wait_tcp_event` |
| Raw receive-drop count | `awg_proxy_raw_rx_dropped` | `raw_rx_dropped` |
| Idempotent stop without freeing | `awg_proxy_shutdown` | `shutdown` |
| Raw IP send/receive | `awg_proxy_send_ip_packet` / `awg_proxy_receive_ip_packet` | `send_ip_packet` / `receive_ip_packet` |
| Peer statistics | `awg_get_stats` | `get_peer_stats` |

Every C function exported by 1.0.0 is still exported with the same signature. New functions only add to the API. A context should have one event consumer. Never free a context while a call is in flight: call shutdown, join the waiters, then free.

The plain DLL/.so needs no Python runtime. The Python extension is a separate build of the same source that also exports the C API.

The CLI and TUI remain frontends over the same protocol core rather than separate implementations.

## 📊 Monitoring

With `--print-stats`, runtime peer statistics are written to the interface statistics file. Logging verbosity is controlled with `--log-level`.

## 🏗️ Architecture

- **Runtime:** smol
- **Key exchange:** X25519 / NoiseIK
- **Transport:** ChaCha20-Poly1305
- **Hashing/KDF:** BLAKE2s-based WireGuard primitives
- **Routing:** Patricia-tree based allowed-IP lookup
- **Replay protection:** word-based 2048-packet sliding window
- **Concurrency:** configurable async/crypto worker budget, bounded actor queues, bounded handshake admission, separate control/data crypto pools, dynamic per-peer parallel encryption, ordered outbound completion, and wakeable nearest-deadline peer timers
- **PQC:** RustCrypto ML-KEM-512 / ML-KEM-768 (FIPS 203), hybrid with X25519
- **Platforms:** Linux TUN, Windows Wintun + WFP, userspace (smoltcp) for library consumers

## 🧪 Testing

See [TESTING.md](TESTING.md) for the check matrix and the latest results.

## Disclaimer

This project is an independent implementation and is not affiliated with the WireGuard project or the Amnezia project.

WireGuard is a registered trademark of Jason A. Donenfeld. AmneziaWG is developed by the Amnezia project.

Native Windows tunnels load the official signed `wintun.dll`, which is distributed under its own license and is not part of this repository.
