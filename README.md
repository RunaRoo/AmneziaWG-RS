# 🦀 Wireguard-W-RS

A high-performance, library-first Rust implementation of WireGuard® and AmneziaWG.

Wireguard-W-RS 1.0.0 focuses on protocol correctness, efficient multi-peer operation, AmneziaWG 3.1 support, reusable library interfaces, and optional experimental ML-KEM hybrid handshakes.

## ✨ Key Features

- **Pure Rust core** with a small Linux CLI frontend.
- **WireGuard protocol** with NoiseIK, cookies, replay protection, routing, roaming, and rekeying.
- **AmneziaWG 3.1 configuration** including S1-S4, H1-H4 ranges, Jc/Jmin/Jmax, I1-I5, Header Protection, ContentPaddingAddition, randomized timers, RandomTrailers, and DisableCookies.
- **Library-first build**: Rust `rlib`, C-compatible `cdylib`, and optional Python bindings.
- **Optional ML-KEM**: ML-KEM-512 and ML-KEM-768 handshake support behind the `pqc` feature.
- **smol-based asynchronous core** with bounded queues and parallel cryptographic workers.
- **Observability** with runtime logging and optional statistics output.


## 🛠️ Building

Standard build:

```bash
cargo build --release
```

AmneziaWG build:

```bash
cargo build --release --features amnezia
```

AmneziaWG with experimental ML-KEM support:

```bash
cargo build --release --features amnezia,pqc
```

Python bindings:

```bash
cargo build --release --features amnezia,python
```

C ABI:

```bash
cargo build --release --features amnezia,c-api
```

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

## Experimental ML-KEM

ML-KEM is optional and is selected by key presence. 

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

ML-KEM-512 and ML-KEM-768 cannot be mixed on the same interface. Classical peers may coexist with ML-KEM peers. A peer configured with an ML-KEM public key requires ML-KEM and does not silently downgrade.

Generate ML-KEM keys with:

```bash
./wireguard-w-rs --gen-ml512-keypair
./wireguard-w-rs --gen-ml768-keypair
```

Both commands require a binary built with `--features pqc`.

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

## 📚 Library

Wireguard-W-RS is designed to be embedded as a library. Documentation lives under [`docs/library`](docs/library/README.md):

- Rust library API
- Python bindings
- C ABI

The CLI should remain a frontend over the same protocol core rather than a separate implementation.

## 📊 Monitoring

With `--print-stats`, runtime peer statistics are written to the interface statistics file. Logging verbosity is controlled with `--log-level`.

## 🏗️ Architecture

- **Runtime:** smol
- **Key exchange:** X25519 / NoiseIK
- **Transport:** ChaCha20-Poly1305
- **Hashing/KDF:** BLAKE2s-based WireGuard primitives
- **Routing:** Patricia-tree based allowed-IP lookup
- **Concurrency:** configurable async/crypto worker budget, bounded actor queues, bounded handshake admission, separate control/data crypto pools, dynamic per-peer parallel encryption, ordered outbound completion, and wakeable nearest-deadline peer timers
- **PQC:** optional RustCrypto ML-KEM-512 / ML-KEM-768

## Disclaimer

This project is an independent implementation and is not affiliated with the WireGuard project or the Amnezia project.

WireGuard is a registered trademark of Jason A. Donenfeld. AmneziaWG is developed by the Amnezia project.
