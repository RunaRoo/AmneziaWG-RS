# Wireguard-W-RS 1.0.0 testing notes

This archive is a development/testing candidate for the 1.0.0 line.

`Cargo.lock` is intentionally not included because the inherited lockfile described the older dependency graph. The first Cargo build/check will generate a fresh lockfile including the optional ML-KEM dependencies. Commit that generated lockfile after the build matrix passes.

## Recommended checks

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo check --all-targets --features amnezia,pqc
cargo check --all-targets --features amnezia,pqc,c-api
cargo check --all-targets --features amnezia,pqc,python
cargo test --all-targets --features amnezia,pqc
cargo clippy --all-targets --features amnezia,pqc -- -D warnings
```

The same checks are represented in `.github/workflows/security.yml`. CodeQL and Dependabot configuration are included under `.github/`.

## Infinite handshakes

`InfiniteHandshakes` defaults to `true`. Peers with an endpoint retry at `RekeyTimeout` until a handshake succeeds. For a finite retry policy, set `InfiniteHandshakes = false` and a positive `MaxHandshakeAttempts`.

## Hot reload

Start with:

```bash
./wireguard-w-rs /etc/wireguard/wg0.conf --hot-reload
```

Reloadable without restarting the interface:

- peer addition/removal
- peer endpoint
- AllowedIPs
- PresharedKey
- PersistentKeepalive
- peer ML-KEM public key

On Linux, AllowedIPs updates also refresh the kernel route table.

Interface-level changes are intentionally rejected and require restart. This includes interface private key, addresses, listen port, MTU, AWG interface parameters, HeaderProtectionKey and interface ML-KEM private key.

## Concurrency changes

- separate bounded control and data Rayon pools
- bounded unknown-handshake admission queue
- fixed handshake dispatcher count
- wakeable per-peer nearest-deadline timers instead of periodic Node-wide or per-peer polling
- `--threads` configures the crypto/async CPU worker budget
- dynamic per-peer outbound encryption window (bounded to 2-16) with ordered UDP completion
- reusable receive buffers per UDP/TUN worker
- bounded peer/control/data channels provide backpressure


## testing-r1 compile hotfix

- Restored the feature-gated `AwgKind` import in the peer AWG send path.
- Removed the stale `BufMut` import from `peer.rs`.
- AWG initiation decoding now accepts extended initiations (including ML-KEM) even when RandomTrailers is disabled.
