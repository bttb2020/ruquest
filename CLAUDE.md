# Ruquest

A high-performance network proxy kernel written in Rust.

## Build & Run

```bash
cargo build                              # debug build
cargo build --release                    # release build
cargo run -- --config configs/example.toml   # run with example config
```

## Test

```bash
cargo test                               # all tests
cargo test -p ruquest-config             # config tests only
cargo test -p ruquest-rule               # rule engine tests only
```

## Architecture

```
Listener (HTTP/SOCKS5) → DNS → Rules → PolicyGroup → Adapter (outbound) → Relay
```

### Crate Layout

| Crate | Purpose |
|-------|---------|
| `ruquest-core` | Core traits: Session, OutboundAdapter, Rule, PolicyGroup, DnsResolver, relay |
| `ruquest-config` | TOML config parsing & validation |
| `ruquest-dns` | DNS resolver (hosts + system DNS) |
| `ruquest-adapter` | Outbound: DIRECT, REJECT, HTTP, SOCKS5, Shadowsocks, Trojan, WireGuard |
| `ruquest-rule` | Rule engine: Domain, DomainSuffix, DomainKeyword, IpCidr, GeoIP, ProcessName, Final |
| `ruquest-listener` | Inbound: HTTP proxy, SOCKS5 proxy |
| `ruquest-transport` | TLS (rustls), WebSocket |
| `ruquest-api` | HTTP REST API (axum) |

### Config Format

TOML. See `configs/example.toml` for a full example.

### HTTP API

All management is via REST API at `api.listen` (default `127.0.0.1:9090`).
Key endpoints: `/version`, `/config`, `/proxies`, `/groups`, `/rules`, `/connections`.
See `docs/API.md` for full reference.

## Lint

```bash
cargo clippy --workspace
```
