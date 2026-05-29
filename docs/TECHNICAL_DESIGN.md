# Ruquest — Technical Design Document

## 1. Architecture Overview

```
┌───────────────────────────────────────────────────┐
│                   HTTP API (axum)                  │
│          AI Agent Skills Interface                 │
├───────────────────────────────────────────────────┤
│                  Tunnel (核心调度)                  │
│                                                    │
│  Listener ──► DNS ──► Rules ──► Policy ──► Adapter │
│  (入站)       (解析)   (匹配)   (选择)    (出站)    │
├──────────┬─────────┬─────────┬────────────────────┤
│ Listener │ DNS     │ Rule    │ Adapter            │
│ http     │ system  │ domain  │ direct / reject    │
│ socks5   │ doh     │ ipcidr  │ http / socks5      │
│ tun      │ hosts   │ geoip   │ shadowsocks        │
│          │ fakeip  │ process │ trojan / wireguard  │
├──────────┴─────────┴─────────┴────────────────────┤
│            Transport (TLS, WebSocket)              │
└───────────────────────────────────────────────────┘
```

## 2. Cargo Workspace

```
ruquest/
├── Cargo.toml                      # [workspace]
├── crates/
│   ├── ruquest-core/               # Core traits, Session, Tunnel dispatcher
│   ├── ruquest-config/             # TOML config parsing & validation
│   ├── ruquest-dns/                # DNS resolver (system, DoH, hosts, fake-ip)
│   ├── ruquest-adapter/            # Outbound protocol adapters
│   ├── ruquest-rule/               # Rule engine
│   ├── ruquest-listener/           # Inbound listeners (HTTP, SOCKS5, TUN)
│   ├── ruquest-transport/          # TLS, WebSocket transport layers
│   └── ruquest-api/                # HTTP API server (axum)
├── src/
│   └── main.rs                     # Binary entry point
├── configs/
│   └── example.toml                # Example configuration
├── docs/
│   ├── REQUIREMENTS.md
│   ├── TECHNICAL_DESIGN.md
│   └── API.md
└── tests/
    └── integration/
```

## 3. Core Abstractions

### 3.1 Session (Connection Metadata)

```rust
pub enum Network { Tcp, Udp }

pub enum Destination {
    Domain(String, u16),
    Ip(SocketAddr),
}

pub struct Session {
    pub id: u64,
    pub network: Network,
    pub src: SocketAddr,
    pub destination: Destination,
    pub process_name: Option<String>,
    pub matched_rule: Option<String>,
    pub matched_policy: Option<String>,
    pub start_time: Instant,
}
```

### 3.2 OutboundAdapter

```rust
/// Bidirectional stream abstraction
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}

#[async_trait]
pub trait OutboundAdapter: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn protocol_type(&self) -> &str;
    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>>;
    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn ProxyDatagram>>;
    async fn health_check(&self, url: &str, timeout: Duration) -> Result<Duration>;
    fn alive(&self) -> bool;
}
```

### 3.3 Rule

```rust
pub trait Rule: Send + Sync {
    fn rule_type(&self) -> &str;
    fn payload(&self) -> &str;
    fn target_policy(&self) -> &str;
    fn should_resolve_ip(&self) -> bool;
    fn match_session(&self, sess: &Session, resolved_ip: Option<IpAddr>) -> bool;
}
```

### 3.4 PolicyGroup

```rust
#[async_trait]
pub trait PolicyGroup: Send + Sync {
    fn name(&self) -> &str;
    fn group_type(&self) -> &str;
    fn proxies(&self) -> &[Arc<dyn OutboundAdapter>];
    async fn select(&self, sess: &Session) -> Result<Arc<dyn OutboundAdapter>>;
    fn current(&self) -> Arc<dyn OutboundAdapter>;
    async fn health_check_all(&self);
}
```

### 3.5 DnsResolver

```rust
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, prefer_v6: bool) -> Result<Vec<IpAddr>>;
    async fn resolve_v4(&self, host: &str) -> Result<Vec<Ipv4Addr>>;
    async fn reverse_lookup(&self, ip: IpAddr) -> Result<String>;
}
```

## 4. Tunnel Dispatch Flow

```
   ┌─────────┐
   │Listener │── accept() ──► Session constructed
   └────┬────┘
        │
        ▼
   ┌─────────┐
   │  DNS    │── resolve if destination is Domain
   └────┬────┘   (skip if rule doesn't need IP)
        │
        ▼
   ┌─────────┐
   │ Rules   │── iterate rules top-to-bottom
   └────┬────┘   first match wins → policy name
        │
        ▼
   ┌─────────┐
   │ Policy  │── lookup policy by name
   └────┬────┘   PolicyGroup.select() → OutboundAdapter
        │
        ▼
   ┌─────────┐
   │ Relay   │── adapter.connect_tcp() → ProxyStream
   └─────────┘   tokio::io::copy_bidirectional(inbound, outbound)
                  track bytes_up / bytes_down / duration
```

## 5. Key Dependencies

| Purpose | Crate | Notes |
|---------|-------|-------|
| Async runtime | `tokio` | features: full |
| HTTP API | `axum` | Lightweight, tower-based |
| TLS | `rustls` + `tokio-rustls` | No OpenSSL dependency |
| DNS | `hickory-resolver` | Async, DoH support |
| SS crypto | `aes-gcm`, `chacha20poly1305` | RustCrypto crates |
| GeoIP | `maxminddb` | mmdb reader |
| TUN (macOS) | `tun2` | utun device |
| Process info | `libproc` | macOS process name by PID |
| TOML | `toml` + `serde` | Config deserialization |
| Logging | `tracing` + `tracing-subscriber` | Structured, async-safe |
| CLI args | `clap` | Only for `--config`, `--port` etc. |
| Serialization | `serde` + `serde_json` | API responses |

## 6. Configuration Format (TOML)

```toml
[general]
log_level = "info"             # trace | debug | info | warn | error
http_listen = "127.0.0.1:8888"
socks5_listen = "127.0.0.1:8889"

[api]
listen = "127.0.0.1:9090"
secret = "your-api-token"

[dns]
servers = ["223.5.5.5", "119.29.29.29"]
doh = ["https://dns.alidns.com/dns-query"]

[dns.hosts]
"localhost" = "127.0.0.1"

[[proxy]]
name = "my-ss"
type = "shadowsocks"
server = "1.2.3.4"
port = 443
cipher = "aes-256-gcm"
password = "secret"

[[proxy]]
name = "my-trojan"
type = "trojan"
server = "example.com"
port = 443
password = "secret"
sni = "example.com"

[[proxy]]
name = "my-http"
type = "http"
server = "1.2.3.4"
port = 8080

[[proxy]]
name = "my-wg"
type = "wireguard"
server = "1.2.3.4"
port = 51820
private_key = "base64_private_key"
public_key = "base64_peer_public_key"
ip = "10.0.0.2"

[[proxy_group]]
name = "auto"
type = "url-test"
proxies = ["my-ss", "my-trojan"]
url = "http://www.gstatic.com/generate_204"
interval = 300

[[proxy_group]]
name = "proxy"
type = "select"
proxies = ["auto", "my-ss", "my-trojan", "DIRECT"]

[[rule]]
type = "DOMAIN-SUFFIX"
payload = "google.com"
policy = "proxy"

[[rule]]
type = "DOMAIN-KEYWORD"
payload = "facebook"
policy = "proxy"

[[rule]]
type = "IP-CIDR"
payload = "10.0.0.0/8"
policy = "DIRECT"

[[rule]]
type = "GEOIP"
payload = "CN"
policy = "DIRECT"

[[rule]]
type = "FINAL"
policy = "proxy"
```

## 7. HTTP API Design

All responses are JSON. Authentication via `Authorization: Bearer <secret>` header.

### Core Endpoints

```
GET    /version                → { "version": "0.1.0", "uptime": 3600 }
GET    /config                 → current config as TOML string
PUT    /config                 → replace config, hot-reload
POST   /config/reload          → reload from disk

GET    /proxies                → [{ name, type, alive, latency_ms }]
POST   /proxies/:name/healthcheck → trigger health check

GET    /groups                 → [{ name, type, current, proxies }]
PUT    /groups/:name           → { "selected": "proxy-name" }

GET    /rules                  → [{ type, payload, policy }]

GET    /connections            → [{ id, src, dst, rule, policy, upload, download, start }]
DELETE /connections            → close all
DELETE /connections/:id        → close one

GET    /traffic                → SSE stream: { upload_speed, download_speed }
GET    /logs                   → SSE stream: { level, message, timestamp }
POST   /dns/query              → { "name": "example.com" } → { "answers": [...] }
```

## 8. AI Agent Skills Integration

The HTTP API is designed so that an AI agent (e.g. Claude Code) can manage ruquest via `curl`/`fetch`. Example skills:

| Skill | API Call |
|-------|----------|
| "list proxies and their health" | `GET /proxies` |
| "switch to proxy X" | `PUT /groups/proxy {"selected":"X"}` |
| "show active connections" | `GET /connections` |
| "add a new proxy" | `GET /config` → modify TOML → `PUT /config` |
| "reload config" | `POST /config/reload` |
| "check latency of all proxies" | `POST /proxies/*/healthcheck` then `GET /proxies` |
| "block a domain" | Add rule via `PUT /config` |
| "show DNS resolution for X" | `POST /dns/query` |

## 9. Implementation Phases

### Phase 1: Skeleton & Core (1-2 weeks)
- Cargo workspace with all crates (empty stubs)
- Core traits (Session, OutboundAdapter, Rule, DnsResolver)
- TOML config parser with serde
- DIRECT + REJECT adapters
- HTTP + SOCKS5 listeners
- Tunnel dispatch loop
- Basic `main.rs` with clap

### Phase 2: Protocols & Rules (2-3 weeks)
- Shadowsocks AEAD adapter
- Trojan adapter
- WireGuard adapter (boringtun + smoltcp userspace TCP/IP stack)
- HTTP/SOCKS5 outbound adapters
- Full rule engine (Domain, IP-CIDR, GeoIP, Process)
- Policy groups (select, url-test, fallback)
- DNS resolver with DoH

### Phase 3: API & Operations (1-2 weeks)
- axum HTTP API server (all endpoints)
- Hot-reload without connection drop
- Real-time traffic/log SSE streams
- Connection tracking & management

### Phase 4: TUN & Polish (1-2 weeks)
- macOS TUN mode (utun)
- Fake-IP DNS
- GeoIP database integration
- Performance tuning & benchmarks

## 10. Testing Strategy

| Level | Approach |
|-------|----------|
| Unit | Each crate has `#[cfg(test)]` modules; mock adapters and DNS |
| Integration | Start full daemon, exercise API, verify proxy routing with `reqwest` |
| Performance | `iperf3` through proxy; benchmark rule matching with `criterion` |
| Platform | CI on macOS (GitHub Actions `macos-latest`) |
