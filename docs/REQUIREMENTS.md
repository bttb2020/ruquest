# Ruquest — Requirements Document

## 1. Project Overview

**Ruquest** is a high-performance network proxy kernel written in Rust. It runs as a long-lived daemon process on macOS, routing traffic through configurable rules and proxy protocols. There is no GUI — all management is done via HTTP API, designed to be consumed by AI agents as skills.

## 2. Functional Requirements

### 2.1 Inbound (Listeners)

| ID | Feature | Priority |
|----|---------|----------|
| IN-1 | HTTP/HTTPS proxy listener | P0 |
| IN-2 | SOCKS5 proxy listener | P0 |
| IN-3 | macOS TUN (utun) for global traffic capture | P1 |

### 2.2 Outbound (Proxy Protocols)

| ID | Protocol | Priority |
|----|----------|----------|
| OUT-1 | DIRECT (no proxy) | P0 |
| OUT-2 | REJECT (block traffic) | P0 |
| OUT-3 | HTTP / HTTPS proxy | P0 |
| OUT-4 | SOCKS5 | P0 |
| OUT-5 | Shadowsocks (AEAD: aes-256-gcm, chacha20-poly1305) | P0 |
| OUT-6 | Trojan | P0 |
| OUT-7 | VMess / VLESS | P1 |
| OUT-8 | TUIC / Hysteria 2 (QUIC-based) | P1 |
| OUT-9 | WireGuard (boringtun + smoltcp) | P0 ✅ |
| OUT-10 | SSH tunnel | P2 |

### 2.3 Rule Engine

| ID | Rule Type | Priority |
|----|-----------|----------|
| R-1 | DOMAIN (exact match) | P0 |
| R-2 | DOMAIN-SUFFIX | P0 |
| R-3 | DOMAIN-KEYWORD | P0 |
| R-4 | IP-CIDR / IP-CIDR6 | P0 |
| R-5 | GEOIP | P0 |
| R-6 | PROCESS-NAME | P0 |
| R-7 | FINAL (default) | P0 |
| R-8 | RULE-SET (remote rule collections) | P1 |
| R-9 | AND / OR / NOT (logical rules) | P1 |
| R-10 | SRC-IP-CIDR | P2 |
| R-11 | DST-PORT / SRC-PORT | P2 |

### 2.4 Policy Groups

| ID | Type | Description | Priority |
|----|------|-------------|----------|
| PG-1 | select | Manual selection via API | P0 |
| PG-2 | url-test | Auto-select lowest latency | P0 |
| PG-3 | fallback | Use first available | P0 |
| PG-4 | load-balance | Distribute across proxies | P1 |

### 2.5 DNS

| ID | Feature | Priority |
|----|---------|----------|
| D-1 | System DNS forwarding | P0 |
| D-2 | DNS-over-HTTPS (DoH) | P0 |
| D-3 | DNS-over-TLS (DoT) | P1 |
| D-4 | Local host mapping | P0 |
| D-5 | Fake-IP mode (for TUN) | P1 |
| D-6 | Per-domain DNS server routing | P1 |

### 2.6 HTTP API (for AI Agent Skills)

The API is the **sole management interface**. All operations an AI agent needs are exposed here.

| ID | Endpoint | Method | Description | Priority |
|----|----------|--------|-------------|----------|
| A-1 | `/version` | GET | Runtime version & uptime | P0 |
| A-2 | `/config` | GET | Current running config (TOML) | P0 |
| A-3 | `/config` | PUT | Replace full config & hot-reload | P0 |
| A-4 | `/config/reload` | POST | Reload config from disk | P0 |
| A-5 | `/proxies` | GET | List all proxies with latency | P0 |
| A-6 | `/proxies/{name}/healthcheck` | POST | Trigger health check | P0 |
| A-7 | `/groups` | GET | List policy groups & current selection | P0 |
| A-8 | `/groups/{name}` | PUT | Switch selected proxy in a group | P0 |
| A-9 | `/rules` | GET | List active rules | P0 |
| A-10 | `/connections` | GET | Active connections (live) | P0 |
| A-11 | `/connections` | DELETE | Close all / specific connections | P0 |
| A-12 | `/traffic` | GET | Real-time traffic stats (SSE) | P1 |
| A-13 | `/logs` | GET | Real-time logs (SSE) | P1 |
| A-14 | `/dns/query` | POST | Manual DNS lookup | P1 |

### 2.7 Process Lifecycle

| ID | Feature | Priority |
|----|---------|----------|
| L-1 | Foreground daemon (no fork) | P0 |
| L-2 | TOML config file | P0 |
| L-3 | Hot-reload (SIGHUP or API) without dropping connections | P0 |
| L-4 | Graceful shutdown (SIGTERM/SIGINT) | P0 |
| L-5 | PID file for process management | P0 |

## 3. Non-Functional Requirements

| Category | Requirement |
|----------|-------------|
| **Performance** | > 5 Gbps throughput on TCP relay; < 1ms added latency per rule match |
| **Memory** | < 20 MB RSS idle, < 100 MB under 10k concurrent connections |
| **Startup** | < 500ms to listening state |
| **Platform** | macOS (aarch64 + x86_64), Linux planned for later |
| **Logging** | Structured JSON logs via `tracing`; configurable level |
| **Security** | API requires bearer token auth; no eval/exec of untrusted code |
| **Config** | TOML format; validated at load time with clear error messages |

## 4. Out of Scope (Explicit Non-Goals for MVP)

- GUI / TUI / Web dashboard
- MitM / HTTPS decryption
- Scripting engine
- iOS / Android / Windows support
- Subscription URL / managed profiles
- UDP-over-TCP relay
