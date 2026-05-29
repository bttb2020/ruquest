# Ruquest — HTTP API Reference

Base URL: `http://{api.listen}` (default `127.0.0.1:9090`)

Authentication: `Authorization: Bearer {api.secret}`

All responses are `application/json` unless noted.

---

## System

### `GET /version`

```json
{ "name": "ruquest", "version": "0.1.0", "uptime_secs": 3600, "pid": 12345 }
```

---

## Config

### `GET /config`

Returns the current running config as a TOML string.

```
Content-Type: text/plain
```

### `PUT /config`

Replace the full running config. Body is TOML `text/plain`. Returns validation errors if invalid, otherwise hot-reloads.

```json
{ "ok": true, "warnings": [] }
```

### `POST /config/reload`

Reload config from the file path specified at startup (`--config`).

```json
{ "ok": true }
```

---

## Proxies

### `GET /proxies`

```json
[
  {
    "name": "my-ss",
    "type": "shadowsocks",
    "alive": true,
    "latency_ms": 120
  }
]
```

### `POST /proxies/:name/healthcheck`

Trigger a health check for the named proxy. Returns updated status.

```json
{ "name": "my-ss", "alive": true, "latency_ms": 95 }
```

---

## Policy Groups

### `GET /groups`

```json
[
  {
    "name": "proxy",
    "type": "select",
    "current": "my-ss",
    "proxies": ["auto", "my-ss", "my-trojan", "DIRECT"]
  }
]
```

### `PUT /groups/:name`

Switch the selected proxy in a `select` group.

```json
// Request
{ "selected": "my-trojan" }

// Response
{ "ok": true, "current": "my-trojan" }
```

---

## Rules

### `GET /rules`

```json
[
  { "type": "DOMAIN-SUFFIX", "payload": "google.com", "policy": "proxy" },
  { "type": "FINAL", "payload": "", "policy": "proxy" }
]
```

---

## Connections

### `GET /connections`

```json
{
  "total_upload": 1048576,
  "total_download": 5242880,
  "connections": [
    {
      "id": "abc123",
      "src": "127.0.0.1:54321",
      "destination": "google.com:443",
      "network": "tcp",
      "rule": "DOMAIN-SUFFIX,google.com",
      "policy": "proxy",
      "proxy": "my-ss",
      "upload_bytes": 1024,
      "download_bytes": 4096,
      "start_time": "2026-05-28T10:30:00Z"
    }
  ]
}
```

### `DELETE /connections`

Close all active connections.

### `DELETE /connections/:id`

Close a specific connection by ID.

---

## Streaming (SSE)

### `GET /traffic`

Server-Sent Events stream. Each event:

```
data: {"upload_speed":1024,"download_speed":4096}
```

### `GET /logs`

Server-Sent Events stream. Each event:

```
data: {"level":"info","message":"new connection to google.com:443","timestamp":"2026-05-28T10:30:00Z"}
```

---

## DNS

### `POST /dns/query`

```json
// Request
{ "name": "example.com", "type": "A" }

// Response
{
  "answers": [
    { "name": "example.com", "type": "A", "data": "93.184.216.34", "ttl": 300 }
  ]
}
```

---

## Error Format

All errors follow:

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "proxy 'foo' not found"
  }
}
```

HTTP status codes: 200 (ok), 400 (bad request), 401 (unauthorized), 404 (not found), 500 (internal error).
