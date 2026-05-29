use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};

/// SOCKS5 outbound adapter
pub struct Socks5Adapter {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    alive: AtomicBool,
    latency: AtomicU64,
}

impl Socks5Adapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    ) -> Self {
        Self {
            name,
            server,
            port,
            username,
            password,
            alive: AtomicBool::new(true),
            latency: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl OutboundAdapter for Socks5Adapter {
    fn name(&self) -> &str { &self.name }
    fn protocol_type(&self) -> &str { "socks5" }
    fn alive(&self) -> bool { self.alive.load(Ordering::Relaxed) }
    fn latency_ms(&self) -> Option<u64> {
        let v = self.latency.load(Ordering::Relaxed);
        if v > 0 { Some(v) } else { None }
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let addr = format!("{}:{}", self.server, self.port);
        let mut stream = TcpStream::connect(&addr).await?;

        // Auth negotiation
        let has_auth = self.username.is_some() && self.password.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?; // NO_AUTH + USER/PASS
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?; // NO_AUTH only
        }

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(RuquestError::Proxy("invalid SOCKS5 server response".into()));
        }

        if resp[1] == 0x02 {
            // Username/password auth (RFC 1929)
            if let (Some(user), Some(pass)) = (&self.username, &self.password) {
                let mut auth_req = vec![0x01, user.len() as u8];
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(pass.len() as u8);
                auth_req.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth_req).await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(RuquestError::Proxy("SOCKS5 auth failed".into()));
                }
            }
        } else if resp[1] != 0x00 {
            return Err(RuquestError::Proxy(format!("SOCKS5 unsupported auth: {}", resp[1])));
        }

        // CONNECT request
        let mut req = vec![0x05, 0x01, 0x00]; // VER CMD RSV
        match &sess.destination {
            Destination::Domain(domain, port) => {
                req.push(0x03); // DOMAINNAME
                req.push(domain.len() as u8);
                req.extend_from_slice(domain.as_bytes());
                req.extend_from_slice(&port.to_be_bytes());
            }
            Destination::Ip(addr) => {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    std::net::IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                }
                req.extend_from_slice(&addr.port().to_be_bytes());
            }
        }
        stream.write_all(&req).await?;

        // Read response
        let mut resp_header = [0u8; 4];
        stream.read_exact(&mut resp_header).await?;
        if resp_header[1] != 0x00 {
            return Err(RuquestError::Proxy(format!("SOCKS5 connect failed: {}", resp_header[1])));
        }

        // Consume BND.ADDR + BND.PORT
        match resp_header[3] {
            0x01 => { let mut buf = [0u8; 6]; stream.read_exact(&mut buf).await?; }
            0x03 => {
                let mut len = [0u8; 1]; stream.read_exact(&mut len).await?;
                let mut buf = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut buf).await?;
            }
            0x04 => { let mut buf = [0u8; 18]; stream.read_exact(&mut buf).await?; }
            _ => {}
        }

        Ok(Box::new(stream))
    }

    async fn health_check(&self, _url: &str, timeout: Duration) -> Result<Duration> {
        let start = Instant::now();
        let addr = format!("{}:{}", self.server, self.port);
        match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
            Ok(Ok(_)) => {
                let dur = start.elapsed();
                self.latency.store(dur.as_millis() as u64, Ordering::Relaxed);
                self.alive.store(true, Ordering::Relaxed);
                Ok(dur)
            }
            _ => {
                self.alive.store(false, Ordering::Relaxed);
                Err(RuquestError::Proxy("health check failed".into()))
            }
        }
    }
}
