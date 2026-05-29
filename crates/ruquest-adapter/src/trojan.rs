use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};
use ruquest_transport::TlsConnector;

/// Trojan outbound adapter
pub struct TrojanAdapter {
    name: String,
    server: String,
    port: u16,
    /// hex(SHA-224(password)) — 56 ASCII bytes
    password_hash: Vec<u8>,
    sni: String,
    tls_connector: TlsConnector,
    alive: AtomicBool,
    latency: AtomicU64,
}

impl TrojanAdapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        password: &str,
        sni: Option<String>,
    ) -> anyhow::Result<Self> {
        // Trojan protocol: hex(SHA-224(password)) as the credential
        let mut hasher = Sha224::new();
        hasher.update(password.as_bytes());
        let hash_bytes = hasher.finalize();
        let password_hash = hex::encode(hash_bytes).into_bytes(); // 56 hex chars

        let sni = sni.unwrap_or_else(|| server.clone());
        let tls_connector = TlsConnector::new()?;

        Ok(Self {
            name,
            server,
            port,
            password_hash,
            sni,
            tls_connector,
            alive: AtomicBool::new(true),
            latency: AtomicU64::new(0),
        })
    }
}

#[async_trait]
impl OutboundAdapter for TrojanAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn protocol_type(&self) -> &str {
        "trojan"
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn latency_ms(&self) -> Option<u64> {
        let v = self.latency.load(Ordering::Relaxed);
        if v > 0 { Some(v) } else { None }
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = TcpStream::connect(&addr).await?;
        let mut tls = self
            .tls_connector
            .connect(&self.sni, tcp)
            .await
            .map_err(|e| RuquestError::Proxy(format!("Trojan TLS: {e}")))?;

        // Trojan request:
        // password_hash(56 hex bytes) + CRLF + CMD(1) + ATYP + ADDR + PORT + CRLF
        let mut req = Vec::with_capacity(128);
        req.extend_from_slice(&self.password_hash);
        req.extend_from_slice(b"\r\n");
        req.push(0x01); // CMD: CONNECT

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
        req.extend_from_slice(b"\r\n");

        tls.write_all(&req).await?;

        Ok(Box::new(tls))
    }

    async fn health_check(&self, _url: &str, timeout: Duration) -> Result<Duration> {
        let start = Instant::now();
        let addr = format!("{}:{}", self.server, self.port);
        match tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(&addr).await?;
            let _tls = self.tls_connector.connect(&self.sni, tcp).await?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        {
            Ok(Ok(())) => {
                let dur = start.elapsed();
                self.latency
                    .store(dur.as_millis() as u64, Ordering::Relaxed);
                self.alive.store(true, Ordering::Relaxed);
                Ok(dur)
            }
            _ => {
                self.alive.store(false, Ordering::Relaxed);
                Err(RuquestError::Proxy("Trojan health check failed".into()))
            }
        }
    }
}
