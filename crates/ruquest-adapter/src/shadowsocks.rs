use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use shadowsocks::config::ServerConfig;
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::tcprelay::proxy_stream::client::ProxyClientStream;
use shadowsocks::relay::Address;
use tokio::net::TcpStream;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};

/// Shadowsocks AEAD outbound adapter — powered by the `shadowsocks` crate
pub struct ShadowsocksAdapter {
    name: String,
    server: String,
    port: u16,
    svr_cfg: ServerConfig,
    context: SharedContext,
    alive: AtomicBool,
    latency: AtomicU64,
}

impl ShadowsocksAdapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        password: String,
        cipher: String,
    ) -> anyhow::Result<Self> {
        let method = parse_cipher(&cipher)?;
        let svr_cfg = ServerConfig::new((server.as_str(), port), password, method)
            .map_err(|e| anyhow::anyhow!("invalid SS config: {e}"))?;
        let context = Context::new_shared(shadowsocks::config::ServerType::Local);

        Ok(Self {
            name,
            server,
            port,
            svr_cfg,
            context,
            alive: AtomicBool::new(true),
            latency: AtomicU64::new(0),
        })
    }
}

#[async_trait]
impl OutboundAdapter for ShadowsocksAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn protocol_type(&self) -> &str {
        "shadowsocks"
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn latency_ms(&self) -> Option<u64> {
        let v = self.latency.load(Ordering::Relaxed);
        if v > 0 { Some(v) } else { None }
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let target_addr = match &sess.destination {
            Destination::Domain(domain, port) => Address::DomainNameAddress(domain.clone(), *port),
            Destination::Ip(addr) => Address::SocketAddress(*addr),
        };

        tracing::debug!(
            "[{}] SS connecting to {} via {}:{}",
            self.name, target_addr, self.server, self.port
        );

        let stream =
            ProxyClientStream::connect(self.context.clone(), &self.svr_cfg, target_addr)
                .await
                .map_err(|e| RuquestError::Proxy(format!("SS connect: {e}")))?;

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
                Err(RuquestError::Proxy("SS health check failed".into()))
            }
        }
    }
}

fn parse_cipher(name: &str) -> anyhow::Result<CipherKind> {
    match name {
        "aes-128-gcm" => Ok(CipherKind::AES_128_GCM),
        "aes-256-gcm" => Ok(CipherKind::AES_256_GCM),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(CipherKind::CHACHA20_POLY1305),
        "2022-blake3-aes-256-gcm" => Ok(CipherKind::AEAD2022_BLAKE3_AES_256_GCM),
        "2022-blake3-chacha20-poly1305" => Ok(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305),
        other => Err(anyhow::anyhow!("unsupported cipher: {other}")),
    }
}
