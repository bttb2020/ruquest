use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::session::Session;

/// Bidirectional proxy stream (TCP)
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

/// UDP datagram relay
#[async_trait]
pub trait ProxyDatagram: Send + Sync {
    async fn send_to(&self, data: &[u8], addr: &crate::Destination) -> crate::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> crate::Result<(usize, crate::Destination)>;
}

/// Outbound proxy adapter trait
#[async_trait]
pub trait OutboundAdapter: Send + Sync + 'static {
    /// Display name
    fn name(&self) -> &str;

    /// Protocol type string (e.g. "direct", "shadowsocks", "trojan")
    fn protocol_type(&self) -> &str;

    /// Connect TCP to destination through this adapter
    async fn connect_tcp(&self, sess: &Session) -> crate::Result<Box<dyn ProxyStream>>;

    /// Health check: connect to url and return latency
    async fn health_check(&self, url: &str, timeout: Duration) -> crate::Result<Duration> {
        let _ = (url, timeout);
        Err(crate::RuquestError::Proxy("health check not supported".into()))
    }

    /// Whether this adapter is alive
    fn alive(&self) -> bool {
        true
    }

    /// Last measured latency in milliseconds
    fn latency_ms(&self) -> Option<u64> {
        None
    }
}

/// DNS resolver trait
#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    async fn resolve(&self, host: &str, prefer_v6: bool) -> crate::Result<Vec<IpAddr>>;

    async fn resolve_v4(&self, host: &str) -> crate::Result<Vec<IpAddr>> {
        let addrs = self.resolve(host, false).await?;
        Ok(addrs.into_iter().filter(|a| a.is_ipv4()).collect())
    }
}
