use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};

/// DIRECT adapter — connects directly to the destination
pub struct DirectAdapter;

impl DirectAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl OutboundAdapter for DirectAdapter {
    fn name(&self) -> &str {
        "DIRECT"
    }

    fn protocol_type(&self) -> &str {
        "direct"
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let addr = match &sess.destination {
            Destination::Ip(addr) => *addr,
            Destination::Domain(domain, port) => {
                // Use resolved IP if available, otherwise do a system DNS lookup
                if let Some(ip) = sess.resolved_ip {
                    SocketAddr::new(ip, *port)
                } else {
                    let addr_str = format!("{domain}:{port}");
                    let addrs: Vec<SocketAddr> =
                        tokio::net::lookup_host(&addr_str).await?.collect();
                    *addrs
                        .first()
                        .ok_or_else(|| RuquestError::Dns(format!("no address for {domain}")))?
                }
            }
        };

        tracing::debug!("DIRECT connecting to {addr}");
        let stream = TcpStream::connect(addr).await?;
        Ok(Box::new(stream))
    }

    async fn health_check(&self, _url: &str, _timeout: Duration) -> Result<Duration> {
        Ok(Duration::from_millis(0))
    }
}
