use std::net::IpAddr;

use async_trait::async_trait;

/// DNS resolver trait
#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    async fn resolve(&self, host: &str, prefer_v6: bool) -> crate::Result<Vec<IpAddr>>;

    async fn resolve_v4(&self, host: &str) -> crate::Result<Vec<IpAddr>> {
        let addrs = self.resolve(host, false).await?;
        Ok(addrs.into_iter().filter(|a| a.is_ipv4()).collect())
    }
}
