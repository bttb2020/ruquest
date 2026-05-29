use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use ruquest_core::adapter::OutboundAdapter;
use ruquest_core::policy::PolicyGroup;
use ruquest_core::session::Session;
use ruquest_core::{Result, RuquestError};

/// Fallback group — use first alive proxy
pub struct FallbackGroup {
    name: String,
    proxies: Vec<Arc<dyn OutboundAdapter>>,
    url: String,
    interval: Duration,
}

impl FallbackGroup {
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn OutboundAdapter>>,
        url: String,
        interval_secs: u64,
    ) -> Self {
        Self {
            name,
            proxies,
            url,
            interval: Duration::from_secs(interval_secs),
        }
    }

    pub fn start_health_check_loop(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                this.health_check_all().await;
                tokio::time::sleep(this.interval).await;
            }
        });
    }
}

#[async_trait]
impl PolicyGroup for FallbackGroup {
    fn name(&self) -> &str { &self.name }
    fn group_type(&self) -> &str { "fallback" }

    fn proxies(&self) -> Vec<Arc<dyn OutboundAdapter>> {
        self.proxies.clone()
    }

    fn current(&self) -> Arc<dyn OutboundAdapter> {
        for proxy in &self.proxies {
            if proxy.alive() {
                return proxy.clone();
            }
        }
        // All dead, return first
        self.proxies[0].clone()
    }

    async fn select(&self, _sess: &Session) -> Result<Arc<dyn OutboundAdapter>> {
        Ok(self.current())
    }

    async fn health_check_all(&self) {
        let timeout = Duration::from_secs(5);
        for proxy in &self.proxies {
            let _ = proxy.health_check(&self.url, timeout).await;
        }
    }

    fn set_selected(&self, _name: &str) -> Result<()> {
        Err(RuquestError::Proxy("cannot manually select in fallback group".into()))
    }
}
