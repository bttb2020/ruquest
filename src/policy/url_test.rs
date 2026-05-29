use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use ruquest_core::adapter::OutboundAdapter;
use ruquest_core::policy::PolicyGroup;
use ruquest_core::session::Session;
use ruquest_core::{Result, RuquestError};

/// Auto-select lowest latency proxy
pub struct UrlTestGroup {
    name: String,
    proxies: Vec<Arc<dyn OutboundAdapter>>,
    best: AtomicUsize,
    url: String,
    interval: Duration,
}

impl UrlTestGroup {
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn OutboundAdapter>>,
        url: String,
        interval_secs: u64,
    ) -> Self {
        Self {
            name,
            proxies,
            best: AtomicUsize::new(0),
            url,
            interval: Duration::from_secs(interval_secs),
        }
    }

    /// Start background health check loop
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
impl PolicyGroup for UrlTestGroup {
    fn name(&self) -> &str { &self.name }
    fn group_type(&self) -> &str { "url-test" }

    fn proxies(&self) -> Vec<Arc<dyn OutboundAdapter>> {
        self.proxies.clone()
    }

    fn current(&self) -> Arc<dyn OutboundAdapter> {
        let idx = self.best.load(Ordering::Relaxed).min(self.proxies.len().saturating_sub(1));
        self.proxies[idx].clone()
    }

    async fn select(&self, _sess: &Session) -> Result<Arc<dyn OutboundAdapter>> {
        Ok(self.current())
    }

    async fn health_check_all(&self) {
        let timeout = Duration::from_secs(5);
        let mut best_idx = 0;
        let mut best_latency = Duration::MAX;

        for (i, proxy) in self.proxies.iter().enumerate() {
            if let Ok(latency) = proxy.health_check(&self.url, timeout).await {
                if latency < best_latency {
                    best_latency = latency;
                    best_idx = i;
                }
            }
        }

        let prev = self.best.swap(best_idx, Ordering::Relaxed);
        if prev != best_idx {
            tracing::info!(
                "[url-test:{}] switched to '{}' (latency={:?})",
                self.name,
                self.proxies[best_idx].name(),
                best_latency,
            );
        }
    }

    fn set_selected(&self, _name: &str) -> Result<()> {
        Err(RuquestError::Proxy("cannot manually select in url-test group".into()))
    }
}
