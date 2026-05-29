use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use ruquest_core::adapter::OutboundAdapter;
use ruquest_core::policy::PolicyGroup;
use ruquest_core::session::Session;
use ruquest_core::{Result, RuquestError};

/// Manual select group — user picks via API
pub struct SelectGroup {
    name: String,
    proxies: Vec<Arc<dyn OutboundAdapter>>,
    selected: AtomicUsize,
}

impl SelectGroup {
    pub fn new(name: String, proxies: Vec<Arc<dyn OutboundAdapter>>) -> Self {
        Self {
            name,
            proxies,
            selected: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl PolicyGroup for SelectGroup {
    fn name(&self) -> &str { &self.name }
    fn group_type(&self) -> &str { "select" }

    fn proxies(&self) -> Vec<Arc<dyn OutboundAdapter>> {
        self.proxies.clone()
    }

    fn current(&self) -> Arc<dyn OutboundAdapter> {
        if self.proxies.is_empty() {
            // Should never happen if build validates, but be safe
            panic!("SelectGroup '{}' has no proxies", self.name);
        }
        let idx = self.selected.load(Ordering::Relaxed).min(self.proxies.len() - 1);
        self.proxies[idx].clone()
    }

    async fn select(&self, _sess: &Session) -> Result<Arc<dyn OutboundAdapter>> {
        Ok(self.current())
    }

    async fn health_check_all(&self) {
        for proxy in &self.proxies {
            let _ = proxy.health_check("http://www.gstatic.com/generate_204", std::time::Duration::from_secs(5)).await;
        }
    }

    fn set_selected(&self, name: &str) -> Result<()> {
        for (i, p) in self.proxies.iter().enumerate() {
            if p.name() == name {
                self.selected.store(i, Ordering::Relaxed);
                return Ok(());
            }
        }
        Err(RuquestError::AdapterNotFound(name.to_string()))
    }
}
