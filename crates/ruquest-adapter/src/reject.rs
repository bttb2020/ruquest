use std::time::Duration;

use async_trait::async_trait;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::Session;
use ruquest_core::{Result, RuquestError};

/// REJECT adapter — blocks all connections
pub struct RejectAdapter;

impl RejectAdapter {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl OutboundAdapter for RejectAdapter {
    fn name(&self) -> &str {
        "REJECT"
    }

    fn protocol_type(&self) -> &str {
        "reject"
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        tracing::debug!("REJECT blocking connection to {}", sess.destination);
        Err(RuquestError::Proxy("connection rejected by policy".into()))
    }

    async fn health_check(&self, _url: &str, _timeout: Duration) -> Result<Duration> {
        Ok(Duration::from_millis(0))
    }

    fn alive(&self) -> bool {
        true
    }
}
