use std::sync::Arc;

use async_trait::async_trait;

use crate::adapter::OutboundAdapter;
use crate::session::Session;

/// Policy group trait
#[async_trait]
pub trait PolicyGroup: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn group_type(&self) -> &str;
    fn proxies(&self) -> Vec<Arc<dyn OutboundAdapter>>;
    fn current(&self) -> Arc<dyn OutboundAdapter>;
    async fn select(&self, sess: &Session) -> crate::Result<Arc<dyn OutboundAdapter>>;
    async fn health_check_all(&self);
    /// For "select" group: manually switch
    fn set_selected(&self, name: &str) -> crate::Result<()>;
}
