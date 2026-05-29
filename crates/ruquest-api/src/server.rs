use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::routing::{delete, get, post, put};

use crate::handlers;

/// Shared API state — holds references to runtime components
pub struct ApiState {
    pub config_path: String,
    pub start_time: std::time::Instant,
    pub secret: String,
    pub proxies: tokio::sync::RwLock<Vec<ProxyInfo>>,
    pub rules: Vec<RuleInfo>,
    /// Live policy groups for runtime switching
    pub policy_groups: HashMap<String, Arc<dyn ruquest_core::policy::PolicyGroup>>,
    /// Connection tracker
    pub connections: Arc<dyn ConnectionSource>,
}

/// Trait so the API crate can query connections without depending on the main crate's types
#[async_trait::async_trait]
pub trait ConnectionSource: Send + Sync + 'static {
    async fn list_json(&self) -> serde_json::Value;
    async fn close_all(&self) -> usize;
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub alive: bool,
    pub latency_ms: Option<u64>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub policy: String,
}

fn build_router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/version", get(handlers::get_version))
        .route("/config", get(handlers::get_config))
        .route("/config", put(handlers::put_config))
        .route("/config/reload", post(handlers::reload_config))
        .route("/proxies", get(handlers::get_proxies))
        .route("/groups", get(handlers::get_groups))
        .route("/groups/{name}", put(handlers::put_group))
        .route("/rules", get(handlers::get_rules))
        .route("/connections", get(handlers::get_connections))
        .route("/connections", delete(handlers::delete_connections))
        .with_state(state)
}

pub async fn start(listen_addr: &str, state: Arc<ApiState>) -> anyhow::Result<()> {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    tracing::info!("API server listening on {listen_addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
