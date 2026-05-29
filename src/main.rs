mod build;
mod connection;
mod policy;
mod tunnel;

use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

use connection::ConnectionTracker;

#[derive(Parser, Debug)]
#[command(name = "ruquest", version, about = "A high-performance network proxy kernel")]
struct Args {
    /// Path to config file
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Log level (trace, debug, info, warn, error)
    #[arg(short, long)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let args = Args::parse();

    // Load config
    let config = ruquest_config::Config::from_file(&args.config)?;

    // Init logging
    let log_level = args
        .log_level
        .as_deref()
        .unwrap_or(&config.general.log_level);
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)),
        )
        .init();

    tracing::info!("ruquest v{} starting", env!("CARGO_PKG_VERSION"));
    tracing::info!("config loaded from {:?}", args.config);

    // Build components
    let adapters = build::build_adapters(&config);
    let rules = Arc::new(build::build_rules(&config));
    let dns = Arc::new(build::build_dns(&config)?);
    let tracker = ConnectionTracker::new();

    // Build policy groups
    let groups = build::build_policy_groups(&config, &adapters);

    tracing::info!(
        "{} adapters, {} groups, {} rules loaded",
        adapters.len(),
        groups.len(),
        config.rule.len()
    );

    // Build API state
    let proxy_infos: Vec<ruquest_api::server::ProxyInfo> = adapters
        .values()
        .map(|a| ruquest_api::server::ProxyInfo {
            name: a.name().to_string(),
            proxy_type: a.protocol_type().to_string(),
            alive: a.alive(),
            latency_ms: a.latency_ms(),
        })
        .collect();

    let rule_infos: Vec<ruquest_api::server::RuleInfo> = config
        .rule
        .iter()
        .map(|r| ruquest_api::server::RuleInfo {
            rule_type: r.rule_type.clone(),
            payload: r.payload.clone().unwrap_or_default(),
            policy: r.policy.clone(),
        })
        .collect();

    let api_state = Arc::new(ruquest_api::server::ApiState {
        config_path: args.config.to_string_lossy().to_string(),
        start_time: std::time::Instant::now(),
        secret: config.api.secret.clone(),
        proxies: tokio::sync::RwLock::new(proxy_infos),
        rules: rule_infos,
        policy_groups: groups.iter().map(|(k, v)| (k.clone(), v.clone() as Arc<dyn ruquest_core::policy::PolicyGroup>)).collect(),
        connections: Arc::new(tracker.clone()),
    });

    // Create tunnel dispatcher
    let tunnel = Arc::new(tunnel::Tunnel::new(adapters, groups, dns, rules, tracker));

    // Start HTTP proxy listener
    let http_tunnel = tunnel.clone();
    let http_addr = config.general.http_listen.clone();
    let http_handle = tokio::spawn(async move {
        let listener = ruquest_listener::http::HttpListener::new(http_addr);
        if let Err(e) = listener.run(http_tunnel).await {
            tracing::error!("HTTP listener error: {e}");
        }
    });

    // Start SOCKS5 listener
    let socks5_tunnel = tunnel.clone();
    let socks5_addr = config.general.socks5_listen.clone();
    let socks5_handle = tokio::spawn(async move {
        let listener = ruquest_listener::socks5::Socks5Listener::new(socks5_addr);
        if let Err(e) = listener.run(socks5_tunnel).await {
            tracing::error!("SOCKS5 listener error: {e}");
        }
    });

    // Start API server
    let api_listen = config.api.listen.clone();
    let api_handle = tokio::spawn(async move {
        if let Err(e) = ruquest_api::start(&api_listen, api_state).await {
            tracing::error!("API server error: {e}");
        }
    });

    tracing::info!(
        "ruquest is ready — http={}, socks5={}, api={}",
        config.general.http_listen,
        config.general.socks5_listen,
        config.api.listen,
    );

    // Wait for shutdown signal
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down gracefully");

    http_handle.abort();
    socks5_handle.abort();
    api_handle.abort();

    Ok(())
}
