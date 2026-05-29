use std::collections::HashMap;
use std::sync::Arc;

use ruquest_adapter::direct::DirectAdapter;
use ruquest_adapter::http::HttpAdapter;
use ruquest_adapter::reject::RejectAdapter;
use ruquest_adapter::shadowsocks::ShadowsocksAdapter;
use ruquest_adapter::socks5::Socks5Adapter;
use ruquest_adapter::trojan::TrojanAdapter;
use ruquest_adapter::wireguard::WireGuardAdapter;
use ruquest_config::Config;
use ruquest_core::adapter::OutboundAdapter;
use ruquest_core::policy::PolicyGroup;
use ruquest_core::rule::Rule;
use ruquest_dns::DnsService;
use ruquest_rule::domain::{DomainKeywordRule, DomainRule, DomainSuffixRule};
use ruquest_rule::final_rule::FinalRule;
use ruquest_rule::geoip::GeoIpRule;
use ruquest_rule::ipcidr::IpCidrRule;
use ruquest_rule::process::ProcessNameRule;
use ruquest_rule::RuleEngine;

use crate::policy::fallback::FallbackGroup;
use crate::policy::select::SelectGroup;
use crate::policy::url_test::UrlTestGroup;

/// Build outbound adapters from config
pub fn build_adapters(config: &Config) -> HashMap<String, Arc<dyn OutboundAdapter>> {
    let mut adapters: HashMap<String, Arc<dyn OutboundAdapter>> = HashMap::new();

    adapters.insert("DIRECT".into(), Arc::new(DirectAdapter::new()));
    adapters.insert("REJECT".into(), Arc::new(RejectAdapter::new()));

    for proxy in &config.proxy {
        let name = proxy.name.clone();
        let result: anyhow::Result<Arc<dyn OutboundAdapter>> = match proxy.proxy_type.as_str() {
            "http" | "https" => {
                let tls = proxy.tls.unwrap_or(proxy.proxy_type == "https");
                HttpAdapter::new(
                    name.clone(),
                    proxy.server.clone(),
                    proxy.port,
                    tls,
                    proxy.username.clone(),
                    proxy.password.clone(),
                )
                .map(|a| Arc::new(a) as Arc<dyn OutboundAdapter>)
            }
            "socks5" => Ok(Arc::new(Socks5Adapter::new(
                name.clone(),
                proxy.server.clone(),
                proxy.port,
                proxy.username.clone(),
                proxy.password.clone(),
            ))),
            "shadowsocks" | "ss" => ShadowsocksAdapter::new(
                name.clone(),
                proxy.server.clone(),
                proxy.port,
                proxy.password.clone().unwrap_or_default(),
                proxy.cipher.clone().unwrap_or_else(|| "aes-256-gcm".into()),
            )
            .map(|a| Arc::new(a) as Arc<dyn OutboundAdapter>),
            "trojan" => TrojanAdapter::new(
                name.clone(),
                proxy.server.clone(),
                proxy.port,
                proxy.password.as_deref().unwrap_or(""),
                proxy.sni.clone(),
            )
            .map(|a| Arc::new(a) as Arc<dyn OutboundAdapter>),
            "wireguard" | "wg" => {
                let endpoint_str = proxy.endpoint.clone().unwrap_or_else(|| {
                    format!("{}:{}", proxy.server, proxy.port)
                });
                match endpoint_str.parse::<std::net::SocketAddr>() {
                    Ok(endpoint) => WireGuardAdapter::new(
                        name.clone(),
                        endpoint,
                        proxy.private_key.as_deref().unwrap_or(""),
                        proxy.public_key.as_deref().unwrap_or(""),
                        proxy.preshared_key.as_deref(),
                        proxy.ip.as_deref().unwrap_or("10.0.0.2").parse().unwrap_or(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                        proxy.mtu,
                    )
                    .map(|a| Arc::new(a) as Arc<dyn OutboundAdapter>),
                    Err(e) => Err(anyhow::anyhow!("invalid WG endpoint '{}': {e}", endpoint_str)),
                }
            }
            other => {
                tracing::warn!("unknown proxy type '{other}' for '{name}', using DIRECT");
                Ok(Arc::new(DirectAdapter::new()))
            }
        };

        match result {
            Ok(adapter) => {
                tracing::info!("proxy '{}' ({}) loaded", name, proxy.proxy_type);
                adapters.insert(name, adapter);
            }
            Err(e) => {
                tracing::error!("failed to create proxy '{name}': {e}");
            }
        }
    }

    adapters
}

/// Build policy groups from config. Returns groups map.
/// Tunnel resolves group names dynamically via group.select().
pub fn build_policy_groups(
    config: &Config,
    adapters: &HashMap<String, Arc<dyn OutboundAdapter>>,
) -> HashMap<String, Arc<dyn PolicyGroup>> {
    let mut groups: HashMap<String, Arc<dyn PolicyGroup>> = HashMap::new();

    for group_cfg in &config.proxy_group {
        let proxies: Vec<Arc<dyn OutboundAdapter>> = group_cfg
            .proxies
            .iter()
            .filter_map(|name| adapters.get(name).cloned())
            .collect();

        if proxies.is_empty() {
            tracing::warn!("group '{}' has no valid proxies", group_cfg.name);
            continue;
        }

        let url = group_cfg
            .url
            .clone()
            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".into());
        let interval = group_cfg.interval.unwrap_or(300);

        let group: Arc<dyn PolicyGroup> = match group_cfg.group_type.as_str() {
            "select" => Arc::new(SelectGroup::new(group_cfg.name.clone(), proxies)),
            "url-test" => {
                let g = Arc::new(UrlTestGroup::new(
                    group_cfg.name.clone(),
                    proxies,
                    url,
                    interval,
                ));
                g.start_health_check_loop();
                g
            }
            "fallback" => {
                let g = Arc::new(FallbackGroup::new(
                    group_cfg.name.clone(),
                    proxies,
                    url,
                    interval,
                ));
                g.start_health_check_loop();
                g
            }
            other => {
                tracing::warn!("unknown group type '{other}', using select");
                Arc::new(SelectGroup::new(group_cfg.name.clone(), proxies))
            }
        };

        tracing::info!(
            "group '{}' ({}) loaded with {} proxies",
            group_cfg.name,
            group_cfg.group_type,
            group.proxies().len()
        );

        groups.insert(group_cfg.name.clone(), group);
    }

    groups
}

/// Build rule engine from config
pub fn build_rules(config: &Config) -> RuleEngine {
    let mut rules: Vec<Box<dyn Rule>> = Vec::new();

    // Load GeoIP database if configured
    let geoip_reader = config
        .general
        .geoip_db
        .as_ref()
        .and_then(|path| {
            match ruquest_rule::geoip::load_geoip_reader(std::path::Path::new(path)) {
                Ok(reader) => {
                    tracing::info!("GeoIP database loaded from {path}");
                    Some(reader)
                }
                Err(e) => {
                    tracing::warn!("failed to load GeoIP database from {path}: {e}");
                    None
                }
            }
        });

    for rule_cfg in &config.rule {
        let policy = rule_cfg.policy.clone();
        let payload = rule_cfg.payload.clone().unwrap_or_default();

        let rule: Option<Box<dyn Rule>> = match rule_cfg.rule_type.as_str() {
            "DOMAIN" => Some(Box::new(DomainRule::new(payload, policy))),
            "DOMAIN-SUFFIX" => Some(Box::new(DomainSuffixRule::new(payload, policy))),
            "DOMAIN-KEYWORD" => Some(Box::new(DomainKeywordRule::new(payload, policy))),
            "IP-CIDR" | "IP-CIDR6" => match IpCidrRule::new(&payload, policy) {
                Ok(r) => Some(Box::new(r)),
                Err(e) => {
                    tracing::warn!("invalid IP-CIDR rule '{}': {e}", payload);
                    None
                }
            },
            "GEOIP" => {
                if let Some(ref reader) = geoip_reader {
                    Some(Box::new(GeoIpRule::with_reader(payload, policy, reader.clone())))
                } else {
                    tracing::warn!("GEOIP rule for '{}' skipped: no GeoIP database configured", payload);
                    Some(Box::new(GeoIpRule::new(payload, policy)))
                }
            }
            "PROCESS-NAME" => Some(Box::new(ProcessNameRule::new(payload, policy))),
            "FINAL" => Some(Box::new(FinalRule::new(policy))),
            other => {
                tracing::warn!("unknown rule type: {other}");
                None
            }
        };

        if let Some(r) = rule {
            rules.push(r);
        }
    }

    RuleEngine::new(rules)
}

/// Build DNS service from config
pub fn build_dns(config: &Config) -> anyhow::Result<DnsService> {
    DnsService::new(config.dns.hosts.clone(), &config.dns.servers, &config.dns.doh)
}
