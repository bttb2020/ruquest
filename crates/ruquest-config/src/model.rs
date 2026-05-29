// ruquest-config model - will be implemented in task #3
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub proxy: Vec<ProxyConfig>,
    #[serde(default)]
    pub proxy_group: Vec<ProxyGroupConfig>,
    #[serde(default)]
    pub rule: Vec<RuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_http_listen")]
    pub http_listen: String,
    #[serde(default = "default_socks5_listen")]
    pub socks5_listen: String,
    #[serde(default)]
    pub geoip_db: Option<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            http_listen: default_http_listen(),
            socks5_listen: default_socks5_listen(),
            geoip_db: None,
        }
    }
}

fn default_log_level() -> String { "info".into() }
fn default_http_listen() -> String { "127.0.0.1:8888".into() }
fn default_socks5_listen() -> String { "127.0.0.1:8889".into() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    #[serde(default = "default_api_listen")]
    pub listen: String,
    #[serde(default)]
    pub secret: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_api_listen(),
            secret: String::new(),
        }
    }
}

fn default_api_listen() -> String { "127.0.0.1:9090".into() }

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub doh: Vec<String>,
    #[serde(default)]
    pub hosts: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub proxies: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    #[serde(rename = "type")]
    pub rule_type: String,
    #[serde(default)]
    pub payload: Option<String>,
    pub policy: String,
}

impl Config {
    pub fn from_toml(content: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(content)?;
        config.validate()?;
        Ok(config)
    }

    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml(&content)
    }

    /// Validate cross-references: rules reference valid policies, groups reference valid proxies
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut errors = Vec::new();

        // Collect all valid policy targets
        let proxy_names: std::collections::HashSet<&str> =
            self.proxy.iter().map(|p| p.name.as_str()).collect();
        let group_names: std::collections::HashSet<&str> =
            self.proxy_group.iter().map(|g| g.name.as_str()).collect();

        // Check proxy group references
        for group in &self.proxy_group {
            for proxy_ref in &group.proxies {
                if proxy_ref != "DIRECT"
                    && proxy_ref != "REJECT"
                    && !proxy_names.contains(proxy_ref.as_str())
                    && !group_names.contains(proxy_ref.as_str())
                {
                    errors.push(format!(
                        "group '{}' references unknown proxy/group '{}'",
                        group.name, proxy_ref
                    ));
                }
            }
        }

        // Check rule policy references
        for rule in &self.rule {
            let policy = rule.policy.as_str();
            if policy != "DIRECT"
                && policy != "REJECT"
                && !proxy_names.contains(policy)
                && !group_names.contains(policy)
            {
                errors.push(format!(
                    "rule '{} {}' references unknown policy '{}'",
                    rule.rule_type,
                    rule.payload.as_deref().unwrap_or(""),
                    policy
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            anyhow::bail!("config validation errors:\n  - {}", errors.join("\n  - "))
        }
    }

    pub fn to_toml(&self) -> anyhow::Result<String> {
        let s = toml::to_string_pretty(self)?;
        Ok(s)
    }
}
