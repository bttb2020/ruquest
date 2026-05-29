use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::proto::xfer::Protocol;
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::Resolver;
use hickory_resolver::TokioResolver;
use ruquest_core::dns::DnsResolver;
use ruquest_core::{Result, RuquestError};

/// DNS service combining hosts file, configured DNS servers, and DoH
pub struct DnsService {
    hosts: HashMap<String, IpAddr>,
    resolver: Arc<TokioResolver>,
}

impl DnsService {
    pub fn new(
        hosts: HashMap<String, String>,
        dns_servers: &[String],
        _doh_servers: &[String],
    ) -> anyhow::Result<Self> {
        let mut parsed_hosts = HashMap::new();
        for (name, addr) in hosts {
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid IP in hosts: {addr}"))?;
            parsed_hosts.insert(name.to_ascii_lowercase(), ip);
        }

        let resolver = if dns_servers.is_empty() {
            Resolver::builder_tokio()
                .map_err(|e| anyhow::anyhow!("system DNS config: {e}"))?
                .build()
        } else {
            let mut config = ResolverConfig::new();

            for server in dns_servers {
                if let Ok(ip) = IpAddr::from_str(server) {
                    config.add_name_server(NameServerConfig::new(
                        std::net::SocketAddr::new(ip, 53),
                        Protocol::Udp,
                    ));
                    config.add_name_server(NameServerConfig::new(
                        std::net::SocketAddr::new(ip, 53),
                        Protocol::Tcp,
                    ));
                }
            }

            let mut opts = ResolverOpts::default();
            opts.cache_size = 256;
            opts.num_concurrent_reqs = 2;

            Resolver::builder_with_config(config, TokioConnectionProvider::default())
                .with_options(opts)
                .build()
        };

        Ok(Self {
            hosts: parsed_hosts,
            resolver: Arc::new(resolver),
        })
    }
}

#[async_trait]
impl DnsResolver for DnsService {
    async fn resolve(&self, host: &str, prefer_v6: bool) -> Result<Vec<IpAddr>> {
        let lower = host.to_ascii_lowercase();

        // Check hosts mapping first
        if let Some(ip) = self.hosts.get(&lower) {
            return Ok(vec![*ip]);
        }

        // Use configured resolver
        let lookup = self
            .resolver
            .lookup_ip(&lower)
            .await
            .map_err(|e| RuquestError::Dns(format!("failed to resolve {host}: {e}")))?;

        let mut addrs: Vec<IpAddr> = lookup.iter().collect();

        if addrs.is_empty() {
            return Err(RuquestError::Dns(format!("no addresses for {host}")));
        }

        if prefer_v6 {
            addrs.sort_by_key(|ip| if ip.is_ipv6() { 0 } else { 1 });
        } else {
            addrs.sort_by_key(|ip| if ip.is_ipv4() { 0 } else { 1 });
        }

        Ok(addrs)
    }
}
