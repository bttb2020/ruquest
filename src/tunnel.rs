use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use tracing;

use ruquest_core::adapter::OutboundAdapter;
use ruquest_core::dns::DnsResolver;
use ruquest_core::policy::PolicyGroup;
use ruquest_core::relay;
use ruquest_core::session::Destination;
use ruquest_listener::{InboundConnection, InboundHandler};
use ruquest_rule::RuleEngine;

use crate::connection::{ConnectionInfo, ConnectionTracker};

/// Central tunnel dispatcher
pub struct Tunnel {
    adapters: HashMap<String, Arc<dyn OutboundAdapter>>,
    groups: HashMap<String, Arc<dyn PolicyGroup>>,
    dns: Arc<dyn DnsResolver>,
    rules: Arc<RuleEngine>,
    tracker: ConnectionTracker,
}

impl Tunnel {
    pub fn new(
        adapters: HashMap<String, Arc<dyn OutboundAdapter>>,
        groups: HashMap<String, Arc<dyn PolicyGroup>>,
        dns: Arc<dyn DnsResolver>,
        rules: Arc<RuleEngine>,
        tracker: ConnectionTracker,
    ) -> Self {
        Self {
            adapters,
            groups,
            dns,
            rules,
            tracker,
        }
    }

    /// Resolve policy name to an adapter. Checks groups first, then direct adapters.
    async fn resolve_adapter(
        &self,
        policy: &str,
        sess: &ruquest_core::session::Session,
    ) -> Option<(Arc<dyn OutboundAdapter>, String)> {
        // Check if policy is a group
        if let Some(group) = self.groups.get(policy) {
            if let Ok(adapter) = group.select(sess).await {
                let proxy_name = adapter.name().to_string();
                return Some((adapter, proxy_name));
            }
        }
        // Direct adapter lookup
        if let Some(adapter) = self.adapters.get(policy) {
            let name = adapter.name().to_string();
            return Some((adapter.clone(), name));
        }
        None
    }
}

#[async_trait]
impl InboundHandler for Tunnel {
    async fn handle(&self, mut conn: InboundConnection) {
        let sess = &mut conn.session;

        // Step 1: DNS resolve
        if let Destination::Domain(ref host, _) = sess.destination {
            match self.dns.resolve(host, false).await {
                Ok(ips) => {
                    if let Some(ip) = ips.first() {
                        sess.resolved_ip = Some(*ip);
                    }
                }
                Err(e) => {
                    tracing::warn!("DNS resolve failed for {host}: {e}");
                }
            }
        }

        // Step 2: Match rules
        let (rule_desc, policy_name) = self
            .rules
            .match_session(sess, sess.resolved_ip)
            .unwrap_or_else(|| ("no-match".into(), "DIRECT".into()));

        sess.matched_rule = Some(rule_desc.clone());
        sess.matched_policy = Some(policy_name.clone());

        // Step 3: Resolve adapter
        let (adapter, proxy_name) = match self.resolve_adapter(&policy_name, sess).await {
            Some(r) => r,
            None => {
                tracing::error!("adapter not found: {policy_name}");
                return;
            }
        };

        tracing::info!(
            "[{}] {} → {} | rule={} policy={} proxy={}",
            sess.id, sess.src, sess.destination, rule_desc, policy_name, proxy_name,
        );

        // Track connection
        let conn_info = ConnectionInfo {
            id: sess.id,
            src: sess.src.to_string(),
            destination: sess.destination.to_string(),
            network: sess.network.to_string(),
            rule: rule_desc,
            policy: policy_name,
            proxy: proxy_name,
            upload_bytes: 0,
            download_bytes: 0,
            start_time: {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                format!("{}", now.as_secs())
            },
        };
        self.tracker.add(conn_info).await;

        // Step 4: Connect outbound
        let outbound = match adapter.connect_tcp(sess).await {
            Ok(stream) => stream,
            Err(e) => {
                tracing::debug!("[{}] outbound failed: {e}", sess.id);
                self.tracker.remove(sess.id).await;
                return;
            }
        };

        // Step 5: Relay
        let session_id = sess.id;
        let start = sess.start_time;
        let tracker = self.tracker.clone();
        match relay::relay(conn.stream, outbound).await {
            Ok((up, down)) => {
                tracker.update_traffic(session_id, up, down).await;
                tracing::debug!(
                    "[{session_id}] done: up={up} down={down} duration={:?}",
                    start.elapsed(),
                );
            }
            Err(e) => {
                tracing::debug!("[{session_id}] relay error: {e}");
            }
        }
        tracker.remove(session_id).await;
    }
}
