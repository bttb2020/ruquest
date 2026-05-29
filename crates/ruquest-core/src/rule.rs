use std::net::IpAddr;

use crate::session::Session;

/// Rule matching trait
pub trait Rule: Send + Sync + 'static {
    /// Rule type name (e.g. "DOMAIN-SUFFIX", "IP-CIDR")
    fn rule_type(&self) -> &str;

    /// The payload/pattern of this rule
    fn payload(&self) -> &str;

    /// Target policy name
    fn target_policy(&self) -> &str;

    /// Whether this rule needs the destination IP resolved before matching
    fn should_resolve_ip(&self) -> bool {
        false
    }

    /// Match a session against this rule
    fn match_session(&self, sess: &Session, resolved_ip: Option<IpAddr>) -> bool;
}
