use std::net::IpAddr;

use ruquest_core::rule::Rule;
use ruquest_core::session::Session;

/// FINAL rule — always matches, acts as default
pub struct FinalRule {
    policy: String,
}

impl FinalRule {
    pub fn new(policy: String) -> Self {
        Self { policy }
    }
}

impl Rule for FinalRule {
    fn rule_type(&self) -> &str { "FINAL" }
    fn payload(&self) -> &str { "" }
    fn target_policy(&self) -> &str { &self.policy }

    fn match_session(&self, _sess: &Session, _resolved_ip: Option<IpAddr>) -> bool {
        true
    }
}
