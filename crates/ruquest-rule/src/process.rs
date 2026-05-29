use std::net::IpAddr;

use ruquest_core::rule::Rule;
use ruquest_core::session::Session;

/// PROCESS-NAME rule — placeholder, requires platform-specific implementation
pub struct ProcessNameRule {
    process_name: String,
    policy: String,
}

impl ProcessNameRule {
    pub fn new(process_name: String, policy: String) -> Self {
        Self { process_name, policy }
    }
}

impl Rule for ProcessNameRule {
    fn rule_type(&self) -> &str { "PROCESS-NAME" }
    fn payload(&self) -> &str { &self.process_name }
    fn target_policy(&self) -> &str { &self.policy }

    fn match_session(&self, sess: &Session, _resolved_ip: Option<IpAddr>) -> bool {
        sess.process_name
            .as_ref()
            .map_or(false, |p| p.eq_ignore_ascii_case(&self.process_name))
    }
}
