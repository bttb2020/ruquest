use std::net::IpAddr;

use ruquest_core::rule::Rule;
use ruquest_core::session::{Destination, Session};

/// Matches exact domain
pub struct DomainRule {
    domain: String,
    policy: String,
}

impl DomainRule {
    pub fn new(domain: String, policy: String) -> Self {
        Self { domain, policy }
    }
}

impl Rule for DomainRule {
    fn rule_type(&self) -> &str { "DOMAIN" }
    fn payload(&self) -> &str { &self.domain }
    fn target_policy(&self) -> &str { &self.policy }

    fn match_session(&self, sess: &Session, _resolved_ip: Option<IpAddr>) -> bool {
        match &sess.destination {
            Destination::Domain(d, _) => d.eq_ignore_ascii_case(&self.domain),
            _ => false,
        }
    }
}

/// Matches domain suffix (e.g. "google.com" matches "www.google.com")
pub struct DomainSuffixRule {
    suffix: String,
    policy: String,
}

impl DomainSuffixRule {
    pub fn new(suffix: String, policy: String) -> Self {
        Self { suffix, policy }
    }
}

impl Rule for DomainSuffixRule {
    fn rule_type(&self) -> &str { "DOMAIN-SUFFIX" }
    fn payload(&self) -> &str { &self.suffix }
    fn target_policy(&self) -> &str { &self.policy }

    fn match_session(&self, sess: &Session, _resolved_ip: Option<IpAddr>) -> bool {
        match &sess.destination {
            Destination::Domain(d, _) => {
                let d = d.to_ascii_lowercase();
                let suffix = self.suffix.to_ascii_lowercase();
                d == suffix || d.ends_with(&format!(".{suffix}"))
            }
            _ => false,
        }
    }
}

/// Matches domain keyword
pub struct DomainKeywordRule {
    keyword: String,
    policy: String,
}

impl DomainKeywordRule {
    pub fn new(keyword: String, policy: String) -> Self {
        Self { keyword, policy }
    }
}

impl Rule for DomainKeywordRule {
    fn rule_type(&self) -> &str { "DOMAIN-KEYWORD" }
    fn payload(&self) -> &str { &self.keyword }
    fn target_policy(&self) -> &str { &self.policy }

    fn match_session(&self, sess: &Session, _resolved_ip: Option<IpAddr>) -> bool {
        match &sess.destination {
            Destination::Domain(d, _) => {
                d.to_ascii_lowercase()
                    .contains(&self.keyword.to_ascii_lowercase())
            }
            _ => false,
        }
    }
}
