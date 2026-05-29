pub mod domain;
pub mod final_rule;
pub mod geoip;
pub mod ipcidr;
pub mod process;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use ruquest_core::rule::Rule;
use ruquest_core::session::Session;

/// Rule engine: ordered list of rules, first match wins
pub struct RuleEngine {
    rules: Vec<Box<dyn Rule>>,
}

impl RuleEngine {
    pub fn new(rules: Vec<Box<dyn Rule>>) -> Self {
        Self { rules }
    }

    /// Match a session against all rules, returns (rule_description, target_policy)
    pub fn match_session(
        &self,
        sess: &Session,
        resolved_ip: Option<IpAddr>,
    ) -> Option<(String, String)> {
        for rule in &self.rules {
            if rule.match_session(sess, resolved_ip) {
                let desc = format!("{},{}", rule.rule_type(), rule.payload());
                return Some((desc, rule.target_policy().to_string()));
            }
        }
        None
    }

    /// Check if any rule needs IP resolution before matching
    pub fn needs_resolve(&self) -> bool {
        self.rules.iter().any(|r| r.should_resolve_ip())
    }
}
