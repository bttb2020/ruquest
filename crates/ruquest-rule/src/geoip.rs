use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use maxminddb::{geoip2, Reader};
use ruquest_core::rule::Rule;
use ruquest_core::session::Session;

/// GEOIP rule — matches IP addresses against MaxMind GeoIP database
pub struct GeoIpRule {
    country_code: String,
    policy: String,
    reader: Option<Arc<Reader<Vec<u8>>>>,
}

impl GeoIpRule {
    pub fn new(country_code: String, policy: String) -> Self {
        Self {
            country_code: country_code.to_uppercase(),
            policy,
            reader: None,
        }
    }

    /// Create with a shared MaxMind reader
    pub fn with_reader(
        country_code: String,
        policy: String,
        reader: Arc<Reader<Vec<u8>>>,
    ) -> Self {
        Self {
            country_code: country_code.to_uppercase(),
            policy,
            reader: Some(reader),
        }
    }

    fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let reader = self.reader.as_ref()?;
        let country: geoip2::Country = reader.lookup(ip).ok()?;
        country
            .country
            .and_then(|c| c.iso_code)
            .map(|s| s.to_uppercase())
    }
}

impl Rule for GeoIpRule {
    fn rule_type(&self) -> &str {
        "GEOIP"
    }
    fn payload(&self) -> &str {
        &self.country_code
    }
    fn target_policy(&self) -> &str {
        &self.policy
    }
    fn should_resolve_ip(&self) -> bool {
        true
    }

    fn match_session(&self, _sess: &Session, resolved_ip: Option<IpAddr>) -> bool {
        if let Some(ip) = resolved_ip {
            if let Some(code) = self.lookup_country(ip) {
                return code == self.country_code;
            }
        }
        false
    }
}

/// Load a shared GeoIP reader from a database file
pub fn load_geoip_reader(path: &Path) -> anyhow::Result<Arc<Reader<Vec<u8>>>> {
    let reader = Reader::open_readfile(path)?;
    Ok(Arc::new(reader))
}
