use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ruquest_core::rule::Rule;
use ruquest_core::session::{Destination, Session};

/// IP-CIDR rule
pub struct IpCidrRule {
    network: IpNet,
    policy: String,
    payload_str: String,
}

enum IpNet {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpCidrRule {
    pub fn new(cidr: &str, policy: String) -> anyhow::Result<Self> {
        let (addr_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("invalid CIDR: {cidr}"))?;
        let prefix: u8 = prefix_str.parse()?;
        let network = if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
            IpNet::V4(v4, prefix)
        } else if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
            IpNet::V6(v6, prefix)
        } else {
            return Err(anyhow::anyhow!("invalid IP in CIDR: {addr_str}"));
        };

        Ok(Self {
            network,
            policy,
            payload_str: cidr.to_string(),
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (&self.network, ip) {
            (IpNet::V4(net, prefix), IpAddr::V4(addr)) => {
                let net_bits = u32::from(*net);
                let addr_bits = u32::from(addr);
                let mask = if *prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                (net_bits & mask) == (addr_bits & mask)
            }
            (IpNet::V6(net, prefix), IpAddr::V6(addr)) => {
                let net_bits = u128::from(*net);
                let addr_bits = u128::from(addr);
                let mask = if *prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                (net_bits & mask) == (addr_bits & mask)
            }
            _ => false,
        }
    }
}

impl Rule for IpCidrRule {
    fn rule_type(&self) -> &str { "IP-CIDR" }
    fn payload(&self) -> &str { &self.payload_str }
    fn target_policy(&self) -> &str { &self.policy }
    fn should_resolve_ip(&self) -> bool { true }

    fn match_session(&self, sess: &Session, resolved_ip: Option<IpAddr>) -> bool {
        let ip = resolved_ip.or_else(|| match &sess.destination {
            Destination::Ip(addr) => Some(addr.ip()),
            _ => None,
        });
        ip.map_or(false, |ip| self.contains(ip))
    }
}
