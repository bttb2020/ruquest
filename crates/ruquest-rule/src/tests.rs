#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use ruquest_core::session::{Destination, Network, Session};

    use crate::domain::{DomainKeywordRule, DomainRule, DomainSuffixRule};
    use crate::final_rule::FinalRule;
    use crate::ipcidr::IpCidrRule;
    use crate::RuleEngine;

    fn make_session(dest: Destination) -> Session {
        Session::new(
            Network::Tcp,
            "127.0.0.1:12345".parse().unwrap(),
            dest,
        )
    }

    #[test]
    fn test_domain_exact() {
        let rule = DomainRule::new("example.com".into(), "proxy".into());
        let sess = make_session(Destination::Domain("example.com".into(), 443));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess, None));

        let sess2 = make_session(Destination::Domain("www.example.com".into(), 443));
        assert!(!ruquest_core::rule::Rule::match_session(&rule, &sess2, None));
    }

    #[test]
    fn test_domain_suffix() {
        let rule = DomainSuffixRule::new("google.com".into(), "proxy".into());
        let sess = make_session(Destination::Domain("www.google.com".into(), 443));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess, None));

        let sess2 = make_session(Destination::Domain("google.com".into(), 443));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess2, None));

        let sess3 = make_session(Destination::Domain("notgoogle.com".into(), 443));
        assert!(!ruquest_core::rule::Rule::match_session(&rule, &sess3, None));
    }

    #[test]
    fn test_domain_keyword() {
        let rule = DomainKeywordRule::new("facebook".into(), "proxy".into());
        let sess = make_session(Destination::Domain("www.facebook.com".into(), 443));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess, None));

        let sess2 = make_session(Destination::Domain("google.com".into(), 443));
        assert!(!ruquest_core::rule::Rule::match_session(&rule, &sess2, None));
    }

    #[test]
    fn test_ip_cidr() {
        let rule = IpCidrRule::new("10.0.0.0/8", "direct".into()).unwrap();
        let ip = Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        let sess = make_session(Destination::Ip(SocketAddr::new(ip.unwrap(), 80)));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess, ip));

        let ip2 = Some(std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!ruquest_core::rule::Rule::match_session(&rule, &sess, ip2));
    }

    #[test]
    fn test_final_rule() {
        let rule = FinalRule::new("proxy".into());
        let sess = make_session(Destination::Domain("anything.com".into(), 443));
        assert!(ruquest_core::rule::Rule::match_session(&rule, &sess, None));
    }

    #[test]
    fn test_rule_engine_first_match() {
        let rules: Vec<Box<dyn ruquest_core::rule::Rule>> = vec![
            Box::new(DomainSuffixRule::new("google.com".into(), "proxy".into())),
            Box::new(FinalRule::new("direct".into())),
        ];
        let engine = RuleEngine::new(rules);

        let sess = make_session(Destination::Domain("www.google.com".into(), 443));
        let result = engine.match_session(&sess, None);
        assert_eq!(result.unwrap().1, "proxy");

        let sess2 = make_session(Destination::Domain("example.org".into(), 443));
        let result2 = engine.match_session(&sess2, None);
        assert_eq!(result2.unwrap().1, "direct");
    }
}
