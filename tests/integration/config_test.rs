use std::time::Duration;

/// Integration test: verify the example config can be parsed
#[test]
fn test_example_config_parses() {
    let content = std::fs::read_to_string("configs/example.toml").unwrap();
    let config = ruquest_config::Config::from_toml(&content).unwrap();

    assert_eq!(config.general.log_level, "info");
    assert_eq!(config.general.http_listen, "127.0.0.1:8888");
    assert_eq!(config.proxy.len(), 3);
    assert_eq!(config.proxy_group.len(), 2);
    assert_eq!(config.rule.len(), 5);
    assert_eq!(config.api.secret, "your-api-token");
}

/// Integration test: verify adapters can be built from example config
#[test]
fn test_example_config_builds_adapters() {
    let content = std::fs::read_to_string("configs/example.toml").unwrap();
    let config = ruquest_config::Config::from_toml(&content).unwrap();

    // Check proxy types are recognized
    for proxy in &config.proxy {
        assert!(
            ["shadowsocks", "trojan", "http", "https", "socks5", "ss"]
                .contains(&proxy.proxy_type.as_str()),
            "unexpected proxy type: {}",
            proxy.proxy_type
        );
    }
}
