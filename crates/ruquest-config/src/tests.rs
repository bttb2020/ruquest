#[cfg(test)]
mod tests {
    use crate::Config;

    #[test]
    fn test_parse_minimal_config() {
        let toml = r#"
[general]
log_level = "debug"
"#;
        let config = Config::from_toml(toml).unwrap();
        assert_eq!(config.general.log_level, "debug");
        assert_eq!(config.general.http_listen, "127.0.0.1:8888");
        assert_eq!(config.general.socks5_listen, "127.0.0.1:8889");
        assert!(config.proxy.is_empty());
        assert!(config.rule.is_empty());
    }

    #[test]
    fn test_parse_full_config() {
        let toml = r#"
[general]
log_level = "info"
http_listen = "0.0.0.0:1080"
socks5_listen = "0.0.0.0:1081"

[api]
listen = "127.0.0.1:9090"
secret = "test-secret"

[dns]
servers = ["8.8.8.8"]
doh = ["https://dns.google/dns-query"]

[dns.hosts]
localhost = "127.0.0.1"

[[proxy]]
name = "test-ss"
type = "shadowsocks"
server = "1.2.3.4"
port = 443
cipher = "aes-256-gcm"
password = "mypass"

[[proxy_group]]
name = "auto"
type = "url-test"
proxies = ["test-ss"]
url = "http://www.gstatic.com/generate_204"
interval = 300

[[rule]]
type = "DOMAIN-SUFFIX"
payload = "google.com"
policy = "auto"

[[rule]]
type = "FINAL"
policy = "DIRECT"
"#;
        let config = Config::from_toml(toml).unwrap();
        assert_eq!(config.proxy.len(), 1);
        assert_eq!(config.proxy[0].name, "test-ss");
        assert_eq!(config.proxy[0].proxy_type, "shadowsocks");
        assert_eq!(config.proxy_group.len(), 1);
        assert_eq!(config.rule.len(), 2);
        assert_eq!(config.dns.hosts.get("localhost").unwrap(), "127.0.0.1");
    }

    #[test]
    fn test_config_roundtrip() {
        let toml = r#"
[general]
log_level = "info"
http_listen = "127.0.0.1:8888"
socks5_listen = "127.0.0.1:8889"

[api]
listen = "127.0.0.1:9090"
secret = ""

[dns]
servers = []
doh = []

[dns.hosts]
"#;
        let config = Config::from_toml(toml).unwrap();
        let output = config.to_toml().unwrap();
        let config2 = Config::from_toml(&output).unwrap();
        assert_eq!(config.general.log_level, config2.general.log_level);
    }

    #[test]
    fn test_invalid_config() {
        let result = Config::from_toml("invalid {{{{ toml");
        assert!(result.is_err());
    }
}
