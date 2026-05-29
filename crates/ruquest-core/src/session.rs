use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static SESSION_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Network::Tcp => write!(f, "tcp"),
            Network::Udp => write!(f, "udp"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Destination {
    Domain(String, u16),
    Ip(SocketAddr),
}

impl Destination {
    pub fn host(&self) -> String {
        match self {
            Destination::Domain(domain, _) => domain.clone(),
            Destination::Ip(addr) => addr.ip().to_string(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Destination::Domain(_, port) => *port,
            Destination::Ip(addr) => addr.port(),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Destination::Domain(_, _) => None,
            Destination::Ip(addr) => Some(addr.ip()),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Destination::Domain(domain, port) => write!(f, "{domain}:{port}"),
            Destination::Ip(addr) => write!(f, "{addr}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    pub network: Network,
    pub src: SocketAddr,
    pub destination: Destination,
    pub resolved_ip: Option<IpAddr>,
    pub process_name: Option<String>,
    pub matched_rule: Option<String>,
    pub matched_policy: Option<String>,
    pub start_time: Instant,
}

impl Session {
    pub fn new(network: Network, src: SocketAddr, destination: Destination) -> Self {
        Self {
            id: SESSION_ID_COUNTER.fetch_add(1, Ordering::Relaxed),
            network,
            src,
            destination,
            resolved_ip: None,
            process_name: None,
            matched_rule: None,
            matched_policy: None,
            start_time: Instant::now(),
        }
    }
}
