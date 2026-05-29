use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};
use ruquest_transport::TlsConnector;

/// HTTP/HTTPS CONNECT outbound adapter
pub struct HttpAdapter {
    name: String,
    server: String,
    port: u16,
    tls: bool,
    username: Option<String>,
    password: Option<String>,
    tls_connector: Option<TlsConnector>,
    alive: AtomicBool,
    latency: AtomicU64,
}

impl HttpAdapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        tls: bool,
        username: Option<String>,
        password: Option<String>,
    ) -> anyhow::Result<Self> {
        let tls_connector = if tls {
            Some(TlsConnector::new()?)
        } else {
            None
        };
        Ok(Self {
            name,
            server,
            port,
            tls,
            username,
            password,
            tls_connector,
            alive: AtomicBool::new(true),
            latency: AtomicU64::new(0),
        })
    }

    /// Send CONNECT request and fully consume the response headers
    async fn do_connect<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: S,
        sess: &Session,
    ) -> Result<S> {
        let mut buf_stream = BufReader::new(stream);

        let target = match &sess.destination {
            Destination::Domain(d, p) => format!("{d}:{p}"),
            Destination::Ip(a) => a.to_string(),
        };

        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");

        if let (Some(user), Some(pass)) = (&self.username, &self.password) {
            let creds = format!("{user}:{pass}");
            let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }

        req.push_str("\r\n");
        buf_stream.get_mut().write_all(req.as_bytes()).await?;

        // Read status line
        let mut status_line = String::new();
        buf_stream.read_line(&mut status_line).await?;

        if !status_line.contains("200") {
            return Err(RuquestError::Proxy(format!(
                "CONNECT failed: {}",
                status_line.trim()
            )));
        }

        // Consume all remaining response headers until empty line
        loop {
            let mut line = String::new();
            buf_stream.read_line(&mut line).await?;
            if line.trim().is_empty() {
                break;
            }
        }

        // Verify no buffered data is left (there shouldn't be any after CONNECT)
        if !buf_stream.buffer().is_empty() {
            tracing::warn!(
                "unexpected buffered data after CONNECT: {} bytes",
                buf_stream.buffer().len()
            );
        }

        Ok(buf_stream.into_inner())
    }
}

#[async_trait]
impl OutboundAdapter for HttpAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn protocol_type(&self) -> &str {
        if self.tls {
            "https"
        } else {
            "http"
        }
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn latency_ms(&self) -> Option<u64> {
        let v = self.latency.load(Ordering::Relaxed);
        if v > 0 { Some(v) } else { None }
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let addr = format!("{}:{}", self.server, self.port);
        let tcp = TcpStream::connect(&addr).await?;

        if let Some(ref connector) = self.tls_connector {
            let tls = connector
                .connect(&self.server, tcp)
                .await
                .map_err(|e| RuquestError::Proxy(format!("TLS handshake: {e}")))?;
            let stream = self.do_connect(tls, sess).await?;
            Ok(Box::new(stream))
        } else {
            let stream = self.do_connect(tcp, sess).await?;
            Ok(Box::new(stream))
        }
    }

    async fn health_check(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let start = Instant::now();
        let result = tokio::time::timeout(timeout, async {
            let addr = format!("{}:{}", self.server, self.port);
            let _ = TcpStream::connect(&addr).await?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
        match result {
            Ok(Ok(())) => {
                let dur = start.elapsed();
                self.latency
                    .store(dur.as_millis() as u64, Ordering::Relaxed);
                self.alive.store(true, Ordering::Relaxed);
                Ok(dur)
            }
            _ => {
                self.alive.store(false, Ordering::Relaxed);
                Err(RuquestError::Proxy(format!(
                    "health check failed for {url}"
                )))
            }
        }
    }
}
