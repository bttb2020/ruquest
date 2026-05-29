use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use ruquest_core::session::{Destination, Network, Session};

use crate::{InboundConnection, InboundHandler};

/// HTTP proxy listener
pub struct HttpListener {
    bind_addr: String,
}

impl HttpListener {
    pub fn new(bind_addr: String) -> Self {
        Self { bind_addr }
    }

    pub async fn run(self, handler: Arc<dyn InboundHandler>) -> Result<()> {
        let listener = TcpListener::bind(&self.bind_addr).await?;
        tracing::info!("HTTP proxy listening on {}", self.bind_addr);

        loop {
            let (stream, src_addr) = listener.accept().await?;
            let handler = handler.clone();

            tokio::spawn(async move {
                if let Err(e) = Self::handle_connection(stream, src_addr, handler).await {
                    tracing::debug!("HTTP connection error: {e}");
                }
            });
        }
    }

    async fn handle_connection(
        stream: tokio::net::TcpStream,
        src_addr: SocketAddr,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<()> {
        let mut buf_reader = BufReader::new(stream);

        // Read request line
        let mut request_line = String::new();
        buf_reader.read_line(&mut request_line).await?;

        let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
        if parts.len() < 3 {
            return Err(anyhow::anyhow!("invalid HTTP request line"));
        }

        let method = parts[0];
        let target = parts[1];

        // Read all headers
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            buf_reader.read_line(&mut line).await?;
            if line.trim().is_empty() {
                break;
            }
            headers.push(line);
        }

        if method.eq_ignore_ascii_case("CONNECT") {
            // === HTTPS CONNECT tunnel ===
            let destination = parse_connect_target(target)?;
            let session = Session::new(Network::Tcp, src_addr, destination);

            // Drain any buffered data from BufReader before returning the inner stream
            let buffered = buf_reader.buffer().to_vec();
            let mut inner = buf_reader.into_inner();

            // Send 200 Connection Established
            inner
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;

            // If BufReader had pre-read bytes, we need to chain them before the raw stream
            let stream: Box<dyn crate::ProxyStreamSendUnpin> = if buffered.is_empty() {
                Box::new(inner)
            } else {
                Box::new(ChainStream::new(buffered, inner))
            };

            handler
                .handle(InboundConnection { session, stream })
                .await;
        } else {
            // === Plain HTTP proxy ===
            let destination = parse_http_target(target, &headers)?;
            let session = Session::new(Network::Tcp, src_addr, destination);

            // Reconstruct the full HTTP request to forward
            let mut reconstructed = Vec::new();
            // Rewrite request line: convert absolute URL to relative path
            let relative_path = rewrite_request_line(&request_line);
            reconstructed.extend_from_slice(relative_path.as_bytes());
            // Re-add headers (skip Proxy-* headers)
            for header in &headers {
                let lower = header.to_ascii_lowercase();
                if !lower.starts_with("proxy-authorization")
                    && !lower.starts_with("proxy-connection")
                {
                    reconstructed.extend_from_slice(header.as_bytes());
                }
            }
            reconstructed.extend_from_slice(b"\r\n"); // end of headers

            // Drain buffered data
            let buffered = buf_reader.buffer().to_vec();
            let inner = buf_reader.into_inner();

            // Prepend reconstructed request + any buffered bytes + raw stream
            let mut prefix = reconstructed;
            prefix.extend_from_slice(&buffered);

            let stream: Box<dyn crate::ProxyStreamSendUnpin> =
                Box::new(ChainStream::new(prefix, inner));

            handler
                .handle(InboundConnection { session, stream })
                .await;
        }

        Ok(())
    }
}

fn parse_connect_target(target: &str) -> Result<Destination> {
    if let Some((host, port_str)) = target.rsplit_once(':') {
        let port: u16 = port_str.parse()?;
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            Ok(Destination::Ip(SocketAddr::new(ip, port)))
        } else {
            Ok(Destination::Domain(host.to_string(), port))
        }
    } else {
        Err(anyhow::anyhow!("invalid CONNECT target: {target}"))
    }
}

fn parse_http_target(url: &str, headers: &[String]) -> Result<Destination> {
    // Try to parse from URL first (e.g. "http://example.com:8080/path")
    let url_stripped = if url.starts_with("http://") {
        &url[7..]
    } else {
        url
    };

    let host_port = url_stripped.split('/').next().unwrap_or(url_stripped);

    // If host_port has a port
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                return Ok(Destination::Ip(SocketAddr::new(ip, port)));
            } else {
                return Ok(Destination::Domain(host.to_string(), port));
            }
        }
    }

    // Fall back to Host header
    for header in headers {
        if header.to_ascii_lowercase().starts_with("host:") {
            let host_val = header[5..].trim();
            if let Some((host, port_str)) = host_val.rsplit_once(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return Ok(Destination::Domain(host.to_string(), port));
                }
            }
            return Ok(Destination::Domain(host_val.to_string(), 80));
        }
    }

    // Last resort: use URL as domain
    Ok(Destination::Domain(host_port.to_string(), 80))
}

/// Rewrite "GET http://example.com/path HTTP/1.1" → "GET /path HTTP/1.1\r\n"
fn rewrite_request_line(line: &str) -> String {
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.len() < 3 {
        return line.to_string();
    }

    let method = parts[0];
    let url = parts[1];
    let version = parts[2];

    let path = if url.starts_with("http://") {
        let without_scheme = &url[7..];
        match without_scheme.find('/') {
            Some(idx) => &without_scheme[idx..],
            None => "/",
        }
    } else {
        url
    };

    format!("{method} {path} {version}\r\n")
}

/// A stream that first yields buffered prefix data, then delegates to an inner stream.
/// This solves the BufReader buffer loss problem.
struct ChainStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
    prefix_done: bool,
}

impl<S> ChainStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        let prefix_done = prefix.is_empty();
        Self {
            prefix: Cursor::new(prefix),
            inner,
            prefix_done,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ChainStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if !this.prefix_done {
            let before = buf.filled().len();
            let result =
                std::pin::Pin::new(&mut this.prefix).poll_read(cx, buf);
            if buf.filled().len() == before {
                // Prefix exhausted
                this.prefix_done = true;
            } else {
                return result;
            }
        }

        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ChainStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
