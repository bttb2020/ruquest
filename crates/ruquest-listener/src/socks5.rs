use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing;

use ruquest_core::session::{Destination, Network, Session};

use crate::{InboundConnection, InboundHandler};

/// SOCKS5 proxy listener
pub struct Socks5Listener {
    bind_addr: String,
}

impl Socks5Listener {
    pub fn new(bind_addr: String) -> Self {
        Self { bind_addr }
    }

    pub async fn run(self, handler: Arc<dyn InboundHandler>) -> Result<()> {
        let listener = TcpListener::bind(&self.bind_addr).await?;
        tracing::info!("SOCKS5 proxy listening on {}", self.bind_addr);

        loop {
            let (stream, src_addr) = listener.accept().await?;
            let handler = handler.clone();

            tokio::spawn(async move {
                if let Err(e) = Self::handle_connection(stream, src_addr, handler).await {
                    tracing::debug!("SOCKS5 connection error: {e}");
                }
            });
        }
    }

    async fn handle_connection(
        mut stream: tokio::net::TcpStream,
        src_addr: SocketAddr,
        handler: Arc<dyn InboundHandler>,
    ) -> Result<()> {
        // --- Auth negotiation ---
        // Client sends: VER(1) NMETHODS(1) METHODS(N)
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;

        if header[0] != 0x05 {
            return Err(anyhow::anyhow!("unsupported SOCKS version: {}", header[0]));
        }

        let nmethods = header[1] as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        // Reply: no auth required (0x00)
        stream.write_all(&[0x05, 0x00]).await?;

        // --- Request ---
        // VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR(var) DST.PORT(2)
        let mut req_header = [0u8; 4];
        stream.read_exact(&mut req_header).await?;

        if req_header[0] != 0x05 {
            return Err(anyhow::anyhow!("invalid SOCKS5 request version"));
        }

        let cmd = req_header[1];
        if cmd != 0x01 {
            // Only CONNECT (0x01) supported for now
            // Reply with command not supported
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Err(anyhow::anyhow!("unsupported SOCKS5 command: {cmd}"));
        }

        let atyp = req_header[3];
        let destination = match atyp {
            // IPv4
            0x01 => {
                let mut addr = [0u8; 4];
                stream.read_exact(&mut addr).await?;
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                let port = u16::from_be_bytes(port_buf);
                let ip = std::net::Ipv4Addr::from(addr);
                Destination::Ip(SocketAddr::new(ip.into(), port))
            }
            // Domain
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut domain_buf = vec![0u8; len[0] as usize];
                stream.read_exact(&mut domain_buf).await?;
                let domain = String::from_utf8(domain_buf)?;
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                let port = u16::from_be_bytes(port_buf);
                Destination::Domain(domain, port)
            }
            // IPv6
            0x04 => {
                let mut addr = [0u8; 16];
                stream.read_exact(&mut addr).await?;
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                let port = u16::from_be_bytes(port_buf);
                let ip = std::net::Ipv6Addr::from(addr);
                Destination::Ip(SocketAddr::new(ip.into(), port))
            }
            _ => {
                stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Err(anyhow::anyhow!("unsupported address type: {atyp}"));
            }
        };

        // Reply: success
        // VER(1) REP(1) RSV(1) ATYP(1) BND.ADDR(4) BND.PORT(2)
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        let session = Session::new(Network::Tcp, src_addr, destination);
        tracing::debug!("SOCKS5 connect to {}", session.destination);

        handler
            .handle(InboundConnection {
                session,
                stream: Box::new(stream),
            })
            .await;

        Ok(())
    }
}
