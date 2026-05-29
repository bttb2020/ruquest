use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use boringtun::noise::{Tunn, TunnResult};
use parking_lot::Mutex;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use x25519_dalek::{PublicKey, StaticSecret};

use ruquest_core::adapter::{OutboundAdapter, ProxyStream};
use ruquest_core::session::{Destination, Session};
use ruquest_core::{Result, RuquestError};

/// WireGuard outbound adapter
pub struct WireGuardAdapter {
    name: String,
    endpoint: SocketAddr,
    private_key: StaticSecret,
    peer_public_key: PublicKey,
    preshared_key: Option<[u8; 32]>,
    tunnel_ip: Ipv4Addr,
    mtu: usize,
    alive: AtomicBool,
    latency: AtomicU64,
    /// Shared tunnel state, lazily initialized
    tunnel: tokio::sync::OnceCell<Arc<WgTunnel>>,
}

impl WireGuardAdapter {
    pub fn new(
        name: String,
        endpoint: SocketAddr,
        private_key_b64: &str,
        peer_public_key_b64: &str,
        preshared_key_b64: Option<&str>,
        tunnel_ip: Ipv4Addr,
        mtu: Option<u16>,
    ) -> anyhow::Result<Self> {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;

        let priv_bytes: [u8; 32] = engine
            .decode(private_key_b64)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("private key must be 32 bytes"))?;
        let pub_bytes: [u8; 32] = engine
            .decode(peer_public_key_b64)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;

        let psk = if let Some(psk_b64) = preshared_key_b64 {
            let psk_bytes: [u8; 32] = engine
                .decode(psk_b64)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("preshared key must be 32 bytes"))?;
            Some(psk_bytes)
        } else {
            None
        };

        Ok(Self {
            name,
            endpoint,
            private_key: StaticSecret::from(priv_bytes),
            peer_public_key: PublicKey::from(pub_bytes),
            preshared_key: psk,
            tunnel_ip,
            mtu: mtu.unwrap_or(1420) as usize,
            alive: AtomicBool::new(true),
            latency: AtomicU64::new(0),
            tunnel: tokio::sync::OnceCell::new(),
        })
    }

    async fn get_tunnel(&self) -> Result<Arc<WgTunnel>> {
        let tunnel = self
            .tunnel
            .get_or_try_init(|| async {
                WgTunnel::new(
                    self.endpoint,
                    self.private_key.clone(),
                    self.peer_public_key,
                    self.preshared_key,
                    self.tunnel_ip,
                    self.mtu,
                )
                .await
            })
            .await?;
        Ok(tunnel.clone())
    }
}

#[async_trait]
impl OutboundAdapter for WireGuardAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn protocol_type(&self) -> &str {
        "wireguard"
    }
    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn latency_ms(&self) -> Option<u64> {
        let v = self.latency.load(Ordering::Relaxed);
        if v > 0 { Some(v) } else { None }
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<Box<dyn ProxyStream>> {
        let tunnel = self.get_tunnel().await?;

        let dest_addr = match &sess.destination {
            Destination::Ip(addr) => *addr,
            Destination::Domain(domain, port) => {
                // WireGuard works at IP level, need to resolve domain first
                // The caller (tunnel.rs) should have already resolved, but
                // as fallback, try basic resolution
                let ip: IpAddr = domain
                    .parse()
                    .map_err(|_| RuquestError::Proxy(format!(
                        "WireGuard requires IP destination, got domain: {domain}"
                    )))?;
                SocketAddr::new(ip, *port)
            }
        };

        let stream = tunnel.open_tcp(dest_addr).await?;
        Ok(Box::new(stream))
    }

    async fn health_check(&self, _url: &str, timeout: Duration) -> Result<Duration> {
        let start = Instant::now();
        match tokio::time::timeout(timeout, self.get_tunnel()).await {
            Ok(Ok(_)) => {
                let dur = start.elapsed();
                self.latency.store(dur.as_millis() as u64, Ordering::Relaxed);
                self.alive.store(true, Ordering::Relaxed);
                Ok(dur)
            }
            _ => {
                self.alive.store(false, Ordering::Relaxed);
                Err(RuquestError::Proxy("WireGuard health check failed".into()))
            }
        }
    }
}

/// Manages a WireGuard tunnel: boringtun + smoltcp + UDP socket
struct WgTunnel {
    inner: Arc<Mutex<WgTunnelInner>>,
    udp: Arc<UdpSocket>,
    endpoint: SocketAddr,
    notify: Arc<Notify>,
}

struct WgTunnelInner {
    tunn: Tunn,
    iface: Interface,
    sockets: SocketSet<'static>,
    device: VirtualDevice,
}

impl WgTunnelInner {
    /// Poll smoltcp interface, borrowing fields separately to avoid double-borrow
    fn poll_iface(&mut self) {
        let timestamp = SmolInstant::now();
        self.iface.poll(timestamp, &mut self.device, &mut self.sockets);
    }

    /// Encrypt and send outgoing IP packets from smoltcp via WG
    fn flush_outgoing(&mut self, udp: &Arc<UdpSocket>) {
        let mut dst = vec![0u8; 65536];
        while let Some(packet) = self.device.tx_queue.pop() {
            match self.tunn.encapsulate(&packet, &mut dst) {
                TunnResult::WriteToNetwork(data) => {
                    let data = data.to_vec();
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        let _ = udp.send(&data).await;
                    });
                }
                TunnResult::Err(e) => {
                    tracing::debug!("WG encapsulate error: {:?}", e);
                }
                _ => {}
            }
        }
    }
}

/// Virtual device bridging smoltcp and boringtun
struct VirtualDevice {
    mtu: usize,
    /// Packets to deliver to smoltcp (decrypted from WG)
    rx_queue: Vec<Vec<u8>>,
    /// Packets from smoltcp to encrypt and send via WG
    tx_queue: Vec<Vec<u8>>,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: Vec::new(),
            tx_queue: Vec::new(),
        }
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_queue.is_empty() {
            return None;
        }
        let packet = self.rx_queue.remove(0);
        Some((
            VirtualRxToken { buffer: packet },
            VirtualTxToken { tx_queue: &mut self.tx_queue },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken { tx_queue: &mut self.tx_queue })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct VirtualRxToken {
    buffer: Vec<u8>,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.buffer)
    }
}

struct VirtualTxToken<'a> {
    tx_queue: &'a mut Vec<Vec<u8>>,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.tx_queue.push(buffer);
        result
    }
}

impl WgTunnel {
    async fn new(
        endpoint: SocketAddr,
        private_key: StaticSecret,
        peer_public_key: PublicKey,
        preshared_key: Option<[u8; 32]>,
        tunnel_ip: Ipv4Addr,
        mtu: usize,
    ) -> Result<Arc<Self>> {
        // Create UDP socket for WG communication
        let udp = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| RuquestError::Proxy(format!("WG UDP bind: {e}")))?;
        udp.connect(endpoint)
            .await
            .map_err(|e| RuquestError::Proxy(format!("WG UDP connect: {e}")))?;

        // Create boringtun tunnel
        let tunn = Tunn::new(
            private_key,
            peer_public_key,
            preshared_key,
            Some(25), // persistent keepalive
            0,        // index
            None,     // rate limiter
        );

        // Create smoltcp interface
        let mut device = VirtualDevice::new(mtu);
        let config = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(tunnel_ip.into()), 32))
                .ok();
        });

        let sockets = SocketSet::new(vec![]);

        let inner = Arc::new(Mutex::new(WgTunnelInner {
            tunn,
            iface,
            sockets,
            device,
        }));

        let notify = Arc::new(Notify::new());
        let udp = Arc::new(udp);

        let tunnel = Arc::new(Self {
            inner: inner.clone(),
            udp: udp.clone(),
            endpoint,
            notify: notify.clone(),
        });

        // Start the WG handshake
        {
            let mut guard = inner.lock();
            let mut dst = vec![0u8; 2048];
            match guard.tunn.format_handshake_initiation(&mut dst, false) {
                TunnResult::WriteToNetwork(data) => {
                    let data = data.to_vec();
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        let _ = udp.send(&data).await;
                    });
                }
                _ => {}
            }
        }

        // Spawn background event loop
        let tunnel_clone = tunnel.clone();
        tokio::spawn(async move {
            tunnel_clone.event_loop().await;
        });

        // Wait a bit for handshake
        tokio::time::sleep(Duration::from_millis(500)).await;

        Ok(tunnel)
    }

    async fn event_loop(self: &Arc<Self>) {
        let mut buf = vec![0u8; 65536];
        let mut dst = vec![0u8; 65536];

        loop {
            tokio::select! {
                // Receive from WG peer
                result = self.udp.recv(&mut buf) => {
                    match result {
                        Ok(n) => {
                            let mut guard = self.inner.lock();
                            let mut datagram = &buf[..n];
                            loop {
                                match guard.tunn.decapsulate(None, datagram, &mut dst) {
                                    TunnResult::Done => break,
                                    TunnResult::Err(e) => {
                                        tracing::debug!("WG decapsulate error: {:?}", e);
                                        break;
                                    }
                                    TunnResult::WriteToNetwork(data) => {
                                        // Response packet (handshake, keepalive)
                                        let data = data.to_vec();
                                        let udp = self.udp.clone();
                                        tokio::spawn(async move {
                                            let _ = udp.send(&data).await;
                                        });
                                        datagram = &[];
                                    }
                                    TunnResult::WriteToTunnelV4(data, _addr) => {
                                        // Decrypted IP packet → feed to smoltcp
                                        guard.device.rx_queue.push(data.to_vec());
                                        datagram = &[];
                                    }
                                    TunnResult::WriteToTunnelV6(data, _addr) => {
                                        guard.device.rx_queue.push(data.to_vec());
                                        datagram = &[];
                                    }
                                }
                            }

                            // Poll smoltcp
                            guard.poll_iface();

                            // Send any packets smoltcp generated
                            guard.flush_outgoing(&self.udp);

                            self.notify.notify_waiters();
                        }
                        Err(e) => {
                            tracing::error!("WG UDP recv error: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }

                // Periodic timer tick for keepalive / retransmit
                _ = tokio::time::sleep(Duration::from_millis(250)) => {
                    let mut guard = self.inner.lock();
                    // Timer tick
                    match guard.tunn.update_timers(&mut dst) {
                        TunnResult::WriteToNetwork(data) => {
                            let data = data.to_vec();
                            let udp = self.udp.clone();
                            tokio::spawn(async move {
                                let _ = udp.send(&data).await;
                            });
                        }
                        TunnResult::Err(e) => {
                            tracing::debug!("WG timer error: {:?}", e);
                        }
                        _ => {}
                    }

                    // Poll smoltcp
                    guard.poll_iface();
                    guard.flush_outgoing(&self.udp);
                    self.notify.notify_waiters();
                }
            }
        }
    }

    /// Open a TCP connection through the WG tunnel via smoltcp
    async fn open_tcp(&self, dest: SocketAddr) -> Result<WgStream> {
        let handle = {
            let mut guard = self.inner.lock();

            let rx_buf = tcp::SocketBuffer::new(vec![0u8; 65535]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; 65535]);
            let socket = TcpSocket::new(rx_buf, tx_buf);

            let handle = guard.sockets.add(socket);

            let dest_ep = IpEndpoint::new(
                match dest.ip() {
                    IpAddr::V4(v4) => IpAddress::Ipv4(v4.into()),
                    IpAddr::V6(v6) => IpAddress::Ipv6(v6.into()),
                },
                dest.port(),
            );

            // Pick an ephemeral source port
            let src_port = 49152 + (rand::random::<u16>() % 16384);

            {
                let WgTunnelInner { ref mut iface, ref mut sockets, .. } = *guard;
                let cx = iface.context();
                sockets
                    .get_mut::<TcpSocket>(handle)
                    .connect(cx, dest_ep, src_port)
                    .map_err(|e| RuquestError::Proxy(format!("smoltcp connect: {e}")))?;
            }

            // Poll to send SYN
            guard.poll_iface();
            guard.flush_outgoing(&self.udp);

            handle
        };

        // Wait for connection to be established
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if Instant::now() > deadline {
                return Err(RuquestError::Proxy("WG TCP connect timeout".into()));
            }

            {
                let guard = self.inner.lock();
                let socket = guard.sockets.get::<TcpSocket>(handle);
                match socket.state() {
                    TcpState::Established => break,
                    TcpState::Closed | TcpState::Closing | TcpState::TimeWait => {
                        return Err(RuquestError::Proxy("WG TCP connection refused".into()));
                    }
                    _ => {} // SynSent, SynReceived, etc
                }
            }

            self.notify.notified().await;
        }

        Ok(WgStream {
            tunnel: self.inner.clone(),
            handle,
            notify: self.notify.clone(),
            udp: self.udp.clone(),
        })
    }
}

/// A TCP stream over the WireGuard tunnel
pub struct WgStream {
    tunnel: Arc<Mutex<WgTunnelInner>>,
    handle: SocketHandle,
    notify: Arc<Notify>,
    udp: Arc<UdpSocket>,
}

impl AsyncRead for WgStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        let mut guard = this.tunnel.lock();

        let can_recv = guard.sockets.get::<TcpSocket>(this.handle).can_recv();
        let is_open = guard.sockets.get::<TcpSocket>(this.handle).is_open();

        if can_recv {
            match guard.sockets.get_mut::<TcpSocket>(this.handle).recv(|data| {
                let len = data.len().min(buf.remaining());
                buf.put_slice(&data[..len]);
                (len, len)
            }) {
                Ok(_) => std::task::Poll::Ready(Ok(())),
                Err(e) => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("smoltcp recv: {e}"),
                ))),
            }
        } else if !is_open {
            std::task::Poll::Ready(Ok(()))
        } else {
            let notify = this.notify.clone();
            let waker = cx.waker().clone();
            tokio::spawn(async move {
                notify.notified().await;
                waker.wake();
            });
            std::task::Poll::Pending
        }
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        let mut guard = this.tunnel.lock();

        let can_send = guard.sockets.get::<TcpSocket>(this.handle).can_send();
        let is_open = guard.sockets.get::<TcpSocket>(this.handle).is_open();

        if can_send {
            match guard.sockets.get_mut::<TcpSocket>(this.handle).send_slice(buf) {
                Ok(n) => {
                    guard.poll_iface();
                    guard.flush_outgoing(&this.udp);
                    std::task::Poll::Ready(Ok(n))
                }
                Err(e) => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("smoltcp send: {e}"),
                ))),
            }
        } else if !is_open {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            )))
        } else {
            let notify = this.notify.clone();
            let waker = cx.waker().clone();
            tokio::spawn(async move {
                notify.notified().await;
                waker.wake();
            });
            std::task::Poll::Pending
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut guard = this.tunnel.lock();
        guard.sockets.get_mut::<TcpSocket>(this.handle).close();
        guard.poll_iface();
        guard.flush_outgoing(&this.udp);
        std::task::Poll::Ready(Ok(()))
    }
}

impl Unpin for WgStream {}
