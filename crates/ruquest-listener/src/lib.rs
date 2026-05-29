pub mod http;
pub mod socks5;

use async_trait::async_trait;
use ruquest_core::session::Session;
use tokio::io::{AsyncRead, AsyncWrite};

/// Trait alias for ProxyStream that is Send + Unpin (used by ChainStream)
pub trait ProxyStreamSendUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStreamSendUnpin for T {}

/// A new inbound connection accepted by a listener
pub struct InboundConnection {
    pub session: Session,
    pub stream: Box<dyn ProxyStreamSendUnpin>,
}

/// Callback for accepted connections
#[async_trait]
pub trait InboundHandler: Send + Sync + 'static {
    async fn handle(&self, conn: InboundConnection);
}
