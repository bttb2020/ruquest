use tokio::io::{self, AsyncRead, AsyncWrite};
use tracing;

/// Bidirectional relay between two streams, returns (upload_bytes, download_bytes)
pub async fn relay<A, B>(mut a: A, mut b: B) -> crate::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_to_b, b_to_a) = io::copy_bidirectional(&mut a, &mut b).await?;
    tracing::debug!("relay finished: up={a_to_b}, down={b_to_a}");
    Ok((a_to_b, b_to_a))
}
