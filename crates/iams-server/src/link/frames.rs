//! Messages between the two machines: a length, and as many bytes.
//!
//! Everything that server, keeper and porter say to each other has this form already.
//! It passes through as a whole or not at all, so that a connection that breaks in the
//! middle leaves nothing behind that the next one would trip over.

use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// More than any question for the keeper, and any answer of it, needs.
pub(super) const LONGEST: usize = 1024 * 1024;

/// May have anything in it.
pub(super) type Bytes = Zeroizing<Vec<u8>>;

fn nonsense() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "impossible length")
}

/// The next message, or nothing if there will be none.
pub(super) async fn whole(
    from: &mut (impl AsyncRead + Unpin),
    longest: usize,
) -> io::Result<Option<Bytes>> {
    let len = match from.read_u32_le().await {
        Ok(len) => len,
        Err(e) if is_over(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let size = usize::try_from(len).ok().filter(|n| *n <= longest);
    let mut message = Zeroizing::new(vec![0; size.ok_or_else(nonsense)?]);
    from.read_exact(&mut message).await?;
    Ok(Some(message))
}

/// Whether this only says that the other side has gone.
pub(super) fn is_over(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// Send this, with its length in front.
pub(super) async fn send(to: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let len = u32::try_from(message.len()).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(message.len() + 4));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(message);
    to.write_all(&frame).await?;
    to.flush().await
}

/// Say something to the process at the other end of the connection itself.
pub(super) async fn say(
    to: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    send(to, &Zeroizing::new(serde_json::to_vec(message)?)).await
}

/// Hear what that has to say. It is an error if it says nothing more.
pub(super) async fn hear<T: DeserializeOwned>(
    from: &mut (impl AsyncRead + Unpin),
    longest: usize,
) -> io::Result<T> {
    let message = whole(from, longest).await?;
    let message = message.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    Ok(serde_json::from_slice(&message)?)
}
