//! Length-prefixed, size-capped, timeout-bounded pairing framing.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 16 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("frame too large")]
    TooLarge,
    #[error("malformed message")]
    Malformed,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout")]
    Timeout,
}

pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, WireError> {
    let body = serde_json::to_vec(message).map_err(|_| WireError::Malformed)?;
    if body.len() > MAX_FRAME {
        return Err(WireError::TooLarge);
    }
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, WireError> {
    if body.len() > MAX_FRAME {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|_| WireError::Malformed)
}

pub async fn read_message<T: DeserializeOwned, R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<T, WireError> {
    let operation = async {
        let mut length = [0u8; 4];
        reader.read_exact(&mut length).await?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(WireError::TooLarge);
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body).await?;
        decode_body(&body)
    };
    tokio::time::timeout(IO_TIMEOUT, operation)
        .await
        .map_err(|_| WireError::Timeout)?
}

pub async fn write_message<T: Serialize, W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &T,
) -> Result<(), WireError> {
    let frame = encode(message)?;
    tokio::time::timeout(IO_TIMEOUT, async {
        writer.write_all(&frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| WireError::Timeout)??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversize_and_zero_length_frames_are_rejected() {
        let mut oversize = std::io::Cursor::new(u32::MAX.to_be_bytes().to_vec());
        assert!(matches!(
            read_message::<serde_json::Value, _>(&mut oversize).await,
            Err(WireError::TooLarge)
        ));
        let mut zero = std::io::Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(matches!(
            read_message::<serde_json::Value, _>(&mut zero).await,
            Err(WireError::TooLarge)
        ));
    }

    #[test]
    fn encode_rejects_values_larger_than_the_limit() {
        let value = vec![0u8; MAX_FRAME + 1];
        assert!(matches!(encode(&value), Err(WireError::TooLarge)));
    }
}
