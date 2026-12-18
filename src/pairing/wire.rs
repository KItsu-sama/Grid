//! Framing and strict decoding of pairing messages.
//!
//! Frame = `u32 big-endian length | JSON`. The length is checked against
//! [`MAX_FRAME`] *before* any allocation; unknown fields are rejected;
//! timeouts are applied by the async helpers so a stalled peer cannot pin a
//! pairing slot.

use super::protocol::Message;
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

pub fn encode(msg: &Message) -> Result<Vec<u8>, WireError> {
    let body = serde_json::to_vec(msg).map_err(|_| WireError::Malformed)?;
    if body.len() > MAX_FRAME {
        return Err(WireError::TooLarge);
    }
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_body(body: &[u8]) -> Result<Message, WireError> {
    if body.len() > MAX_FRAME {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|_| WireError::Malformed)
}

pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Message, WireError> {
    let fut = async {
        let mut len = [0u8; 4];
        r.read_exact(&mut len).await?;
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > MAX_FRAME {
            return Err(WireError::TooLarge);
        }
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).await?;
        decode_body(&body)
    };
    tokio::time::timeout(IO_TIMEOUT, fut)
        .await
        .map_err(|_| WireError::Timeout)?
}

pub async fn write_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &Message,
) -> Result<(), WireError> {
    let frame = encode(msg)?;
    tokio::time::timeout(IO_TIMEOUT, async {
        w.write_all(&frame).await?;
        w.flush().await
    })
    .await
    .map_err(|_| WireError::Timeout)??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversize_and_zero_length_frames_rejected_before_allocation() {
        let mut big = std::io::Cursor::new((u32::MAX).to_be_bytes().to_vec());
        assert!(matches!(
            read_message(&mut big).await,
            Err(WireError::TooLarge)
        ));
        let mut zero = std::io::Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(matches!(
            read_message(&mut zero).await,
            Err(WireError::TooLarge)
        ));
        let mut trunc = std::io::Cursor::new(vec![0, 0, 0, 10, b'{']);
        assert!(read_message(&mut trunc).await.is_err());
    }

    #[test]
    fn garbage_and_unknown_fields_rejected() {
        assert!(decode_body(b"not json").is_err());
        assert!(decode_body(br#"{"type":"abort","session_id":"00","code":"x"}"#).is_err());
        assert!(decode_body(br#"{"type":"nonsense"}"#).is_err());
        let mut s = 0xdead_beef_u64;
        for _ in 0..3000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let v: Vec<u8> = (0..(s % 200) as usize)
                .map(|i| (s >> (i % 7)) as u8)
                .collect();
            let _ = decode_body(&v);
        }
    }
}
