//! Single-pass bounded NDJSON request encoding and deadline-bounded frame I/O.

use std::io::{self, BufRead, BufReader, Write};
use std::time::Instant;

use guanxi_contract::rpc::MAX_FRAME_BYTES;

use super::error::{map_transport_io_error, ClientError};
use super::transport::TransportStream;

/// Read buffer capacity for streaming NDJSON responses (`64 KiB`).
pub(crate) const READER_BUFFER_BYTES: usize = 64 * 1024;

/// Fixed-ceiling byte writer that aborts immediately when a write would exceed `limit` bytes,
/// eliminating intermediate unbounded allocations on oversized outbound payloads.
#[derive(Debug)]
pub(crate) struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl BoundedWriter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(256.min(limit)),
            limit,
            overflowed: false,
        }
    }

    pub(crate) fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.overflowed || bytes.len() > self.limit.saturating_sub(self.buf.len()) {
            self.overflowed = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "frame exceeds MAX_FRAME_BYTES",
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_bytes(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Borrowed outgoing JSON-RPC 2.0 request envelope encoded directly into a [`BoundedWriter`].
pub(crate) struct BorrowedRpcRequest<'a, P: ?Sized> {
    pub(crate) id: u64,
    pub(crate) method: &'a str,
    pub(crate) params: Option<&'a P>,
}

impl<'a, P: ?Sized> BorrowedRpcRequest<'a, P> {
    /// Serializes this request as a single NDJSON frame capped at `max_frame_bytes`.
    ///
    /// Aborts immediately on byte `max_frame_bytes + 1` with [`ClientError::Protocol`] without
    /// first materializing an intermediate `serde_json::Value` or full byte buffer.
    pub(crate) fn encode_to_bounded_frame<F>(
        &self,
        max_frame_bytes: usize,
        encode_params: F,
    ) -> Result<Vec<u8>, ClientError>
    where
        F: FnOnce(&mut BoundedWriter, &P) -> Result<(), serde_json::Error>,
    {
        let mut writer = BoundedWriter::new(max_frame_bytes);
        let map_err = |w: &BoundedWriter| {
            if w.is_overflowed() {
                ClientError::Protocol(format!(
                    "outgoing JSON-RPC request exceeds {max_frame_bytes} byte frame limit"
                ))
            } else {
                ClientError::Serialization("failed to serialize JSON-RPC request".into())
            }
        };

        writer
            .write_bytes(br#"{"jsonrpc":"2.0","id":"#)
            .map_err(|_| map_err(&writer))?;
        write!(writer, "{}", self.id).map_err(|_| map_err(&writer))?;
        writer
            .write_bytes(br#","method":"#)
            .map_err(|_| map_err(&writer))?;
        serde_json::to_writer(&mut writer, self.method).map_err(|_| map_err(&writer))?;
        if let Some(params) = self.params {
            writer
                .write_bytes(br#","params":"#)
                .map_err(|_| map_err(&writer))?;
            encode_params(&mut writer, params).map_err(|_| map_err(&writer))?;
        }
        writer.write_bytes(b"}\n").map_err(|_| map_err(&writer))?;
        Ok(writer.into_inner())
    }
}

pub(crate) fn encode_no_params_frame(
    id: u64,
    method: &str,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, ClientError> {
    BorrowedRpcRequest::<()> {
        id,
        method,
        params: None,
    }
    .encode_to_bounded_frame(max_frame_bytes, |_, _| Ok(()))
}

pub(crate) fn strip_crlf(raw: &[u8]) -> &[u8] {
    let without_lf = raw.strip_suffix(b"\n").unwrap_or(raw);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

pub(crate) fn write_bounded_frame(
    writer: &mut TransportStream,
    mut remaining: &[u8],
    deadline: Instant,
) -> Result<(), ClientError> {
    while !remaining.is_empty() {
        let rem_time = deadline.saturating_duration_since(Instant::now());
        if rem_time.is_zero() {
            return Err(ClientError::Timeout);
        }
        writer
            .set_write_timeout(Some(rem_time))
            .map_err(ClientError::Io)?;

        match writer.write(remaining) {
            Ok(0) => {
                return Err(ClientError::Disconnected(
                    "socket closed while writing JSON-RPC request".into(),
                ));
            }
            Ok(n) => {
                remaining = &remaining[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(map_transport_io_error(err));
            }
        }
    }
    Ok(())
}

pub(crate) fn read_bounded_frame(
    reader: &mut BufReader<TransportStream>,
    deadline: Instant,
) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();

    loop {
        let rem_time = deadline.saturating_duration_since(Instant::now());
        if rem_time.is_zero() {
            return Err(ClientError::Timeout);
        }

        let remaining_budget = (MAX_FRAME_BYTES + 1).saturating_sub(buf.len());
        if remaining_budget == 0 {
            return Err(ClientError::Protocol(format!(
                "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
            )));
        }

        if reader.buffer().is_empty() {
            reader
                .get_ref()
                .set_read_timeout(Some(rem_time))
                .map_err(ClientError::Io)?;
        }

        let available = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(map_transport_io_error(err));
            }
        };

        if Instant::now() >= deadline {
            return Err(ClientError::Timeout);
        }

        if available.is_empty() {
            if buf.is_empty() {
                return Err(ClientError::Disconnected(
                    "peer closed connection before sending JSON-RPC response".into(),
                ));
            }
            return Err(ClientError::Protocol(
                "unexpected EOF before trailing newline in JSON-RPC response".into(),
            ));
        }

        let window = &available[..available.len().min(remaining_budget)];
        if let Some(nl_pos) = window.iter().position(|&b| b == b'\n') {
            let used = nl_pos + 1;
            buf.extend_from_slice(&window[..used]);
            reader.consume(used);
            if buf.len() > MAX_FRAME_BYTES {
                return Err(ClientError::Protocol(format!(
                    "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
                )));
            }
            break;
        }

        let used = window.len();
        buf.extend_from_slice(window);
        reader.consume(used);
        if buf.len() > MAX_FRAME_BYTES {
            return Err(ClientError::Protocol(format!(
                "JSON-RPC response frame exceeds {MAX_FRAME_BYTES} byte limit"
            )));
        }
    }

    Ok(buf)
}
