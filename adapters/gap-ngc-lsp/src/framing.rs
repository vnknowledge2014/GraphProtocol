//! Bounded pure-Rust LSP stdio `Content-Length` JSON-RPC 2.0 wire framing (`LSP-005`).

use gap_core::config::MAX_LSP_FRAME_BYTES;
use serde_json::Value as JsonValue;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::LspError;

/// Maximum header line length permitted before rejecting a frame (`8 KiB`, `LSP-005`).
pub const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum number of header lines permitted per LSP frame (`LSP-005`).
pub const MAX_HEADER_LINES: usize = 32;

/// Reads a single bounded `Content-Length` framed JSON-RPC message from `reader` (`LSP-005`).
///
/// Returns `Ok(None)` on clean EOF before any header bytes have been read.
///
/// # Errors
///
/// Returns [`LspError::FrameTooLarge`] before allocating the payload buffer if `Content-Length`
/// exceeds `max_frame_bytes`, [`LspError::MalformedFrame`] on malformed headers, conflicting
/// `Content-Length` headers, truncated bodies, or invalid JSON, and [`LspError::Io`] on I/O errors.
pub async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<JsonValue>, LspError> {
    let cap = max_frame_bytes.min(MAX_LSP_FRAME_BYTES);
    if cap == 0 {
        return Err(LspError::InvalidArgument {
            field: "max_frame_bytes".to_owned(),
            reason: "must be >= 1".to_owned(),
        });
    }

    let mut content_length: Option<usize> = None;
    let mut header_lines = 0_usize;

    loop {
        let mut line = Vec::new();
        let n = read_header_line_bounded(reader, &mut line).await?;
        if n == 0 {
            if header_lines == 0 {
                return Ok(None);
            }
            return Err(LspError::MalformedFrame(
                "unexpected EOF while reading LSP frame headers".to_owned(),
            ));
        }
        if !line.ends_with(b"\r\n") {
            return Err(LspError::MalformedFrame(
                "LSP header line must end with CRLF (`\\r\\n`)".to_owned(),
            ));
        }
        // Strip trailing CRLF and reject stray CR/LF inside the header line.
        let trimmed = &line[..line.len() - 2];
        if trimmed.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(LspError::MalformedFrame(
                "LSP header line contains embedded CR or LF".to_owned(),
            ));
        }
        if trimmed.is_empty() {
            break;
        }
        header_lines += 1;
        if header_lines > MAX_HEADER_LINES {
            return Err(LspError::MalformedFrame(format!(
                "LSP frame exceeded {MAX_HEADER_LINES} header lines"
            )));
        }
        let header_str = std::str::from_utf8(trimmed)
            .map_err(|_| LspError::MalformedFrame("LSP header is not valid UTF-8".to_owned()))?;
        let Some((raw_name, raw_value)) = header_str.split_once(':') else {
            return Err(LspError::MalformedFrame(
                "LSP header missing `:` separator".to_owned(),
            ));
        };
        let name = raw_name.trim();
        let value = raw_value.trim();
        if name.is_empty() {
            return Err(LspError::MalformedFrame(
                "LSP header name must not be empty".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LspError::MalformedFrame(format!(
                    "invalid Content-Length value `{value}`"
                )));
            }
            let parsed = value.parse::<usize>().map_err(|_| {
                LspError::MalformedFrame(format!("Content-Length overflow: `{value}`"))
            })?;
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(LspError::MalformedFrame(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        }
    }

    let Some(length) = content_length else {
        return Err(LspError::MalformedFrame(
            "LSP frame missing required Content-Length header".to_owned(),
        ));
    };
    if length == 0 {
        return Err(LspError::MalformedFrame(
            "LSP frame Content-Length must be >= 1".to_owned(),
        ));
    }
    if length > cap {
        return Err(LspError::FrameTooLarge {
            size: length,
            limit: cap,
        });
    }

    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            LspError::MalformedFrame("unexpected EOF while reading LSP frame body".to_owned())
        } else {
            LspError::Io {
                context: "read LSP frame body".to_owned(),
                source: err,
            }
        }
    })?;

    let msg: JsonValue = serde_json::from_slice(&body)
        .map_err(|err| LspError::MalformedFrame(format!("invalid JSON-RPC payload: {err}")))?;
    if !msg.is_object() {
        return Err(LspError::MalformedFrame(
            "LSP JSON-RPC frame root must be a JSON object".to_owned(),
        ));
    }
    Ok(Some(msg))
}

/// Encodes a JSON-RPC message into a `Content-Length` framed byte vector bounded by `max_frame_bytes`.
///
/// # Errors
///
/// Returns [`LspError::FrameTooLarge`] if the serialized JSON exceeds `max_frame_bytes`.
pub fn encode_frame(payload: &JsonValue, max_frame_bytes: usize) -> Result<Vec<u8>, LspError> {
    let cap = max_frame_bytes.min(MAX_LSP_FRAME_BYTES);
    let body = serde_json::to_vec(payload)?;
    if body.len() > cap {
        return Err(LspError::FrameTooLarge {
            size: body.len(),
            limit: cap,
        });
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Serializes and writes a single `Content-Length` framed JSON-RPC message to `writer` (`LSP-005`).
///
/// # Errors
///
/// Returns [`LspError::FrameTooLarge`] or [`LspError::Io`] on failure.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &JsonValue,
    max_frame_bytes: usize,
) -> Result<(), LspError> {
    let frame = encode_frame(payload, max_frame_bytes)?;
    writer.write_all(&frame).await.map_err(|err| LspError::Io {
        context: "write LSP frame".to_owned(),
        source: err,
    })?;
    writer.flush().await.map_err(|err| LspError::Io {
        context: "flush LSP frame".to_owned(),
        source: err,
    })?;
    Ok(())
}

async fn read_header_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<usize, LspError> {
    let mut total = 0_usize;
    loop {
        let buf = reader.fill_buf().await.map_err(|err| LspError::Io {
            context: "read LSP header line".to_owned(),
            source: err,
        })?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > MAX_HEADER_LINE_BYTES {
                return Err(LspError::MalformedFrame(format!(
                    "LSP header line exceeds {MAX_HEADER_LINE_BYTES} bytes"
                )));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = buf.len();
        if total + len > MAX_HEADER_LINE_BYTES {
            return Err(LspError::MalformedFrame(format!(
                "LSP header line exceeds {MAX_HEADER_LINE_BYTES} bytes"
            )));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
        total += len;
    }
}
