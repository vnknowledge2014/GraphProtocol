//! Pure-Rust `GAPB` v1 binary Protobuf wire framing (`OPS-057`, `FED-028`, `FED-029`, `ADR-053`).
//!
//! Defines length-prefixed Protobuf frames (`GapWireFrame`, `GapWireRequest`, `GapWireResponse`,
//! `GapWireBatchRequest`, `GapWireBatchResponse`) prefixed by a fixed 10-byte big-endian header:
//! - bytes `0..4`: `"GAPB"` magic (`GAPB_MAGIC`)
//! - byte `4`: protocol version `1` (`GAPB_VERSION_V1`)
//! - byte `5`: bitflags (`GAPB_FLAG_BATCH`, `GAPB_FLAG_REQUEST`, `GAPB_FLAG_RESPONSE`)
//! - bytes `6..10`: big-endian `u32` Protobuf payload length (`1..=max_frame_bytes`)
//!
//! Compiled `.proto` descriptors (`ADR-024`) remain completely unchanged.

use std::fmt;
use std::io::{ErrorKind, Read, Write};

use bytes::{BufMut as _, Bytes, BytesMut};
use prost::Message as _;

/// Magic prefix identifying `GAPB` binary frames (`OPS-057`).
pub const GAPB_MAGIC: [u8; 4] = *b"GAPB";

/// Current `GAPB` binary framing protocol version (`1`, `OPS-057`).
pub const GAPB_VERSION_V1: u8 = 1;

/// Fixed byte length of the `GAPB` v1 frame header (`10` bytes, `OPS-057`).
pub const GAPB_HEADER_LEN: usize = 10;

/// Header flag indicating a batched multi-operation payload (`FED-029`).
pub const GAPB_FLAG_BATCH: u8 = 0x01;

/// Header flag indicating an outbound request payload (`OPS-057`).
pub const GAPB_FLAG_REQUEST: u8 = 0x02;

/// Header flag indicating an inbound response payload (`OPS-057`).
pub const GAPB_FLAG_RESPONSE: u8 = 0x04;

/// Bitmask of all defined `GAPB` v1 header flags (`OPS-057`).
pub const GAPB_KNOWN_FLAGS_MASK: u8 = GAPB_FLAG_BATCH | GAPB_FLAG_REQUEST | GAPB_FLAG_RESPONSE;

const GAPB_FLAGS_BATCH_REQUEST: u8 = GAPB_FLAG_BATCH | GAPB_FLAG_REQUEST;
const GAPB_FLAGS_BATCH_RESPONSE: u8 = GAPB_FLAG_BATCH | GAPB_FLAG_RESPONSE;

/// Default maximum `GAPB` payload byte size (`4 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Single HTTP/IPC metadata header carried on a binary [`GapWireRequest`] (`OPS-057`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireHeader {
    /// Header name (normalized to lowercase on sanitization).
    #[prost(string, tag = "1")]
    pub key: String,
    /// Header value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Binary GraphQL / GAP-QL request frame payload (`OPS-057`, `OPS-058`, `FED-028`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireRequest {
    /// Caller-assigned multiplexing stream identifier for pipelined connections (`OPS-058`).
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    /// GraphQL query / GAP-QL operation document text.
    #[prost(string, tag = "2")]
    pub query: String,
    /// Optional explicit GraphQL operation name.
    #[prost(string, tag = "3")]
    pub operation_name: String,
    /// UTF-8 JSON object bytes representing GraphQL variables (empty when omitted).
    #[prost(bytes = "bytes", tag = "4")]
    pub variables_json: Bytes,
    /// UTF-8 JSON object bytes representing GraphQL extensions (empty when omitted).
    #[prost(bytes = "bytes", tag = "5")]
    pub extensions_json: Bytes,
    /// Optional idempotency key for mutation deduplication.
    #[prost(string, tag = "6")]
    pub idempotency_key: String,
    /// Request metadata headers (`FED-027` strips caller credentials on LAN hops).
    #[prost(message, repeated, tag = "7")]
    pub headers: Vec<GapWireHeader>,
    /// Negotiated media type hint (e.g. `application/graphql-response+json`).
    #[prost(string, tag = "8")]
    pub media_type: String,
}

/// Binary GraphQL / GAP-QL response frame payload (`OPS-057`, `OPS-058`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireResponse {
    /// Stream identifier correlating this response to its [`GapWireRequest::stream_id`].
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    /// HTTP-equivalent status code (e.g. `200`, `400`, `403`, `500`).
    #[prost(uint32, tag = "2")]
    pub status_code: u32,
    /// Serialized JSON response body bytes.
    #[prost(bytes = "bytes", tag = "3")]
    pub body_json: Bytes,
    /// Content-Type of `body_json`.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// `true` when satisfied from `ResponseCache`.
    #[prost(bool, tag = "5")]
    pub cache_hit: bool,
}

/// Bounded multi-operation request batch (`FED-029`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireBatchRequest {
    /// Correlation identifier echoed on [`GapWireBatchResponse::batch_id`].
    #[prost(uint64, tag = "1")]
    pub batch_id: u64,
    /// Independent sub-requests executed with strict per-item authz & tenant isolation.
    #[prost(message, repeated, tag = "2")]
    pub requests: Vec<GapWireRequest>,
}

/// Correlated response batch matching a [`GapWireBatchRequest`] (`FED-029`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireBatchResponse {
    /// Correlation identifier matching [`GapWireBatchRequest::batch_id`].
    #[prost(uint64, tag = "1")]
    pub batch_id: u64,
    /// Per-item responses matching each sub-request in order.
    #[prost(message, repeated, tag = "2")]
    pub responses: Vec<GapWireResponse>,
}

/// Transport or framing error payload transmitted inside a [`GapWireFrame`] (`OPS-057`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireError {
    /// Stream identifier (`0` for connection-wide errors).
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    /// HTTP-equivalent status code.
    #[prost(uint32, tag = "2")]
    pub status_code: u32,
    /// Machine-readable error code (e.g. `"FORBIDDEN"`, `"VALIDATION_ERROR"`).
    #[prost(string, tag = "3")]
    pub code: String,
    /// Human-readable error summary (redacted per `INV-15`).
    #[prost(string, tag = "4")]
    pub message: String,
}

/// Keepalive / liveness control payload for `Ping` and `Pong` frames (`OPS-057`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireControl {
    /// Caller-chosen nonce echoed back on `Pong`.
    #[prost(uint64, tag = "1")]
    pub nonce: u64,
}

/// Top-level `GAPB` v1 binary Protobuf frame envelope (`OPS-057`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GapWireFrame {
    /// Concrete frame payload variant (`oneof` tags `1..=7`).
    #[prost(oneof = "gap_wire_frame::Payload", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub payload: Option<gap_wire_frame::Payload>,
}

/// Oneof payload definitions for [`GapWireFrame`].
pub mod gap_wire_frame {
    use super::{
        GapWireBatchRequest, GapWireBatchResponse, GapWireControl, GapWireError, GapWireRequest,
        GapWireResponse,
    };

    /// Discriminated payload variant carried inside [`super::GapWireFrame`].
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Payload {
        /// Single request (`tag = 1`).
        #[prost(message, tag = "1")]
        Request(GapWireRequest),
        /// Single response (`tag = 2`).
        #[prost(message, tag = "2")]
        Response(GapWireResponse),
        /// Bounded batch of requests (`tag = 3`).
        #[prost(message, tag = "3")]
        BatchRequest(GapWireBatchRequest),
        /// Bounded batch of responses (`tag = 4`).
        #[prost(message, tag = "4")]
        BatchResponse(GapWireBatchResponse),
        /// Liveness ping (`tag = 5`).
        #[prost(message, tag = "5")]
        Ping(GapWireControl),
        /// Liveness pong (`tag = 6`).
        #[prost(message, tag = "6")]
        Pong(GapWireControl),
        /// Protocol/stream error (`tag = 7`).
        #[prost(message, tag = "7")]
        Error(GapWireError),
    }
}

/// Decoded 10-byte `GAPB` v1 binary frame header (`OPS-057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GapWireFrameHeader {
    /// Wire protocol version (`GAPB_VERSION_V1`).
    pub version: u8,
    /// Bitflags byte (`GAPB_FLAG_*`).
    pub flags: u8,
    /// Validated Protobuf payload length in bytes (`1..=max_frame_bytes`).
    pub payload_len: usize,
}

/// Fail-closed validation, encoding, decoding, and I/O errors for `GAPB` v1 framing (`OPS-057`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrameError {
    /// Prefix bytes did not match `b"GAPB"`.
    InvalidMagic([u8; 4]),
    /// Protocol version byte was unsupported.
    UnsupportedVersion(u8),
    /// Header flags byte contained unknown/reserved bits or mismatched the decoded payload variant.
    InvalidFlags(u8),
    /// Frame carried an empty payload (`payload_len == 0` or `payload == None`).
    EmptyPayload,
    /// Frame payload size exceeded `max_frame_bytes` or `u32::MAX`.
    FrameTooLarge {
        /// Declared or encoded payload size in bytes.
        len: usize,
        /// Configured maximum payload byte cap.
        max: usize,
    },
    /// Input buffer or stream ended before the full header or payload arrived.
    Truncated {
        /// Expected byte count.
        expected: usize,
        /// Observed byte count.
        actual: usize,
    },
    /// Protobuf encoding failed.
    Encode(String),
    /// Protobuf payload decoding failed.
    Decode(String),
    /// Underlying synchronous I/O error.
    Io(String),
}

impl fmt::Display for WireFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(magic) => {
                write!(f, "invalid GAPB frame magic header: {magic:02x?}")
            }
            Self::UnsupportedVersion(ver) => {
                write!(f, "unsupported GAPB wire protocol version: {ver}")
            }
            Self::InvalidFlags(flags) => {
                write!(f, "invalid GAPB frame header flags: {flags:#04x}")
            }
            Self::EmptyPayload => f.write_str("empty GAPB frame payload"),
            Self::FrameTooLarge { len, max } => {
                write!(
                    f,
                    "GAPB frame payload length {len} exceeds maximum {max} bytes"
                )
            }
            Self::Truncated { expected, actual } => {
                write!(
                    f,
                    "truncated GAPB frame: expected {expected} bytes, got {actual}"
                )
            }
            Self::Encode(msg) => write!(f, "GAPB protobuf encode failed: {msg}"),
            Self::Decode(msg) => write!(f, "GAPB protobuf decode failed: {msg}"),
            Self::Io(msg) => write!(f, "GAPB frame I/O error: {msg}"),
        }
    }
}

impl std::error::Error for WireFrameError {}

/// Returns `true` when `prefix` begins with the 4-byte `GAPB` wire magic (`OPS-057`).
#[must_use]
pub const fn is_gapb_magic(prefix: &[u8]) -> bool {
    prefix.len() >= GAPB_MAGIC.len()
        && prefix[0] == GAPB_MAGIC[0]
        && prefix[1] == GAPB_MAGIC[1]
        && prefix[2] == GAPB_MAGIC[2]
        && prefix[3] == GAPB_MAGIC[3]
}

const fn frame_flags_for_payload(payload: &gap_wire_frame::Payload) -> u8 {
    match payload {
        gap_wire_frame::Payload::Request(_) => GAPB_FLAG_REQUEST,
        gap_wire_frame::Payload::Response(_) => GAPB_FLAG_RESPONSE,
        gap_wire_frame::Payload::BatchRequest(_) => GAPB_FLAGS_BATCH_REQUEST,
        gap_wire_frame::Payload::BatchResponse(_) => GAPB_FLAGS_BATCH_RESPONSE,
        gap_wire_frame::Payload::Ping(_)
        | gap_wire_frame::Payload::Pong(_)
        | gap_wire_frame::Payload::Error(_) => 0,
    }
}

/// Validates that `header.flags` matches the decoded `frame.payload` variant (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError::EmptyPayload`] when `frame.payload` is `None`, or
/// [`WireFrameError::InvalidFlags`] when `header.flags` does not match the payload variant.
pub fn validate_frame_flags(
    header: GapWireFrameHeader,
    frame: &GapWireFrame,
) -> Result<(), WireFrameError> {
    let Some(payload) = frame.payload.as_ref() else {
        return Err(WireFrameError::EmptyPayload);
    };
    if header.flags != frame_flags_for_payload(payload) {
        return Err(WireFrameError::InvalidFlags(header.flags));
    }
    Ok(())
}

/// Parses and validates a fixed 10-byte `GAPB` v1 header fail-closed against `max_frame_bytes`
/// (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError`] on invalid magic, unsupported version, unknown/invalid flags, zero
/// payload length, or payload length exceeding `max_frame_bytes`.
pub fn parse_frame_header(
    header: &[u8; GAPB_HEADER_LEN],
    max_frame_bytes: usize,
) -> Result<GapWireFrameHeader, WireFrameError> {
    if !is_gapb_magic(&header[..4]) {
        return Err(WireFrameError::InvalidMagic([
            header[0], header[1], header[2], header[3],
        ]));
    }
    let version = header[4];
    if version != GAPB_VERSION_V1 {
        return Err(WireFrameError::UnsupportedVersion(version));
    }
    let flags = header[5];
    if (flags & !GAPB_KNOWN_FLAGS_MASK) != 0
        || !matches!(
            flags,
            0 | GAPB_FLAG_REQUEST
                | GAPB_FLAG_RESPONSE
                | GAPB_FLAGS_BATCH_REQUEST
                | GAPB_FLAGS_BATCH_RESPONSE
        )
    {
        return Err(WireFrameError::InvalidFlags(flags));
    }
    let raw_len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
    let payload_len = usize::try_from(raw_len).map_err(|_| WireFrameError::FrameTooLarge {
        len: usize::MAX,
        max: max_frame_bytes,
    })?;
    if payload_len == 0 {
        return Err(WireFrameError::EmptyPayload);
    }
    if max_frame_bytes == 0 || payload_len > max_frame_bytes {
        return Err(WireFrameError::FrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        });
    }
    Ok(GapWireFrameHeader {
        version,
        flags,
        payload_len,
    })
}

/// Encodes `frame` with its 10-byte `GAPB` v1 header into a single immutable [`Bytes`] buffer
/// (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError`] when `frame.payload` is `None`, encodes to `0` bytes, or exceeds
/// `max_frame_bytes` / `u32::MAX`.
pub fn encode_frame(frame: &GapWireFrame, max_frame_bytes: usize) -> Result<Bytes, WireFrameError> {
    let Some(payload) = frame.payload.as_ref() else {
        return Err(WireFrameError::EmptyPayload);
    };
    let flags = frame_flags_for_payload(payload);
    let payload_len = frame.encoded_len();
    if payload_len == 0 {
        return Err(WireFrameError::EmptyPayload);
    }
    if max_frame_bytes == 0 || payload_len > max_frame_bytes {
        return Err(WireFrameError::FrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        });
    }
    let payload_len_u32 =
        u32::try_from(payload_len).map_err(|_| WireFrameError::FrameTooLarge {
            len: payload_len,
            max: max_frame_bytes,
        })?;

    let mut buf = BytesMut::with_capacity(GAPB_HEADER_LEN + payload_len);
    buf.put_slice(&GAPB_MAGIC);
    buf.put_u8(GAPB_VERSION_V1);
    buf.put_u8(flags);
    buf.put_u32(payload_len_u32);
    frame
        .encode(&mut buf)
        .map_err(|err| WireFrameError::Encode(err.to_string()))?;
    Ok(buf.freeze())
}

/// Decodes one `GAPB` v1 frame from the prefix of `buf`, returning `(frame, bytes_consumed)`
/// (`OPS-057`).
///
/// Fails closed on bad magic, unsupported version, zero or oversized payload length, truncated
/// input buffer, corrupt Protobuf bytes, or missing `oneof` payload.
///
/// # Errors
///
/// Returns [`WireFrameError`] on any framing or Protobuf validation error.
pub fn decode_frame(
    buf: &[u8],
    max_frame_bytes: usize,
) -> Result<(GapWireFrame, usize), WireFrameError> {
    if buf.len() >= 4 && !is_gapb_magic(&buf[..4]) {
        return Err(WireFrameError::InvalidMagic([
            buf[0], buf[1], buf[2], buf[3],
        ]));
    }
    if buf.len() < GAPB_HEADER_LEN {
        return Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN,
            actual: buf.len(),
        });
    }
    let header_bytes: [u8; GAPB_HEADER_LEN] = [
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
    ];
    let header = parse_frame_header(&header_bytes, max_frame_bytes)?;
    let total_len =
        GAPB_HEADER_LEN
            .checked_add(header.payload_len)
            .ok_or(WireFrameError::FrameTooLarge {
                len: header.payload_len,
                max: max_frame_bytes,
            })?;
    if buf.len() < total_len {
        return Err(WireFrameError::Truncated {
            expected: total_len,
            actual: buf.len(),
        });
    }
    let frame = GapWireFrame::decode(&buf[GAPB_HEADER_LEN..total_len])
        .map_err(|err| WireFrameError::Decode(err.to_string()))?;
    validate_frame_flags(header, &frame)?;
    Ok((frame, total_len))
}

/// Synchronously reads one `GAPB` v1 frame from `reader`, returning `Ok(None)` only on clean EOF
/// before the first header byte (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError`] on truncated header/payload, bad magic, unsupported version,
/// oversized payload, corrupt Protobuf, or I/O failure.
pub fn try_read_frame_sync<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<GapWireFrame>, WireFrameError> {
    let mut header_bytes = [0_u8; GAPB_HEADER_LEN];
    let mut read = 0usize;
    while read < GAPB_HEADER_LEN {
        match reader.read(&mut header_bytes[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                if read >= 4 && !is_gapb_magic(&header_bytes[..4]) {
                    return Err(WireFrameError::InvalidMagic([
                        header_bytes[0],
                        header_bytes[1],
                        header_bytes[2],
                        header_bytes[3],
                    ]));
                }
                return Err(WireFrameError::Truncated {
                    expected: GAPB_HEADER_LEN,
                    actual: read,
                });
            }
            Ok(n) => {
                read += n;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(WireFrameError::Io(err.to_string())),
        }
    }

    let header = parse_frame_header(&header_bytes, max_frame_bytes)?;
    let mut payload = Vec::with_capacity(header.payload_len.min(64 * 1024));
    let n = reader
        .by_ref()
        .take(header.payload_len as u64)
        .read_to_end(&mut payload)
        .map_err(|err| WireFrameError::Io(err.to_string()))?;
    if n < header.payload_len {
        return Err(WireFrameError::Truncated {
            expected: GAPB_HEADER_LEN + header.payload_len,
            actual: GAPB_HEADER_LEN + n,
        });
    }

    let frame = GapWireFrame::decode(payload.as_slice())
        .map_err(|err| WireFrameError::Decode(err.to_string()))?;
    validate_frame_flags(header, &frame)?;
    Ok(Some(frame))
}

/// Synchronously reads one `GAPB` v1 frame from `reader`, failing closed on EOF (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError`] on clean/unexpected EOF, invalid header, oversized payload,
/// corrupt Protobuf, or I/O failure.
pub fn read_frame_sync<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<GapWireFrame, WireFrameError> {
    try_read_frame_sync(reader, max_frame_bytes)?.ok_or(WireFrameError::Truncated {
        expected: GAPB_HEADER_LEN,
        actual: 0,
    })
}

/// Synchronously encodes and flushes one `GAPB` v1 frame to `writer` (`OPS-057`).
///
/// # Errors
///
/// Returns [`WireFrameError`] when encoding fails or writing/flushing `writer` errors.
pub fn write_frame_sync<W: Write>(
    writer: &mut W,
    frame: &GapWireFrame,
    max_frame_bytes: usize,
) -> Result<(), WireFrameError> {
    let bytes = encode_frame(frame, max_frame_bytes)?;
    writer
        .write_all(&bytes)
        .map_err(|err| WireFrameError::Io(err.to_string()))?;
    writer
        .flush()
        .map_err(|err| WireFrameError::Io(err.to_string()))?;
    Ok(())
}
