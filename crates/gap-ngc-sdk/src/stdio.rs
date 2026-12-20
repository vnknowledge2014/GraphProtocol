//! Newline-delimited JSON-RPC 2.0 server over `stdio` (`NGC-003`, `NGC-093`, `NGC-095`).

use std::collections::{BTreeMap, HashMap};
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::StreamExt as _;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_proto::ngc::v1::{
    CancelTaskRequest, DescribeRequest, DescribeResponse, Event, ExplainResponse, GetTaskRequest,
    HealthRequest, HealthResponse, MutateRequest, MutateResponse, NgcError, QueryRequest,
    QueryResponse, SketchRequest, SketchResponse, StartTaskRequest, SubscribeRequest, TaskStatus,
    WatchTaskRequest,
};
use gap_proto::wire::{
    GAPB_HEADER_LEN, GAPB_MAGIC, GapWireBatchResponse, GapWireError, GapWireFrame, GapWireRequest,
    GapWireResponse, decode_frame, encode_frame, gap_wire_frame, parse_frame_header,
};
use prost::Message as _;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Duration, Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::connector::{BoxStream, CallScope, Connector, NgcResult};
use crate::core::{
    CoreStream, DEFAULT_CALL_TIMEOUT, DEFAULT_MAX_REQUEST_BYTES, DEFAULT_STREAM_BUFFER, ServerCore,
};
use crate::error::{ngc_error_from_proto, ngc_error_to_proto, sanitize_error_info};
use crate::json::{ProtoMessage, from_json_value, to_json_value};

/// JSON-RPC 2.0 parse error (`NGC-095`).
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
/// JSON-RPC 2.0 invalid request (`NGC-095`).
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC 2.0 method not found (`NGC-095`).
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC 2.0 invalid params (`NGC-095`).
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
/// Connector-level error returned in JSON-RPC `error.data` (`NGC-095`).
pub const JSONRPC_CONNECTOR_ERROR: i32 = -32001;

/// Wire framing mode used by [`StdioRpcClient`] (`OPS-058`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StdioFraming {
    /// Newline-delimited JSON-RPC 2.0 (legacy default).
    #[default]
    JsonLines,
    /// Bounded `GAPB` v1 binary Protobuf pipelined framing (`OPS-057`, `OPS-058`).
    Binary,
}

const MAX_STDIO_WIRE_BATCH: usize = 64;
const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RpcIdKey {
    Str(String),
    Num(String),
    Bin(u64),
}

impl RpcIdKey {
    fn from_value(v: &serde_json::Value) -> Option<Self> {
        match v {
            serde_json::Value::String(s) => Some(Self::Str(s.clone())),
            serde_json::Value::Number(n) => Some(Self::Num(n.to_string())),
            _ => None,
        }
    }
}

type InFlightMap = Arc<Mutex<HashMap<RpcIdKey, (u64, CancellationToken)>>>;

struct InFlightEntryGuard {
    map: InFlightMap,
    key: RpcIdKey,
    call_seq: u64,
}

impl Drop for InFlightEntryGuard {
    fn drop(&mut self) {
        let mut guard = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&self.key)
            .is_some_and(|(seq, _)| *seq == self.call_seq)
        {
            guard.remove(&self.key);
        }
    }
}

fn try_register_in_flight(
    map: &InFlightMap,
    session_cancel: &CancellationToken,
    key: RpcIdKey,
    call_seq: u64,
) -> Option<(CancellationToken, InFlightEntryGuard)> {
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.contains_key(&key) {
        return None;
    }
    let tok = session_cancel.child_token();
    guard.insert(key.clone(), (call_seq, tok.clone()));
    drop(guard);
    Some((
        tok,
        InFlightEntryGuard {
            map: Arc::clone(map),
            key,
            call_seq,
        },
    ))
}

/// Outcome of reading a single bounded newline-delimited frame (`NGC-095`, `FED-020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedLine {
    /// Clean EOF with zero unread bytes.
    Eof,
    /// Complete line (excluding trailing `\r\n` or `\n`) within `max_bytes`.
    Line(Vec<u8>),
    /// Frame exceeded `max_bytes` before newline arrived.
    Oversized,
    /// Timed out waiting for `\n` after receiving a partial line prefix.
    TimedOut,
}

/// Reads one newline-delimited frame up to `max_bytes` without buffering unbounded excess bytes.
///
/// Only arms `line_timeout` after the first byte of a line arrives so idle persistent sessions
/// remain open indefinitely (`NGC-093`, `NGC-095`).
///
/// # Errors
///
/// Returns [`std::io::Error`] if underlying I/O reading fails.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    line_timeout: Duration,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut partial_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;

    loop {
        let available = if let Some(ref mut sleep) = partial_deadline {
            tokio::select! {
                biased;
                () = sleep.as_mut() => return Ok(BoundedLine::TimedOut),
                res = reader.fill_buf() => res?,
            }
        } else {
            reader.fill_buf().await?
        };

        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let line_part = &available[..nl_pos];
            let trimmed_part_len = if buf.is_empty() && line_part.ends_with(b"\r") {
                line_part.len().saturating_sub(1)
            } else {
                line_part.len()
            };
            if buf.len().saturating_add(trimmed_part_len) > max_bytes {
                reader.consume(nl_pos + 1);
                return Ok(BoundedLine::Oversized);
            }
            buf.extend_from_slice(line_part);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Line(buf));
        }

        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Ok(BoundedLine::Oversized);
        }
        if buf.is_empty() {
            let dl = Instant::now()
                .checked_add(line_timeout)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
            partial_deadline = Some(Box::pin(sleep_until(dl)));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Encodes a sanitized JSON-RPC 2.0 error envelope (`NGC-095`, `FED-020`).
#[must_use]
pub fn encode_jsonrpc_error(
    id: serde_json::Value,
    rpc_code: i32,
    err: &NgcErrorInfo,
    max_details_bytes: usize,
) -> String {
    let sanitized = sanitize_error_info(err.clone(), max_details_bytes);
    let proto = ngc_error_to_proto(&sanitized);
    let data = to_json_value(&proto).unwrap_or_else(|_| {
        serde_json::json!({
            "code": "INTERNAL",
            "message": "error serialization failed",
        })
    });
    let envelope = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": rpc_code,
            "message": sanitized.message(),
            "data": data,
        }
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}"
            .to_owned()
    })
}

fn encode_jsonrpc_result(
    id: &serde_json::Value,
    result: serde_json::Value,
) -> Result<String, NgcErrorInfo> {
    let envelope = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    serde_json::to_string(&envelope).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("failed to serialize JSON-RPC result envelope: {err}"),
        )
    })
}

fn encode_stream_item(
    id: &serde_json::Value,
    item: serde_json::Value,
) -> Result<String, NgcErrorInfo> {
    let envelope = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "gap.ngc.item",
        "params": {
            "id": id,
            "item": item,
        }
    });
    serde_json::to_string(&envelope).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("failed to serialize JSON-RPC stream item envelope: {err}"),
        )
    })
}

enum BoundedWireInput {
    Eof,
    JsonLine(Vec<u8>),
    Binary(GapWireFrame),
    Oversized,
    TimedOut,
    MalformedBinary(String),
}

async fn read_next_stdio_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    line_timeout: Duration,
) -> std::io::Result<BoundedWireInput> {
    const PAYLOAD_GROW_STEP: usize = 64 * 1024;

    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(BoundedWireInput::Eof);
        }
        let first = avail[0];
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            reader.consume(1);
            continue;
        }
        if first == GAPB_MAGIC[0] {
            let dl = Instant::now()
                .checked_add(line_timeout)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
            let mut hdr = [0_u8; GAPB_HEADER_LEN];
            // Sniff the `GAPB` magic byte-by-byte so malformed `'G'...\n` input fails immediately
            // rather than stalling until `line_timeout`.
            for (idx, &expected) in GAPB_MAGIC.iter().enumerate() {
                let mut byte = [0_u8; 1];
                match tokio::time::timeout_at(dl, reader.read_exact(&mut byte)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(BoundedWireInput::MalformedBinary(
                            "truncated GAPB frame magic".to_owned(),
                        ));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(BoundedWireInput::TimedOut),
                }
                if byte[0] == b'\n' || byte[0] != expected {
                    return Ok(BoundedWireInput::MalformedBinary(
                        "invalid GAPB magic prefix".to_owned(),
                    ));
                }
                hdr[idx] = byte[0];
            }
            match tokio::time::timeout_at(dl, reader.read_exact(&mut hdr[GAPB_MAGIC.len()..])).await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(BoundedWireInput::MalformedBinary(
                        "truncated GAPB frame header".to_owned(),
                    ));
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(BoundedWireInput::TimedOut),
            }
            let parsed_hdr = match parse_frame_header(&hdr, max_bytes) {
                Ok(h) => h,
                Err(gap_proto::wire::WireFrameError::FrameTooLarge { .. }) => {
                    return Ok(BoundedWireInput::Oversized);
                }
                Err(err) => return Ok(BoundedWireInput::MalformedBinary(err.to_string())),
            };
            // Grow payload storage incrementally in bounded 64 KiB steps so an attacker cannot
            // force an upfront multi-MiB allocation before sending bytes.
            let target_len = GAPB_HEADER_LEN.saturating_add(parsed_hdr.payload_len);
            let mut full =
                Vec::with_capacity(GAPB_HEADER_LEN + parsed_hdr.payload_len.min(PAYLOAD_GROW_STEP));
            full.extend_from_slice(&hdr);
            let mut remaining = parsed_hdr.payload_len;
            while remaining > 0 {
                let step = remaining.min(PAYLOAD_GROW_STEP);
                let prev = full.len();
                full.resize(prev + step, 0);
                match tokio::time::timeout_at(dl, reader.read_exact(&mut full[prev..prev + step]))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(BoundedWireInput::MalformedBinary(
                            "truncated GAPB frame payload".to_owned(),
                        ));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(BoundedWireInput::TimedOut),
                }
                remaining -= step;
            }
            debug_assert_eq!(full.len(), target_len);
            return match decode_frame(&full, max_bytes) {
                Ok((frame, _)) => Ok(BoundedWireInput::Binary(frame)),
                Err(err) => Ok(BoundedWireInput::MalformedBinary(err.to_string())),
            };
        }
        return match read_bounded_line(reader, max_bytes, line_timeout).await? {
            BoundedLine::Eof => Ok(BoundedWireInput::Eof),
            BoundedLine::Line(b) => Ok(BoundedWireInput::JsonLine(b)),
            BoundedLine::Oversized => Ok(BoundedWireInput::Oversized),
            BoundedLine::TimedOut => Ok(BoundedWireInput::TimedOut),
        };
    }
}

fn push_json_line(
    out_tx: &mpsc::Sender<Vec<u8>>,
    line: String,
) -> impl std::future::Future<Output = bool> + '_ {
    let mut bytes = line.into_bytes();
    bytes.push(b'\n');
    async move { out_tx.send(bytes).await.is_ok() }
}

async fn push_binary_frame(
    out_tx: &mpsc::Sender<Vec<u8>>,
    frame: &GapWireFrame,
    max_bytes: usize,
) -> bool {
    let Ok(encoded) = encode_frame(frame, max_bytes) else {
        return false;
    };
    out_tx.send(encoded.to_vec()).await.is_ok()
}

fn encode_ngc_wire_error(
    stream_id: u64,
    err: &NgcErrorInfo,
    max_details_bytes: usize,
) -> GapWireFrame {
    let sanitized = sanitize_error_info(err.clone(), max_details_bytes);
    let status_code = match sanitized.code {
        NgcErrorCode::InvalidArgument => 400,
        NgcErrorCode::Unauthenticated => 401,
        NgcErrorCode::PermissionDenied => 403,
        NgcErrorCode::NotFound => 404,
        NgcErrorCode::Conflict => 409,
        NgcErrorCode::ResourceExhausted => 429,
        NgcErrorCode::DeadlineExceeded => 504,
        NgcErrorCode::Unimplemented => 501,
        _ => 500,
    };
    GapWireFrame {
        payload: Some(gap_wire_frame::Payload::Error(GapWireError {
            stream_id,
            status_code,
            code: format!("{:?}", sanitized.code),
            message: sanitized.message().to_owned(),
        })),
    }
}

async fn send_unary<Resp: ProtoMessage>(
    out_tx: &mpsc::Sender<Vec<u8>>,
    id: serde_json::Value,
    res: Result<Resp, NgcErrorInfo>,
    max_details_bytes: usize,
    entry_guard: InFlightEntryGuard,
) {
    let line = match res.and_then(|resp| to_json_value(&resp)) {
        Ok(val) => match encode_jsonrpc_result(&id, val) {
            Ok(encoded) => encoded,
            Err(err) => encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes),
        },
        Err(err) => encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes),
    };
    drop(entry_guard);
    let _ = push_json_line(out_tx, line).await;
}

async fn send_stream<Item: ProtoMessage>(
    out_tx: &mpsc::Sender<Vec<u8>>,
    id: serde_json::Value,
    res: Result<CoreStream<Item>, NgcErrorInfo>,
    max_details_bytes: usize,
    entry_guard: InFlightEntryGuard,
) {
    let mut stream = match res {
        Ok(s) => s,
        Err(err) => {
            let line = encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes);
            drop(entry_guard);
            let _ = push_json_line(out_tx, line).await;
            return;
        }
    };

    while let Some(item_res) = stream.next().await {
        match item_res.and_then(|item| to_json_value(&item)) {
            Ok(val) => match encode_stream_item(&id, val) {
                Ok(item_line) => {
                    if !push_json_line(out_tx, item_line).await {
                        return;
                    }
                }
                Err(err) => {
                    drop(stream);
                    let line =
                        encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes);
                    drop(entry_guard);
                    let _ = push_json_line(out_tx, line).await;
                    return;
                }
            },
            Err(err) => {
                drop(stream);
                let line =
                    encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes);
                drop(entry_guard);
                let _ = push_json_line(out_tx, line).await;
                return;
            }
        }
    }

    drop(stream);
    let end_line = match encode_jsonrpc_result(&id, serde_json::json!({ "end": true })) {
        Ok(line) => line,
        Err(err) => encode_jsonrpc_error(id, JSONRPC_CONNECTOR_ERROR, &err, max_details_bytes),
    };
    drop(entry_guard);
    let _ = push_json_line(out_tx, end_line).await;
}

async fn send_binary_unary<Resp: ProtoMessage + prost::Message>(
    out_tx: &mpsc::Sender<Vec<u8>>,
    stream_id: u64,
    res: Result<Resp, NgcErrorInfo>,
    max_details_bytes: usize,
    max_frame_bytes: usize,
    entry_guard: InFlightEntryGuard,
) {
    let frame = match res {
        Ok(resp) => GapWireFrame {
            payload: Some(gap_wire_frame::Payload::Response(GapWireResponse {
                stream_id,
                status_code: 200,
                body_json: Bytes::from(resp.encode_to_vec()),
                content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
                cache_hit: false,
            })),
        },
        Err(err) => encode_ngc_wire_error(stream_id, &err, max_details_bytes),
    };
    drop(entry_guard);
    let _ = push_binary_frame(out_tx, &frame, max_frame_bytes).await;
}

async fn send_binary_stream<Item: ProtoMessage + prost::Message>(
    out_tx: &mpsc::Sender<Vec<u8>>,
    stream_id: u64,
    res: Result<CoreStream<Item>, NgcErrorInfo>,
    max_details_bytes: usize,
    max_frame_bytes: usize,
    entry_guard: InFlightEntryGuard,
) {
    let mut stream = match res {
        Ok(s) => s,
        Err(err) => {
            let frame = encode_ngc_wire_error(stream_id, &err, max_details_bytes);
            drop(entry_guard);
            let _ = push_binary_frame(out_tx, &frame, max_frame_bytes).await;
            return;
        }
    };

    while let Some(item_res) = stream.next().await {
        match item_res {
            Ok(item) => {
                let frame = GapWireFrame {
                    payload: Some(gap_wire_frame::Payload::Response(GapWireResponse {
                        stream_id,
                        status_code: 206,
                        body_json: Bytes::from(item.encode_to_vec()),
                        content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
                        cache_hit: false,
                    })),
                };
                if !push_binary_frame(out_tx, &frame, max_frame_bytes).await {
                    return;
                }
            }
            Err(err) => {
                drop(stream);
                let frame = encode_ngc_wire_error(stream_id, &err, max_details_bytes);
                drop(entry_guard);
                let _ = push_binary_frame(out_tx, &frame, max_frame_bytes).await;
                return;
            }
        }
    }

    drop(stream);
    let end_frame = GapWireFrame {
        payload: Some(gap_wire_frame::Payload::Response(GapWireResponse {
            stream_id,
            status_code: 200,
            body_json: Bytes::new(),
            content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
            cache_hit: false,
        })),
    };
    drop(entry_guard);
    let _ = push_binary_frame(out_tx, &end_frame, max_frame_bytes).await;
}

#[derive(Debug, Clone, Copy)]
enum StdioMethod {
    Describe,
    Query,
    Mutate,
    Subscribe,
    StartTask,
    GetTask,
    CancelTask,
    WatchTask,
    Sketch,
    Health,
    Explain,
}

impl StdioMethod {
    fn parse(method: &str) -> Option<Self> {
        match method {
            "gap.ngc.Describe" => Some(Self::Describe),
            "gap.ngc.Query" => Some(Self::Query),
            "gap.ngc.Mutate" => Some(Self::Mutate),
            "gap.ngc.Subscribe" => Some(Self::Subscribe),
            "gap.ngc.StartTask" => Some(Self::StartTask),
            "gap.ngc.GetTask" => Some(Self::GetTask),
            "gap.ngc.CancelTask" => Some(Self::CancelTask),
            "gap.ngc.WatchTask" => Some(Self::WatchTask),
            "gap.ngc.Sketch" => Some(Self::Sketch),
            "gap.ngc.Health" => Some(Self::Health),
            "gap.ngc.Explain" => Some(Self::Explain),
            _ => None,
        }
    }
}

/// Serves newline-delimited JSON-RPC 2.0 over `reader` and `writer` (`NGC-003`, `NGC-095`).
///
/// Concurrent requests execute in parallel bounded by [`ServerCore`]'s `max_in_flight`.
/// When `reader` reaches EOF, all in-flight calls are cancelled and `serve_stdio` returns cleanly.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if reading from `reader` or writing protocol lines to `writer` fails.
pub async fn serve_stdio<C, R, W>(
    core: Arc<ServerCore<C>>,
    reader: R,
    writer: W,
) -> std::io::Result<()>
where
    C: Connector,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_stdio_with_shutdown(core, reader, writer, CancellationToken::new()).await
}

/// Serves newline-delimited JSON-RPC 2.0 over `reader` and `writer` until EOF or `shutdown`
/// cancellation (`NGC-003`, `NGC-095`, `FED-020`).
///
/// # Errors
///
/// Returns an [`std::io::Error`] if reading from `reader` or writing protocol lines to `writer` fails.
pub async fn serve_stdio_with_shutdown<C, R, W>(
    core: Arc<ServerCore<C>>,
    mut reader: R,
    mut writer: W,
    shutdown: CancellationToken,
) -> std::io::Result<()>
where
    C: Connector,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let max_bytes = core.config().max_request_bytes;
    let max_resp_bytes = core
        .config()
        .max_request_bytes
        .max(gap_proto::wire::DEFAULT_MAX_FRAME_BYTES);
    let max_details = core.config().max_error_details_bytes;
    let line_timeout = core.config().default_timeout;
    let chan_cap = core.config().stream_buffer.max(64);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(chan_cap);

    let writer_handle = tokio::spawn(async move {
        while let Some(frame_bytes) = out_rx.recv().await {
            writer.write_all(&frame_bytes).await?;
            writer.flush().await?;
        }
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    });

    let session_cancel = shutdown.child_token();
    let in_flight_map: InFlightMap = Arc::new(Mutex::new(HashMap::new()));
    let mut next_call_seq: u64 = 1;
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        // Drain completed worker tasks non-blockingly so an in-flight frame read is never dropped.
        while tasks.try_join_next().is_some() {}

        let next_input = tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                session_cancel.cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                drop(out_tx);
                return match writer_handle.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(join_err) => Err(std::io::Error::other(join_err)),
                };
            }
            res = read_next_stdio_frame(&mut reader, max_bytes, line_timeout) => res?,
        };

        match next_input {
            BoundedWireInput::Eof => {
                session_cancel.cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                drop(out_tx);
                return match writer_handle.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(join_err) => Err(std::io::Error::other(join_err)),
                };
            }
            BoundedWireInput::Oversized => {
                let err = NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "stdio frame exceeds max_request_bytes",
                );
                let fatal = encode_jsonrpc_error(
                    serde_json::Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &err,
                    max_details,
                );
                let _ = push_json_line(&out_tx, fatal).await;
                session_cancel.cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                drop(out_tx);
                return match writer_handle.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(join_err) => Err(std::io::Error::other(join_err)),
                };
            }
            BoundedWireInput::MalformedBinary(reason) => {
                let err = NgcErrorInfo::new(NgcErrorCode::InvalidArgument, reason);
                let frame = encode_ngc_wire_error(0, &err, max_details);
                let _ = push_binary_frame(&out_tx, &frame, max_resp_bytes).await;
                session_cancel.cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                drop(out_tx);
                return match writer_handle.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(join_err) => Err(std::io::Error::other(join_err)),
                };
            }
            BoundedWireInput::TimedOut => {
                let err = NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "timed out waiting for complete stdio frame",
                );
                let fatal = encode_jsonrpc_error(
                    serde_json::Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &err,
                    max_details,
                );
                let _ = push_json_line(&out_tx, fatal).await;
                session_cancel.cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                drop(out_tx);
                return match writer_handle.await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(join_err) => Err(std::io::Error::other(join_err)),
                };
            }
            BoundedWireInput::Binary(frame) => {
                dispatch_binary_frame(
                    frame,
                    &session_cancel,
                    &in_flight_map,
                    &mut next_call_seq,
                    &core,
                    &out_tx,
                    max_details,
                    max_resp_bytes,
                    &mut tasks,
                )
                .await;
            }
            BoundedWireInput::JsonLine(bytes) => {
                let parsed: serde_json::Value = match serde_json::from_slice(&bytes) {
                    Ok(v) => v,
                    Err(parse_err) => {
                        let err = NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("JSON parse error: {parse_err}"),
                        );
                        let _ = push_json_line(
                            &out_tx,
                            encode_jsonrpc_error(
                                serde_json::Value::Null,
                                JSONRPC_PARSE_ERROR,
                                &err,
                                max_details,
                            ),
                        )
                        .await;
                        continue;
                    }
                };

                let serde_json::Value::Object(mut obj) = parsed else {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "JSON-RPC request must be a single JSON object (batch arrays are not supported)",
                    );
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(
                            serde_json::Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            &err,
                            max_details,
                        ),
                    )
                    .await;
                    continue;
                };

                let raw_id = obj.remove("id");
                let err_id = raw_id
                    .as_ref()
                    .filter(|v| v.is_string() || v.is_number() || v.is_null())
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);

                let is_v2 = obj
                    .get("jsonrpc")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|v| v == "2.0");
                if !is_v2 {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "jsonrpc field must equal \"2.0\"",
                    );
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(err_id, JSONRPC_INVALID_REQUEST, &err, max_details),
                    )
                    .await;
                    continue;
                }

                let Some(method_str) = obj.remove("method").and_then(|v| match v {
                    serde_json::Value::String(s) => Some(s),
                    _ => None,
                }) else {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "method field must be a string",
                    );
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(err_id, JSONRPC_INVALID_REQUEST, &err, max_details),
                    )
                    .await;
                    continue;
                };

                if method_str == "gap.ngc.cancel" {
                    if let Some(cancel_id) = obj
                        .get("params")
                        .and_then(|p| p.get("id"))
                        .and_then(RpcIdKey::from_value)
                    {
                        let maybe_tok = in_flight_map
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&cancel_id)
                            .map(|(_, tok)| tok.clone());
                        if let Some(tok) = maybe_tok {
                            tok.cancel();
                        }
                    }
                    continue;
                }

                let Some(id_val) = raw_id else {
                    let err =
                        NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "request id is required");
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(
                            serde_json::Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            &err,
                            max_details,
                        ),
                    )
                    .await;
                    continue;
                };

                let Some(id_key) = RpcIdKey::from_value(&id_val) else {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "request id must be a string or number",
                    );
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(
                            serde_json::Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            &err,
                            max_details,
                        ),
                    )
                    .await;
                    continue;
                };

                let call_seq = next_call_seq;
                next_call_seq = next_call_seq.wrapping_add(1);
                let Some((call_tok, entry_guard)) =
                    try_register_in_flight(&in_flight_map, &session_cancel, id_key, call_seq)
                else {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "request id is already in flight",
                    );
                    let _ = push_json_line(
                        &out_tx,
                        encode_jsonrpc_error(id_val, JSONRPC_INVALID_REQUEST, &err, max_details),
                    )
                    .await;
                    continue;
                };

                let Some(method) = StdioMethod::parse(&method_str) else {
                    let err = NgcErrorInfo::new(
                        NgcErrorCode::Unimplemented,
                        format!("unknown method `{method_str}`"),
                    );
                    let line =
                        encode_jsonrpc_error(id_val, JSONRPC_METHOD_NOT_FOUND, &err, max_details);
                    drop(entry_guard);
                    let _ = push_json_line(&out_tx, line).await;
                    continue;
                };

                let params_val = match obj.remove("params") {
                    None => serde_json::Value::Object(serde_json::Map::new()),
                    Some(v @ serde_json::Value::Object(_)) => v,
                    Some(_) => {
                        let err = NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "params must be a JSON object",
                        );
                        let line =
                            encode_jsonrpc_error(id_val, JSONRPC_INVALID_PARAMS, &err, max_details);
                        drop(entry_guard);
                        let _ = push_json_line(&out_tx, line).await;
                        continue;
                    }
                };

                dispatch_rpc(
                    method,
                    params_val,
                    id_val,
                    call_tok,
                    entry_guard,
                    &core,
                    &out_tx,
                    &mut tasks,
                )
                .await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_binary_frame<C: Connector>(
    frame: GapWireFrame,
    session_cancel: &CancellationToken,
    in_flight_map: &InFlightMap,
    next_call_seq: &mut u64,
    core: &Arc<ServerCore<C>>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    max_details: usize,
    max_resp_bytes: usize,
    tasks: &mut JoinSet<()>,
) {
    match frame.payload {
        Some(gap_wire_frame::Payload::Ping(ctrl)) => {
            let pong = GapWireFrame {
                payload: Some(gap_wire_frame::Payload::Pong(ctrl)),
            };
            let _ = push_binary_frame(out_tx, &pong, max_resp_bytes).await;
        }
        Some(gap_wire_frame::Payload::Request(wire_req)) => {
            if wire_req.operation_name == "gap.ngc.cancel" {
                let key = RpcIdKey::Bin(wire_req.stream_id);
                let maybe_tok = in_flight_map
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&key)
                    .map(|(_, tok)| tok.clone());
                if let Some(tok) = maybe_tok {
                    tok.cancel();
                }
                return;
            }
            let call_seq = *next_call_seq;
            *next_call_seq = next_call_seq.wrapping_add(1);
            let Some((call_tok, entry_guard)) = try_register_in_flight(
                in_flight_map,
                session_cancel,
                RpcIdKey::Bin(wire_req.stream_id),
                call_seq,
            ) else {
                let err = NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "request stream_id is already in flight",
                );
                let f = encode_ngc_wire_error(wire_req.stream_id, &err, max_details);
                let _ = push_binary_frame(out_tx, &f, max_resp_bytes).await;
                return;
            };
            dispatch_binary_request(
                wire_req,
                call_tok,
                entry_guard,
                core,
                out_tx,
                max_details,
                max_resp_bytes,
                tasks,
            )
            .await;
        }
        Some(gap_wire_frame::Payload::BatchRequest(batch)) => {
            if batch.requests.len() > MAX_STDIO_WIRE_BATCH {
                let err = NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "binary stdio batch size {} exceeds cap ({MAX_STDIO_WIRE_BATCH})",
                        batch.requests.len()
                    ),
                );
                let f = encode_ngc_wire_error(batch.batch_id, &err, max_details);
                let _ = push_binary_frame(out_tx, &f, max_resp_bytes).await;
                return;
            }
            let call_seq = *next_call_seq;
            *next_call_seq = next_call_seq.wrapping_add(1);
            let Some((batch_tok, entry_guard)) = try_register_in_flight(
                in_flight_map,
                session_cancel,
                RpcIdKey::Bin(batch.batch_id),
                call_seq,
            ) else {
                let err = NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "batch_id is already in flight",
                );
                let f = encode_ngc_wire_error(batch.batch_id, &err, max_details);
                let _ = push_binary_frame(out_tx, &f, max_resp_bytes).await;
                return;
            };
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let futs =
                    batch.requests.into_iter().map(|req| {
                        let core_c = Arc::clone(&core);
                        let tok_c = batch_tok.clone();
                        async move {
                            execute_binary_unary_inline(&core_c, req, tok_c, max_details).await
                        }
                    });
                let responses = futures_util::future::join_all(futs).await;
                let frame = GapWireFrame {
                    payload: Some(gap_wire_frame::Payload::BatchResponse(
                        GapWireBatchResponse {
                            batch_id: batch.batch_id,
                            responses,
                        },
                    )),
                };
                drop(entry_guard);
                let _ = push_binary_frame(&tx, &frame, max_resp_bytes).await;
            });
        }
        _ => {
            let err = NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "unsupported binary frame payload on server stream",
            );
            let f = encode_ngc_wire_error(0, &err, max_details);
            let _ = push_binary_frame(out_tx, &f, max_resp_bytes).await;
        }
    }
}

fn decode_wire_msg<T: prost::Message + Default>(bytes: &[u8]) -> Result<T, NgcErrorInfo> {
    T::decode(bytes).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid Protobuf request payload: {err}"),
        )
    })
}

async fn execute_binary_unary_inline<C: Connector>(
    core: &Arc<ServerCore<C>>,
    wire_req: GapWireRequest,
    tok: CancellationToken,
    max_details: usize,
) -> GapWireResponse {
    let stream_id = wire_req.stream_id;
    let Some(method) = StdioMethod::parse(&wire_req.operation_name) else {
        let err = sanitize_error_info(
            NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                format!("unknown method `{}`", wire_req.operation_name),
            ),
            max_details,
        );
        return GapWireResponse {
            stream_id,
            status_code: 501,
            body_json: Bytes::from(ngc_error_to_proto(&err).encode_to_vec()),
            content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
            cache_hit: false,
        };
    };

    let res: Result<Vec<u8>, NgcErrorInfo> = match method {
        StdioMethod::Describe => match decode_wire_msg::<DescribeRequest>(&wire_req.variables_json)
        {
            Ok(req) => core
                .describe(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::Mutate => match decode_wire_msg::<MutateRequest>(&wire_req.variables_json) {
            Ok(req) => core
                .mutate(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::StartTask => {
            match decode_wire_msg::<StartTaskRequest>(&wire_req.variables_json) {
                Ok(req) => core
                    .start_task(req, BTreeMap::new(), tok)
                    .await
                    .map(|r| r.encode_to_vec()),
                Err(e) => Err(e),
            }
        }
        StdioMethod::GetTask => match decode_wire_msg::<GetTaskRequest>(&wire_req.variables_json) {
            Ok(req) => core
                .get_task(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::CancelTask => {
            match decode_wire_msg::<CancelTaskRequest>(&wire_req.variables_json) {
                Ok(req) => core
                    .cancel_task(req, BTreeMap::new(), tok)
                    .await
                    .map(|r| r.encode_to_vec()),
                Err(e) => Err(e),
            }
        }
        StdioMethod::Sketch => match decode_wire_msg::<SketchRequest>(&wire_req.variables_json) {
            Ok(req) => core
                .sketch(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::Health => match decode_wire_msg::<HealthRequest>(&wire_req.variables_json) {
            Ok(req) => core
                .health(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::Explain => match decode_wire_msg::<QueryRequest>(&wire_req.variables_json) {
            Ok(req) => core
                .explain(req, BTreeMap::new(), tok)
                .await
                .map(|r| r.encode_to_vec()),
            Err(e) => Err(e),
        },
        StdioMethod::Query | StdioMethod::Subscribe | StdioMethod::WatchTask => {
            Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "streaming RPCs are not valid inside GapWireBatchRequest",
            ))
        }
    };

    match res {
        Ok(bytes) => GapWireResponse {
            stream_id,
            status_code: 200,
            body_json: Bytes::from(bytes),
            content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
            cache_hit: false,
        },
        Err(err) => {
            let sanitized = sanitize_error_info(err, max_details);
            GapWireResponse {
                stream_id,
                status_code: 500,
                body_json: Bytes::from(ngc_error_to_proto(&sanitized).encode_to_vec()),
                content_type: CONTENT_TYPE_PROTOBUF.to_owned(),
                cache_hit: false,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_binary_request<C: Connector>(
    wire_req: GapWireRequest,
    tok: CancellationToken,
    entry_guard: InFlightEntryGuard,
    core: &Arc<ServerCore<C>>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    max_details: usize,
    max_resp_bytes: usize,
    tasks: &mut JoinSet<()>,
) {
    let stream_id = wire_req.stream_id;
    let Some(method) = StdioMethod::parse(&wire_req.operation_name) else {
        let err = NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            format!("unknown method `{}`", wire_req.operation_name),
        );
        let frame = encode_ngc_wire_error(stream_id, &err, max_details);
        drop(entry_guard);
        let _ = push_binary_frame(out_tx, &frame, max_resp_bytes).await;
        return;
    };

    macro_rules! decode_or_wire_err {
        ($ty:ty) => {
            match decode_wire_msg::<$ty>(&wire_req.variables_json) {
                Ok(req) => req,
                Err(err) => {
                    let frame = encode_ngc_wire_error(stream_id, &err, max_details);
                    drop(entry_guard);
                    let _ = push_binary_frame(out_tx, &frame, max_resp_bytes).await;
                    return;
                }
            }
        };
    }

    match method {
        StdioMethod::Describe => {
            let req = decode_or_wire_err!(DescribeRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.describe(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Query => {
            let req = decode_or_wire_err!(QueryRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.query(req, BTreeMap::new(), tok).await;
                send_binary_stream(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Mutate => {
            let req = decode_or_wire_err!(MutateRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.mutate(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Subscribe => {
            let req = decode_or_wire_err!(SubscribeRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.subscribe(req, BTreeMap::new(), tok).await;
                send_binary_stream(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::StartTask => {
            let req = decode_or_wire_err!(StartTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.start_task(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::GetTask => {
            let req = decode_or_wire_err!(GetTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.get_task(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::CancelTask => {
            let req = decode_or_wire_err!(CancelTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.cancel_task(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::WatchTask => {
            let req = decode_or_wire_err!(WatchTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.watch_task(req, BTreeMap::new(), tok).await;
                send_binary_stream(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Sketch => {
            let req = decode_or_wire_err!(SketchRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.sketch(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Health => {
            let req = decode_or_wire_err!(HealthRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.health(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
        StdioMethod::Explain => {
            let req = decode_or_wire_err!(QueryRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.explain(req, BTreeMap::new(), tok).await;
                send_binary_unary(
                    &tx,
                    stream_id,
                    res,
                    max_details,
                    max_resp_bytes,
                    entry_guard,
                )
                .await;
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_rpc<C: Connector>(
    method: StdioMethod,
    params_val: serde_json::Value,
    id_val: serde_json::Value,
    tok: CancellationToken,
    entry_guard: InFlightEntryGuard,
    core: &Arc<ServerCore<C>>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    tasks: &mut JoinSet<()>,
) {
    let max_details = core.config().max_error_details_bytes;
    macro_rules! parse_or_invalid_params {
        ($ty:ty) => {
            match from_json_value::<$ty>(params_val) {
                Ok(req) => req,
                Err(err) => {
                    let line =
                        encode_jsonrpc_error(id_val, JSONRPC_INVALID_PARAMS, &err, max_details);
                    drop(entry_guard);
                    let _ = push_json_line(out_tx, line).await;
                    return;
                }
            }
        };
    }

    match method {
        StdioMethod::Describe => {
            let req = parse_or_invalid_params!(DescribeRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.describe(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Query => {
            let req = parse_or_invalid_params!(QueryRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.query(req, BTreeMap::new(), tok).await;
                send_stream(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Mutate => {
            let req = parse_or_invalid_params!(MutateRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.mutate(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Subscribe => {
            let req = parse_or_invalid_params!(SubscribeRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.subscribe(req, BTreeMap::new(), tok).await;
                send_stream(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::StartTask => {
            let req = parse_or_invalid_params!(StartTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.start_task(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::GetTask => {
            let req = parse_or_invalid_params!(GetTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.get_task(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::CancelTask => {
            let req = parse_or_invalid_params!(CancelTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.cancel_task(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::WatchTask => {
            let req = parse_or_invalid_params!(WatchTaskRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.watch_task(req, BTreeMap::new(), tok).await;
                send_stream(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Sketch => {
            let req = parse_or_invalid_params!(SketchRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.sketch(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Health => {
            let req = parse_or_invalid_params!(HealthRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.health(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
        StdioMethod::Explain => {
            let req = parse_or_invalid_params!(QueryRequest);
            let core = Arc::clone(core);
            let tx = out_tx.clone();
            tasks.spawn(async move {
                let res = core.explain(req, BTreeMap::new(), tok).await;
                send_unary(&tx, id_val, res, max_details, entry_guard).await;
            });
        }
    }
}

/// Serves `core` over the current process's standard input and standard output (`NGC-003`, `NGC-095`).
///
/// # Errors
///
/// Returns an [`std::io::Error`] if standard I/O fails.
pub async fn serve_process_stdio<C: Connector>(core: Arc<ServerCore<C>>) -> std::io::Result<()> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    serve_stdio(core, reader, writer).await
}

/// Configuration for [`StdioRpcClient`] (`FED-020`, `FED-021`, `FED-022`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdioClientConfig {
    /// Maximum outbound JSON-RPC line bytes (`limits.max_request_body_bytes`).
    pub max_request_bytes: usize,
    /// Maximum inbound JSON-RPC line bytes (`limits.max_response_body_bytes`).
    pub max_response_bytes: usize,
    /// Timeout waiting for a newline once a partial frame starts arriving.
    pub line_timeout: Duration,
    /// Bounded outbound/stream channel buffer capacity.
    pub stream_buffer: usize,
}

impl Default for StdioClientConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: 16 * 1024 * 1024,
            line_timeout: DEFAULT_CALL_TIMEOUT,
            stream_buffer: DEFAULT_STREAM_BUFFER,
        }
    }
}

#[derive(Debug, Clone)]
enum RpcPayloadValue {
    Json(serde_json::Value),
    Proto(Bytes),
}

type RpcUnaryWaiter = oneshot::Sender<NgcResult<RpcPayloadValue>>;
type RpcStreamSender = mpsc::Sender<NgcResult<RpcPayloadValue>>;

fn decode_wire_error_info(wire_err: &GapWireError) -> NgcErrorInfo {
    let code = match wire_err.code.as_str() {
        "InvalidArgument" => NgcErrorCode::InvalidArgument,
        "Unauthenticated" => NgcErrorCode::Unauthenticated,
        "PermissionDenied" => NgcErrorCode::PermissionDenied,
        "NotFound" => NgcErrorCode::NotFound,
        "Conflict" => NgcErrorCode::Conflict,
        "ResourceExhausted" => NgcErrorCode::ResourceExhausted,
        "DeadlineExceeded" => NgcErrorCode::DeadlineExceeded,
        "Cancelled" => NgcErrorCode::Cancelled,
        "Unimplemented" => NgcErrorCode::Unimplemented,
        "Unavailable" => NgcErrorCode::Unavailable,
        "UpstreamError" => NgcErrorCode::UpstreamError,
        "FailedPrecondition" => NgcErrorCode::FailedPrecondition,
        _ => NgcErrorCode::Internal,
    };
    NgcErrorInfo::new(code, &wire_err.message)
}

#[derive(Default)]
struct RpcClientDemux {
    unary: HashMap<u64, RpcUnaryWaiter>,
    streams: HashMap<u64, RpcStreamSender>,
    fatal_error: Option<NgcErrorInfo>,
}

fn decode_rpc_error_obj(err_obj: &serde_json::Value) -> NgcErrorInfo {
    if let Some(data) = err_obj.get("data")
        && let Ok(proto) = from_json_value::<NgcError>(data.clone())
    {
        return ngc_error_from_proto(&proto);
    }
    let code_num = err_obj
        .get("code")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(-32603);
    let msg = err_obj
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("stdio JSON-RPC error");
    let ngc_code = match code_num {
        -32700 | -32600 | -32602 => NgcErrorCode::InvalidArgument,
        -32601 => NgcErrorCode::Unimplemented,
        _ => NgcErrorCode::Internal,
    };
    NgcErrorInfo::new(ngc_code, msg)
}

fn fail_all_waiters(demux: &Mutex<RpcClientDemux>, err: &NgcErrorInfo) {
    let (unaries, streams) = match demux.lock() {
        Ok(mut guard) => (
            std::mem::take(&mut guard.unary),
            std::mem::take(&mut guard.streams),
        ),
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            (
                std::mem::take(&mut guard.unary),
                std::mem::take(&mut guard.streams),
            )
        }
    };
    for (_, tx) in unaries {
        let _ = tx.send(Err(err.clone()));
    }
    for (_, tx) in streams {
        let _ = tx.try_send(Err(err.clone()));
    }
}

struct RpcInFlightCountGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for RpcInFlightCountGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct RpcClientStream<T> {
    id: u64,
    framing: StdioFraming,
    max_request_bytes: usize,
    rx: mpsc::Receiver<NgcResult<RpcPayloadValue>>,
    write_tx: mpsc::Sender<Vec<u8>>,
    demux: Arc<Mutex<RpcClientDemux>>,
    scope: CallScope,
    cancel_fut: Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
    sleep: Pin<Box<tokio::time::Sleep>>,
    _in_flight: RpcInFlightCountGuard,
    finished: bool,
    _pd: PhantomData<fn() -> T>,
}

fn encode_cancel_payload(id: u64, framing: StdioFraming, max_request_bytes: usize) -> Vec<u8> {
    match framing {
        StdioFraming::JsonLines => format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"gap.ngc.cancel\",\"params\":{{\"id\":{id}}}}}\n"
        )
        .into_bytes(),
        StdioFraming::Binary => {
            let frame = GapWireFrame {
                payload: Some(gap_wire_frame::Payload::Request(GapWireRequest {
                    stream_id: id,
                    query: String::new(),
                    operation_name: "gap.ngc.cancel".to_owned(),
                    variables_json: Bytes::new(),
                    extensions_json: Bytes::new(),
                    idempotency_key: String::new(),
                    headers: Vec::new(),
                    media_type: CONTENT_TYPE_PROTOBUF.to_owned(),
                })),
            };
            encode_frame(&frame, max_request_bytes)
                .map(|b| b.to_vec())
                .unwrap_or_default()
        }
    }
}

impl<T: ProtoMessage + prost::Message + Default + Unpin> futures_util::Stream
    for RpcClientStream<T>
{
    type Item = NgcResult<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        use std::future::Future as _;
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        if this.scope.cancel.is_cancelled() || this.cancel_fut.as_mut().poll(cx).is_ready() {
            this.finished = true;
            if let Ok(mut guard) = this.demux.lock() {
                guard.streams.remove(&this.id);
            }
            let cancel_bytes = encode_cancel_payload(this.id, this.framing, this.max_request_bytes);
            if !cancel_bytes.is_empty() {
                let _ = this.write_tx.try_send(cancel_bytes);
            }
            return Poll::Ready(Some(Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled",
            ))));
        }
        if Instant::now() >= this.scope.deadline || this.sleep.as_mut().poll(cx).is_ready() {
            this.finished = true;
            if let Ok(mut guard) = this.demux.lock() {
                guard.streams.remove(&this.id);
            }
            let cancel_bytes = encode_cancel_payload(this.id, this.framing, this.max_request_bytes);
            if !cancel_bytes.is_empty() {
                let _ = this.write_tx.try_send(cancel_bytes);
            }
            return Poll::Ready(Some(Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ))));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.finished = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.finished = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(RpcPayloadValue::Json(val)))) => match from_json_value::<T>(val) {
                Ok(msg) => Poll::Ready(Some(Ok(msg))),
                Err(err) => {
                    this.finished = true;
                    Poll::Ready(Some(Err(err)))
                }
            },
            Poll::Ready(Some(Ok(RpcPayloadValue::Proto(raw)))) => match T::decode(raw.as_ref()) {
                Ok(msg) => Poll::Ready(Some(Ok(msg))),
                Err(err) => {
                    this.finished = true;
                    Poll::Ready(Some(Err(NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("invalid binary stream item payload: {err}"),
                    ))))
                }
            },
        }
    }
}

impl<T> Drop for RpcClientStream<T> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.demux.lock() {
            guard.streams.remove(&self.id);
        }
        if !self.finished {
            let cancel_bytes =
                encode_cancel_payload(this_id(self.id), self.framing, self.max_request_bytes);
            if !cancel_bytes.is_empty() {
                let _ = self.write_tx.try_send(cancel_bytes);
            }
        }
    }
}

const fn this_id(id: u64) -> u64 {
    id
}

struct RpcSessionTasks {
    shutdown: CancellationToken,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for RpcSessionTasks {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Ok(mut g) = self.writer_task.lock()
            && let Some(h) = g.take()
        {
            h.abort();
        }
        if let Ok(mut g) = self.reader_task.lock()
            && let Some(h) = g.take()
        {
            h.abort();
        }
    }
}

/// Reusable multiplexed JSON-RPC 2.0 or binary `GAPB` client over any async stream/pipe (`FED-020`..`FED-022`, `OPS-058`).
#[derive(Clone)]
pub struct StdioRpcClient {
    next_id: Arc<AtomicU64>,
    framing: StdioFraming,
    write_tx: mpsc::Sender<Vec<u8>>,
    demux: Arc<Mutex<RpcClientDemux>>,
    closed: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
    max_request_bytes: usize,
    shutdown: CancellationToken,
    _tasks: Arc<RpcSessionTasks>,
}

impl std::fmt::Debug for StdioRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioRpcClient")
            .field("framing", &self.framing)
            .field("closed", &self.closed.load(Ordering::Acquire))
            .field("in_flight", &self.in_flight.load(Ordering::Acquire))
            .field("max_request_bytes", &self.max_request_bytes)
            .finish_non_exhaustive()
    }
}

impl StdioRpcClient {
    /// Attaches a multiplexed JSON-RPC 2.0 client to `reader` and `writer`.
    pub fn from_io<R, W>(reader: R, writer: W, config: StdioClientConfig) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_io_with_framing(
            reader,
            writer,
            config,
            StdioFraming::JsonLines,
            CancellationToken::new(),
        )
    }

    /// Attaches a multiplexed `GAPB` binary Protobuf pipelined client to `reader` and `writer` (`OPS-058`).
    pub fn from_io_binary<R, W>(
        reader: R,
        writer: W,
        config: StdioClientConfig,
        shutdown: CancellationToken,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_io_with_framing(reader, writer, config, StdioFraming::Binary, shutdown)
    }

    /// Attaches a multiplexed client to `reader` and `writer` with an external `shutdown` token.
    pub fn from_io_with_shutdown<R, W>(
        reader: R,
        writer: W,
        config: StdioClientConfig,
        shutdown: CancellationToken,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_io_with_framing(reader, writer, config, StdioFraming::JsonLines, shutdown)
    }

    /// Attaches a multiplexed client with explicit [`StdioFraming`] (`JsonLines` or `Binary`) and `shutdown` (`OPS-058`).
    pub fn from_io_with_framing<R, W>(
        reader: R,
        mut writer: W,
        config: StdioClientConfig,
        framing: StdioFraming,
        shutdown: CancellationToken,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let chan_cap = config.stream_buffer.max(64);
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(chan_cap);
        let demux = Arc::new(Mutex::new(RpcClientDemux::default()));
        let closed = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let writer_shutdown = shutdown.clone();
        let writer_closed = Arc::clone(&closed);
        let writer_demux = Arc::clone(&demux);
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = writer_shutdown.cancelled() => break,
                    maybe_frame = write_rx.recv() => {
                        let Some(bytes) = maybe_frame else {
                            break;
                        };
                        if writer.write_all(&bytes).await.is_err() {
                            break;
                        }
                        if writer.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
            writer_closed.store(true, Ordering::Release);
            if writer_shutdown.is_cancelled() {
                fail_all_waiters(
                    &writer_demux,
                    &NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio session writer closed"),
                );
            }
        });

        let reader_shutdown = shutdown.clone();
        let reader_closed = Arc::clone(&closed);
        let reader_demux = Arc::clone(&demux);
        let max_response_bytes = config.max_response_bytes.max(1024);
        let line_timeout = config.line_timeout;
        let reader_task = tokio::spawn(async move {
            let mut buf_reader = BufReader::new(reader);
            let close_reason = loop {
                let next_res = tokio::select! {
                    biased;
                    () = reader_shutdown.cancelled() => {
                        break NgcErrorInfo::new(NgcErrorCode::Cancelled, "stdio session closed");
                    }
                    res = read_next_stdio_frame(&mut buf_reader, max_response_bytes, line_timeout) => res,
                };
                match next_res {
                    Ok(BoundedWireInput::Eof) => {
                        break NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio session ended");
                    }
                    Ok(BoundedWireInput::Oversized) => {
                        break NgcErrorInfo::new(
                            NgcErrorCode::ResourceExhausted,
                            "peer response frame exceeded max_response_bytes",
                        );
                    }
                    Ok(BoundedWireInput::TimedOut) => {
                        break NgcErrorInfo::new(
                            NgcErrorCode::DeadlineExceeded,
                            "timed out reading partial stdio response frame",
                        );
                    }
                    Ok(BoundedWireInput::MalformedBinary(reason)) => {
                        break NgcErrorInfo::new(NgcErrorCode::Internal, reason);
                    }
                    Err(_) => {
                        break NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio read error");
                    }
                    Ok(BoundedWireInput::Binary(frame)) => match frame.payload {
                        Some(gap_wire_frame::Payload::Response(resp)) => {
                            if resp.status_code == 206 {
                                let tx = reader_demux
                                    .lock()
                                    .ok()
                                    .and_then(|g| g.streams.get(&resp.stream_id).cloned());
                                if let Some(tx) = tx
                                    && tx
                                        .try_send(Ok(RpcPayloadValue::Proto(resp.body_json)))
                                        .is_err()
                                    && let Ok(mut g) = reader_demux.lock()
                                {
                                    g.streams.remove(&resp.stream_id);
                                }
                            } else {
                                let unary_tx = reader_demux
                                    .lock()
                                    .ok()
                                    .and_then(|mut g| g.unary.remove(&resp.stream_id));
                                if let Some(tx) = unary_tx {
                                    let _ = tx.send(Ok(RpcPayloadValue::Proto(resp.body_json)));
                                } else if let Ok(mut g) = reader_demux.lock() {
                                    g.streams.remove(&resp.stream_id);
                                }
                            }
                        }
                        Some(gap_wire_frame::Payload::Error(wire_err)) => {
                            let err = decode_wire_error_info(&wire_err);
                            if wire_err.stream_id == 0 {
                                if let Ok(mut g) = reader_demux.lock()
                                    && g.fatal_error.is_none()
                                {
                                    g.fatal_error = Some(err.clone());
                                }
                                break err;
                            }
                            let (unary_tx, stream_tx) = match reader_demux.lock() {
                                Ok(mut g) => (
                                    g.unary.remove(&wire_err.stream_id),
                                    g.streams.remove(&wire_err.stream_id),
                                ),
                                Err(_) => (None, None),
                            };
                            if let Some(tx) = unary_tx {
                                let _ = tx.send(Err(err));
                            } else if let Some(tx) = stream_tx {
                                let _ = tx.try_send(Err(err));
                            }
                        }
                        Some(gap_wire_frame::Payload::BatchResponse(batch)) => {
                            let unary_tx = reader_demux
                                .lock()
                                .ok()
                                .and_then(|mut g| g.unary.remove(&batch.batch_id));
                            if let Some(tx) = unary_tx {
                                let encoded = GapWireFrame {
                                    payload: Some(gap_wire_frame::Payload::BatchResponse(batch)),
                                }
                                .encode_to_vec();
                                let _ = tx.send(Ok(RpcPayloadValue::Proto(Bytes::from(encoded))));
                            }
                        }
                        _ => {}
                    },
                    Ok(BoundedWireInput::JsonLine(bytes)) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                            continue;
                        };
                        if val.get("method").and_then(serde_json::Value::as_str)
                            == Some("gap.ngc.item")
                        {
                            let id = val
                                .get("params")
                                .and_then(|p| p.get("id"))
                                .and_then(serde_json::Value::as_u64);
                            let item = val.get("params").and_then(|p| p.get("item")).cloned();
                            if let (Some(id), Some(item)) = (id, item) {
                                let tx = reader_demux
                                    .lock()
                                    .ok()
                                    .and_then(|g| g.streams.get(&id).cloned());
                                if let Some(tx) = tx
                                    && tx.try_send(Ok(RpcPayloadValue::Json(item))).is_err()
                                    && let Ok(mut g) = reader_demux.lock()
                                {
                                    g.streams.remove(&id);
                                }
                            }
                            continue;
                        }

                        if let Some(res_val) = val.get("result") {
                            if let Some(id) = val.get("id").and_then(serde_json::Value::as_u64) {
                                let unary_tx = reader_demux
                                    .lock()
                                    .ok()
                                    .and_then(|mut g| g.unary.remove(&id));
                                if let Some(tx) = unary_tx {
                                    let _ = tx.send(Ok(RpcPayloadValue::Json(res_val.clone())));
                                } else if let Ok(mut g) = reader_demux.lock() {
                                    g.streams.remove(&id);
                                }
                            }
                            continue;
                        }

                        if let Some(err_obj) = val.get("error") {
                            let err = decode_rpc_error_obj(err_obj);
                            if let Some(id) = val.get("id").and_then(serde_json::Value::as_u64) {
                                let (unary_tx, stream_tx) = match reader_demux.lock() {
                                    Ok(mut g) => (g.unary.remove(&id), g.streams.remove(&id)),
                                    Err(_) => (None, None),
                                };
                                if let Some(tx) = unary_tx {
                                    let _ = tx.send(Err(err));
                                } else if let Some(tx) = stream_tx {
                                    let _ = tx.try_send(Err(err));
                                }
                            } else {
                                if let Ok(mut g) = reader_demux.lock()
                                    && g.fatal_error.is_none()
                                {
                                    g.fatal_error = Some(err.clone());
                                }
                                break err;
                            }
                        }
                    }
                }
            };

            if let Ok(mut g) = reader_demux.lock()
                && g.fatal_error.is_none()
                && !matches!(close_reason.code, NgcErrorCode::Cancelled)
            {
                g.fatal_error = Some(close_reason.clone());
            }
            reader_closed.store(true, Ordering::Release);
            reader_shutdown.cancel();
            fail_all_waiters(&reader_demux, &close_reason);
        });

        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            framing,
            write_tx,
            demux,
            closed,
            in_flight,
            max_request_bytes: config.max_request_bytes.max(1024),
            shutdown: shutdown.clone(),
            _tasks: Arc::new(RpcSessionTasks {
                shutdown,
                reader_task: Mutex::new(Some(reader_task)),
                writer_task: Mutex::new(Some(writer_task)),
            }),
        }
    }

    /// Attaches a multiplexed JSON-RPC 2.0 client to standard OS child process pipes
    /// (`std::process::ChildStdout` and `std::process::ChildStdin`) without requiring
    /// `tokio`'s `process` feature in downstream crates.
    ///
    /// # Errors
    /// Returns an `io::Error` if pipe file descriptors cannot be converted into nonblocking
    /// async handles.
    pub fn from_std_pipes(
        stdout: std::process::ChildStdout,
        stdin: std::process::ChildStdin,
        config: StdioClientConfig,
    ) -> std::io::Result<Self> {
        Self::from_std_pipes_with_shutdown(stdout, stdin, config, CancellationToken::new())
    }

    /// Attaches a multiplexed JSON-RPC 2.0 client to standard OS child process pipes with an
    /// external `shutdown` cancellation token.
    ///
    /// # Errors
    /// Returns an `io::Error` if pipe file descriptors cannot be converted into nonblocking
    /// async handles.
    #[cfg(unix)]
    pub fn from_std_pipes_with_shutdown(
        stdout: std::process::ChildStdout,
        stdin: std::process::ChildStdin,
        config: StdioClientConfig,
        shutdown: CancellationToken,
    ) -> std::io::Result<Self> {
        use std::os::unix::io::OwnedFd;
        use tokio::net::unix::pipe;

        let reader = pipe::Receiver::from_owned_fd(OwnedFd::from(stdout))?;
        let writer = pipe::Sender::from_owned_fd(OwnedFd::from(stdin))?;
        Ok(Self::from_io_with_shutdown(
            reader, writer, config, shutdown,
        ))
    }

    /// Attaches a multiplexed JSON-RPC 2.0 client to standard OS child process pipes with an
    /// external `shutdown` cancellation token.
    ///
    /// # Errors
    /// Returns an `io::Error` if the pipe bridge cannot be started.
    #[cfg(not(unix))]
    pub fn from_std_pipes_with_shutdown(
        mut stdout: std::process::ChildStdout,
        mut stdin: std::process::ChildStdin,
        config: StdioClientConfig,
        shutdown: CancellationToken,
    ) -> std::io::Result<Self> {
        use std::io::{Read as _, Write as _};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (client_read, mut pipe_write) = tokio::io::duplex(64 * 1024);
        let (mut pipe_read, client_write) = tokio::io::duplex(64 * 1024);

        let rt = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("gap-stdio-stdout-bridge".to_owned())
            .spawn(move || {
                let mut buf = [0_u8; 8192];
                loop {
                    match stdout.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if rt.block_on(pipe_write.write_all(&buf[..n])).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = rt.block_on(pipe_write.shutdown());
            })?;

        let rt_w = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("gap-stdio-stdin-bridge".to_owned())
            .spawn(move || {
                let mut buf = [0_u8; 8192];
                loop {
                    match rt_w.block_on(pipe_read.read(&mut buf)) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stdin.write_all(&buf[..n]).is_err() || stdin.flush().is_err() {
                                break;
                            }
                        }
                    }
                }
            })?;

        Ok(Self::from_io_with_shutdown(
            client_read,
            client_write,
            config,
            shutdown,
        ))
    }

    /// Returns `true` if the underlying transport stream has closed or shut down.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.shutdown.is_cancelled()
    }

    /// Returns the number of currently active in-flight calls/streams.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Signals background reader/writer tasks to stop and closes the underlying pipe/socket.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.cancel();
        fail_all_waiters(
            &self.demux,
            &NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio client closed"),
        );
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn fatal_error(&self) -> Option<NgcErrorInfo> {
        self.demux.lock().ok().and_then(|g| g.fatal_error.clone())
    }

    fn check_scope(&self, scope: &CallScope) -> NgcResult<()> {
        if let Some(err) = self.fatal_error()
            && self.is_closed()
        {
            return Err(err);
        }
        if self.is_closed() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "stdio transport session is closed",
            ));
        }
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        if Instant::now() >= scope.deadline {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }
        Ok(())
    }

    fn encode_request_bytes<Req: ProtoMessage + prost::Message>(
        &self,
        id: u64,
        method: &str,
        req: &Req,
    ) -> NgcResult<Vec<u8>> {
        match self.framing {
            StdioFraming::JsonLines => {
                let params = to_json_value(req)?;
                let envelope = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": method,
                    "params": params,
                });
                let mut bytes = serde_json::to_vec(&envelope).map_err(|e| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("request JSON encode failed: {e}"),
                    )
                })?;
                if bytes.len() > self.max_request_bytes {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "NDJSON-RPC request line exceeds max_request_bytes",
                    ));
                }
                bytes.push(b'\n');
                Ok(bytes)
            }
            StdioFraming::Binary => {
                let frame = GapWireFrame {
                    payload: Some(gap_wire_frame::Payload::Request(GapWireRequest {
                        stream_id: id,
                        query: String::new(),
                        operation_name: method.to_owned(),
                        variables_json: Bytes::from(req.encode_to_vec()),
                        extensions_json: Bytes::new(),
                        idempotency_key: String::new(),
                        headers: Vec::new(),
                        media_type: CONTENT_TYPE_PROTOBUF.to_owned(),
                    })),
                };
                encode_frame(&frame, self.max_request_bytes)
                    .map(|b| b.to_vec())
                    .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))
            }
        }
    }

    fn send_cancel_notification(&self, id: u64) {
        let bytes = encode_cancel_payload(id, self.framing, self.max_request_bytes);
        if !bytes.is_empty() {
            let _ = self.write_tx.try_send(bytes);
        }
    }

    async fn call_unary<
        Req: ProtoMessage + prost::Message,
        Resp: ProtoMessage + prost::Message + Default,
    >(
        &self,
        method: &str,
        req: &Req,
        scope: &CallScope,
    ) -> NgcResult<Resp> {
        self.check_scope(scope)?;
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        let _guard = RpcInFlightCountGuard {
            counter: Arc::clone(&self.in_flight),
        };

        let id = self.alloc_id();
        let frame_bytes = self.encode_request_bytes(id, method, req)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.demux.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "stdio demux lock poisoned")
            })?;
            if self.is_closed() {
                return Err(guard.fatal_error.clone().unwrap_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Unavailable,
                        "stdio transport session is closed",
                    )
                }));
            }
            if let Some(err) = guard.fatal_error.clone() {
                return Err(err);
            }
            guard.unary.insert(id, tx);
        }

        let send_ok = tokio::select! {
            biased;
            () = self.shutdown.cancelled() => {
                if let Ok(mut guard) = self.demux.lock() {
                    guard.unary.remove(&id);
                }
                return Err(self.fatal_error().unwrap_or_else(|| {
                    NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio session closed")
                }));
            }
            () = scope.cancel.cancelled() => {
                if let Ok(mut guard) = self.demux.lock() {
                    guard.unary.remove(&id);
                }
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(scope.deadline) => {
                if let Ok(mut guard) = self.demux.lock() {
                    guard.unary.remove(&id);
                }
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            res = self.write_tx.send(frame_bytes) => res.is_ok(),
        };
        if !send_ok {
            if let Ok(mut guard) = self.demux.lock() {
                guard.unary.remove(&id);
            }
            if let Some(err) = self.fatal_error() {
                return Err(err);
            }
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "stdio session writer closed",
            ));
        }

        let res = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                if let Ok(mut guard) = self.demux.lock() {
                    guard.unary.remove(&id);
                }
                self.send_cancel_notification(id);
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(scope.deadline) => {
                if let Ok(mut guard) = self.demux.lock() {
                    guard.unary.remove(&id);
                }
                self.send_cancel_notification(id);
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            out = rx => {
                out.map_err(|_| {
                    self.fatal_error().unwrap_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::Unavailable,
                            "stdio session closed before response",
                        )
                    })
                })??
            }
        };
        match res {
            RpcPayloadValue::Json(val) => from_json_value(val),
            RpcPayloadValue::Proto(raw) => Resp::decode(raw.as_ref()).map_err(|e| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!("invalid Protobuf response payload: {e}"),
                )
            }),
        }
    }

    async fn call_stream<
        Req: ProtoMessage + prost::Message,
        Item: ProtoMessage + prost::Message + Default + Unpin + Send + 'static,
    >(
        &self,
        method: &str,
        req: &Req,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<Item>> {
        self.check_scope(scope)?;
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        let guard = RpcInFlightCountGuard {
            counter: Arc::clone(&self.in_flight),
        };

        let id = self.alloc_id();
        let frame_bytes = self.encode_request_bytes(id, method, req)?;
        let (tx, rx) = mpsc::channel(64);
        {
            let mut demux_guard = self.demux.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "stdio demux lock poisoned")
            })?;
            if self.is_closed() {
                return Err(demux_guard.fatal_error.clone().unwrap_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Unavailable,
                        "stdio transport session is closed",
                    )
                }));
            }
            if let Some(err) = demux_guard.fatal_error.clone() {
                return Err(err);
            }
            demux_guard.streams.insert(id, tx);
        }

        let send_ok = tokio::select! {
            biased;
            () = self.shutdown.cancelled() => {
                if let Ok(mut demux_guard) = self.demux.lock() {
                    demux_guard.streams.remove(&id);
                }
                return Err(self.fatal_error().unwrap_or_else(|| {
                    NgcErrorInfo::new(NgcErrorCode::Unavailable, "stdio session closed")
                }));
            }
            () = scope.cancel.cancelled() => {
                if let Ok(mut demux_guard) = self.demux.lock() {
                    demux_guard.streams.remove(&id);
                }
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(scope.deadline) => {
                if let Ok(mut demux_guard) = self.demux.lock() {
                    demux_guard.streams.remove(&id);
                }
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            res = self.write_tx.send(frame_bytes) => res.is_ok(),
        };
        if !send_ok {
            if let Ok(mut demux_guard) = self.demux.lock() {
                demux_guard.streams.remove(&id);
            }
            if let Some(err) = self.fatal_error() {
                return Err(err);
            }
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "stdio session writer closed",
            ));
        }

        let cancel_fut = Box::pin(scope.cancel.clone().cancelled_owned());
        let sleep = Box::pin(sleep_until(scope.deadline));
        Ok(Box::pin(RpcClientStream {
            id,
            framing: self.framing,
            max_request_bytes: self.max_request_bytes,
            rx,
            write_tx: self.write_tx.clone(),
            demux: Arc::clone(&self.demux),
            scope: scope.clone(),
            cancel_fut,
            sleep,
            _in_flight: guard,
            finished: false,
            _pd: PhantomData,
        }))
    }

    /// Invokes `gap.ngc.Describe`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn describe(
        &self,
        request: DescribeRequest,
        scope: &CallScope,
    ) -> NgcResult<DescribeResponse> {
        self.call_unary("gap.ngc.Describe", &request, scope).await
    }

    /// Invokes `gap.ngc.Health`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn health(
        &self,
        request: HealthRequest,
        scope: &CallScope,
    ) -> NgcResult<HealthResponse> {
        self.call_unary("gap.ngc.Health", &request, scope).await
    }

    /// Invokes `gap.ngc.Query`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if sending the request fails or scope is already invalid.
    pub async fn query(
        &self,
        request: QueryRequest,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        self.call_stream("gap.ngc.Query", &request, scope).await
    }

    /// Invokes `gap.ngc.Mutate`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn mutate(
        &self,
        request: MutateRequest,
        scope: &CallScope,
    ) -> NgcResult<MutateResponse> {
        self.call_unary("gap.ngc.Mutate", &request, scope).await
    }

    /// Invokes `gap.ngc.Subscribe`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if sending the request fails or scope is already invalid.
    pub async fn subscribe(
        &self,
        request: SubscribeRequest,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<Event>> {
        self.call_stream("gap.ngc.Subscribe", &request, scope).await
    }

    /// Invokes `gap.ngc.StartTask`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn start_task(
        &self,
        request: StartTaskRequest,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.call_unary("gap.ngc.StartTask", &request, scope).await
    }

    /// Invokes `gap.ngc.GetTask`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn get_task(
        &self,
        request: GetTaskRequest,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.call_unary("gap.ngc.GetTask", &request, scope).await
    }

    /// Invokes `gap.ngc.CancelTask`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn cancel_task(
        &self,
        request: CancelTaskRequest,
        scope: &CallScope,
    ) -> NgcResult<TaskStatus> {
        self.call_unary("gap.ngc.CancelTask", &request, scope).await
    }

    /// Invokes `gap.ngc.WatchTask`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if sending the request fails or scope is already invalid.
    pub async fn watch_task(
        &self,
        request: WatchTaskRequest,
        scope: &CallScope,
    ) -> NgcResult<BoxStream<TaskStatus>> {
        self.call_stream("gap.ngc.WatchTask", &request, scope).await
    }

    /// Invokes `gap.ngc.Sketch`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn sketch(
        &self,
        request: SketchRequest,
        scope: &CallScope,
    ) -> NgcResult<SketchResponse> {
        self.call_unary("gap.ngc.Sketch", &request, scope).await
    }

    /// Invokes `gap.ngc.Explain`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on JSON-RPC, timeout, cancellation, or connector failure.
    pub async fn explain(
        &self,
        request: QueryRequest,
        scope: &CallScope,
    ) -> NgcResult<ExplainResponse> {
        self.call_unary("gap.ngc.Explain", &request, scope).await
    }
}
