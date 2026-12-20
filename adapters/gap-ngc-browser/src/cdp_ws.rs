//! Pure-Rust RFC 6455 WebSocket client for Chrome DevTools Protocol (CDP) dialing strictly via
//! `gap_net::stream::connect_pinned_stream` (`CUA-003`, `CUA-011`, `ADR-033`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use gap_core::fill_csprng_bytes;
use gap_net::TlsClientConfig;
use gap_net::stream::{PinnedStream, connect_pinned_stream};
use gap_sec::crypto::ct_eq;
use gap_sec::egress::PinnedEndpoint;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::policy::CuaError;

/// Default maximum inbound WebSocket message payload (`16 MiB`, `CUA-003`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum HTTP/1.1 upgrade response header size (`16 KiB`).
const MAX_HANDSHAKE_HEADER_BYTES: usize = 16 * 1024;

/// Maximum queued CDP unsolicited events skipped while awaiting a JSON-RPC reply.
const MAX_SKIPPED_EVENTS: usize = 4096;

/// Maximum unsolicited ping/pong control frames accepted while reading a single message.
const MAX_CONTROL_FRAMES_PER_MESSAGE: usize = 64;

/// Initial incremental allocation cap when reading WebSocket frame payloads (avoids allocating
/// up to 16 MiB from an unverified 10-byte frame header).
const INITIAL_FRAME_ALLOC_CAP: usize = 8192;

/// RFC 6455 §1.3 WebSocket accept GUID.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OPCODE_CONT: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Pure-Rust RFC 3174 SHA-1 digest used solely for RFC 6455 `Sec-WebSocket-Accept` handshake
/// validation (never for security signatures or password hashing).
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, &word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    for (i, word) in h.iter().enumerate() {
        let bytes = word.to_be_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

/// Pure-Rust RFC 4648 standard Base64 encoder used for RFC 6455 handshake headers.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// Computes the expected RFC 6455 `Sec-WebSocket-Accept` value for `client_key`.
#[must_use]
pub fn ws_accept_key(client_key: &str) -> String {
    let mut buf = Vec::with_capacity(client_key.len() + WS_GUID.len());
    buf.extend_from_slice(client_key.trim().as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&buf))
}

fn generate_ws_key() -> String {
    let mut nonce = [0_u8; 16];
    fill_csprng_bytes(&mut nonce);
    base64_encode(&nonce)
}

fn generate_mask_key() -> [u8; 4] {
    let mut mask = [0_u8; 4];
    fill_csprng_bytes(&mut mask);
    mask
}

#[derive(Debug)]
struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

struct WsConn {
    stream: PinnedStream,
    read_buf: Vec<u8>,
    read_pos: usize,
    max_frame_bytes: usize,
    closed: bool,
}

impl WsConn {
    async fn read_exact_buffered(&mut self, len: usize) -> Result<Vec<u8>, CuaError> {
        let mut out = Vec::with_capacity(len.min(INITIAL_FRAME_ALLOC_CAP));
        while out.len() < len {
            let avail = self.read_buf.len().saturating_sub(self.read_pos);
            if avail > 0 {
                let take = avail.min(len - out.len());
                out.extend_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                continue;
            }
            let mut chunk = [0_u8; 8192];
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|err| CuaError::Transport(format!("WebSocket read failed: {err}")))?;
            if n == 0 {
                return Err(CuaError::Transport(
                    "WebSocket closed unexpectedly".to_owned(),
                ));
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }

    async fn read_frame(&mut self) -> Result<WsFrame, CuaError> {
        let hdr = self.read_exact_buffered(2).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let rsv = hdr[0] & 0x70;
        if rsv != 0 {
            return Err(CuaError::Protocol(
                "non-zero RSV bits in WebSocket frame".to_owned(),
            ));
        }
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        if masked {
            return Err(CuaError::Protocol(
                "server-to-client WebSocket frame must not be masked (RFC 6455 §5.1)".to_owned(),
            ));
        }
        let len_code = hdr[1] & 0x7F;
        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let ext = self.read_exact_buffered(2).await?;
                usize::from(u16::from_be_bytes([ext[0], ext[1]]))
            }
            127 => {
                let ext = self.read_exact_buffered(8).await?;
                let raw = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
                if (raw & (1_u64 << 63)) != 0 {
                    return Err(CuaError::Protocol(
                        "invalid 64-bit WebSocket payload length".to_owned(),
                    ));
                }
                usize::try_from(raw).map_err(|_| {
                    CuaError::Protocol("WebSocket frame length overflows usize".to_owned())
                })?
            }
            _ => {
                return Err(CuaError::Protocol(
                    "invalid payload length indicator".to_owned(),
                ));
            }
        };
        if payload_len > self.max_frame_bytes {
            return Err(CuaError::Protocol(format!(
                "WebSocket frame size {payload_len} exceeds limit {}",
                self.max_frame_bytes
            )));
        }
        let is_control = opcode >= 0x8;
        if is_control && (!fin || payload_len > 125) {
            return Err(CuaError::Protocol(
                "invalid fragmented or oversized control frame".to_owned(),
            ));
        }
        let payload = if payload_len == 0 {
            Vec::new()
        } else {
            self.read_exact_buffered(payload_len).await?
        };
        Ok(WsFrame {
            fin,
            opcode,
            payload,
        })
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), CuaError> {
        if payload.len() > self.max_frame_bytes {
            return Err(CuaError::Protocol(format!(
                "outbound WebSocket frame size {} exceeds limit {}",
                payload.len(),
                self.max_frame_bytes
            )));
        }
        let mask = generate_mask_key();
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len <= 125 {
            #[allow(clippy::cast_possible_truncation)]
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            #[allow(clippy::cast_possible_truncation)]
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .await
            .map_err(|err| CuaError::Transport(format!("WebSocket write failed: {err}")))?;
        self.stream
            .flush()
            .await
            .map_err(|err| CuaError::Transport(format!("WebSocket flush failed: {err}")))?;
        Ok(())
    }

    async fn read_message(&mut self) -> Result<(u8, Vec<u8>), CuaError> {
        let mut msg_opcode: Option<u8> = None;
        let mut assembled = Vec::new();
        let mut control_frames = 0_usize;
        loop {
            let frame = self.read_frame().await?;
            match frame.opcode {
                OPCODE_PING => {
                    control_frames += 1;
                    if control_frames > MAX_CONTROL_FRAMES_PER_MESSAGE {
                        return Err(CuaError::Protocol(
                            "exceeded unsolicited ping/pong frame limit".to_owned(),
                        ));
                    }
                    self.write_frame(OPCODE_PONG, &frame.payload).await?;
                }
                OPCODE_PONG => {
                    control_frames += 1;
                    if control_frames > MAX_CONTROL_FRAMES_PER_MESSAGE {
                        return Err(CuaError::Protocol(
                            "exceeded unsolicited ping/pong frame limit".to_owned(),
                        ));
                    }
                }
                OPCODE_CLOSE => {
                    self.closed = true;
                    let _ = self.write_frame(OPCODE_CLOSE, &[]).await;
                    return Err(CuaError::Transport("WebSocket closed by peer".to_owned()));
                }
                OPCODE_TEXT | OPCODE_BINARY => {
                    if msg_opcode.is_some() {
                        return Err(CuaError::Protocol(
                            "unexpected data frame during fragmented WebSocket message".to_owned(),
                        ));
                    }
                    if frame.fin {
                        return Ok((frame.opcode, frame.payload));
                    }
                    msg_opcode = Some(frame.opcode);
                    assembled.extend_from_slice(&frame.payload);
                }
                OPCODE_CONT => {
                    let Some(op) = msg_opcode else {
                        return Err(CuaError::Protocol(
                            "unexpected WebSocket continuation frame".to_owned(),
                        ));
                    };
                    if assembled.len().saturating_add(frame.payload.len()) > self.max_frame_bytes {
                        return Err(CuaError::Protocol(
                            "reassembled WebSocket message exceeds max_frame_bytes".to_owned(),
                        ));
                    }
                    assembled.extend_from_slice(&frame.payload);
                    if frame.fin {
                        return Ok((op, assembled));
                    }
                }
                other => {
                    return Err(CuaError::Protocol(format!(
                        "unsupported WebSocket opcode 0x{other:x}"
                    )));
                }
            }
        }
    }
}

/// Pure-Rust RFC 6455 CDP WebSocket client pinned through `gap-net` (`CUA-003`, `ADR-033`).
#[derive(Clone)]
pub struct CdpWsClient {
    conn: Arc<Mutex<WsConn>>,
    next_id: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for CdpWsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpWsClient")
            .field("next_id", &self.next_id.load(Ordering::Relaxed))
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl CdpWsClient {
    /// Returns `true` when this connection has been closed or invalidated by timeout/cancel/error.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn mark_closed(&self, conn: &mut WsConn) {
        conn.closed = true;
        self.closed.store(true, Ordering::Release);
    }

    /// Connects to a DNS-pinned [`PinnedEndpoint`] strictly via [`connect_pinned_stream`] and
    /// completes an RFC 6455 HTTP/1.1 Upgrade handshake (`CUA-003`, `ADR-033`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError`] on transport, TLS, timeout, or handshake validation failure.
    pub async fn connect_pinned(
        pinned: &PinnedEndpoint,
        tls: Option<&TlsClientConfig>,
        timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<Self, CuaError> {
        if pinned
            .host_header
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '\0'))
            || pinned
                .path_and_query
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err(CuaError::Protocol(
                "CR/LF/NUL rejected in WebSocket handshake host or path".to_owned(),
            ));
        }
        let handshake_deadline = Instant::now() + timeout;
        let mut stream = connect_pinned_stream(pinned, tls, timeout)
            .await
            .map_err(|err| CuaError::Transport(format!("pinned CDP connect failed: {err}")))?;
        let key = generate_ws_key();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            pinned.path_and_query, pinned.host_header
        );
        tokio::time::timeout_at(handshake_deadline, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| CuaError::DeadlineExceeded)?
            .map_err(|err| CuaError::Transport(format!("WebSocket upgrade write failed: {err}")))?;
        tokio::time::timeout_at(handshake_deadline, stream.flush())
            .await
            .map_err(|_| CuaError::DeadlineExceeded)?
            .map_err(|err| CuaError::Transport(format!("WebSocket upgrade flush failed: {err}")))?;

        let mut buf = Vec::with_capacity(1024);
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() >= MAX_HANDSHAKE_HEADER_BYTES {
                return Err(CuaError::Protocol(
                    "WebSocket handshake header exceeded cap".to_owned(),
                ));
            }
            let mut chunk = [0_u8; 1024];
            let n = tokio::time::timeout_at(handshake_deadline, stream.read(&mut chunk))
                .await
                .map_err(|_| CuaError::DeadlineExceeded)?
                .map_err(|err| {
                    CuaError::Transport(format!("WebSocket handshake read failed: {err}"))
                })?;
            if n == 0 {
                return Err(CuaError::Protocol(
                    "EOF during WebSocket upgrade handshake".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let header_bytes = &buf[..header_end];
        let header_text = std::str::from_utf8(header_bytes)
            .map_err(|_| CuaError::Protocol("non-UTF-8 WebSocket handshake response".to_owned()))?;
        validate_upgrade_response(header_text, &key)?;

        let leftover = buf[header_end + 4..].to_vec();
        Ok(Self {
            conn: Arc::new(Mutex::new(WsConn {
                stream,
                read_buf: leftover,
                read_pos: 0,
                max_frame_bytes,
                closed: false,
            })),
            next_id: Arc::new(AtomicU64::new(1)),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Sends a raw text frame and waits for the next text or binary reply payload.
    ///
    /// # Errors
    ///
    /// Returns [`CuaError`] on cancellation, deadline expiry, or frame error.
    pub async fn send_text_and_recv(
        &self,
        text: &str,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<String, CuaError> {
        let mut conn = self.conn.lock().await;
        if conn.closed {
            return Err(CuaError::Transport(
                "WebSocket connection already closed".to_owned(),
            ));
        }
        let write_res = tokio::select! {
            () = cancel.cancelled() => Err(CuaError::Cancelled("CDP request cancelled".to_owned())),
            () = tokio::time::sleep_until(deadline) => Err(CuaError::DeadlineExceeded),
            res = conn.write_frame(OPCODE_TEXT, text.as_bytes()) => res,
        };
        if let Err(err) = write_res {
            self.mark_closed(&mut conn);
            return Err(err);
        }
        let read_res = tokio::select! {
            () = cancel.cancelled() => Err(CuaError::Cancelled("CDP response cancelled".to_owned())),
            () = tokio::time::sleep_until(deadline) => Err(CuaError::DeadlineExceeded),
            res = conn.read_message() => res,
        };
        let (op, bytes) = match read_res {
            Ok(v) => v,
            Err(err) => {
                self.mark_closed(&mut conn);
                return Err(err);
            }
        };
        if op != OPCODE_TEXT && op != OPCODE_BINARY {
            self.mark_closed(&mut conn);
            return Err(CuaError::Protocol(format!("unexpected opcode {op}")));
        }
        String::from_utf8(bytes).map_err(|_| {
            self.mark_closed(&mut conn);
            CuaError::Protocol("CDP response frame was not valid UTF-8".to_owned())
        })
    }

    /// Invokes a CDP JSON-RPC method, skipping unsolicited CDP event notifications until the
    /// matching `id` response arrives (`CUA-003`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError`] on JSON-RPC error, cancellation, deadline expiry, or protocol violation.
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Value, CuaError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let encoded = serde_json::to_string(&req)
            .map_err(|err| CuaError::Protocol(format!("failed to encode CDP command: {err}")))?;

        let mut conn = self.conn.lock().await;
        if conn.closed {
            return Err(CuaError::Transport(
                "WebSocket connection already closed".to_owned(),
            ));
        }
        let write_res = tokio::select! {
            () = cancel.cancelled() => Err(CuaError::Cancelled("CDP command cancelled".to_owned())),
            () = tokio::time::sleep_until(deadline) => Err(CuaError::DeadlineExceeded),
            res = conn.write_frame(OPCODE_TEXT, encoded.as_bytes()) => res,
        };
        if let Err(err) = write_res {
            self.mark_closed(&mut conn);
            return Err(err);
        }

        for _ in 0..MAX_SKIPPED_EVENTS {
            let read_res = tokio::select! {
                () = cancel.cancelled() => Err(CuaError::Cancelled("CDP response cancelled".to_owned())),
                () = tokio::time::sleep_until(deadline) => Err(CuaError::DeadlineExceeded),
                res = conn.read_message() => res,
            };
            let (op, bytes) = match read_res {
                Ok(v) => v,
                Err(err) => {
                    self.mark_closed(&mut conn);
                    return Err(err);
                }
            };
            if op != OPCODE_TEXT {
                continue;
            }
            let parsed: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(err) => {
                    self.mark_closed(&mut conn);
                    return Err(CuaError::Protocol(format!(
                        "invalid CDP JSON response: {err}"
                    )));
                }
            };
            if parsed.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(err_obj) = parsed.get("error") {
                let msg = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown CDP error");
                return Err(CuaError::Transport(format!("CDP error in {method}: {msg}")));
            }
            return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
        }
        self.mark_closed(&mut conn);
        Err(CuaError::Protocol(format!(
            "exceeded {MAX_SKIPPED_EVENTS} unsolicited CDP events awaiting reply {id}"
        )))
    }

    /// Sends a clean RFC 6455 close frame (`1000 Normal Closure`).
    pub async fn close(&self) {
        let mut conn = self.conn.lock().await;
        if !conn.closed {
            self.mark_closed(&mut conn);
            let _ = conn
                .write_frame(OPCODE_CLOSE, &1000_u16.to_be_bytes())
                .await;
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn validate_upgrade_response(headers: &str, client_key: &str) -> Result<(), CuaError> {
    let mut lines = headers.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| CuaError::Protocol("empty WebSocket handshake response".to_owned()))?;
    let mut parts = status.split_whitespace();
    let http_ver = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !(http_ver == "HTTP/1.1" || http_ver == "HTTP/1.0") || code != "101" {
        return Err(CuaError::Protocol(format!(
            "expected HTTP/1.1 101 Switching Protocols, got `{status}`"
        )));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_header: Option<&str> = None;

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_l = name.trim().to_ascii_lowercase();
        let val_t = val.trim();
        match name_l.as_str() {
            "upgrade" => {
                has_upgrade = val_t.eq_ignore_ascii_case("websocket");
            }
            "connection" => {
                has_connection = val_t
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
            }
            "sec-websocket-accept" => {
                accept_header = Some(val_t);
            }
            _ => {}
        }
    }

    if !has_upgrade || !has_connection {
        return Err(CuaError::Protocol(
            "missing Upgrade: websocket or Connection: Upgrade header".to_owned(),
        ));
    }
    let expected = ws_accept_key(client_key);
    let actual = accept_header.ok_or_else(|| {
        CuaError::Protocol("missing Sec-WebSocket-Accept header in 101 response".to_owned())
    })?;
    if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(CuaError::Protocol(
            "Sec-WebSocket-Accept digest mismatch (RFC 6455 §4.1)".to_owned(),
        ));
    }
    Ok(())
}
