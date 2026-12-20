//! Offline PQC LAN peer connector, mutual RFC 10073 `ML-DSA-65 + Ed25519` channel-bound
//! authentication, HTTP/1.1 & `GAPB` binary Protobuf pipelining, and zero-bearer-passthrough
//! federation client (`FED-023`..`FED-029`, `SEC-112`, `SEC-113`, `INV-20`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut as _, Bytes, BytesMut};
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::OfflineLanModeConfig;
use gap_core::context::DEFAULT_MAX_HOPS;
use gap_core::error::{ErrorCode, GapError};
use gap_core::snapshot::TrustTier;
use gap_core::transport_mode::{EndpointScheme, EndpointUri};
use gap_proto::wire::{
    GAPB_HEADER_LEN, GapWireBatchRequest, GapWireBatchResponse, GapWireFrame, GapWireHeader,
    GapWireRequest, GapWireResponse, WireFrameError, encode_frame, gap_wire_frame::Payload,
    is_gapb_magic, parse_frame_header, validate_frame_flags,
};
use gap_sec::crypto::{ct_eq, sha256};
use gap_sec::egress::{
    DnsResolver, EgressError, EgressGuard, EgressPolicy, LanPinnedEndpoint, StdDnsResolver,
};
use gap_sec::pairing::{
    HYBRID_PEER_PK_LEN, HYBRID_PEER_SIG_LEN, HybridPeerKeypair, HybridPeerPublicKey,
    HybridPeerSignature, LanTrustStore, PairingError, PeerFingerprint, generate_pairing_nonce,
};
use prost::Message as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CipherSuite, ClientConfig, DigitallySignedStruct, Error as RustlsError, NamedGroup,
    PeerMisbehaved, ProtocolVersion, ServerConfig, SignatureScheme,
};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::GapNetError;
use crate::pqc::{PqcTlsMode, gap_pqc_crypto_provider};

/// Default ALPN protocol identifier advertised by `lan+pqc://` GAP LAN peers (`FED-023`).
pub const LAN_PQC_ALPN: &[u8] = b"gap-lan-pqc/1";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const ATTEST_FRAME_MAGIC: &[u8; 4] = b"GAP1";
const ATTEST_ROLE_CLIENT: u8 = 0x01;
const ATTEST_ROLE_SERVER: u8 = 0x02;
const ATTEST_NONCE_LEN: usize = 16;
const MAX_ATTEST_FRAME_BYTES: usize = 8 * 1024;
const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-gap-lan-rfc10073-v1";
const RFC10073_ATTEST_CONTEXT: &[u8] = b"gap.lan.tls.attest.v1";
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `GAPB` v1 binary frame payload byte size permitted on `lan+pqc://` links (`FED-028`).
pub const MAX_LAN_WIRE_FRAME_BYTES: usize = MAX_HTTP_BODY_BYTES;

/// Safe upper bound on sub-requests inside a single `GapWireBatchRequest` on `lan+pqc://` (`FED-029`).
pub const MAX_LAN_WIRE_BATCH: usize = 1_024;

/// Typed error returned by offline PQC LAN peering operations (`FED-023..FED-027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanPqcError {
    /// Outbound dial violated [`EgressGuard`] scoped LAN allow-list or redirect prohibition (`FED-026`).
    EgressDenied(EgressError),
    /// Trust store lookup, pairing verification, or quarantine check failed (`FED-024`, `FED-025`).
    Pairing(PairingError),
    /// Peer presented a divergent RFC 10073 key / fingerprint; quarantined as `DRIFT` (`FED-024`).
    FingerprintDrift {
        /// Logical peer identifier.
        peer_id: String,
        /// Pinned TOFU canonical fingerprint.
        expected: PeerFingerprint,
        /// Observed fingerprint presented over TLS 1.3 channel binding.
        observed: PeerFingerprint,
    },
    /// Security policy check failed (e.g. missing PQC KEM, weak AEAD, TLS < 1.3, invalid peer/URI).
    PolicyViolation(String),
    /// TLS 1.3 handshake or cryptographic parameter check failed (`SEC-112`).
    TlsHandshake(String),
    /// Mutual RFC 10073 `ML-DSA-65 + Ed25519` attestation or framing failed (`FED-023`, `SEC-113`).
    IdentityAttestation(String),
    /// Federation hop count exceeded [`DEFAULT_MAX_HOPS`] or configured cap (`INV-20`).
    HopLimitExceeded {
        /// Current hop count.
        hops: usize,
        /// Maximum allowed hops.
        max_hops: usize,
    },
    /// Federation trace path already visited local or target node (`INV-20`).
    LoopDetected {
        /// Node ID that caused the cycle.
        node_id: String,
        /// Existing trace path.
        trace_path: Vec<String>,
    },
    /// Underlying socket / framing I/O failure or timeout.
    Io(String),
}

impl LanPqcError {
    /// Maps this error cleanly to a protocol [`GapError`].
    #[must_use]
    pub fn into_gap_error(self) -> GapError {
        match self {
            Self::EgressDenied(err) => err.into_gap_error(),
            Self::Pairing(err) => err.into_gap_error(),
            Self::FingerprintDrift {
                peer_id,
                expected,
                observed,
            } => GapError::new(
                ErrorCode::BranchDrift,
                format!(
                    "LAN peer `{peer_id}` hybrid fingerprint drift (expected {expected}, got {observed})"
                ),
            ),
            Self::PolicyViolation(msg) => GapError::new(ErrorCode::Forbidden, msg),
            Self::TlsHandshake(msg) | Self::IdentityAttestation(msg) => {
                GapError::new(ErrorCode::Unauthenticated, msg)
            }
            Self::HopLimitExceeded { hops, max_hops } => GapError::new(
                ErrorCode::ValidationError,
                format!("federation hop limit exceeded ({hops} >= {max_hops})"),
            ),
            Self::LoopDetected { node_id, .. } => GapError::new(
                ErrorCode::ValidationError,
                format!("federation routing loop detected for node `{node_id}`"),
            ),
            Self::Io(msg) => GapError::new(ErrorCode::BranchUnavailable, msg),
        }
    }

    /// Maps this error cleanly to an adapter `Error` message string / [`ErrorCode`].
    #[must_use]
    pub fn into_ngc_error_parts(self) -> (ErrorCode, String) {
        let gap = self.into_gap_error();
        (gap.code(), gap.message().to_owned())
    }

    /// Converts into [`GapNetError`].
    #[must_use]
    pub fn into_gap_net_error(self) -> GapNetError {
        match self {
            Self::EgressDenied(err) => GapNetError::Egress(err),
            Self::PolicyViolation(msg) => GapNetError::InvalidConfig(msg),
            other => GapNetError::Egress(EgressError::ConnectFailed(other.to_string())),
        }
    }
}

impl fmt::Display for LanPqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EgressDenied(err) => err.fmt(f),
            Self::Pairing(err) => err.fmt(f),
            Self::FingerprintDrift {
                peer_id,
                expected,
                observed,
            } => write!(
                f,
                "LAN peer `{peer_id}` RFC 10073 fingerprint drift (expected {expected}, got {observed})"
            ),
            Self::PolicyViolation(msg) => write!(f, "LAN PQC policy violation: {msg}"),
            Self::TlsHandshake(msg) => write!(f, "LAN PQC TLS 1.3 handshake failed: {msg}"),
            Self::IdentityAttestation(msg) => write!(f, "LAN RFC 10073 attestation failed: {msg}"),
            Self::HopLimitExceeded { hops, max_hops } => {
                write!(f, "federation hop limit exceeded ({hops} >= {max_hops})")
            }
            Self::LoopDetected {
                node_id,
                trace_path,
            } => {
                write!(
                    f,
                    "federation routing loop detected for `{node_id}` in trace {trace_path:?}"
                )
            }
            Self::Io(msg) => write!(f, "LAN peer I/O error: {msg}"),
        }
    }
}

impl std::error::Error for LanPqcError {}

impl From<EgressError> for LanPqcError {
    fn from(err: EgressError) -> Self {
        Self::EgressDenied(err)
    }
}

impl From<PairingError> for LanPqcError {
    fn from(err: PairingError) -> Self {
        match err {
            PairingError::FingerprintDrift {
                peer_id,
                expected,
                observed,
            } => Self::FingerprintDrift {
                peer_id,
                expected,
                observed,
            },
            other => Self::Pairing(other),
        }
    }
}

impl From<LanPqcError> for GapNetError {
    fn from(err: LanPqcError) -> Self {
        err.into_gap_net_error()
    }
}

/// Configuration for [`LanPqcConnector`], [`LanPqcClient`], and [`LanPqcAcceptor`] (`FED-023`, `SEC-112`).
#[derive(Clone)]
pub struct LanPqcConfig {
    /// Local node identifier (`peer_id`) attested during mutual RFC 10073 handshakes and added to `trace_path`.
    pub local_node_id: String,
    /// Local RFC 10073 hybrid `ML-DSA-65 + Ed25519` signing identity.
    pub local_identity: Arc<HybridPeerKeypair>,
    /// Post-quantum TLS 1.3 key exchange policy (`Strict` enforces `X25519MLKEM768` only).
    pub pqc_mode: PqcTlsMode,
    /// TCP dial timeout applied to pinned socket addresses.
    pub connect_timeout: Duration,
    /// Timeout applied to TLS handshake, mutual attestation, and request/response I/O.
    pub io_timeout: Duration,
    /// Maximum federation hops allowed (`INV-20`, default [`DEFAULT_MAX_HOPS`] = `4`).
    pub max_hops: usize,
    /// ALPN protocols advertised on `lan+pqc://` TLS 1.3 connections.
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl fmt::Debug for LanPqcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPqcConfig")
            .field("local_node_id", &self.local_node_id)
            .field("pqc_mode", &self.pqc_mode)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .field("max_hops", &self.max_hops)
            .finish()
    }
}

impl LanPqcConfig {
    /// Creates a [`LanPqcConfig`] using `PqcTlsMode::Strict` (`X25519MLKEM768` + 256-bit AEADs)
    /// and [`DEFAULT_MAX_HOPS`] (`4`, `INV-20`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError::PolicyViolation`] if `local_node_id` is invalid.
    pub fn new(
        local_node_id: impl Into<String>,
        local_identity: Arc<HybridPeerKeypair>,
    ) -> Result<Self, LanPqcError> {
        let local_node_id = validate_node_id(&local_node_id.into())?;
        Ok(Self {
            local_node_id,
            local_identity,
            pqc_mode: PqcTlsMode::StrictPqcOnly,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_hops: usize::from(DEFAULT_MAX_HOPS),
            alpn_protocols: vec![LAN_PQC_ALPN.to_vec()],
        })
    }
}

/// Authenticated peer identity and negotiated TLS 1.3 PQC cipher/KEX telemetry (`FED-023`, `FED-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLanPeer {
    /// Authenticated peer identifier pinned in [`LanTrustStore`].
    pub peer_id: String,
    /// Verified RFC 10073 hybrid public key (`ML-DSA-65 + Ed25519`).
    pub public_key: HybridPeerPublicKey,
    /// Canonical `BLAKE3` fingerprint matching the TOFU trust store pin.
    pub fingerprint: PeerFingerprint,
    /// Trust tier (`T2` by default for TOFU peers unless explicitly promoted, `FED-025`).
    pub trust_tier: TrustTier,
    /// Negotiated TLS 1.3 protocol version (always `TLSv1_3`).
    pub tls_protocol: ProtocolVersion,
    /// Negotiated 256-bit AEAD cipher suite (`TLS13_AES_256_GCM_SHA384` or `TLS13_CHACHA20_POLY1305_SHA256`).
    pub cipher_suite: CipherSuite,
    /// Negotiated key-exchange group (`X25519MLKEM768` under `Strict` mode).
    pub key_exchange_group: Option<NamedGroup>,
    /// Negotiated ALPN protocol, if any.
    pub alpn_protocol: Option<Vec<u8>>,
    /// Remote socket address connected/accepted.
    pub remote_addr: SocketAddr,
}

/// Authenticated TLS 1.3 + RFC 10073 PQC LAN client connection ready for GAP RPC, HTTP, or
/// `GAPB` binary Protobuf frames (`FED-023`, `FED-028`, `FED-029`).
pub struct LanPqcConnection {
    tls_stream: tokio_rustls::client::TlsStream<TcpStream>,
    pinned: LanPinnedEndpoint,
    peer: VerifiedLanPeer,
    local_node_id: String,
    max_hops: usize,
}

impl LanPqcConnection {
    /// Returns authenticated peer metadata (`peer_id`, pinned `fingerprint`, `trust_tier`, PQC KEX).
    #[must_use]
    pub const fn peer(&self) -> &VerifiedLanPeer {
        &self.peer
    }

    /// Returns the DNS-pinned endpoint descriptor used for this connection.
    #[must_use]
    pub const fn pinned_endpoint(&self) -> &LanPinnedEndpoint {
        &self.pinned
    }

    /// Returns the authenticated local node identifier used for `INV-20` hop stamping.
    #[must_use]
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Returns the configured maximum federation hop ceiling (`INV-20`).
    #[must_use]
    pub const fn max_hops(&self) -> usize {
        self.max_hops
    }

    /// Consumes this wrapper and returns the inner TLS 1.3 stream and peer metadata.
    #[must_use]
    pub fn into_inner(self) -> (tokio_rustls::client::TlsStream<TcpStream>, VerifiedLanPeer) {
        (self.tls_stream, self.peer)
    }

    /// Sends a sanitized HTTP/1.1 request over this authenticated connection with **zero caller
    /// bearer passthrough** (`FED-027`), **zero redirects** (`FED-026`), and `INV-20` hop checks.
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on loop/hop-limit violation, I/O error, malformed peer HTTP response,
    /// or any `3xx` redirect response (`EgressError::TooManyRedirects { limit: 0 }`).
    pub async fn send_http_request(
        &mut self,
        request: &LanPeerRequest,
        local_node_id: &str,
        max_hops: usize,
        io_timeout: Duration,
    ) -> Result<LanPeerResponse, LanPqcError> {
        request.validate_for_hop(local_node_id, &self.peer.peer_id, max_hops)?;

        let mut next_trace = request.trace_path.clone();
        next_trace.push(local_node_id.to_owned());
        let next_hops = request.hop_count + 1;

        let sanitized_headers = sanitize_outbound_headers(&request.headers);
        let wire_bytes = encode_http_request(
            request,
            &self.pinned.endpoint.host_header,
            &self.pinned.endpoint.path_and_query,
            local_node_id,
            &next_trace,
            next_hops,
            &sanitized_headers,
        )?;

        tokio::time::timeout(io_timeout, async {
            self.tls_stream
                .write_all(&wire_bytes)
                .await
                .map_err(|e| LanPqcError::Io(format!("failed writing LAN request: {e}")))?;
            self.tls_stream
                .flush()
                .await
                .map_err(|e| LanPqcError::Io(format!("failed flushing LAN request: {e}")))?;
            read_http_response(&mut self.tls_stream).await
        })
        .await
        .map_err(|_| LanPqcError::Io("LAN PQC HTTP request timed out".to_owned()))?
    }

    /// Sends one `GAPB` v1 binary frame over this authenticated PQC TLS 1.3 connection and reads
    /// one response frame (`FED-028`).
    ///
    /// Request / batch payloads are sanitized (`FED-027`, `INV-20`) prior to wire encoding.
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on credential/hop/loop violations, oversized frames, I/O timeout, or
    /// malformed peer `GAPB` responses.
    pub async fn send_binary_frame(
        &mut self,
        frame: &GapWireFrame,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<GapWireFrame, LanPqcError> {
        let cap = effective_lan_frame_cap(max_frame_bytes);
        let outbound = sanitize_wire_frame_outbound(
            frame,
            &self.local_node_id,
            &self.peer.peer_id,
            self.max_hops,
        )?;
        let encoded = encode_frame(&outbound, cap).map_err(map_wire_frame_error)?;

        tokio::time::timeout(io_timeout, async {
            self.tls_stream
                .write_all(&encoded)
                .await
                .map_err(|e| LanPqcError::Io(format!("failed writing LAN GAPB frame: {e}")))?;
            self.tls_stream
                .flush()
                .await
                .map_err(|e| LanPqcError::Io(format!("failed flushing LAN GAPB frame: {e}")))?;
            read_lan_wire_frame(&mut self.tls_stream, cap).await
        })
        .await
        .map_err(|_| LanPqcError::Io("LAN PQC binary frame request timed out".to_owned()))?
    }

    /// Sanitizes and pipelines `requests.len()` `GAPB` request frames over this authenticated PQC
    /// TLS 1.3 connection, then reads and correlates all responses by `stream_id` (`FED-028`).
    ///
    /// Fails closed before sending any bytes if any request violates `INV-20` hop/loop rules,
    /// contains duplicate `stream_id`s, or exceeds `max_frame_bytes`. Fails closed on unexpected
    /// EOF, oversized response frames, error frames, or mismatched/duplicate response `stream_id`s.
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on validation, framing, I/O, or timeout failures.
    pub async fn send_binary_pipelined(
        &mut self,
        requests: Vec<GapWireRequest>,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<Vec<GapWireResponse>, LanPqcError> {
        let prepared = prepare_pipelined_frames(
            requests,
            &self.local_node_id,
            &self.peer.peer_id,
            self.max_hops,
            max_frame_bytes,
        )?;
        self.send_prepared_pipelined(prepared, max_frame_bytes, io_timeout)
            .await
    }

    /// Sanitizes all sub-requests independently, sends a single bounded [`GapWireBatchRequest`]
    /// frame over this authenticated PQC TLS 1.3 connection, and reads the correlated
    /// [`GapWireBatchResponse`] (`FED-028`, `FED-029`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on batch size cap, hop/loop violations, framing/size violation,
    /// mismatched `batch_id` or response count, peer error frame, or timeout.
    pub async fn send_binary_batch(
        &mut self,
        batch_id: u64,
        requests: Vec<GapWireRequest>,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<GapWireBatchResponse, LanPqcError> {
        let prepared = prepare_batch_frame(
            batch_id,
            requests,
            &self.local_node_id,
            &self.peer.peer_id,
            self.max_hops,
            max_frame_bytes,
        )?;
        self.send_prepared_batch(prepared, max_frame_bytes, io_timeout)
            .await
    }

    async fn send_prepared_pipelined(
        &mut self,
        prepared: PreparedPipeline,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<Vec<GapWireResponse>, LanPqcError> {
        if prepared.stream_index.is_empty() {
            return Ok(Vec::new());
        }
        let count = prepared.stream_index.len();
        let cap = effective_lan_frame_cap(max_frame_bytes);
        let stream_index = prepared.stream_index;
        let wire_bytes = prepared.wire_bytes;

        tokio::time::timeout(io_timeout, async {
            self.tls_stream
                .write_all(&wire_bytes)
                .await
                .map_err(|e| LanPqcError::Io(format!("failed writing pipelined GAPB frames: {e}")))?;
            self.tls_stream
                .flush()
                .await
                .map_err(|e| LanPqcError::Io(format!("failed flushing pipelined GAPB frames: {e}")))?;

            let mut slots: Vec<Option<GapWireResponse>> = vec![None; count];
            for _ in 0..count {
                let frame = read_lan_wire_frame(&mut self.tls_stream, cap).await?;
                match frame.payload {
                    Some(Payload::Response(resp)) => {
                        let Some(&slot_idx) = stream_index.get(&resp.stream_id) else {
                            return Err(LanPqcError::Io(format!(
                                "pipelined GAPB response stream_id {} does not match any pending request",
                                resp.stream_id
                            )));
                        };
                        if slots[slot_idx].is_some() {
                            return Err(LanPqcError::Io(format!(
                                "duplicate pipelined GAPB response for stream_id {}",
                                resp.stream_id
                            )));
                        }
                        slots[slot_idx] = Some(resp);
                    }
                    Some(Payload::Error(err)) => {
                        return Err(LanPqcError::Io(format!(
                            "LAN peer returned binary error (stream_id={}, status={}, code={}): {}",
                            err.stream_id, err.status_code, err.code, err.message
                        )));
                    }
                    _ => {
                        return Err(LanPqcError::Io(
                            "unexpected GAPB frame variant received during pipelined request"
                                .to_owned(),
                        ));
                    }
                }
            }

            slots
                .into_iter()
                .map(|slot| {
                    slot.ok_or_else(|| {
                        LanPqcError::Io("incomplete pipelined GAPB responses".to_owned())
                    })
                })
                .collect()
        })
        .await
        .map_err(|_| LanPqcError::Io("LAN PQC pipelined binary request timed out".to_owned()))?
    }

    async fn send_prepared_batch(
        &mut self,
        prepared: PreparedBatch,
        max_frame_bytes: usize,
        io_timeout: Duration,
    ) -> Result<GapWireBatchResponse, LanPqcError> {
        let cap = effective_lan_frame_cap(max_frame_bytes);
        let batch_id = prepared.batch_id;
        let expected_len = prepared.expected_len;
        let wire_bytes = prepared.wire_bytes;

        tokio::time::timeout(io_timeout, async {
            self.tls_stream
                .write_all(&wire_bytes)
                .await
                .map_err(|e| LanPqcError::Io(format!("failed writing LAN GAPB batch: {e}")))?;
            self.tls_stream
                .flush()
                .await
                .map_err(|e| LanPqcError::Io(format!("failed flushing LAN GAPB batch: {e}")))?;

            let frame = read_lan_wire_frame(&mut self.tls_stream, cap).await?;
            match frame.payload {
                Some(Payload::BatchResponse(batch_resp)) => {
                    if batch_resp.batch_id != batch_id {
                        return Err(LanPqcError::Io(format!(
                            "mismatched GAPB batch_id (expected {batch_id}, got {})",
                            batch_resp.batch_id
                        )));
                    }
                    if batch_resp.responses.len() != expected_len {
                        return Err(LanPqcError::Io(format!(
                            "mismatched GAPB batch response count (expected {expected_len}, got {})",
                            batch_resp.responses.len()
                        )));
                    }
                    Ok(batch_resp)
                }
                Some(Payload::Error(err)) => Err(LanPqcError::Io(format!(
                    "LAN peer returned binary batch error (stream_id={}, status={}, code={}): {}",
                    err.stream_id, err.status_code, err.code, err.message
                ))),
                _ => Err(LanPqcError::Io(
                    "unexpected GAPB frame variant received for batch request".to_owned(),
                )),
            }
        })
        .await
        .map_err(|_| LanPqcError::Io("LAN PQC binary batch request timed out".to_owned()))?
    }
}

/// Outgoing GAP request targeting a paired offline PQC LAN peer (`FED-026`, `FED-027`, `INV-20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerRequest {
    /// Target paired peer ID (`LanTrustStore` key).
    pub peer_id: String,
    /// Target URL (`lan+pqc://`, `https://`, or `h3://`).
    pub endpoint_url: String,
    /// HTTP method (`"POST"`, `"GET"`, etc.; defaults to `"POST"`).
    pub method: String,
    /// Caller-supplied headers (ALL credential headers such as `Authorization: Bearer ...` are
    /// unconditionally stripped before transmission per `FED-027`).
    pub headers: Vec<(String, String)>,
    /// Request body bytes (e.g. GraphQL / GAP-QL JSON payload).
    pub body: Vec<u8>,
    /// Upstream `INV-20` trace path for routing loop detection.
    pub trace_path: Vec<String>,
    /// Current upstream hop count (`0` for origin node).
    pub hop_count: usize,
}

impl LanPeerRequest {
    /// Creates a POST request targeting `peer_id` at `endpoint_url`.
    #[must_use]
    pub fn post(
        peer_id: impl Into<String>,
        endpoint_url: impl Into<String>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            peer_id: peer_id.into(),
            endpoint_url: endpoint_url.into(),
            method: "POST".to_owned(),
            headers: Vec::new(),
            body,
            trace_path: Vec::new(),
            hop_count: 0,
        }
    }

    fn validate_for_hop(
        &self,
        local_node_id: &str,
        target_peer_id: &str,
        max_hops: usize,
    ) -> Result<(), LanPqcError> {
        let cap = max_hops.max(1);
        if self.hop_count >= cap || self.trace_path.len() >= cap {
            return Err(LanPqcError::HopLimitExceeded {
                hops: self.hop_count.max(self.trace_path.len()),
                max_hops: cap,
            });
        }
        if self.trace_path.iter().any(|n| n == local_node_id) {
            return Err(LanPqcError::LoopDetected {
                node_id: local_node_id.to_owned(),
                trace_path: self.trace_path.clone(),
            });
        }
        if self.trace_path.iter().any(|n| n == target_peer_id) || local_node_id == target_peer_id {
            return Err(LanPqcError::LoopDetected {
                node_id: target_peer_id.to_owned(),
                trace_path: self.trace_path.clone(),
            });
        }
        let method = self.method.trim();
        if method.is_empty()
            || method.bytes().any(|b| !b.is_ascii_alphabetic())
            || method.len() > 16
        {
            return Err(LanPqcError::PolicyViolation(
                "invalid HTTP method on LAN peer request".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Decoded HTTP response returned from a paired PQC LAN peer (`FED-026`, `FED-027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerResponse {
    /// HTTP status code (never `3xx`; redirects fail closed before returning).
    pub status: u16,
    /// Response headers (lowercase names).
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Returns `true` when `name` is a caller credential/session header that MUST NEVER be forwarded
/// over federated or LAN peer connections (`FED-027`, `INV-04`, `INV-09`).
#[must_use]
pub fn is_caller_credential_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-api_key"
            | "x-apikey"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-refresh-token"
            | "x-id-token"
            | "x-client-secret"
            | "x-token"
            | "x-forwarded-authorization"
            | "x-caller-bearer"
    ) || lower.starts_with("x-gap-bearer")
        || lower.starts_with("x-gap-auth")
}

/// Filters `headers`, dropping ALL caller bearer/credential headers, non-RFC-9110 header names,
/// and CRLF-injecting values (`FED-027`).
#[must_use]
pub fn sanitize_outbound_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, v)| {
            is_http_token(k)
                && !is_caller_credential_header(k)
                && !has_crlf_or_ctl(k)
                && !has_crlf_or_ctl(v)
        })
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect()
}

/// Sanitizes headers on a binary [`GapWireRequest`] (`FED-027`, `FED-028`, `INV-20`).
///
/// Unconditionally strips all caller credential headers (`authorization`, `proxy-authorization`,
/// `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`, `x-forwarded-authorization`,
/// `x-caller-bearer`, `x-gap-bearer*`, `x-gap-auth*`) and spoofed transport provenance headers,
/// enforces `INV-20` hop limits and trace cycle rejection, and stamps `x-gap-peer-id`,
/// `x-gap-trace-path`, and `x-gap-hop-count`.
///
/// # Errors
///
/// Returns [`LanPqcError::HopLimitExceeded`], [`LanPqcError::LoopDetected`], or
/// [`LanPqcError::PolicyViolation`] on malformed hop/trace metadata or invalid `local_node_id`.
pub fn sanitize_wire_request_headers(
    request: &GapWireRequest,
    local_node_id: &str,
    max_hops: usize,
) -> Result<Vec<GapWireHeader>, LanPqcError> {
    let local_node = validate_node_id(local_node_id)?;
    let (upstream_hops, trace_path) = extract_hop_and_trace(&request.headers)?;

    let cap = max_hops.max(1);
    if upstream_hops >= cap || trace_path.len() >= cap {
        return Err(LanPqcError::HopLimitExceeded {
            hops: upstream_hops.max(trace_path.len()),
            max_hops: cap,
        });
    }
    if trace_path.iter().any(|n| n == &local_node) {
        return Err(LanPqcError::LoopDetected {
            node_id: local_node,
            trace_path,
        });
    }

    let mut next_trace = trace_path;
    next_trace.push(local_node.clone());
    let next_hops = upstream_hops + 1;

    let mut out = Vec::with_capacity(request.headers.len() + 3);
    out.push(GapWireHeader {
        key: "x-gap-peer-id".to_owned(),
        value: local_node,
    });
    out.push(GapWireHeader {
        key: "x-gap-trace-path".to_owned(),
        value: next_trace.join(","),
    });
    out.push(GapWireHeader {
        key: "x-gap-hop-count".to_owned(),
        value: next_hops.to_string(),
    });

    let mut seen: HashSet<String> = [
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "x-gap-peer-id",
        "x-gap-trace-path",
        "x-gap-hop-count",
        "x-gap-hop",
        "x-gap-via",
        "x-transport-origin",
        "x-transport-uid",
        "x-transport-fingerprint",
        "x-gap-transport-origin",
        "x-gap-transport-uid",
        "x-gap-transport-fingerprint",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    for hdr in &request.headers {
        let key_trim = hdr.key.trim();
        if key_trim.is_empty()
            || is_caller_credential_header(key_trim)
            || has_crlf_or_ctl(key_trim)
            || has_crlf_or_ctl(&hdr.value)
        {
            continue;
        }
        let lower_key = key_trim.to_ascii_lowercase();
        if is_spoofed_wire_origin_header(&lower_key) || !seen.insert(lower_key.clone()) {
            continue;
        }
        out.push(GapWireHeader {
            key: lower_key,
            value: hdr.value.trim().to_owned(),
        });
    }

    Ok(out)
}

/// Peeks the first buffered bytes of `reader` to detect whether the incoming `lan+pqc://` stream
/// starts with the 4-byte `GAPB` binary Protobuf magic (`FED-028`).
///
/// Returns `Ok(false)` on empty EOF or non-`GAPB` prefixes (such as HTTP/1.1 methods) without
/// consuming bytes from the underlying buffered reader.
///
/// # Errors
///
/// Returns [`LanPqcError::Io`] if reading into the buffer fails.
pub async fn peek_is_gapb_magic<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<bool, LanPqcError> {
    let available = reader
        .fill_buf()
        .await
        .map_err(|e| LanPqcError::Io(format!("failed peeking LAN stream magic: {e}")))?;
    if available.is_empty() {
        return Ok(false);
    }
    Ok(is_gapb_magic(available))
}

/// Asynchronously reads and validates one `GAPB` v1 binary Protobuf frame from `stream`, bounded
/// by `max_frame_bytes.min(MAX_HTTP_BODY_BYTES)` (`FED-028`, `OPS-057`).
///
/// # Errors
///
/// Returns [`LanPqcError::PolicyViolation`] if the frame exceeds `MAX_HTTP_BODY_BYTES` or
/// `max_frame_bytes`, or [`LanPqcError::Io`] on EOF, bad magic/version, or corrupt Protobuf bytes.
pub async fn read_lan_wire_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_frame_bytes: usize,
) -> Result<GapWireFrame, LanPqcError> {
    let cap = effective_lan_frame_cap(max_frame_bytes);
    let mut header_bytes = [0_u8; GAPB_HEADER_LEN];
    stream
        .read_exact(&mut header_bytes)
        .await
        .map_err(|e| LanPqcError::Io(format!("reading LAN GAPB header failed: {e}")))?;

    let header = parse_frame_header(&header_bytes, cap).map_err(map_wire_frame_error)?;
    let mut payload = Vec::with_capacity(header.payload_len.min(64 * 1024));
    let mut limited = stream.take(header.payload_len as u64);
    let n = limited
        .read_to_end(&mut payload)
        .await
        .map_err(|e| LanPqcError::Io(format!("reading LAN GAPB payload failed: {e}")))?;
    if n < header.payload_len {
        return Err(LanPqcError::Io(format!(
            "unexpected EOF reading LAN GAPB payload (expected {} bytes, got {n})",
            header.payload_len
        )));
    }

    let frame = GapWireFrame::decode(payload.as_slice())
        .map_err(|e| LanPqcError::Io(format!("corrupt LAN GAPB protobuf payload: {e}")))?;
    validate_frame_flags(header, &frame).map_err(map_wire_frame_error)?;
    Ok(frame)
}

/// Asynchronously encodes and flushes one `GAPB` v1 binary Protobuf frame to `stream`, bounded by
/// `max_frame_bytes.min(MAX_HTTP_BODY_BYTES)` (`FED-028`, `OPS-057`).
///
/// # Errors
///
/// Returns [`LanPqcError`] if encoding fails, size exceeds the cap, or writing/flushing fails.
pub async fn write_lan_wire_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &GapWireFrame,
    max_frame_bytes: usize,
) -> Result<(), LanPqcError> {
    let cap = effective_lan_frame_cap(max_frame_bytes);
    let encoded = encode_frame(frame, cap).map_err(map_wire_frame_error)?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|e| LanPqcError::Io(format!("writing LAN GAPB frame failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| LanPqcError::Io(format!("flushing LAN GAPB frame failed: {e}")))?;
    Ok(())
}

/// Scoped PQC TLS 1.3 LAN connector pairing [`EgressGuard`], [`gap_pqc_crypto_provider`], and
/// mutual RFC 10073 identity verification against [`LanTrustStore`] (`FED-023`, `FED-024`, `FED-026`).
#[derive(Debug, Clone)]
pub struct LanPqcConnector<R = StdDnsResolver, C = SystemClock> {
    config: LanPqcConfig,
    egress: EgressGuard<R>,
    clock: C,
    client_config: Arc<ClientConfig>,
}

impl LanPqcConnector<StdDnsResolver, SystemClock> {
    /// Builds a connector from `config`, [`OfflineLanModeConfig`], and active peers in `store`.
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] if `lan_allow_cidrs` or TLS provider configuration fails.
    pub fn from_config_and_store(
        config: LanPqcConfig,
        lan_cfg: &OfflineLanModeConfig,
        store: &LanTrustStore,
    ) -> Result<Self, LanPqcError> {
        let egress_policy = EgressPolicy::from_offline_lan_config(lan_cfg, store)?;
        Self::new(config, EgressGuard::new(egress_policy), SystemClock)
    }
}

impl<R: DnsResolver, C: Clock> LanPqcConnector<R, C> {
    /// Constructs a [`LanPqcConnector`] with an explicit [`EgressGuard`] and [`Clock`].
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError::TlsHandshake`] if configuring the PQC TLS 1.3 client provider fails.
    pub fn new(
        config: LanPqcConfig,
        egress: EgressGuard<R>,
        clock: C,
    ) -> Result<Self, LanPqcError> {
        let client_config = build_pqc_tls13_client_config(&config)?;
        Ok(Self {
            config,
            egress,
            clock,
            client_config,
        })
    }

    /// Returns the connector's [`LanPqcConfig`].
    #[must_use]
    pub const fn config(&self) -> &LanPqcConfig {
        &self.config
    }

    /// Returns the underlying [`EgressGuard`].
    #[must_use]
    pub const fn egress(&self) -> &EgressGuard<R> {
        &self.egress
    }

    /// Validates `endpoint_url` against `EgressGuard` + `LanTrustStore`, dials pinned socket
    /// addresses, completes PQC TLS 1.3 (`X25519MLKEM768` + 256-bit AEAD), and performs mutual
    /// RFC 10073 (`ML-DSA-65 + Ed25519`) channel-bound verification (`FED-023`, `FED-024`, `FED-026`).
    ///
    /// On any hybrid key or fingerprint mismatch, immediately marks the peer as `BranchStatus::Drift`
    /// in `trust_store` (persisting atomically if backed) and returns [`LanPqcError::FingerprintDrift`].
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on egress denial, unpaired/quarantined peer, TLS failure, PQC KEM
    /// downgrade, or fingerprint drift.
    pub async fn connect(
        &self,
        trust_store: &mut LanTrustStore,
        peer_id: &str,
        endpoint_url: &str,
    ) -> Result<LanPqcConnection, LanPqcError> {
        let expected_record = trust_store
            .get(peer_id)
            .ok_or_else(|| LanPqcError::Pairing(PairingError::UnknownPeer(peer_id.to_owned())))?
            .clone();

        if !expected_record.is_active() {
            return Err(match expected_record.status {
                status @ (gap_core::snapshot::BranchStatus::Drift
                | gap_core::snapshot::BranchStatus::Quarantined) => {
                    LanPqcError::Pairing(PairingError::PeerQuarantined {
                        peer_id: peer_id.to_owned(),
                        status,
                    })
                }
                gap_core::snapshot::BranchStatus::Disabled => {
                    LanPqcError::Pairing(PairingError::PeerDisabled(peer_id.to_owned()))
                }
                gap_core::snapshot::BranchStatus::Active => {
                    LanPqcError::PolicyViolation("unexpected inactive status".to_owned())
                }
            });
        }

        let pinned = self.egress.check_and_pin_lan(endpoint_url)?;
        if let Some(pinned_record_ip) = expected_record.effective_pinned_ip()
            && !pinned
                .dial_targets()
                .iter()
                .all(|addr| addr.ip() == pinned_record_ip)
        {
            return Err(LanPqcError::PolicyViolation(format!(
                "endpoint `{endpoint_url}` does not match pinned IP {pinned_record_ip} for peer `{peer_id}`"
            )));
        }

        let tcp = pinned
            .connect_tcp_async(self.config.connect_timeout)
            .await
            .map_err(|e| LanPqcError::Io(format!("pinned dial to `{endpoint_url}` failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let remote_addr = tcp.peer_addr().unwrap_or_else(|_| pinned.primary_addr());

        let server_name = ServerName::try_from(pinned.endpoint.tls_sni_host.clone())
            .map_err(|e| LanPqcError::TlsHandshake(format!("invalid TLS SNI/IP target: {e}")))?;

        let connector = TlsConnector::from(Arc::clone(&self.client_config));
        let mut tls_stream =
            tokio::time::timeout(self.config.io_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| LanPqcError::TlsHandshake("TLS 1.3 handshake timed out".to_owned()))?
                .map_err(|e| LanPqcError::TlsHandshake(format!("TLS 1.3 handshake error: {e}")))?;

        let (tls_protocol, cipher_suite, key_exchange_group, alpn_protocol, leaf_sha256) = {
            let conn = tls_stream.get_ref().1;
            let proto = conn.protocol_version().ok_or_else(|| {
                LanPqcError::TlsHandshake("missing negotiated TLS protocol version".to_owned())
            })?;
            if proto != ProtocolVersion::TLSv1_3 {
                return Err(LanPqcError::PolicyViolation(format!(
                    "refused non-TLS 1.3 protocol {proto:?} on LAN peer"
                )));
            }
            let suite = conn
                .negotiated_cipher_suite()
                .ok_or_else(|| LanPqcError::TlsHandshake("missing cipher suite".to_owned()))?
                .suite();
            verify_256bit_aead(suite)?;
            let kex = conn.negotiated_key_exchange_group().map(|g| g.name());
            if self.config.pqc_mode == PqcTlsMode::StrictPqcOnly
                && kex != Some(NamedGroup::X25519MLKEM768)
            {
                return Err(LanPqcError::PolicyViolation(format!(
                    "Strict PQC mode requires X25519MLKEM768 key exchange, got {kex:?}"
                )));
            }
            let leaf_der = conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .ok_or_else(|| {
                    LanPqcError::TlsHandshake(
                        "server did not present a leaf certificate".to_owned(),
                    )
                })?;
            let leaf_hash = sha256(leaf_der.as_ref());
            let alpn = conn.alpn_protocol().map(ToOwned::to_owned);
            (proto, suite, kex, alpn, leaf_hash)
        };

        let exporter = export_channel_binding(tls_stream.get_ref().1, &leaf_sha256)?;

        let attested_server =
            tokio::time::timeout(self.config.io_timeout, async {
                let client_frame = build_attest_frame(
                    ATTEST_ROLE_CLIENT,
                    &self.config.local_node_id,
                    &self.config.local_identity,
                    &exporter,
                    &leaf_sha256,
                )?;
                tls_stream.write_all(&client_frame).await.map_err(|e| {
                    LanPqcError::Io(format!("failed sending client attestation: {e}"))
                })?;
                tls_stream.flush().await.map_err(|e| {
                    LanPqcError::Io(format!("failed flushing client attestation: {e}"))
                })?;

                let server_msg = read_attest_frame(&mut tls_stream).await?;
                verify_attest_frame(&server_msg, ATTEST_ROLE_SERVER, &exporter, &leaf_sha256)
            })
            .await
            .map_err(|_| {
                LanPqcError::IdentityAttestation("RFC 10073 peer attestation timed out".to_owned())
            })??;

        if attested_server.peer_id != peer_id {
            return Err(LanPqcError::IdentityAttestation(format!(
                "expected attested peer_id `{peer_id}`, got `{}`",
                attested_server.peer_id
            )));
        }

        let now = self.clock.now_timestamp();
        let verified_rec =
            trust_store.verify_peer_public_key(peer_id, &attested_server.public_key, now)?;

        let peer = VerifiedLanPeer {
            peer_id: verified_rec.peer_id.clone(),
            public_key: verified_rec.public_key.clone(),
            fingerprint: verified_rec.fingerprint,
            trust_tier: verified_rec.trust_tier,
            tls_protocol,
            cipher_suite,
            key_exchange_group,
            alpn_protocol,
            remote_addr,
        };

        Ok(LanPqcConnection {
            tls_stream,
            pinned,
            peer,
            local_node_id: self.config.local_node_id.clone(),
            max_hops: self.config.max_hops,
        })
    }
}

/// High-level paired PQC LAN client enforcing `EgressGuard` (`FED-026`), TLS 1.3 PQC (`FED-023`,
/// `SEC-112`), TOFU RFC 10073 pinning (`FED-024`), zero bearer passthrough (`FED-027`), zero HTTP
/// redirects (`FED-026`), and `INV-20` loop/hop caps.
#[derive(Debug, Clone)]
pub struct LanPqcClient<R = StdDnsResolver, C = SystemClock> {
    connector: LanPqcConnector<R, C>,
}

impl LanPqcClient<StdDnsResolver, SystemClock> {
    /// Builds a [`LanPqcClient`] from `config`, [`OfflineLanModeConfig`], and [`LanTrustStore`].
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] if policy or TLS configuration is invalid.
    pub fn from_config_and_store(
        config: LanPqcConfig,
        lan_cfg: &OfflineLanModeConfig,
        store: &LanTrustStore,
    ) -> Result<Self, LanPqcError> {
        let connector = LanPqcConnector::from_config_and_store(config, lan_cfg, store)?;
        Ok(Self { connector })
    }
}

impl<R: DnsResolver, C: Clock> LanPqcClient<R, C> {
    /// Wraps an initialized [`LanPqcConnector`].
    #[must_use]
    pub const fn new(connector: LanPqcConnector<R, C>) -> Self {
        Self { connector }
    }

    /// Returns the underlying [`LanPqcConnector`].
    #[must_use]
    pub const fn connector(&self) -> &LanPqcConnector<R, C> {
        &self.connector
    }

    /// Opens an authenticated PQC TLS 1.3 connection to `request.peer_id`, sends the sanitized
    /// request (zero caller bearer passthrough, `INV-20` hop checks), and reads a non-redirect
    /// response (`FED-023..FED-027`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on hop/loop checks, egress denial, unknown/quarantined/drifted peer,
    /// TLS/attestation error, or HTTP redirect rejection.
    pub async fn send(
        &self,
        trust_store: &mut LanTrustStore,
        request: &LanPeerRequest,
    ) -> Result<(VerifiedLanPeer, LanPeerResponse), LanPqcError> {
        request.validate_for_hop(
            &self.connector.config.local_node_id,
            &request.peer_id,
            self.connector.config.max_hops,
        )?;
        let mut conn = Box::pin(self.connector.connect(
            trust_store,
            &request.peer_id,
            &request.endpoint_url,
        ))
        .await?;
        let resp = conn
            .send_http_request(
                request,
                &self.connector.config.local_node_id,
                self.connector.config.max_hops,
                self.connector.config.io_timeout,
            )
            .await?;
        Ok((conn.peer().clone(), resp))
    }

    /// Validates `endpoint_url` via [`EndpointUri`], sanitizes and validates `requests` for
    /// `INV-20` hop/loop rules, connects with `LanTrustStore` + RFC 10073 pinning + PQC TLS 1.3,
    /// pipelines all `GAPB` request frames, and returns correlated responses (`FED-028`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] before network I/O on invalid `EndpointUri`, hop/loop violations,
    /// duplicate `stream_id`s, or oversized frames, or on egress/pairing/TLS/attestation/I/O errors.
    pub async fn send_binary_pipelined(
        &self,
        trust_store: &mut LanTrustStore,
        peer_id: &str,
        endpoint_url: &str,
        requests: Vec<GapWireRequest>,
        max_frame_bytes: usize,
    ) -> Result<(VerifiedLanPeer, Vec<GapWireResponse>), LanPqcError> {
        validate_lan_endpoint_uri(endpoint_url)?;
        let prepared = prepare_pipelined_frames(
            requests,
            &self.connector.config.local_node_id,
            peer_id,
            self.connector.config.max_hops,
            max_frame_bytes,
        )?;
        let mut conn = Box::pin(self.connector.connect(trust_store, peer_id, endpoint_url)).await?;
        let responses = conn
            .send_prepared_pipelined(prepared, max_frame_bytes, self.connector.config.io_timeout)
            .await?;
        Ok((conn.peer().clone(), responses))
    }

    /// Validates `endpoint_url` via [`EndpointUri`], sanitizes every sub-request independently,
    /// connects with `LanTrustStore` + RFC 10073 pinning + PQC TLS 1.3, sends a single bounded
    /// [`GapWireBatchRequest`], and returns the correlated [`GapWireBatchResponse`]
    /// (`FED-028`, `FED-029`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] before network I/O on invalid `EndpointUri`, batch size cap,
    /// hop/loop violations, or oversized frame, or on egress/pairing/TLS/attestation/I/O errors.
    pub async fn send_binary_batch(
        &self,
        trust_store: &mut LanTrustStore,
        peer_id: &str,
        endpoint_url: &str,
        batch_id: u64,
        requests: Vec<GapWireRequest>,
        max_frame_bytes: usize,
    ) -> Result<(VerifiedLanPeer, GapWireBatchResponse), LanPqcError> {
        validate_lan_endpoint_uri(endpoint_url)?;
        let prepared = prepare_batch_frame(
            batch_id,
            requests,
            &self.connector.config.local_node_id,
            peer_id,
            self.connector.config.max_hops,
            max_frame_bytes,
        )?;
        let mut conn = Box::pin(self.connector.connect(trust_store, peer_id, endpoint_url)).await?;
        let batch_resp = conn
            .send_prepared_batch(prepared, max_frame_bytes, self.connector.config.io_timeout)
            .await?;
        Ok((conn.peer().clone(), batch_resp))
    }
}

/// Mutual PQC TLS 1.3 + RFC 10073 server acceptor for `lan+pqc://` peer endpoints (`FED-023`, `FED-024`, `SEC-112`).
pub struct LanPqcAcceptor {
    config: LanPqcConfig,
    tls_acceptor: TlsAcceptor,
    server_leaf_sha256: [u8; 32],
}

/// Server-side accepted stream paired with authenticated client peer identity.
pub struct LanPqcAcceptedStream {
    /// Authenticated TLS 1.3 stream ready to read/write HTTP or GAP frames.
    pub stream: tokio_rustls::server::TlsStream<TcpStream>,
    /// Verified client peer identity.
    pub remote_peer: VerifiedLanPeer,
}

impl LanPqcAcceptor {
    /// Builds a PQC TLS 1.3 server acceptor using `cert_chain` and `private_key` (`SEC-112`, `FED-023`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError::TlsHandshake`] if `cert_chain` is empty or TLS config fails.
    pub fn new(
        config: LanPqcConfig,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Self, LanPqcError> {
        let leaf_der = cert_chain.first().ok_or_else(|| {
            LanPqcError::TlsHandshake("empty server certificate chain".to_owned())
        })?;
        let server_leaf_sha256 = sha256(leaf_der.as_ref());
        let provider = Arc::new(gap_pqc_crypto_provider(config.pqc_mode));
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| LanPqcError::TlsHandshake(format!("TLS 1.3 provider failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| LanPqcError::TlsHandshake(format!("invalid server cert/key: {e}")))?;
        server_cfg.alpn_protocols = config.alpn_protocols.clone();
        Ok(Self {
            config,
            tls_acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            server_leaf_sha256,
        })
    }

    /// Accepts an incoming TCP stream, runs PQC TLS 1.3 handshake (`X25519MLKEM768` + 256-bit
    /// AEAD), performs mutual RFC 10073 channel-bound attestation, and verifies the client against
    /// `trust_store` (`FED-023`, `FED-024`, `SEC-112`).
    ///
    /// # Errors
    ///
    /// Returns [`LanPqcError`] on TLS error, non-PQ KEM under `Strict` mode, unknown/quarantined/
    /// drifted client key, or attestation failure.
    pub async fn accept(
        &self,
        tcp: TcpStream,
        trust_store: &mut LanTrustStore,
    ) -> Result<LanPqcAcceptedStream, LanPqcError> {
        let remote_addr = tcp
            .peer_addr()
            .map_err(|e| LanPqcError::Io(format!("accepted socket missing peer_addr: {e}")))?;
        let mut tls_stream =
            tokio::time::timeout(self.config.io_timeout, self.tls_acceptor.accept(tcp))
                .await
                .map_err(|_| {
                    LanPqcError::TlsHandshake("server TLS 1.3 handshake timed out".to_owned())
                })?
                .map_err(|e| {
                    LanPqcError::TlsHandshake(format!("server TLS 1.3 handshake error: {e}"))
                })?;

        let (tls_protocol, cipher_suite, key_exchange_group, alpn_protocol) = {
            let conn = tls_stream.get_ref().1;
            let proto = conn.protocol_version().ok_or_else(|| {
                LanPqcError::TlsHandshake("missing server TLS protocol version".to_owned())
            })?;
            if proto != ProtocolVersion::TLSv1_3 {
                return Err(LanPqcError::PolicyViolation(format!(
                    "refused non-TLS 1.3 client protocol {proto:?}"
                )));
            }
            let suite = conn
                .negotiated_cipher_suite()
                .ok_or_else(|| LanPqcError::TlsHandshake("missing cipher suite".to_owned()))?
                .suite();
            verify_256bit_aead(suite)?;
            let kex = conn.negotiated_key_exchange_group().map(|g| g.name());
            if self.config.pqc_mode == PqcTlsMode::StrictPqcOnly
                && kex != Some(NamedGroup::X25519MLKEM768)
            {
                return Err(LanPqcError::PolicyViolation(format!(
                    "Strict PQC server requires X25519MLKEM768, got {kex:?}"
                )));
            }
            (
                proto,
                suite,
                kex,
                conn.alpn_protocol().map(ToOwned::to_owned),
            )
        };

        let exporter = export_channel_binding(tls_stream.get_ref().1, &self.server_leaf_sha256)?;

        let client_attested = tokio::time::timeout(self.config.io_timeout, async {
            let client_frame = read_attest_frame(&mut tls_stream).await?;
            let attested = verify_attest_frame(
                &client_frame,
                ATTEST_ROLE_CLIENT,
                &exporter,
                &self.server_leaf_sha256,
            )?;
            Ok::<_, LanPqcError>(attested)
        })
        .await
        .map_err(|_| {
            LanPqcError::IdentityAttestation("client RFC 10073 read timed out".to_owned())
        })??;

        // Never mutate `trust_store` on an unauthenticated inbound handshake: an attacker claiming a
        // pinned `peer_id` with a bogus key must not be able to quarantine a legitimate peer (DoS).
        let verified_rec = trust_store.get(&client_attested.peer_id).ok_or_else(|| {
            LanPqcError::Pairing(PairingError::UnknownPeer(client_attested.peer_id.clone()))
        })?;
        match verified_rec.status {
            gap_core::snapshot::BranchStatus::Active => {}
            status @ (gap_core::snapshot::BranchStatus::Drift
            | gap_core::snapshot::BranchStatus::Quarantined) => {
                return Err(LanPqcError::Pairing(PairingError::PeerQuarantined {
                    peer_id: client_attested.peer_id.clone(),
                    status,
                }));
            }
            gap_core::snapshot::BranchStatus::Disabled => {
                return Err(LanPqcError::Pairing(PairingError::PeerDisabled(
                    client_attested.peer_id.clone(),
                )));
            }
        }
        let presented_fp = client_attested.public_key.fingerprint();
        let fp_match = verified_rec.fingerprint.ct_eq(&presented_fp);
        let pk_match = ct_eq(
            &verified_rec.public_key.to_bytes(),
            &client_attested.public_key.to_bytes(),
        );
        if !(fp_match && pk_match) {
            tracing::warn!(
                peer_id = %client_attested.peer_id,
                expected = %verified_rec.fingerprint,
                observed = %presented_fp,
                "rejected inbound LAN peer with mismatched RFC 10073 public key (trust store left unmodified)"
            );
            return Err(LanPqcError::IdentityAttestation(format!(
                "inbound LAN peer `{}` presented mismatched RFC 10073 public key",
                client_attested.peer_id
            )));
        }

        let server_frame = build_attest_frame(
            ATTEST_ROLE_SERVER,
            &self.config.local_node_id,
            &self.config.local_identity,
            &exporter,
            &self.server_leaf_sha256,
        )?;
        tokio::time::timeout(self.config.io_timeout, async {
            tls_stream
                .write_all(&server_frame)
                .await
                .map_err(|e| LanPqcError::Io(format!("failed sending server attestation: {e}")))?;
            tls_stream
                .flush()
                .await
                .map_err(|e| LanPqcError::Io(format!("failed flushing server attestation: {e}")))?;
            Ok::<_, LanPqcError>(())
        })
        .await
        .map_err(|_| LanPqcError::Io("server attestation flush timed out".to_owned()))??;

        Ok(LanPqcAcceptedStream {
            stream: tls_stream,
            remote_peer: VerifiedLanPeer {
                peer_id: verified_rec.peer_id.clone(),
                public_key: verified_rec.public_key.clone(),
                fingerprint: verified_rec.fingerprint,
                trust_tier: verified_rec.trust_tier,
                tls_protocol,
                cipher_suite,
                key_exchange_group,
                alpn_protocol,
                remote_addr,
            },
        })
    }
}

// Helper for `refresh_egress_policy` shouldn't exist on `EgressGuard` because `resolver` is private.
// Keep `LanPqcClient::refresh_egress_policy` removed or construct new client/connector cleanly.

/// TLS 1.3 leaf signature verifier for offline TOFU LAN peers (`FED-023`, `FED-024`).
///
/// Offline LAN peers do not require public CA chains (`WebPKI`); instead, this verifier proves the
/// peer possesses the TLS 1.3 leaf private key via `verify_tls13_signature`, refuses TLS 1.2, and
/// delegates peer identity trust to the exporter-bound RFC 10073 `ML-DSA-65 + Ed25519` handshake.
#[derive(Debug)]
struct LanPinnedLeafVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LanPinnedLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerMisbehaved(
            PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_pqc_tls13_client_config(config: &LanPqcConfig) -> Result<Arc<ClientConfig>, LanPqcError> {
    let provider = Arc::new(gap_pqc_crypto_provider(config.pqc_mode));
    let verifier = Arc::new(LanPinnedLeafVerifier {
        provider: Arc::clone(&provider),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| LanPqcError::TlsHandshake(format!("TLS 1.3 client provider failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = config.alpn_protocols.clone();
    Ok(Arc::new(cfg))
}

fn verify_256bit_aead(suite: CipherSuite) -> Result<(), LanPqcError> {
    if matches!(
        suite,
        CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    ) {
        return Ok(());
    }
    Err(LanPqcError::PolicyViolation(format!(
        "LAN PQC policy requires 256-bit TLS 1.3 AEAD cipher suite (`SEC-112`), got {suite:?}"
    )))
}

fn export_channel_binding(
    conn: &dyn ChannelExporter,
    leaf_sha256: &[u8; 32],
) -> Result<[u8; 32], LanPqcError> {
    conn.export_32(TLS_EXPORTER_LABEL, leaf_sha256)
}

trait ChannelExporter {
    fn export_32(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], LanPqcError>;
}

impl ChannelExporter for rustls::ClientConnection {
    fn export_32(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], LanPqcError> {
        self.export_keying_material([0_u8; 32], label, Some(context))
            .map_err(|e| LanPqcError::TlsHandshake(format!("TLS exporter failed: {e}")))
    }
}

impl ChannelExporter for rustls::ServerConnection {
    fn export_32(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], LanPqcError> {
        self.export_keying_material([0_u8; 32], label, Some(context))
            .map_err(|e| LanPqcError::TlsHandshake(format!("TLS exporter failed: {e}")))
    }
}

struct AttestedPeerFrame {
    peer_id: String,
    public_key: HybridPeerPublicKey,
}

fn build_attest_frame(
    role_tag: u8,
    local_node_id: &str,
    identity: &HybridPeerKeypair,
    exporter_binding: &[u8; 32],
    leaf_sha256: &[u8; 32],
) -> Result<Vec<u8>, LanPqcError> {
    let valid_id = validate_node_id(local_node_id)?;
    let id_bytes = valid_id.as_bytes();
    let id_len = u16::try_from(id_bytes.len())
        .map_err(|_| LanPqcError::IdentityAttestation("peer_id exceeds 65535 bytes".to_owned()))?;
    let pk = identity
        .public_key()
        .map_err(|e| LanPqcError::IdentityAttestation(e.to_string()))?;
    let pk_bytes = pk.to_bytes();

    let full_nonce =
        generate_pairing_nonce().map_err(|e| LanPqcError::IdentityAttestation(e.to_string()))?;
    let mut nonce = [0_u8; ATTEST_NONCE_LEN];
    nonce.copy_from_slice(&full_nonce[..ATTEST_NONCE_LEN]);

    let transcript = attest_transcript(role_tag, id_bytes, exporter_binding, leaf_sha256, &nonce);
    let sig = identity
        .sign_with_context(RFC10073_ATTEST_CONTEXT, &transcript)
        .map_err(|e| LanPqcError::IdentityAttestation(e.to_string()))?;
    let sig_bytes = sig.to_bytes();

    let body_len = 1 + 2 + id_bytes.len() + pk_bytes.len() + ATTEST_NONCE_LEN + sig_bytes.len();
    let total_len = 4 + 4 + body_len;
    if total_len > MAX_ATTEST_FRAME_BYTES {
        return Err(LanPqcError::IdentityAttestation(
            "attestation frame exceeds maximum size".to_owned(),
        ));
    }
    let body_len_u32 = u32::try_from(body_len)
        .map_err(|_| LanPqcError::IdentityAttestation("frame length overflow".to_owned()))?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(ATTEST_FRAME_MAGIC);
    frame.extend_from_slice(&body_len_u32.to_be_bytes());
    frame.push(role_tag);
    frame.extend_from_slice(&id_len.to_be_bytes());
    frame.extend_from_slice(id_bytes);
    frame.extend_from_slice(&pk_bytes);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&sig_bytes);
    Ok(frame)
}

async fn read_attest_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, LanPqcError> {
    let mut header = [0_u8; 8];
    stream.read_exact(&mut header).await.map_err(|e| {
        LanPqcError::IdentityAttestation(format!("attestation header read failed: {e}"))
    })?;
    if &header[..4] != ATTEST_FRAME_MAGIC {
        return Err(LanPqcError::IdentityAttestation(
            "invalid attestation magic header".to_owned(),
        ));
    }
    let body_len = usize::try_from(u32::from_be_bytes([
        header[4], header[5], header[6], header[7],
    ]))
    .map_err(|_| LanPqcError::IdentityAttestation("frame length overflow".to_owned()))?;
    let min_body = 1 + 2 + 1 + HYBRID_PEER_PK_LEN + ATTEST_NONCE_LEN + HYBRID_PEER_SIG_LEN;
    if body_len < min_body || 8 + body_len > MAX_ATTEST_FRAME_BYTES {
        return Err(LanPqcError::IdentityAttestation(format!(
            "attestation frame length {body_len} out of bounds"
        )));
    }
    let mut body = vec![0_u8; body_len];
    stream.read_exact(&mut body).await.map_err(|e| {
        LanPqcError::IdentityAttestation(format!("attestation payload read failed: {e}"))
    })?;
    Ok(body)
}

fn verify_attest_frame(
    body: &[u8],
    expected_role_tag: u8,
    exporter_binding: &[u8; 32],
    leaf_sha256: &[u8; 32],
) -> Result<AttestedPeerFrame, LanPqcError> {
    if body.len() < 3 {
        return Err(LanPqcError::IdentityAttestation(
            "truncated attestation frame".to_owned(),
        ));
    }
    let role_tag = body[0];
    if role_tag != expected_role_tag {
        return Err(LanPqcError::IdentityAttestation(format!(
            "unexpected attestation role tag {role_tag:#x}"
        )));
    }
    let id_len = usize::from(u16::from_be_bytes([body[1], body[2]]));
    let expected_total = 3 + id_len + HYBRID_PEER_PK_LEN + ATTEST_NONCE_LEN + HYBRID_PEER_SIG_LEN;
    if body.len() != expected_total {
        return Err(LanPqcError::IdentityAttestation(
            "malformed attestation frame length".to_owned(),
        ));
    }
    let mut pos = 3;
    let id_slice = &body[pos..pos + id_len];
    pos += id_len;
    let peer_id_str = std::str::from_utf8(id_slice)
        .map_err(|_| LanPqcError::IdentityAttestation("peer_id is not UTF-8".to_owned()))?;
    let peer_id = validate_node_id(peer_id_str)?;

    let pk = HybridPeerPublicKey::from_bytes(&body[pos..pos + HYBRID_PEER_PK_LEN])
        .map_err(|e| LanPqcError::IdentityAttestation(e.to_string()))?;
    pos += HYBRID_PEER_PK_LEN;

    let nonce = &body[pos..pos + ATTEST_NONCE_LEN];
    pos += ATTEST_NONCE_LEN;

    let sig = HybridPeerSignature::from_bytes(&body[pos..pos + HYBRID_PEER_SIG_LEN])
        .map_err(|e| LanPqcError::IdentityAttestation(e.to_string()))?;

    let transcript = attest_transcript(
        role_tag,
        peer_id.as_bytes(),
        exporter_binding,
        leaf_sha256,
        nonce,
    );
    pk.verify_with_context(RFC10073_ATTEST_CONTEXT, &transcript, &sig)
        .map_err(|e| LanPqcError::IdentityAttestation(format!("RFC 10073 verify failed: {e}")))?;

    Ok(AttestedPeerFrame {
        peer_id,
        public_key: pk,
    })
}

fn attest_transcript(
    role_tag: u8,
    peer_id: &[u8],
    exporter_binding: &[u8; 32],
    leaf_sha256: &[u8; 32],
    nonce: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 2 + peer_id.len() + 32 + 32 + nonce.len());
    out.push(role_tag);
    let len_u16 = u16::try_from(peer_id.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(peer_id);
    out.extend_from_slice(exporter_binding);
    out.extend_from_slice(leaf_sha256);
    out.extend_from_slice(nonce);
    out
}

fn encode_http_request(
    request: &LanPeerRequest,
    host_header: &str,
    path_and_query: &str,
    local_node_id: &str,
    trace_path: &[String],
    hop_count: usize,
    sanitized_headers: &[(String, String)],
) -> Result<Vec<u8>, LanPqcError> {
    if has_crlf_or_ctl(host_header) || has_crlf_or_ctl(path_and_query) {
        return Err(LanPqcError::PolicyViolation(
            "invalid control characters in LAN target host/path".to_owned(),
        ));
    }
    if request.body.len() > MAX_HTTP_BODY_BYTES {
        return Err(LanPqcError::PolicyViolation(
            "LAN request body exceeds 4 MiB limit".to_owned(),
        ));
    }
    let trace_joined = trace_path.join(",");
    if has_crlf_or_ctl(&trace_joined) {
        return Err(LanPqcError::PolicyViolation(
            "invalid trace_path node character".to_owned(),
        ));
    }

    let mut raw = String::new();
    raw.push_str(&format!(
        "{} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Length: {}\r\n",
        request.method.trim(),
        request.body.len()
    ));
    raw.push_str(&format!("x-gap-peer-id: {local_node_id}\r\n"));
    raw.push_str(&format!("x-gap-trace-path: {trace_joined}\r\n"));
    raw.push_str(&format!("x-gap-hop-count: {hop_count}\r\n"));

    let mut reserved_seen: HashSet<&str> = [
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "x-gap-peer-id",
        "x-gap-trace-path",
        "x-gap-hop-count",
    ]
    .into_iter()
    .collect();
    for (k, v) in sanitized_headers {
        if !reserved_seen.insert(k.as_str()) {
            continue;
        }
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");

    let mut out = raw.into_bytes();
    out.extend_from_slice(&request.body);
    Ok(out)
}

async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<LanPeerResponse, LanPqcError> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = Vec::new();
    loop {
        let mut line = String::new();
        let remaining_cap = MAX_HTTP_HEADER_BYTES.saturating_sub(header_bytes.len());
        let mut limited = (&mut reader).take((remaining_cap + 1) as u64);
        let n = limited
            .read_line(&mut line)
            .await
            .map_err(|e| LanPqcError::Io(format!("reading HTTP response header failed: {e}")))?;
        if n == 0 {
            return Err(LanPqcError::Io(
                "peer closed connection before finishing HTTP response headers".to_owned(),
            ));
        }
        if header_bytes.len() + n > MAX_HTTP_HEADER_BYTES {
            return Err(LanPqcError::PolicyViolation(
                "peer HTTP response headers exceed 32 KiB limit".to_owned(),
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_bytes.extend_from_slice(line.as_bytes());
    }

    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|_| LanPqcError::Io("HTTP response headers are not valid UTF-8".to_owned()))?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| LanPqcError::Io("empty HTTP response status line".to_owned()))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(LanPqcError::Io(format!(
            "unsupported HTTP response protocol `{proto}`"
        )));
    }
    let status_str = parts
        .next()
        .ok_or_else(|| LanPqcError::Io("missing HTTP status code".to_owned()))?;
    let status: u16 = status_str
        .parse()
        .map_err(|_| LanPqcError::Io(format!("invalid HTTP status `{status_str}`")))?;

    if (300..=399).contains(&status) {
        return Err(LanPqcError::EgressDenied(EgressError::TooManyRedirects {
            limit: 0,
        }));
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(LanPqcError::Io(
                "malformed HTTP response header line".to_owned(),
            ));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_owned();
        if key == "content-length" {
            if content_length.is_some() {
                return Err(LanPqcError::Io(
                    "duplicate Content-Length header in LAN HTTP response".to_owned(),
                ));
            }
            let parsed_len: usize = val
                .parse()
                .map_err(|_| LanPqcError::Io(format!("invalid Content-Length `{val}`")))?;
            if parsed_len > MAX_HTTP_BODY_BYTES {
                return Err(LanPqcError::PolicyViolation(
                    "peer HTTP Content-Length exceeds 4 MiB limit".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        } else if key == "transfer-encoding" {
            return Err(LanPqcError::Io(
                "unsupported Transfer-Encoding header in LAN HTTP response".to_owned(),
            ));
        } else if key == "location" && (300..400).contains(&status) {
            return Err(LanPqcError::EgressDenied(EgressError::TooManyRedirects {
                limit: 0,
            }));
        }
        headers.push((key, val));
    }

    let body =
        match content_length {
            Some(len) => {
                let mut buf = vec![0_u8; len];
                reader.read_exact(&mut buf).await.map_err(|e| {
                    LanPqcError::Io(format!("reading HTTP response body failed: {e}"))
                })?;
                buf
            }
            None => {
                let mut buf = Vec::new();
                let mut limited = reader.take((MAX_HTTP_BODY_BYTES + 1) as u64);
                limited.read_to_end(&mut buf).await.map_err(|e| {
                    LanPqcError::Io(format!("reading HTTP response body failed: {e}"))
                })?;
                if buf.len() > MAX_HTTP_BODY_BYTES {
                    return Err(LanPqcError::PolicyViolation(
                        "peer HTTP response body exceeds 4 MiB limit".to_owned(),
                    ));
                }
                buf
            }
        };

    Ok(LanPeerResponse {
        status,
        headers,
        body,
    })
}

fn validate_node_id(raw: &str) -> Result<String, LanPqcError> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 63
        && trimmed.as_bytes()[0].is_ascii_alphanumeric()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !trimmed.contains("..");
    if !valid {
        return Err(LanPqcError::PolicyViolation(format!(
            "invalid LAN node/peer identifier `{raw}`"
        )));
    }
    Ok(trimmed.to_owned())
}

fn has_crlf_or_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

const fn effective_lan_frame_cap(max_frame_bytes: usize) -> usize {
    if max_frame_bytes < MAX_HTTP_BODY_BYTES {
        max_frame_bytes
    } else {
        MAX_HTTP_BODY_BYTES
    }
}

fn map_wire_frame_error(err: WireFrameError) -> LanPqcError {
    match err {
        WireFrameError::FrameTooLarge { .. } => LanPqcError::PolicyViolation(err.to_string()),
        other => LanPqcError::Io(other.to_string()),
    }
}

fn validate_lan_endpoint_uri(endpoint_url: &str) -> Result<EndpointUri, LanPqcError> {
    let parsed = EndpointUri::parse(endpoint_url)
        .map_err(|err| LanPqcError::PolicyViolation(format!("invalid endpoint URI: {err}")))?;
    if !matches!(
        parsed.scheme(),
        EndpointScheme::LanPqc | EndpointScheme::Https | EndpointScheme::H3
    ) {
        return Err(LanPqcError::PolicyViolation(format!(
            "unsupported LAN endpoint scheme `{}` (expected lan+pqc, https, or h3)",
            parsed.scheme()
        )));
    }
    Ok(parsed)
}

fn is_spoofed_wire_origin_header(lower_key: &str) -> bool {
    let norm = lower_key.replace('-', "_");
    matches!(
        norm.as_str(),
        "transport_origin"
            | "transport_uid"
            | "transport_fingerprint"
            | "x_transport_origin"
            | "x_transport_uid"
            | "x_transport_fingerprint"
            | "gap_transport_origin"
            | "gap_transport_uid"
            | "gap_transport_fingerprint"
            | "x_gap_transport_origin"
            | "x_gap_transport_uid"
            | "x_gap_transport_fingerprint"
            | "peer_uid"
    )
}

fn extract_hop_and_trace(headers: &[GapWireHeader]) -> Result<(usize, Vec<String>), LanPqcError> {
    let mut hop_count: Option<usize> = None;
    let mut trace_path: Vec<String> = Vec::new();
    let mut via_path: Vec<String> = Vec::new();

    for hdr in headers {
        let key_trim = hdr.key.trim();
        if key_trim.eq_ignore_ascii_case("x-gap-hop-count")
            || key_trim.eq_ignore_ascii_case("x-gap-hop")
        {
            if has_crlf_or_ctl(&hdr.value) {
                return Err(LanPqcError::PolicyViolation(
                    "invalid control character in hop count header".to_owned(),
                ));
            }
            let parsed = hdr.value.trim().parse::<usize>().map_err(|_| {
                LanPqcError::PolicyViolation("invalid x-gap-hop-count header".to_owned())
            })?;
            if key_trim.eq_ignore_ascii_case("x-gap-hop-count") && hop_count.is_some() {
                return Err(LanPqcError::PolicyViolation(
                    "duplicate x-gap-hop-count header".to_owned(),
                ));
            }
            hop_count = Some(hop_count.map_or(parsed, |prev| prev.max(parsed)));
        } else if key_trim.eq_ignore_ascii_case("x-gap-trace-path") {
            if has_crlf_or_ctl(&hdr.value) {
                return Err(LanPqcError::PolicyViolation(
                    "invalid control character in x-gap-trace-path header".to_owned(),
                ));
            }
            for part in hdr
                .value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                trace_path.push(part.to_owned());
            }
        } else if key_trim.eq_ignore_ascii_case("x-gap-via") {
            if has_crlf_or_ctl(&hdr.value) {
                return Err(LanPqcError::PolicyViolation(
                    "invalid control character in x-gap-via header".to_owned(),
                ));
            }
            for part in hdr
                .value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                via_path.push(part.to_owned());
            }
        }
    }

    if trace_path.is_empty() && !via_path.is_empty() {
        trace_path = via_path;
    }

    Ok((hop_count.unwrap_or(0), trace_path))
}

fn prepare_sanitized_wire_request(
    mut request: GapWireRequest,
    local_node_id: &str,
    target_peer_id: &str,
    max_hops: usize,
) -> Result<GapWireRequest, LanPqcError> {
    let (_, trace_path) = extract_hop_and_trace(&request.headers)?;
    if local_node_id == target_peer_id || trace_path.iter().any(|n| n == target_peer_id) {
        return Err(LanPqcError::LoopDetected {
            node_id: target_peer_id.to_owned(),
            trace_path,
        });
    }
    request.headers = sanitize_wire_request_headers(&request, local_node_id, max_hops)?;
    Ok(request)
}

fn sanitize_wire_frame_outbound(
    frame: &GapWireFrame,
    local_node_id: &str,
    target_peer_id: &str,
    max_hops: usize,
) -> Result<GapWireFrame, LanPqcError> {
    let sanitized_payload = match frame.payload.as_ref() {
        Some(Payload::Request(req)) => Some(Payload::Request(prepare_sanitized_wire_request(
            req.clone(),
            local_node_id,
            target_peer_id,
            max_hops,
        )?)),
        Some(Payload::BatchRequest(batch)) => {
            if batch.requests.len() > MAX_LAN_WIRE_BATCH {
                return Err(LanPqcError::PolicyViolation(format!(
                    "LAN binary batch exceeds maximum {} requests (got {})",
                    MAX_LAN_WIRE_BATCH,
                    batch.requests.len()
                )));
            }
            let mut sanitized_reqs = Vec::with_capacity(batch.requests.len());
            for req in &batch.requests {
                sanitized_reqs.push(prepare_sanitized_wire_request(
                    req.clone(),
                    local_node_id,
                    target_peer_id,
                    max_hops,
                )?);
            }
            Some(Payload::BatchRequest(GapWireBatchRequest {
                batch_id: batch.batch_id,
                requests: sanitized_reqs,
            }))
        }
        other => other.cloned(),
    };
    Ok(GapWireFrame {
        payload: sanitized_payload,
    })
}

struct PreparedPipeline {
    stream_index: HashMap<u64, usize>,
    wire_bytes: Bytes,
}

fn prepare_pipelined_frames(
    requests: Vec<GapWireRequest>,
    local_node_id: &str,
    target_peer_id: &str,
    max_hops: usize,
    max_frame_bytes: usize,
) -> Result<PreparedPipeline, LanPqcError> {
    let cap = effective_lan_frame_cap(max_frame_bytes);
    let mut stream_index = HashMap::with_capacity(requests.len());
    let mut frames = Vec::with_capacity(requests.len());
    let mut total_bytes = 0usize;

    for (idx, req) in requests.into_iter().enumerate() {
        if stream_index.insert(req.stream_id, idx).is_some() {
            return Err(LanPqcError::PolicyViolation(format!(
                "duplicate stream_id {} in pipelined GAPB requests",
                req.stream_id
            )));
        }
        let clean_req =
            prepare_sanitized_wire_request(req, local_node_id, target_peer_id, max_hops)?;
        let encoded = encode_frame(
            &GapWireFrame {
                payload: Some(Payload::Request(clean_req)),
            },
            cap,
        )
        .map_err(map_wire_frame_error)?;
        total_bytes = total_bytes.saturating_add(encoded.len());
        frames.push(encoded);
    }

    let mut wire_bytes = BytesMut::with_capacity(total_bytes);
    for chunk in frames {
        wire_bytes.put_slice(&chunk);
    }

    Ok(PreparedPipeline {
        stream_index,
        wire_bytes: wire_bytes.freeze(),
    })
}

struct PreparedBatch {
    batch_id: u64,
    expected_len: usize,
    wire_bytes: Bytes,
}

fn prepare_batch_frame(
    batch_id: u64,
    requests: Vec<GapWireRequest>,
    local_node_id: &str,
    target_peer_id: &str,
    max_hops: usize,
    max_frame_bytes: usize,
) -> Result<PreparedBatch, LanPqcError> {
    if requests.len() > MAX_LAN_WIRE_BATCH {
        return Err(LanPqcError::PolicyViolation(format!(
            "LAN binary batch exceeds maximum {} requests (got {})",
            MAX_LAN_WIRE_BATCH,
            requests.len()
        )));
    }
    let cap = effective_lan_frame_cap(max_frame_bytes);
    let expected_len = requests.len();
    let mut clean_requests = Vec::with_capacity(expected_len);
    for req in requests {
        clean_requests.push(prepare_sanitized_wire_request(
            req,
            local_node_id,
            target_peer_id,
            max_hops,
        )?);
    }
    let wire_bytes = encode_frame(
        &GapWireFrame {
            payload: Some(Payload::BatchRequest(GapWireBatchRequest {
                batch_id,
                requests: clean_requests,
            })),
        },
        cap,
    )
    .map_err(map_wire_frame_error)?;

    Ok(PreparedBatch {
        batch_id,
        expected_len,
        wire_bytes,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use gap_core::clock::{ManualClock, Timestamp};
    use gap_core::snapshot::BranchStatus;
    use gap_sec::egress::BlockedIpReason;
    use gap_sec::pairing::{SasConfirmation, SasPairingRequest, derive_sas};
    use tokio::net::TcpListener;

    use super::*;

    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 0700 tempdir");
            }
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn generate_test_server_cert(
        san_ip: &str,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec![san_ip.to_owned()])
            .expect("generate rcgen self-signed cert");
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("private key der");
        (vec![cert_der], key_der)
    }

    struct TestNodes {
        client_kp: Arc<HybridPeerKeypair>,
        server_kp: Arc<HybridPeerKeypair>,
        client_store: LanTrustStore,
        server_store: LanTrustStore,
        store_path: PathBuf,
        _temp_dir: TempDir,
    }

    fn setup_paired_nodes(server_ip: IpAddr, server_port: u16, store_on_disk: bool) -> TestNodes {
        let temp_dir = TempDir::new("gap-lan-peer-test");
        let store_path = temp_dir.path().join("client-peers.json");

        let client_kp =
            Arc::new(HybridPeerKeypair::from_seed([0xa1; 32]).expect("client identity"));
        let server_kp =
            Arc::new(HybridPeerKeypair::from_seed([0xa2; 32]).expect("server identity"));
        let client_pk = client_kp.public_key().expect("client pk");
        let server_pk = server_kp.public_key().expect("server pk");
        let nonce = [0x55; 32];
        let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");

        let sas = derive_sas(&client_pk, &server_pk, &nonce).expect("sas");

        let mut client_store = if store_on_disk {
            LanTrustStore::open(&store_path).expect("open disk trust store")
        } else {
            LanTrustStore::new_in_memory()
        };
        let endpoint = format!("lan+pqc://{server_ip}:{server_port}");
        client_store
            .pair_with_sas(
                SasPairingRequest {
                    peer_id: "peer-server",
                    endpoint: &endpoint,
                    pinned_ip: Some(server_ip),
                    local_pk: &client_pk,
                    remote_pk: &server_pk,
                    nonce: &nonce,
                    confirmation: SasConfirmation::Digits(sas.digits.clone()),
                },
                now,
            )
            .expect("client pairs server");

        let mut server_store = LanTrustStore::new_in_memory();
        server_store
            .pair_with_sas(
                SasPairingRequest {
                    peer_id: "peer-client",
                    endpoint: "lan+pqc://127.0.0.1:9444",
                    pinned_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    local_pk: &server_pk,
                    remote_pk: &client_pk,
                    nonce: &nonce,
                    confirmation: SasConfirmation::Mnemonic(sas.mnemonic),
                },
                now,
            )
            .expect("server pairs client");

        TestNodes {
            client_kp,
            server_kp,
            client_store,
            server_store,
            store_path,
            _temp_dir: temp_dir,
        }
    }

    // spec: FED-023, FED-024, FED-026, FED-027, SEC-112, SEC-113
    #[tokio::test]
    async fn lan_pqc_client_connects_over_x25519mlkem768_verifies_rfc10073_and_strips_bearer() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut nodes = setup_paired_nodes(addr.ip(), addr.port(), false);

        let (certs, key) = generate_test_server_cert("127.0.0.1");
        let server_cfg =
            LanPqcConfig::new("peer-server", Arc::clone(&nodes.server_kp)).expect("server cfg");
        let acceptor = LanPqcAcceptor::new(server_cfg, certs, key).expect("acceptor");
        let mut server_store = nodes.server_store.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut accepted = acceptor
                .accept(tcp, &mut server_store)
                .await
                .expect("accept PQC LAN connection");
            assert_eq!(accepted.remote_peer.peer_id, "peer-client");
            assert_eq!(accepted.remote_peer.tls_protocol, ProtocolVersion::TLSv1_3);
            assert_eq!(
                accepted.remote_peer.key_exchange_group,
                Some(NamedGroup::X25519MLKEM768)
            );

            // Read raw HTTP request bytes and verify NO caller Authorization/Bearer token leaked!
            let mut req_buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            loop {
                let n = accepted
                    .stream
                    .read(&mut tmp)
                    .await
                    .expect("read server request");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.ends_with(b"ping") {
                    break;
                }
            }
            let req_str = String::from_utf8(req_buf).expect("utf8 http req");
            let lower_req = req_str.to_ascii_lowercase();
            assert!(!lower_req.contains("authorization:"));
            assert!(!lower_req.contains("super-secret-caller-jwt"));
            assert!(!lower_req.contains("x-api-key:"));
            assert!(!lower_req.contains("cookie:"));
            assert!(lower_req.contains("x-gap-peer-id: peer-client"));
            assert!(lower_req.contains("x-gap-trace-path: peer-client"));
            assert!(lower_req.contains("x-gap-hop-count: 1"));
            assert!(lower_req.contains("x-custom-meta: safe-value"));

            accepted
                .stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .await
                .expect("write response");
            accepted.stream.flush().await.expect("flush response");
        });

        let egress_policy =
            EgressPolicy::for_offline_lan(true, ["127.0.0.0/8"], [IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .expect("egress policy");
        let client_cfg =
            LanPqcConfig::new("peer-client", Arc::clone(&nodes.client_kp)).expect("client cfg");
        let connector = LanPqcConnector::new(
            client_cfg,
            EgressGuard::new(egress_policy),
            ManualClock::new(1_700_000_010_000),
        )
        .expect("connector");
        let client = LanPqcClient::new(connector);

        let mut req = LanPeerRequest::post(
            "peer-server",
            format!("lan+pqc://127.0.0.1:{}/gap/v1/query", addr.port()),
            b"ping".to_vec(),
        );
        req.headers = vec![
            (
                "Authorization".to_owned(),
                "Bearer super-secret-caller-jwt".to_owned(),
            ),
            ("Cookie".to_owned(), "session=leaked".to_owned()),
            ("X-API-Key".to_owned(), "secret-api-key".to_owned()),
            ("X-Custom-Meta".to_owned(), "safe-value".to_owned()),
        ];

        let (verified_peer, resp) = client
            .send(&mut nodes.client_store, &req)
            .await
            .expect("client RPC over PQC LAN succeeds");

        assert_eq!(verified_peer.peer_id, "peer-server");
        assert_eq!(verified_peer.trust_tier, TrustTier::T2);
        assert_eq!(verified_peer.tls_protocol, ProtocolVersion::TLSv1_3);
        assert_eq!(
            verified_peer.key_exchange_group,
            Some(NamedGroup::X25519MLKEM768)
        );
        assert!(matches!(
            verified_peer.cipher_suite,
            CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"pong");

        server_task.await.expect("server task clean");
    }

    // spec: FED-024, INV-08
    #[tokio::test]
    async fn lan_pqc_connector_rejects_identity_drift_and_quarantines_peer_on_disk() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut nodes = setup_paired_nodes(addr.ip(), addr.port(), true);
        let impostor_kp =
            Arc::new(HybridPeerKeypair::from_seed([0xee; 32]).expect("impostor identity"));
        let expected_fp = nodes.server_kp.fingerprint().expect("expected fp");
        let impostor_fp = impostor_kp.fingerprint().expect("impostor fp");

        let (certs, key) = generate_test_server_cert("127.0.0.1");
        let impostor_cfg =
            LanPqcConfig::new("peer-server", impostor_kp).expect("impostor server cfg");
        let acceptor = LanPqcAcceptor::new(impostor_cfg, certs, key).expect("acceptor");
        let mut server_store = nodes.server_store.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let _ = acceptor.accept(tcp, &mut server_store).await;
        });

        let egress_policy =
            EgressPolicy::for_offline_lan(true, ["127.0.0.0/8"], [IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .expect("egress policy");
        let client_cfg =
            LanPqcConfig::new("peer-client", Arc::clone(&nodes.client_kp)).expect("client cfg");
        let connector = LanPqcConnector::new(
            client_cfg,
            EgressGuard::new(egress_policy),
            ManualClock::new(1_700_000_020_000),
        )
        .expect("connector");

        let err = connector
            .connect(
                &mut nodes.client_store,
                "peer-server",
                &format!("lan+pqc://127.0.0.1:{}/rpc", addr.port()),
            )
            .await
            .err()
            .expect("impostor hybrid identity must trigger drift failure");

        assert!(matches!(
            err,
            LanPqcError::FingerprintDrift {
                ref peer_id,
                expected,
                observed,
            } if peer_id == "peer-server" && expected == expected_fp && observed == impostor_fp
        ));
        assert_eq!(err.into_gap_error().code(), ErrorCode::BranchDrift);

        // Reload disk store and verify DRIFT quarantine was atomically persisted!
        let reloaded = LanTrustStore::load(&nodes.store_path).expect("reload trust store");
        let drifted = reloaded.get("peer-server").expect("peer record");
        assert_eq!(drifted.status, BranchStatus::Drift);
        assert_eq!(drifted.trust_tier, TrustTier::T2);
    }

    // spec: FED-026, FED-027, INV-20
    #[tokio::test]
    async fn lan_pqc_client_blocks_redirects_revoked_peers_egress_imds_and_hop_loops() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut nodes = setup_paired_nodes(addr.ip(), addr.port(), false);

        let (certs, key) = generate_test_server_cert("127.0.0.1");
        let server_cfg =
            LanPqcConfig::new("peer-server", Arc::clone(&nodes.server_kp)).expect("server cfg");
        let acceptor = LanPqcAcceptor::new(server_cfg, certs, key).expect("acceptor");
        let mut server_store = nodes.server_store.clone();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut accepted = acceptor
                .accept(tcp, &mut server_store)
                .await
                .expect("accept");
            let mut sink = [0_u8; 1024];
            let _ = accepted.stream.read(&mut sink).await;
            accepted
                .stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .expect("write 302");
            let _ = accepted.stream.flush().await;
        });

        let egress_policy =
            EgressPolicy::for_offline_lan(true, ["127.0.0.0/8"], [IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .expect("egress policy");
        let client_cfg =
            LanPqcConfig::new("peer-client", Arc::clone(&nodes.client_kp)).expect("client cfg");
        let connector = LanPqcConnector::new(
            client_cfg,
            EgressGuard::new(egress_policy),
            ManualClock::new(1_700_000_030_000),
        )
        .expect("connector");
        let client = LanPqcClient::new(connector);

        // 1. Server HTTP 302 redirect MUST fail closed (`FED-026`).
        let redirect_req = LanPeerRequest::post(
            "peer-server",
            format!("lan+pqc://127.0.0.1:{}/rpc", addr.port()),
            b"hi".to_vec(),
        );
        let redir_err = client
            .send(&mut nodes.client_store, &redirect_req)
            .await
            .expect_err("HTTP redirect rejected");
        assert!(matches!(
            redir_err,
            LanPqcError::EgressDenied(EgressError::TooManyRedirects { limit: 0 })
        ));

        // 2. INV-20 loop detection & hop limit enforcement fail BEFORE network I/O.
        let mut loop_req = redirect_req.clone();
        loop_req.trace_path = vec!["node-x".to_owned(), "peer-client".to_owned()];
        assert!(matches!(
            client.send(&mut nodes.client_store, &loop_req).await,
            Err(LanPqcError::LoopDetected { .. })
        ));

        let mut hop_req = redirect_req.clone();
        hop_req.hop_count = usize::from(DEFAULT_MAX_HOPS);
        assert!(matches!(
            client.send(&mut nodes.client_store, &hop_req).await,
            Err(LanPqcError::HopLimitExceeded {
                hops: 4,
                max_hops: 4
            })
        ));

        // 3. EgressGuard blocks IMDS even when targeting an active paired peer (`FED-026`).
        let imds_req = LanPeerRequest::post(
            "peer-server",
            "lan+pqc://169.254.169.254:9444/latest/meta-data/",
            vec![],
        );
        assert!(matches!(
            client.send(&mut nodes.client_store, &imds_req).await,
            Err(LanPqcError::EgressDenied(EgressError::BlockedIp {
                reason: BlockedIpReason::CloudMetadata,
                ..
            }))
        ));

        // 4. Revoked peer immediately refuses outbound dial (`FED-027`).
        nodes
            .client_store
            .revoke("peer-server")
            .expect("revoke peer-server");
        assert!(matches!(
            client.send(&mut nodes.client_store, &redirect_req).await,
            Err(LanPqcError::Pairing(PairingError::UnknownPeer(_)))
        ));
    }

    // spec: FED-024, INV-08
    #[tokio::test]
    async fn lan_pqc_acceptor_rejects_mismatched_inbound_key_without_quarantining_peer() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let nodes = setup_paired_nodes(addr.ip(), addr.port(), false);
        let impostor_client_kp =
            Arc::new(HybridPeerKeypair::from_seed([0xdd; 32]).expect("impostor client kp"));

        let (certs, key) = generate_test_server_cert("127.0.0.1");
        let server_cfg =
            LanPqcConfig::new("peer-server", Arc::clone(&nodes.server_kp)).expect("server cfg");
        let acceptor = LanPqcAcceptor::new(server_cfg, certs, key).expect("acceptor");
        let mut server_store = nodes.server_store.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let err = acceptor
                .accept(tcp, &mut server_store)
                .await
                .err()
                .expect("mismatched inbound peer key must fail closed");
            assert!(
                matches!(err, LanPqcError::IdentityAttestation(_)),
                "expected auth error, got {err:?}"
            );
            assert_eq!(err.into_gap_error().code(), ErrorCode::Unauthenticated);
            // Pinned legitimate peer MUST remain Active (no unauthenticated quarantine DoS).
            let rec = server_store
                .get("peer-client")
                .expect("peer-client stays in store");
            assert_eq!(rec.status, BranchStatus::Active);
        });

        let egress_policy =
            EgressPolicy::for_offline_lan(true, ["127.0.0.0/8"], [IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .expect("egress policy");
        let client_cfg = LanPqcConfig::new("peer-client", impostor_client_kp).expect("client cfg");
        let connector = LanPqcConnector::new(
            client_cfg,
            EgressGuard::new(egress_policy),
            ManualClock::new(1_700_000_040_000),
        )
        .expect("connector");
        let mut client_store = nodes.client_store.clone();
        let _ = connector
            .connect(
                &mut client_store,
                "peer-server",
                &format!("lan+pqc://127.0.0.1:{}/rpc", addr.port()),
            )
            .await;

        server_task.await.expect("server task clean");
    }

    // spec: FED-027, FED-026
    #[tokio::test]
    async fn read_http_response_caps_headers_and_rejects_smuggling_headers() {
        // Newline-free stream exceeding MAX_HTTP_HEADER_BYTES fails closed cleanly.
        let mut endless = vec![b'A'; MAX_HTTP_HEADER_BYTES + 128];
        let mut cursor = std::io::Cursor::new(&mut endless[..]);
        let err = read_http_response(&mut cursor)
            .await
            .expect_err("oversized newline-free header must fail");
        assert!(matches!(err, LanPqcError::PolicyViolation(_)));

        // Duplicate Content-Length rejected.
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi";
        let mut dup_cursor = std::io::Cursor::new(&dup_cl[..]);
        assert!(matches!(
            read_http_response(&mut dup_cursor).await,
            Err(LanPqcError::Io(ref msg)) if msg.contains("duplicate Content-Length")
        ));

        // Transfer-Encoding rejected.
        let te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut te_cursor = std::io::Cursor::new(&te[..]);
        assert!(matches!(
            read_http_response(&mut te_cursor).await,
            Err(LanPqcError::Io(ref msg)) if msg.contains("Transfer-Encoding")
        ));
    }

    // spec: FED-027
    #[test]
    fn sanitize_outbound_headers_validates_tchar_and_strips_expanded_credentials() {
        let input = vec![
            ("X-Valid_Header.1".to_owned(), "ok".to_owned()),
            ("bad header".to_owned(), "nope".to_owned()),
            ("bad:colon".to_owned(), "nope".to_owned()),
            (" X-Padded".to_owned(), "nope".to_owned()),
            ("x-access-token".to_owned(), "s1".to_owned()),
            ("x-refresh-token".to_owned(), "s2".to_owned()),
            ("x-id-token".to_owned(), "s3".to_owned()),
            ("x-client-secret".to_owned(), "s4".to_owned()),
            ("x-apikey".to_owned(), "s5".to_owned()),
            ("x-api_key".to_owned(), "s6".to_owned()),
            ("api-key".to_owned(), "s7".to_owned()),
            ("x-token".to_owned(), "s8".to_owned()),
        ];
        let out = sanitize_outbound_headers(&input);
        assert_eq!(out, vec![("x-valid_header.1".to_owned(), "ok".to_owned())]);
    }
}
