//! Multi-mode transport lifecycle controller (`OPS-050`, `OPS-051`, `OPS-055`, `OPS-056`,
//! `FED-020`..`FED-027`, `RUN-090`, `INV-01`, `INV-02`, `INV-04`, `INV-15`).
//!
//! A single [`Assembled`] runtime (`ArcSwap<Snapshot>`, Cedar [`gap_sec::authz::PolicyStore`],
//! [`gap_transport::ResponseCache`], and stores) can be exposed simultaneously across any
//! subset (`0/3`, `1/3`, `2/3`, or `3/3`) of:
//! - `local_ipc`: authenticated Unix domain socket (`unix://`) serving full standard GraphQL GAP-QL
//!   and NGC requests with OS `peer_cred()` verification (`FED-020`, `OPS-055`).
//! - `offline_lan`: mutually-authenticated hybrid PQC TLS 1.3 + RFC 10073 LAN mesh (`lan+pqc://`)
//!   backed by [`LanTrustStore`] (`FED-023`..`FED-027`).
//! - `http_server`: standard HTTP/1.1, HTTP/2, HTTP/3 QUIC, and gRPC transport (`[server]`).
//!
//! Each mode stamps server-verified provenance via [`Principal::with_transport_origin`] at
//! transport entry (`OPS-056`) and drains gracefully under its own [`CancellationToken`] on
//! hot-toggle without dropping in-flight requests (`RUN-090`).

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use gap_core::clock::Timestamp;
use gap_core::config::ConfigError;
#[cfg(feature = "http3")]
use gap_core::config::Profile;
use gap_core::context::{AttrValue, Budget, Principal, PrincipalKind, RequestContext};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::IdempotencyKey;
use gap_core::runtime_profile::RuntimeTopology;
use gap_core::snapshot::{BranchStatus, TrustTier};
use gap_core::traits::{GraphqlEngine, GraphqlRequest, GraphqlResponse};
use gap_core::transport_mode::{
    HttpServerModeConfig, LocalIpcModeConfig, OfflineLanModeConfig, TransportModesConfig,
    TransportOrigin,
};
use gap_net::lan_peer::{
    LanPqcAcceptor, LanPqcConfig, LanPqcError, VerifiedLanPeer, peek_is_gapb_magic,
};
use gap_proto::wire::{
    DEFAULT_MAX_FRAME_BYTES, GAPB_HEADER_LEN, GapWireBatchResponse, GapWireError, GapWireFrame,
    GapWireRequest, GapWireResponse, decode_frame, encode_frame, gap_wire_frame,
    parse_frame_header,
};
use gap_sec::crypto::{base64_decode, blake3_hash, hex_encode};
use gap_sec::pairing::{
    HybridPeerKeypair, HybridPeerPublicKey, LanTrustStore, PairedPeerRecord, PairingError,
    PeerFingerprint, RevokedPeerInfo, SasCode, SasConfirmation, SasPairingRequest,
    SignedPairingToken, derive_sas, generate_pairing_nonce,
};
use gap_transport::gateway::{
    authenticate_headers, check_json_depth, check_post_content_type, compute_request_deadline,
    resolve_request_id, resolve_trace_context,
};
use gap_transport::operation::{NegotiatedMedia, negotiate_accept};
use gap_transport::{AdmissionOutcome, AppState, RouteLabel, ServeOptions, TransportEngine};

#[cfg(feature = "http3")]
use gap_transport::{Http3ServeOptions, Http3TlsConfig};

#[cfg(all(feature = "embed-ipc", unix))]
use gap_transport::local_ipc::{LocalIpcServeOptions, UdsAuthPolicy};

use crate::assemble::Assembled;

const MAX_LAN_HTTP_HEADER_BYTES: usize = 32 * 1024;
const SPOOFED_ORIGIN_HEADERS: &[&str] = &[
    "transport_origin",
    "transport-origin",
    "x-transport-origin",
    "x_transport_origin",
    "gap-transport-origin",
    "gap_transport_origin",
    "x-gap-transport-origin",
    "x_gap_transport_origin",
    "transport_uid",
    "transport-uid",
    "x-transport-uid",
    "x_transport_uid",
    "x-gap-transport-uid",
    "transport_fingerprint",
    "transport-fingerprint",
    "x-transport-fingerprint",
    "x_transport_fingerprint",
    "x-gap-transport-fingerprint",
];
const SPOOFED_ORIGIN_JSON_KEYS: &[&str] = &[
    "transport_origin",
    "transportOrigin",
    "transport_uid",
    "transportUid",
    "transport_fingerprint",
    "transportFingerprint",
];
const DEFAULT_LAN_SCOPES: &[&str] = &["read", "read:all"];

/// Identifier for one of the three independent GAP runtime transport modes (`OPS-050`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportModeKind {
    /// Local OS IPC Unix domain socket / named pipe (`unix://`, `FED-020`, `OPS-055`).
    LocalIpc,
    /// Offline mutual PQC TLS 1.3 + RFC 10073 LAN peer mesh (`lan+pqc://`, `FED-023`..`FED-027`).
    OfflineLan,
    /// Standard HTTP/1.1, HTTP/2, HTTP/3 QUIC, and gRPC transport (`[server]`).
    HttpServer,
}

impl fmt::Display for TransportModeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalIpc => f.write_str("local_ipc"),
            Self::OfflineLan => f.write_str("offline_lan"),
            Self::HttpServer => f.write_str("http_server"),
        }
    }
}

/// Live status snapshot for a single transport mode (`OPS-050`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportModeStatus {
    /// Transport mode identifier.
    pub mode: TransportModeKind,
    /// Whether this mode is currently active.
    pub enabled: bool,
    /// Bound endpoint URI/address when enabled (`unix://...`, `lan+pqc://...`, `http(s)://...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_endpoint: Option<String>,
    /// Optional auxiliary HTTP/3 QUIC endpoint when dual-stack HTTP/3 is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_endpoint: Option<String>,
    /// Current number of active connections tracked by this controller for the mode.
    pub active_connections: usize,
}

/// Aggregated live status across all 3 transport modes (`0/3`, `1/3`, `2/3`, `3/3`, `OPS-050`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportModesStatusSnapshot {
    /// Local Unix socket IPC mode status.
    pub local_ipc: TransportModeStatus,
    /// Offline hybrid-PQC LAN mesh mode status.
    pub offline_lan: TransportModeStatus,
    /// HTTP/1.1+2/+3 server mode status.
    pub http_server: TransportModeStatus,
    /// Count of currently active modes (`0..=3`).
    pub active_mode_count: u8,
    /// Number of paired LAN peer records currently in [`LanTrustStore`].
    pub paired_peers: usize,
}

/// Typed errors emitted by [`TransportModeController`] (`OPS-050`, `FED-020`..`FED-027`).
#[derive(Debug, Error)]
pub enum TransportControllerError {
    /// Invalid transport mode or listener collision configuration.
    #[error("transport mode configuration error: {0}")]
    Config(#[from] ConfigError),
    /// Mode-specific validation failure prior to socket binding.
    #[error("transport mode validation error: {0}")]
    Validation(String),
    /// Requested transport mode is unavailable on this feature profile or platform.
    #[error("transport mode unavailable: {0}")]
    UnsupportedMode(String),
    /// Listener bind or I/O setup failure for a specific mode.
    #[error("listener setup error for `{mode}`: {source}")]
    Io {
        /// Mode whose listener failed to bind or initialize.
        mode: TransportModeKind,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Offline PQC LAN transport setup or policy failure.
    #[error("offline LAN PQC error: {0}")]
    LanPqc(#[from] LanPqcError),
    /// LAN peer trust store or pairing failure.
    #[error("LAN pairing error: {0}")]
    Pairing(#[from] PairingError),
    /// Protocol or cryptographic identity error (`FED-023`).
    #[error("protocol identity error: {0}")]
    Gap(#[from] GapError),
    /// TLS certificate / private key resolution or PEM decoding failure.
    #[error("TLS material error for `offline_lan`: {0}")]
    Tls(String),
}

/// DER-encoded server certificate chain and private key material for `offline_lan` (`FED-023`).
#[derive(Clone)]
pub struct LanPqcServerMaterial {
    /// One or more X.509 DER certificates (leaf first).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// PKCS#1, SEC1, or PKCS#8 DER private key bytes.
    pub private_key_der: Vec<u8>,
}

impl fmt::Debug for LanPqcServerMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPqcServerMaterial")
            .field("cert_count", &self.cert_chain_der.len())
            .field("private_key_der", &"[REDACTED]")
            .finish()
    }
}

impl LanPqcServerMaterial {
    /// Decodes a PEM-encoded certificate chain and private key (`-----BEGIN ...-----`) without
    /// logging or echoing private key material (`INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError::Tls`] if no certificate block, no private key block, or
    /// invalid base64 PEM payload is encountered.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, TransportControllerError> {
        let cert_chain_der = decode_pem_blocks(cert_pem, &["CERTIFICATE"])?;
        if cert_chain_der.is_empty() {
            return Err(TransportControllerError::Tls(
                "PEM certificate chain contains no `CERTIFICATE` block".to_owned(),
            ));
        }
        let mut keys = decode_pem_blocks(
            key_pem,
            &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
        )?;
        if keys.len() != 1 {
            return Err(TransportControllerError::Tls(format!(
                "expected exactly 1 private key PEM block, found {}",
                keys.len()
            )));
        }
        let private_key_der = keys.remove(0);
        Ok(Self {
            cert_chain_der,
            private_key_der,
        })
    }
}

fn decode_pem_blocks(
    pem: &str,
    allowed_labels: &[&str],
) -> Result<Vec<Vec<u8>>, TransportControllerError> {
    let mut blocks = Vec::new();
    let mut current_label: Option<&str> = None;
    let mut b64_buf = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            if current_label.is_some() {
                return Err(TransportControllerError::Tls(
                    "nested `-----BEGIN` PEM marker".to_owned(),
                ));
            }
            if allowed_labels.contains(&label) {
                current_label = Some(label);
                b64_buf.clear();
            } else {
                current_label = Some("__SKIP__");
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            match current_label.take() {
                Some("__SKIP__") => b64_buf.clear(),
                Some(active) if active == label => {
                    let der = base64_decode(&b64_buf).map_err(|err| {
                        TransportControllerError::Tls(format!("invalid PEM base64 payload: {err}"))
                    })?;
                    blocks.push(der);
                    b64_buf.clear();
                }
                _ => {
                    return Err(TransportControllerError::Tls(format!(
                        "mismatched `-----END {label}-----` PEM marker"
                    )));
                }
            }
            continue;
        }
        if let Some(active) = current_label
            && active != "__SKIP__"
        {
            b64_buf.extend(line.chars().filter(|ch| !ch.is_ascii_whitespace()));
        }
    }
    if current_label.is_some() {
        return Err(TransportControllerError::Tls(
            "unterminated PEM block".to_owned(),
        ));
    }
    Ok(blocks)
}

/// Thread-safe, lock-across-await-free manager for [`LanTrustStore`] (`FED-023`..`FED-027`, `INV-02`).
#[derive(Debug, Clone)]
pub struct SharedLanTrustStore {
    inner: Arc<Mutex<LanTrustStore>>,
    auto_persist: bool,
}

impl SharedLanTrustStore {
    /// Opens an existing [`LanTrustStore`] at `path` or initializes a clean store bound to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] on symlink attacks, permission failures, or corrupt JSON.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, PairingError> {
        let store = LanTrustStore::open(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(store)),
            auto_persist: true,
        })
    }

    /// Creates an in-memory-only [`SharedLanTrustStore`] without automatic disk persistence.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LanTrustStore::new_in_memory())),
            auto_persist: false,
        }
    }

    /// Runs a synchronous closure against the underlying [`LanTrustStore`], persisting atomically if
    /// file-backed and `persist` is `true` (`0700` dir / `0600` file, `INV-02`).
    ///
    /// Never contains `.await`: callers drop the mutex guard synchronously before any suspension.
    fn with_store<R, F>(&self, persist: bool, f: F) -> Result<R, PairingError>
    where
        F: FnOnce(&mut LanTrustStore) -> Result<R, PairingError>,
    {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let out = f(&mut guard)?;
        if persist && self.auto_persist {
            guard.save()?;
        }
        Ok(out)
    }

    /// Returns a cloned snapshot of [`LanTrustStore`] for async PQC handshake verification
    /// outside any mutex guard (`INV-02`).
    #[must_use]
    pub fn snapshot(&self) -> LanTrustStore {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    /// Lists all paired, quarantined, and revoked peer records deterministically by `peer_id`.
    #[must_use]
    pub fn list(&self) -> Vec<PairedPeerRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.list().into_iter().cloned().collect()
    }

    /// Returns the number of stored peer records.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }

    /// Returns `true` if no peers are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pairs or promotes a peer after SAS confirmation (`FED-024`, `FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] on key mismatch, malformed peer ID, or disk persistence failure.
    pub fn pair_with_sas(
        &self,
        request: SasPairingRequest<'_>,
        now: Timestamp,
    ) -> Result<PairedPeerRecord, PairingError> {
        self.with_store(true, |store| store.pair_with_sas(request, now).cloned())
    }

    /// Pairs a peer from an offline QR `gap-pair://v1/...` URI token (`FED-024`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] on invalid/expired/tampered QR token or persistence failure.
    pub fn pair_with_qr_token(
        &self,
        qr_uri: &str,
        expected_target_public_key: &HybridPeerPublicKey,
        pinned_ip: Option<IpAddr>,
        now: Timestamp,
    ) -> Result<PairedPeerRecord, PairingError> {
        self.with_store(true, |store| {
            store
                .pair_with_qr_token(qr_uri, expected_target_public_key, pinned_ip, now)
                .cloned()
        })
    }

    /// Promotes a paired peer from [`TrustTier::T2`] to [`TrustTier::T1`] (`FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if the peer is unknown, revoked, or quarantined.
    pub fn promote(&self, peer_id: &str, now: Timestamp) -> Result<PairedPeerRecord, PairingError> {
        self.with_store(true, |store| store.promote(peer_id, now).cloned())
    }

    /// Revokes a paired peer immediately (`FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if the peer is unknown or persistence fails.
    pub fn revoke(&self, peer_id: &str) -> Result<RevokedPeerInfo, PairingError> {
        self.with_store(true, |store| store.revoke(peer_id))
    }

    /// Merges quarantine / verification updates observed by a scratch store during handshake
    /// verification without overwriting concurrent pairing additions (`FED-023`, `INV-02`).
    fn merge_handshake_state(&self, scratch: &LanTrustStore) {
        let _ = self.with_store(true, |store| {
            let existing: Vec<String> = store
                .list()
                .into_iter()
                .map(|r| r.peer_id.clone())
                .collect();
            for peer_id in existing {
                if let Some(updated) = scratch.get(&peer_id)
                    && matches!(
                        updated.status,
                        BranchStatus::Drift | BranchStatus::Quarantined
                    )
                    && let Some(cur) = store.get(&peer_id).cloned()
                    && cur.status == BranchStatus::Active
                {
                    let ts = updated
                        .drift_detected_at
                        .or(updated.last_verified_at)
                        .unwrap_or(updated.paired_at);
                    let mut divergent = *cur.fingerprint.as_bytes();
                    divergent[0] ^= 0xff;
                    let _ = store.verify_peer_fingerprint(
                        &peer_id,
                        &PeerFingerprint::from_bytes(divergent),
                        ts,
                    );
                }
            }
            Ok(())
        });
    }
}

struct RunningModeHandle {
    cancellation: CancellationToken,
    join_handles: Vec<JoinHandle<()>>,
    bound_endpoint: String,
    auxiliary_endpoint: Option<String>,
    active_connections: Arc<AtomicUsize>,
    #[cfg(unix)]
    cleanup_socket: Option<PathBuf>,
}

impl RunningModeHandle {
    async fn stop_and_drain(self, grace: Duration) {
        self.cancellation.cancel();
        for handle in self.join_handles {
            let _ = tokio::time::timeout(grace, handle).await;
        }
        #[cfg(unix)]
        if let Some(path) = self.cleanup_socket {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Default)]
struct ControllerSlots {
    active_modes: TransportModesConfig,
    local_ipc: Option<RunningModeHandle>,
    offline_lan: Option<RunningModeHandle>,
    http_server: Option<RunningModeHandle>,
}

/// Hot-toggle controller orchestrating `0/3`, `1/3`, `2/3`, and `3/3` concurrent transport modes
/// over a single [`Assembled`] gateway (`OPS-050`, `OPS-051`, `OPS-055`, `OPS-056`, `RUN-090`).
pub struct TransportModeController {
    assembled: Arc<Assembled>,
    transition_gate: AsyncMutex<()>,
    slots: Mutex<ControllerSlots>,
    status_snapshot: ArcSwap<TransportModesStatusSnapshot>,
    lan_node_id: String,
    lan_identity: Arc<HybridPeerKeypair>,
    trust_store: SharedLanTrustStore,
    lan_tls_override: Mutex<Option<LanPqcServerMaterial>>,
    lan_max_hops: usize,
    shutdown_grace: Duration,
}

impl fmt::Debug for TransportModeController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status();
        f.debug_struct("TransportModeController")
            .field("active_mode_count", &status.active_mode_count)
            .field("local_ipc_enabled", &status.local_ipc.enabled)
            .field("offline_lan_enabled", &status.offline_lan.enabled)
            .field("http_server_enabled", &status.http_server.enabled)
            .field("lan_node_id", &self.lan_node_id)
            .field("paired_peers", &status.paired_peers)
            .finish()
    }
}

impl TransportModeController {
    /// Creates a new [`TransportModeController`] starting with `0/3` active listeners (`OPS-050`).
    ///
    /// Derives a deterministic [`HybridPeerKeypair`] from the assembled runtime's `tenant_salt` and
    /// opens `<state_dir>/lan-trust-store.json` (falling back to in-memory if unavailable).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if deriving the hybrid LAN node identity fails.
    pub fn try_new(assembled: Arc<Assembled>) -> Result<Self, TransportControllerError> {
        let lan_seed = *blake3::Hasher::new()
            .update(b"gap.lan.peer.identity.v1\0")
            .update(&assembled.tenant_salt)
            .finalize()
            .as_bytes();
        let lan_identity = Arc::new(HybridPeerKeypair::from_seed(lan_seed)?);
        let fp = lan_identity.public_key()?.fingerprint().to_hex();
        let lan_node_id = format!("hub-{}", &fp[..12]);
        let trust_path = assembled.state_dir.join("lan-trust-store.json");
        let trust_store = SharedLanTrustStore::open(&trust_path).unwrap_or_else(|err| {
            tracing::warn!(
                error = %err,
                path = %trust_path.display(),
                "falling back to in-memory LAN trust store"
            );
            SharedLanTrustStore::in_memory()
        });
        let shutdown_grace = Duration::from_millis(assembled.config.server.shutdown_grace_ms);
        let initial_modes = TransportModesConfig {
            local_ipc: LocalIpcModeConfig {
                enabled: false,
                ..assembled.config.transport_modes.local_ipc.clone()
            },
            offline_lan: OfflineLanModeConfig {
                enabled: false,
                ..assembled.config.transport_modes.offline_lan.clone()
            },
            http_server: HttpServerModeConfig {
                enabled: false,
                ..assembled.config.transport_modes.http_server.clone()
            },
        };
        let status = TransportModesStatusSnapshot {
            local_ipc: TransportModeStatus {
                mode: TransportModeKind::LocalIpc,
                enabled: false,
                bound_endpoint: None,
                auxiliary_endpoint: None,
                active_connections: 0,
            },
            offline_lan: TransportModeStatus {
                mode: TransportModeKind::OfflineLan,
                enabled: false,
                bound_endpoint: None,
                auxiliary_endpoint: None,
                active_connections: 0,
            },
            http_server: TransportModeStatus {
                mode: TransportModeKind::HttpServer,
                enabled: false,
                bound_endpoint: None,
                auxiliary_endpoint: None,
                active_connections: 0,
            },
            active_mode_count: 0,
            paired_peers: trust_store.len(),
        };
        Ok(Self {
            assembled,
            transition_gate: AsyncMutex::new(()),
            slots: Mutex::new(ControllerSlots {
                active_modes: initial_modes,
                ..ControllerSlots::default()
            }),
            status_snapshot: ArcSwap::from_pointee(status),
            lan_node_id,
            lan_identity,
            trust_store,
            lan_tls_override: Mutex::new(None),
            lan_max_hops: 4,
            shutdown_grace,
        })
    }

    /// Overrides the LAN peer `node_id` used in RFC 10073 attestations (`FED-023`).
    #[must_use]
    pub fn with_lan_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.lan_node_id = node_id.into();
        self
    }

    /// Overrides the hybrid `ML-DSA-65 + Ed25519` node identity keypair (`FED-023`).
    #[must_use]
    pub fn with_lan_identity(mut self, identity: Arc<HybridPeerKeypair>) -> Self {
        self.lan_identity = identity;
        self
    }

    /// Replaces the [`SharedLanTrustStore`] used by `offline_lan` (`FED-024`, `FED-025`).
    #[must_use]
    pub fn with_trust_store(mut self, store: SharedLanTrustStore) -> Self {
        self.trust_store = store;
        self.refresh_status_snapshot();
        self
    }

    /// Sets explicit TLS certificate chain + key material used when enabling `offline_lan` (`FED-023`).
    pub fn set_lan_tls_material(&self, material: LanPqcServerMaterial) {
        let mut guard = self
            .lan_tls_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(material);
    }

    /// Returns a lock-free point-in-time status snapshot across all 3 transport modes (`INV-02`).
    #[must_use]
    pub fn status(&self) -> TransportModesStatusSnapshot {
        let mut snap = (**self.status_snapshot.load()).clone();
        let guard = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref handle) = guard.local_ipc {
            snap.local_ipc.active_connections = handle.active_connections.load(Ordering::Relaxed);
        }
        if let Some(ref handle) = guard.offline_lan {
            snap.offline_lan.active_connections = handle.active_connections.load(Ordering::Relaxed);
        }
        if let Some(ref handle) = guard.http_server {
            snap.http_server.active_connections = handle.active_connections.load(Ordering::Relaxed);
        }
        drop(guard);
        snap.paired_peers = self.trust_store.len();
        snap
    }

    /// Returns the currently active [`TransportModesConfig`].
    #[must_use]
    pub fn active_modes(&self) -> TransportModesConfig {
        let guard = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_modes.clone()
    }

    /// Borrows the underlying [`Assembled`] gateway state.
    #[must_use]
    pub const fn assembled(&self) -> &Arc<Assembled> {
        &self.assembled
    }

    /// Borrows the [`SharedLanTrustStore`] backing `offline_lan` (`FED-024`, `FED-025`).
    #[must_use]
    pub const fn trust_store(&self) -> &SharedLanTrustStore {
        &self.trust_store
    }

    /// Borrows the hub's hybrid post-quantum LAN peer keypair (`ML-DSA-65 + Ed25519`, `FED-023`).
    #[must_use]
    pub const fn lan_identity(&self) -> &Arc<HybridPeerKeypair> {
        &self.lan_identity
    }

    /// Returns this hub's RFC 10073 LAN peer identifier (`FED-023`).
    #[must_use]
    pub fn lan_node_id(&self) -> &str {
        &self.lan_node_id
    }

    /// Derives a 6-digit SAS code + 4-word mnemonic (`FED-024`) from `(local_pk, remote_pk, nonce)`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError::Pairing`] if nonce generation or SAS derivation fails.
    pub fn start_sas_pairing(
        &self,
        remote_public_key: &HybridPeerPublicKey,
    ) -> Result<([u8; 32], SasCode), TransportControllerError> {
        let nonce = generate_pairing_nonce()?;
        let local_pk = self.lan_identity.public_key()?;
        let sas = derive_sas(&local_pk, remote_public_key, &nonce)?;
        Ok((nonce, sas))
    }

    /// Confirms and persists an offline LAN peer via TOFU SAS verification (`FED-024`, `FED-025`).
    ///
    /// Newly paired peers default to [`TrustTier::T2`] unless explicitly promoted.
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if SAS/nonce mismatch or persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_sas_pairing(
        &self,
        peer_id: &str,
        endpoint: &str,
        remote_public_key: &HybridPeerPublicKey,
        nonce: &[u8],
        confirmation: SasConfirmation,
        pinned_ip: Option<IpAddr>,
        now: Timestamp,
    ) -> Result<PairedPeerRecord, TransportControllerError> {
        let local_pk = self.lan_identity.public_key()?;
        let req = SasPairingRequest {
            peer_id,
            endpoint,
            pinned_ip,
            local_pk: &local_pk,
            remote_pk: remote_public_key,
            nonce,
            confirmation,
        };
        let record = self.trust_store.pair_with_sas(req, now)?;
        self.refresh_status_snapshot();
        Ok(record)
    }

    /// Issues a signed short-lived `gap-pair://v1/...` QR pairing token targeting `target_public_key` (`FED-024`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if signing or nonce generation fails.
    pub fn issue_qr_pairing_token(
        &self,
        endpoint: &str,
        target_public_key: &HybridPeerPublicKey,
        now_unix_ms: i64,
        ttl_ms: i64,
    ) -> Result<SignedPairingToken, TransportControllerError> {
        let nonce = generate_pairing_nonce()?;
        let token = SignedPairingToken::issue(
            &self.lan_node_id,
            endpoint,
            &self.lan_identity,
            target_public_key,
            nonce.to_vec(),
            now_unix_ms,
            ttl_ms,
        )?;
        Ok(token)
    }

    /// Verifies and stores a peer from its `gap-pair://v1/...` QR URI (`FED-024`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] on signature/expiry failure or persistence error.
    pub fn accept_qr_pairing(
        &self,
        qr_uri: &str,
        pinned_ip: Option<IpAddr>,
        now: Timestamp,
    ) -> Result<PairedPeerRecord, TransportControllerError> {
        let local_pk = self.lan_identity.public_key()?;
        let record = self
            .trust_store
            .pair_with_qr_token(qr_uri, &local_pk, pinned_ip, now)?;
        self.refresh_status_snapshot();
        Ok(record)
    }

    /// Revokes a paired LAN peer immediately so its identity is refused (`FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError::Pairing`] if `peer_id` is not registered.
    pub fn revoke_lan_peer(
        &self,
        peer_id: &str,
    ) -> Result<RevokedPeerInfo, TransportControllerError> {
        let revoked = self.trust_store.revoke(peer_id)?;
        self.refresh_status_snapshot();
        Ok(revoked)
    }

    /// Atomically validates and reconciles all 3 transport modes (`0/3`, `1/3`, `2/3`, `3/3`, `OPS-050`).
    ///
    /// - Validates `next` against `[server]` listener addresses and CIDR/IPC invariants BEFORE
    ///   stopping or rebinding any active listener.
    /// - Unchanged active modes continue serving uninterrupted.
    /// - Disabled or reconfigured modes are gracefully drained via per-mode [`CancellationToken`]
    ///   without dropping in-flight requests (`RUN-090`).
    /// - Returns the resulting live [`TransportModesStatusSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if configuration validation or listener binding fails.
    pub async fn set_transport_modes(
        &self,
        next: TransportModesConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        next.validate_against_server(&self.assembled.config.server)?;
        if next.offline_lan.enabled {
            let _ = next
                .offline_lan
                .listen
                .parse::<SocketAddr>()
                .map_err(|err| {
                    TransportControllerError::Validation(format!(
                        "invalid `offline_lan.listen` `{}`: {err}",
                        next.offline_lan.listen
                    ))
                })?;
            parse_lan_allow_cidrs(&next.offline_lan.lan_allow_cidrs)?;
            let _ = self.resolve_lan_tls_material()?;
        }
        if next.http_server.enabled {
            let addr = next
                .http_server
                .listen_override
                .as_deref()
                .unwrap_or(&self.assembled.config.server.listen);
            let _ = addr.parse::<SocketAddr>().map_err(|err| {
                TransportControllerError::Validation(format!(
                    "invalid `http_server` bind address `{addr}`: {err}"
                ))
            })?;
        }
        #[cfg(not(all(feature = "embed-ipc", unix)))]
        if next.local_ipc.enabled && next.local_ipc.unix_socket.is_some() {
            return Err(TransportControllerError::UnsupportedMode(
                "local_ipc Unix socket requires `embed-ipc` feature on Unix".to_owned(),
            ));
        }

        let _transition = self.transition_gate.lock().await;

        let prev_modes = {
            let guard = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_modes.clone()
        };

        let ipc_changed = prev_modes.local_ipc != next.local_ipc;
        let lan_changed = prev_modes.offline_lan != next.offline_lan;
        let http_changed = prev_modes.http_server != next.http_server;

        // 1. Drain disabled or changed modes cleanly outside the slots mutex (`INV-02`, `RUN-090`)
        //    and keep `active_modes` enabled flags aligned with currently live slots.
        let (old_ipc, old_lan, old_http) = {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old_ipc = if ipc_changed {
                guard.active_modes.local_ipc.enabled = false;
                guard.local_ipc.take()
            } else {
                None
            };
            let old_lan = if lan_changed {
                guard.active_modes.offline_lan.enabled = false;
                guard.offline_lan.take()
            } else {
                None
            };
            let old_http = if http_changed {
                guard.active_modes.http_server.enabled = false;
                guard.http_server.take()
            } else {
                None
            };
            (old_ipc, old_lan, old_http)
        };

        if let Some(handle) = old_ipc {
            handle.stop_and_drain(self.shutdown_grace).await;
        }
        if let Some(handle) = old_lan {
            handle.stop_and_drain(self.shutdown_grace).await;
        }
        if let Some(handle) = old_http {
            handle.stop_and_drain(self.shutdown_grace).await;
        }

        // 2. Stage newly enabled / changed listeners locally BEFORE committing to `self.slots`.
        //    If a later mode fails on bind/start, cleanly roll back earlier staged listeners so
        //    `slots`, `active_modes`, and `status_snapshot` never drift out of sync (`OPS-050`, `RUN-090`).
        let mut staged_ipc: Option<RunningModeHandle> = None;
        let mut staged_lan: Option<RunningModeHandle> = None;
        let mut staged_http: Option<RunningModeHandle> = None;

        let stage_res: Result<(), TransportControllerError> = async {
            if ipc_changed && next.local_ipc.enabled {
                staged_ipc = Some(self.start_local_ipc(&next.local_ipc)?);
            }
            if lan_changed && next.offline_lan.enabled {
                staged_lan = Some(self.start_offline_lan(&next.offline_lan).await?);
            }
            if http_changed && next.http_server.enabled {
                staged_http = Some(self.start_http_server(&next.http_server).await?);
            }
            Ok(())
        }
        .await;

        if let Err(err) = stage_res {
            if let Some(handle) = staged_ipc {
                handle.stop_and_drain(self.shutdown_grace).await;
            }
            if let Some(handle) = staged_lan {
                handle.stop_and_drain(self.shutdown_grace).await;
            }
            if let Some(handle) = staged_http {
                handle.stop_and_drain(self.shutdown_grace).await;
            }
            self.refresh_status_snapshot();
            return Err(err);
        }

        {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(handle) = staged_ipc {
                guard.local_ipc = Some(handle);
            }
            if let Some(handle) = staged_lan {
                guard.offline_lan = Some(handle);
            }
            if let Some(handle) = staged_http {
                guard.http_server = Some(handle);
            }
            guard.active_modes = next;
        }
        self.refresh_status_snapshot();
        Ok(self.status())
    }

    /// Hot-toggles only `local_ipc` (`unix://`) while preserving current `offline_lan` and `http_server` (`OPS-050`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if validation or socket binding fails.
    pub async fn enable_local_ipc(
        &self,
        local_ipc: LocalIpcModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        let mut next = self.active_modes();
        next.local_ipc = local_ipc;
        self.set_transport_modes(next).await
    }

    /// Hot-toggles only `offline_lan` (`lan+pqc://`) while preserving current `local_ipc` and `http_server` (`OPS-050`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if validation or socket binding fails.
    pub async fn enable_offline_lan(
        &self,
        offline_lan: OfflineLanModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        let mut next = self.active_modes();
        next.offline_lan = offline_lan;
        self.set_transport_modes(next).await
    }

    /// Hot-toggles only `http_server` (`[server]`) while preserving current `local_ipc` and `offline_lan` (`OPS-050`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if validation or socket binding fails.
    pub async fn enable_http_server(
        &self,
        http_server: HttpServerModeConfig,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        let mut next = self.active_modes();
        next.http_server = http_server;
        self.set_transport_modes(next).await
    }

    /// Disables all active transport listeners (`0/3`), draining all in-flight requests cleanly (`OPS-050`, `RUN-090`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportControllerError`] if configuration validation unexpectedly fails.
    pub async fn disable_all(
        &self,
    ) -> Result<TransportModesStatusSnapshot, TransportControllerError> {
        let mut next = self.active_modes();
        next.local_ipc.enabled = false;
        next.offline_lan.enabled = false;
        next.http_server.enabled = false;
        self.set_transport_modes(next).await
    }

    /// Gracefully drains and shuts down all active listeners across all enabled transport modes (`RUN-090`).
    pub async fn shutdown(&self) {
        let _transition = self.transition_gate.lock().await;
        let ipc = self.take_slot(TransportModeKind::LocalIpc);
        let lan = self.take_slot(TransportModeKind::OfflineLan);
        let http = self.take_slot(TransportModeKind::HttpServer);

        if let Some(handle) = ipc {
            handle.stop_and_drain(self.shutdown_grace).await;
        }
        if let Some(handle) = lan {
            handle.stop_and_drain(self.shutdown_grace).await;
        }
        if let Some(handle) = http {
            handle.stop_and_drain(self.shutdown_grace).await;
        }
        {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_modes.local_ipc.enabled = false;
            guard.active_modes.offline_lan.enabled = false;
            guard.active_modes.http_server.enabled = false;
        }
        self.refresh_status_snapshot();
    }

    fn take_slot(&self, kind: TransportModeKind) -> Option<RunningModeHandle> {
        let mut guard = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match kind {
            TransportModeKind::LocalIpc => guard.local_ipc.take(),
            TransportModeKind::OfflineLan => guard.offline_lan.take(),
            TransportModeKind::HttpServer => guard.http_server.take(),
        }
    }

    fn refresh_status_snapshot(&self) {
        let guard = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mode_status = |kind: TransportModeKind, opt: &Option<RunningModeHandle>| {
            opt.as_ref().map_or_else(
                || TransportModeStatus {
                    mode: kind,
                    enabled: false,
                    bound_endpoint: None,
                    auxiliary_endpoint: None,
                    active_connections: 0,
                },
                |h| TransportModeStatus {
                    mode: kind,
                    enabled: true,
                    bound_endpoint: Some(h.bound_endpoint.clone()),
                    auxiliary_endpoint: h.auxiliary_endpoint.clone(),
                    active_connections: h.active_connections.load(Ordering::Relaxed),
                },
            )
        };
        let local_ipc = mode_status(TransportModeKind::LocalIpc, &guard.local_ipc);
        let offline_lan = mode_status(TransportModeKind::OfflineLan, &guard.offline_lan);
        let http_server = mode_status(TransportModeKind::HttpServer, &guard.http_server);
        let active_mode_count = u8::from(local_ipc.enabled)
            + u8::from(offline_lan.enabled)
            + u8::from(http_server.enabled);
        drop(guard);

        let snap = TransportModesStatusSnapshot {
            local_ipc,
            offline_lan,
            http_server,
            active_mode_count,
            paired_peers: self.trust_store.len(),
        };
        self.status_snapshot.store(Arc::new(snap));
    }

    #[cfg(all(feature = "embed-ipc", unix))]
    fn start_local_ipc(
        &self,
        cfg: &LocalIpcModeConfig,
    ) -> Result<RunningModeHandle, TransportControllerError> {
        let raw_path = cfg.unix_socket.as_deref().unwrap_or_default().trim();
        let socket_path = if raw_path.is_empty() {
            self.assembled.state_dir.join("hub.sock")
        } else {
            let stripped = raw_path.strip_prefix("unix://").unwrap_or(raw_path);
            PathBuf::from(stripped)
        };

        let listener = gap_ngc_sdk::uds::bind_secure_uds(&socket_path).map_err(|source| {
            TransportControllerError::Io {
                mode: TransportModeKind::LocalIpc,
                source,
            }
        })?;
        let owner_uid = gap_ngc_sdk::uds::socket_owner_uid(&socket_path).map_err(|source| {
            TransportControllerError::Io {
                mode: TransportModeKind::LocalIpc,
                source,
            }
        })?;
        let auth =
            UdsAuthPolicy::owner_only().with_allowed_peer_uids(cfg.allowed_peer_uids.clone());
        let mut options = LocalIpcServeOptions {
            auth,
            default_tenant: Some(self.assembled.config.gateway.default_tenant.clone()),
            origin: TransportOrigin::LocalUnixSocket,
            shutdown_grace: self.shutdown_grace,
            ..LocalIpcServeOptions::default()
        };
        options.local_scopes.insert("read".to_owned());
        options.local_scopes.insert("read:all".to_owned());

        let cancel = CancellationToken::new();
        let child_cancel = cancel.child_token();
        let app_state = Arc::clone(&self.assembled.app_state);
        let socket_for_task = socket_path.clone();

        let join = tokio::spawn(async move {
            if let Err(err) = gap_transport::local_ipc::serve_unix_listener(
                listener,
                owner_uid,
                app_state,
                options,
                child_cancel,
            )
            .await
            {
                tracing::warn!(
                    error = %err,
                    path = %socket_for_task.display(),
                    "local_ipc UDS listener exited with error"
                );
            }
        });

        Ok(RunningModeHandle {
            cancellation: cancel,
            join_handles: vec![join],
            bound_endpoint: format!("unix://{}", socket_path.display()),
            auxiliary_endpoint: None,
            active_connections: Arc::new(AtomicUsize::new(0)),
            cleanup_socket: Some(socket_path),
        })
    }

    #[cfg(not(all(feature = "embed-ipc", unix)))]
    fn start_local_ipc(
        &self,
        _cfg: &LocalIpcModeConfig,
    ) -> Result<RunningModeHandle, TransportControllerError> {
        Err(TransportControllerError::UnsupportedMode(
            "local_ipc requires `embed-ipc` feature on a Unix target".to_owned(),
        ))
    }

    fn resolve_lan_tls_material(&self) -> Result<LanPqcServerMaterial, TransportControllerError> {
        {
            let guard = self
                .lan_tls_override
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref mat) = *guard {
                return Ok(mat.clone());
            }
        }
        if let Some((ref cert_sec, ref key_sec)) = self.assembled.lan_tls_pem {
            return LanPqcServerMaterial::from_pem(
                cert_sec.expose_secret(),
                key_sec.expose_secret(),
            );
        }
        #[cfg(feature = "http3")]
        if self.assembled.config.profile == Profile::Dev {
            let (cert_pem, key_pem) = Http3TlsConfig::self_signed_pem_for_dev(&[
                "localhost".to_owned(),
                "127.0.0.1".to_owned(),
            ])
            .map_err(|err| TransportControllerError::Tls(err.to_string()))?;
            return LanPqcServerMaterial::from_pem(&cert_pem, &key_pem);
        }
        Err(TransportControllerError::Tls(
            "`offline_lan` requires TLS certificate & private key material (`server.tls_cert_secret` / `server.tls_key_secret` or explicit `set_lan_tls_material`)".to_owned(),
        ))
    }

    async fn start_offline_lan(
        &self,
        cfg: &OfflineLanModeConfig,
    ) -> Result<RunningModeHandle, TransportControllerError> {
        let material = self.resolve_lan_tls_material()?;
        let cert_chain = material
            .cert_chain_der
            .into_iter()
            .map(Into::into)
            .collect();
        let private_key = material
            .private_key_der
            .try_into()
            .map_err(|err: &str| TransportControllerError::Tls(err.to_owned()))?;

        let mut lan_cfg = LanPqcConfig::new(&self.lan_node_id, Arc::clone(&self.lan_identity))?;
        lan_cfg.pqc_mode = cfg.pqc_tls_mode;
        lan_cfg.max_hops = self.lan_max_hops;
        let acceptor = Arc::new(LanPqcAcceptor::new(lan_cfg, cert_chain, private_key)?);
        let allow_cidrs = Arc::new(parse_lan_allow_cidrs(&cfg.lan_allow_cidrs)?);

        let listener = TcpListener::bind(&cfg.listen).await.map_err(|source| {
            TransportControllerError::Io {
                mode: TransportModeKind::OfflineLan,
                source,
            }
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|source| TransportControllerError::Io {
                mode: TransportModeKind::OfflineLan,
                source,
            })?;

        let cancel = CancellationToken::new();
        let child_cancel = cancel.child_token();
        let active_connections = Arc::new(AtomicUsize::new(0));

        let ctx = OfflineLanServeContext {
            assembled: Arc::clone(&self.assembled),
            acceptor,
            trust_store: self.trust_store.clone(),
            allow_cidrs,
            local_node_id: self.lan_node_id.clone(),
            max_hops: self.lan_max_hops,
            shutdown_grace: self.shutdown_grace,
            active_connections: Arc::clone(&active_connections),
        };

        let join = tokio::spawn(async move {
            run_offline_lan_accept_loop(listener, ctx, child_cancel).await;
        });

        Ok(RunningModeHandle {
            cancellation: cancel,
            join_handles: vec![join],
            bound_endpoint: format!("lan+pqc://{local_addr}"),
            auxiliary_endpoint: None,
            active_connections,
            #[cfg(unix)]
            cleanup_socket: None,
        })
    }

    async fn start_http_server(
        &self,
        cfg: &HttpServerModeConfig,
    ) -> Result<RunningModeHandle, TransportControllerError> {
        let listen_raw = cfg
            .listen_override
            .as_deref()
            .unwrap_or(&self.assembled.config.server.listen);
        let cancel = CancellationToken::new();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let tcp_options = http_serve_options(&self.assembled);
        let tcp_tls = self.assembled.tcp_tls().cloned();
        let scheme = if tcp_tls.is_some() { "https" } else { "http" };

        let mut join_handles = Vec::new();
        #[allow(unused_mut)]
        let mut auxiliary_endpoint: Option<String> = None;

        #[cfg(feature = "http3")]
        if let Some(ref h3_raw) = self.assembled.config.server.http3_listen {
            let h3_tls = if let Some(tls) = self.assembled.http3_tls().cloned() {
                tls
            } else if self.assembled.config.profile == Profile::Dev {
                let (tls, _) = Http3TlsConfig::self_signed_for_dev(&[
                    "localhost".to_owned(),
                    "127.0.0.1".to_owned(),
                ])
                .map_err(|err| TransportControllerError::Tls(err.to_string()))?;
                tls
            } else {
                return Err(TransportControllerError::Tls(
                    "`server.http3_listen` requires `server.tls_cert_secret` and `server.tls_key_secret` in `prod` profile".to_owned(),
                ));
            };
            let udp_socket = std::net::UdpSocket::bind(h3_raw).map_err(|source| {
                TransportControllerError::Io {
                    mode: TransportModeKind::HttpServer,
                    source,
                }
            })?;
            let udp_local =
                udp_socket
                    .local_addr()
                    .map_err(|source| TransportControllerError::Io {
                        mode: TransportModeKind::HttpServer,
                        source,
                    })?;
            auxiliary_endpoint = Some(format!("https://{udp_local}"));

            let h3_app = build_http_server_router(
                Arc::clone(&self.assembled.app_state),
                self.assembled.engine.clone(),
                Arc::clone(&active_connections),
            );
            let h3_stop = cancel.child_token();
            let h3_options = http3_serve_options(&self.assembled);
            join_handles.push(tokio::spawn(async move {
                if let Err(err) = gap_transport::serve_http3(
                    udp_socket,
                    h3_tls,
                    h3_app,
                    async move { h3_stop.cancelled().await },
                    h3_options,
                )
                .await
                {
                    tracing::warn!(error = %err, "HTTP/3 listener exited with error");
                }
            }));
        }

        let tcp_stop = cancel.child_token();
        let local_addr = match self.assembled.config.server.runtime.topology {
            RuntimeTopology::ThreadPerCore => {
                let bind_addr = if let Ok(addr) = listen_raw.parse::<SocketAddr>() {
                    addr
                } else if let Some(port_str) = listen_raw.strip_prefix("localhost:")
                    && let Ok(port) = port_str.parse::<u16>()
                {
                    SocketAddr::from(([127, 0, 0, 1], port))
                } else {
                    return Err(TransportControllerError::Validation(format!(
                        "invalid HTTP listen socket address `{listen_raw}`"
                    )));
                };
                let shards = self.assembled.config.server.runtime.effective_shards();
                let state = Arc::clone(&self.assembled.app_state);
                let engine = self.assembled.engine.clone();
                let conns = Arc::clone(&active_connections);
                let (resolved_addr, tpc_handle) = gap_transport::serve_thread_per_core(
                    bind_addr,
                    shards,
                    move || {
                        build_http_server_router(
                            Arc::clone(&state),
                            engine.clone(),
                            Arc::clone(&conns),
                        )
                    },
                    tcp_stop,
                    tcp_options,
                    tcp_tls,
                )
                .map_err(|source| TransportControllerError::Io {
                    mode: TransportModeKind::HttpServer,
                    source,
                })?;
                join_handles.push(tokio::spawn(async move {
                    if let Err(err) = tpc_handle.join_async().await {
                        tracing::warn!(error = %err, "Thread-per-Core HTTP listener exited with error");
                    }
                }));
                resolved_addr
            }
            RuntimeTopology::WorkStealing => {
                let listener = TcpListener::bind(listen_raw).await.map_err(|source| {
                    TransportControllerError::Io {
                        mode: TransportModeKind::HttpServer,
                        source,
                    }
                })?;
                let local_addr =
                    listener
                        .local_addr()
                        .map_err(|source| TransportControllerError::Io {
                            mode: TransportModeKind::HttpServer,
                            source,
                        })?;
                let router = build_http_server_router(
                    Arc::clone(&self.assembled.app_state),
                    self.assembled.engine.clone(),
                    Arc::clone(&active_connections),
                );
                join_handles.push(tokio::spawn(async move {
                    let res = match tcp_tls {
                        Some(tls) => {
                            gap_transport::serve_tls(
                                listener,
                                router,
                                async move { tcp_stop.cancelled().await },
                                tcp_options,
                                tls,
                            )
                            .await
                        }
                        None => {
                            gap_transport::serve(
                                listener,
                                router,
                                async move { tcp_stop.cancelled().await },
                                tcp_options,
                            )
                            .await
                        }
                    };
                    if let Err(err) = res {
                        tracing::warn!(error = %err, "HTTP TCP listener exited with error");
                    }
                }));
                local_addr
            }
        };
        let bound_endpoint = format!("{scheme}://{local_addr}");

        Ok(RunningModeHandle {
            cancellation: cancel,
            join_handles,
            bound_endpoint,
            auxiliary_endpoint,
            active_connections,
            #[cfg(unix)]
            cleanup_socket: None,
        })
    }
}

fn http_serve_options(assembled: &Assembled) -> ServeOptions {
    #[allow(unused_mut)]
    let mut opts = ServeOptions {
        shutdown_grace: Duration::from_millis(assembled.config.server.shutdown_grace_ms),
        tcp_nodelay: assembled.config.server.runtime.tcp_nodelay,
        listen_backlog: i32::try_from(assembled.config.server.runtime.listen_backlog)
            .unwrap_or(1024)
            .max(1),
        ..ServeOptions::default()
    };
    #[cfg(feature = "http3")]
    if let Some(ref h3_raw) = assembled.config.server.http3_listen
        && let Ok(h3_addr) = h3_raw.parse::<SocketAddr>()
    {
        opts.alt_svc_h3_port = Some(h3_addr.port());
    }
    opts
}

#[cfg(feature = "http3")]
fn http3_serve_options(assembled: &Assembled) -> Http3ServeOptions {
    Http3ServeOptions {
        serve: http_serve_options(assembled),
        max_request_body_bytes: usize::try_from(assembled.config.limits.max_request_body_bytes)
            .unwrap_or(gap_transport::DEFAULT_HTTP3_MAX_BODY_BYTES),
    }
}

struct ActiveCounterGuard {
    counter: Arc<AtomicUsize>,
    released: bool,
}

impl ActiveCounterGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self {
            counter,
            released: false,
        }
    }
}

impl Drop for ActiveCounterGuard {
    fn drop(&mut self) {
        if !self.released {
            self.counter.fetch_sub(1, Ordering::Relaxed);
            self.released = true;
        }
    }
}

#[derive(Clone)]
struct HttpLayerState {
    app_state: Arc<AppState>,
    engine: TransportEngine,
    active_connections: Arc<AtomicUsize>,
}

/// Builds an [`axum::Router`] for `http_server` that preserves all routes (`/healthz`,
/// `/readyz`, `/metrics`, `/mcp`, `/a2a`, `/agui`, SSE `GET /graphql`) while enforcing
/// [`TransportOrigin::HttpServer`] provenance stamping and spoofed-origin rejection (`OPS-056`).
pub fn build_http_server_router(
    app_state: Arc<AppState>,
    engine: TransportEngine,
    active_connections: Arc<AtomicUsize>,
) -> Router {
    let layer_state = HttpLayerState {
        app_state: Arc::clone(&app_state),
        engine,
        active_connections,
    };
    gap_transport::router(app_state).layer(middleware::from_fn_with_state(
        layer_state,
        http_server_origin_middleware,
    ))
}

async fn http_server_origin_middleware(
    State(layer): State<HttpLayerState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let _guard = ActiveCounterGuard::acquire(Arc::clone(&layer.active_connections));

    if has_spoofed_origin_header(req.headers()) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            NegotiatedMedia::GraphqlResponseJson,
            "FORBIDDEN",
            "caller-supplied transport provenance headers are forbidden (OPS-056)",
        );
    }

    if req.uri().path() == "/graphql" && req.method() == Method::POST {
        let media = match negotiate_accept(req.headers(), RouteLabel::Graphql) {
            Ok(media) => media,
            Err(err) => {
                return json_error_response(
                    StatusCode::NOT_ACCEPTABLE,
                    NegotiatedMedia::GraphqlResponseJson,
                    "UNSUPPORTED_FEATURE",
                    err.message(),
                );
            }
        };
        if media == NegotiatedMedia::EventStream {
            return next.run(req).await;
        }

        if let Err(err) = check_post_content_type(req.headers()) {
            return json_error_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                media,
                "UNSUPPORTED_MEDIA_TYPE",
                err.message(),
            );
        }

        let (parts, body) = req.into_parts();
        let max_bytes = usize::try_from(layer.app_state.config.limits.max_request_body_bytes)
            .unwrap_or(1024 * 1024);
        let bytes = match to_bytes(body, max_bytes).await {
            Ok(b) => b,
            Err(_) => {
                return json_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    media,
                    "BAD_REQUEST",
                    "HTTP request body exceeds max_request_body_bytes",
                );
            }
        };

        let principal = match authenticate_headers(
            &parts.headers,
            &layer.app_state.config,
            &*layer.app_state.api_key_verifier,
        ) {
            Ok(p) => p.with_transport_origin(TransportOrigin::HttpServer, None, None),
            Err(err) => {
                return json_error_response(
                    StatusCode::UNAUTHORIZED,
                    media,
                    "UNAUTHENTICATED",
                    err.message(),
                );
            }
        };

        return execute_origin_stamped_graphql(
            &layer.app_state,
            &layer.engine,
            &parts.headers,
            &bytes,
            principal,
            media,
        )
        .await;
    }

    next.run(req).await
}

fn has_spoofed_origin_header(headers: &HeaderMap) -> bool {
    SPOOFED_ORIGIN_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
}

fn find_spoofed_origin_in_json(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if SPOOFED_ORIGIN_JSON_KEYS
                .iter()
                .any(|k| map.contains_key(*k))
            {
                return true;
            }
            if let Some(Value::Object(ext)) = map.get("extensions") {
                if SPOOFED_ORIGIN_JSON_KEYS
                    .iter()
                    .any(|k| ext.contains_key(*k))
                {
                    return true;
                }
                if let Some(Value::Object(gap)) = ext.get("gap")
                    && SPOOFED_ORIGIN_JSON_KEYS
                        .iter()
                        .any(|k| gap.contains_key(*k))
                {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items.iter().any(find_spoofed_origin_in_json),
        _ => false,
    }
}

async fn execute_origin_stamped_graphql(
    state: &Arc<AppState>,
    engine: &TransportEngine,
    headers: &HeaderMap,
    body_bytes: &[u8],
    principal: Principal,
    media: NegotiatedMedia,
) -> Response {
    if state.config.draining.load(Ordering::Acquire) {
        return json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            media,
            "UNAVAILABLE",
            "gateway is draining",
        );
    }

    if let Err(err) = check_json_depth(body_bytes, state.config.max_json_depth) {
        return json_error_response(StatusCode::BAD_REQUEST, media, "BAD_REQUEST", err.message());
    }

    let raw_json: Value = match serde_json::from_slice(body_bytes) {
        Ok(val) => val,
        Err(_) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                media,
                "GRAPHQL_PARSE_FAILED",
                "invalid GraphQL JSON payload",
            );
        }
    };

    if find_spoofed_origin_in_json(&raw_json) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            media,
            "FORBIDDEN",
            "caller-supplied transport provenance attributes are forbidden (OPS-056)",
        );
    }

    match raw_json {
        Value::Object(_) => {
            let gql_req: GraphqlRequest = match serde_json::from_value(raw_json) {
                Ok(req) => req,
                Err(_) => {
                    return json_error_response(
                        StatusCode::BAD_REQUEST,
                        media,
                        "BAD_REQUEST",
                        "invalid GraphQL request object",
                    );
                }
            };
            let (status, resp) = Box::pin(execute_single_graphql(
                state, engine, headers, gql_req, &principal,
            ))
            .await;
            let body = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            build_graphql_http_response(status, media, body)
        }
        Value::Array(items) => {
            let max_batch = usize::try_from(state.config.limits.max_root_fields)
                .unwrap_or(MAX_LAN_BINARY_BATCH_CAP)
                .clamp(1, MAX_LAN_BINARY_BATCH_CAP);
            if items.is_empty() {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    media,
                    "BAD_REQUEST",
                    "empty GraphQL batch array",
                );
            }
            if items.len() > max_batch {
                return json_error_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    media,
                    "COMPLEXITY_EXCEEDED",
                    &format!(
                        "GraphQL batch array length {} exceeds cap ({max_batch})",
                        items.len()
                    ),
                );
            }
            let mut results = Vec::with_capacity(items.len());
            for item in items {
                let gql_req: GraphqlRequest = match serde_json::from_value(item) {
                    Ok(req) => req,
                    Err(_) => {
                        return json_error_response(
                            StatusCode::BAD_REQUEST,
                            media,
                            "BAD_REQUEST",
                            "invalid GraphQL batch item",
                        );
                    }
                };
                let (_status, resp) = Box::pin(execute_single_graphql(
                    state, engine, headers, gql_req, &principal,
                ))
                .await;
                results.push(resp);
            }
            let body = serde_json::to_vec(&results).unwrap_or_else(|_| b"[]".to_vec());
            build_graphql_http_response(StatusCode::OK, media, body)
        }
        _ => json_error_response(
            StatusCode::BAD_REQUEST,
            media,
            "BAD_REQUEST",
            "GraphQL request payload must be a JSON object or non-empty batch array",
        ),
    }
}

async fn execute_single_graphql(
    state: &Arc<AppState>,
    engine: &TransportEngine,
    headers: &HeaderMap,
    req: GraphqlRequest,
    principal: &Principal,
) -> (StatusCode, GraphqlResponse) {
    let admit_guard = match state.admission.admit(principal, headers) {
        Ok(guard) => guard,
        Err(err) => {
            let status = match err.code() {
                ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::FORBIDDEN,
            };
            return (status, error_graphql_response(err));
        }
    };

    let now = tokio::time::Instant::now();
    let deadline = compute_request_deadline(
        now,
        parse_client_deadline_ms(headers),
        state.config.default_deadline,
        state.config.max_deadline,
    )
    .into_std();
    let trace = resolve_trace_context(headers);
    let request_id_str = resolve_request_id(headers);
    let request_id = Uuid::parse_str(&request_id_str).unwrap_or_else(|_| Uuid::now_v7());
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| IdempotencyKey::new(raw).ok());
    let hop = if principal.transport_origin() == Some(TransportOrigin::OfflineLanPqc) {
        headers
            .get("x-gap-hop")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.trim().parse::<u8>().ok())
            .unwrap_or(0)
    } else if headers.contains_key("x-gap-hop") {
        admit_guard.set_outcome(AdmissionOutcome::Ignore);
        admit_guard.release();
        return (
            StatusCode::FORBIDDEN,
            error_graphql_response(GapError::new(
                ErrorCode::Forbidden,
                "caller-supplied `x-gap-hop` header is forbidden on untrusted transports",
            )),
        );
    } else {
        0
    };

    let snapshot_arc =
        gap_transport::engine::scope_snapshot_to_tenant(state.snapshot.pin(), &principal.tenant);

    let ctx = match RequestContext::try_new(
        request_id,
        principal.tenant.clone(),
        principal.clone(),
        deadline,
        Budget::new(state.config.limits.max_cost_units),
        trace,
        hop,
        idempotency_key,
        snapshot_arc,
    ) {
        Ok(ctx) => ctx,
        Err(err) => {
            admit_guard.set_outcome(AdmissionOutcome::Ignore);
            admit_guard.release();
            return (StatusCode::FORBIDDEN, error_graphql_response(err));
        }
    };

    let resp = GraphqlEngine::execute(engine, &ctx, req).await;
    if resp.errors.is_empty() {
        admit_guard.set_outcome(AdmissionOutcome::Success);
    } else if resp.data.is_none() {
        admit_guard.set_outcome(AdmissionOutcome::Dropped);
    } else {
        admit_guard.set_outcome(AdmissionOutcome::Ignore);
    }
    admit_guard.release();

    let status = status_for_graphql_response(&resp);
    (status, resp)
}

fn parse_client_deadline_ms(headers: &HeaderMap) -> Option<u64> {
    headers
        .get("x-gap-deadline-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn status_for_graphql_response(resp: &GraphqlResponse) -> StatusCode {
    if resp.data.is_some() {
        return StatusCode::OK;
    }
    for err in &resp.errors {
        match err.extensions.code {
            ErrorCode::Unauthenticated => return StatusCode::UNAUTHORIZED,
            ErrorCode::Forbidden
            | ErrorCode::AuthRequired
            | ErrorCode::ApprovalRequired
            | ErrorCode::TenantMismatch => return StatusCode::FORBIDDEN,
            ErrorCode::RateLimited | ErrorCode::BudgetExceeded => {
                return StatusCode::TOO_MANY_REQUESTS;
            }
            ErrorCode::Overloaded | ErrorCode::BranchUnavailable => {
                return StatusCode::SERVICE_UNAVAILABLE;
            }
            ErrorCode::DeadlineExceeded | ErrorCode::BranchTimeout => {
                return StatusCode::REQUEST_TIMEOUT;
            }
            ErrorCode::ParseError
            | ErrorCode::ValidationError
            | ErrorCode::TypeMismatch
            | ErrorCode::UnknownField
            | ErrorCode::OperationNotAllowed
            | ErrorCode::ComplexityExceeded
            | ErrorCode::DepthExceeded
            | ErrorCode::UnsupportedFeature
            | ErrorCode::PartitionKeyRequired
            | ErrorCode::IdempotencyConflict => {
                return StatusCode::UNPROCESSABLE_ENTITY;
            }
            _ => {}
        }
    }
    StatusCode::OK
}

fn error_graphql_response(err: GapError) -> GraphqlResponse {
    GraphqlResponse {
        data: None,
        errors: vec![err],
        extensions: Map::new(),
    }
}

fn json_error_response(
    status: StatusCode,
    media: NegotiatedMedia,
    code: &str,
    message: &str,
) -> Response {
    let payload = json!({
        "errors": [{
            "message": message,
            "extensions": { "code": code },
        }]
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    build_graphql_http_response(status, media, bytes)
}

fn build_graphql_http_response(
    status: StatusCode,
    media: NegotiatedMedia,
    body: Vec<u8>,
) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    let content_type = match media {
        NegotiatedMedia::GraphqlResponseJson if status == StatusCode::OK => {
            "application/graphql-response+json; charset=utf-8"
        }
        NegotiatedMedia::GraphqlResponseJson => "application/graphql-response+json; charset=utf-8",
        NegotiatedMedia::LegacyApplicationJson => "application/json; charset=utf-8",
        NegotiatedMedia::EventStream => "text/event-stream; charset=utf-8",
    };
    if let Ok(val) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, val);
    }
    resp
}

#[derive(Clone, Copy)]
enum CidrRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrRange {
    fn parse(raw: &str) -> Result<Self, TransportControllerError> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
            TransportControllerError::Validation(format!(
                "invalid `lan_allow_cidrs` entry `{trimmed}`: missing `/prefix`"
            ))
        })?;
        let ip: IpAddr = addr_str.parse().map_err(|err| {
            TransportControllerError::Validation(format!(
                "invalid IP in `lan_allow_cidrs` `{trimmed}`: {err}"
            ))
        })?;
        let prefix: u32 = prefix_str.parse().map_err(|err| {
            TransportControllerError::Validation(format!(
                "invalid CIDR prefix in `{trimmed}`: {err}"
            ))
        })?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(TransportControllerError::Validation(format!(
                        "IPv4 prefix > 32 in `{trimmed}`"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0_u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(TransportControllerError::Validation(format!(
                        "IPv6 prefix > 128 in `{trimmed}`"
                    )));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0_u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn parse_lan_allow_cidrs(cidrs: &[String]) -> Result<Vec<CidrRange>, TransportControllerError> {
    cidrs.iter().map(|s| CidrRange::parse(s)).collect()
}

#[derive(Clone)]
struct OfflineLanServeContext {
    assembled: Arc<Assembled>,
    acceptor: Arc<LanPqcAcceptor>,
    trust_store: SharedLanTrustStore,
    allow_cidrs: Arc<Vec<CidrRange>>,
    local_node_id: String,
    max_hops: usize,
    shutdown_grace: Duration,
    active_connections: Arc<AtomicUsize>,
}

async fn run_offline_lan_accept_loop(
    listener: TcpListener,
    ctx: OfflineLanServeContext,
    cancel: CancellationToken,
) {
    let conn_permits = Arc::new(tokio::sync::Semaphore::new(MAX_LAN_CONNECTIONS));
    let drain_notify = Arc::new(Notify::new());
    loop {
        let permit = tokio::select! {
            () = cancel.cancelled() => break,
            p = Arc::clone(&conn_permits).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let accepted_tcp = tokio::select! {
            () = cancel.cancelled() => {
                drop(permit);
                break;
            }
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    tracing::warn!(error = %err, "offline_lan TCP accept error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            }
        };

        let (tcp, peer_addr) = accepted_tcp;
        if !ctx.allow_cidrs.is_empty()
            && !ctx
                .allow_cidrs
                .iter()
                .any(|cidr| cidr.contains(peer_addr.ip()))
        {
            drop(permit);
            tracing::warn!(%peer_addr, "offline_lan rejected connection outside lan_allow_cidrs");
            drop(tcp);
            continue;
        }

        let conn_ctx = ctx.clone();
        let conn_cancel = cancel.child_token();
        let notify = Arc::clone(&drain_notify);
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = ActiveCounterGuard::acquire(Arc::clone(&conn_ctx.active_connections));
            handle_offline_lan_connection(tcp, conn_ctx, conn_cancel).await;
            drop(_guard);
            notify.notify_waiters();
        });
    }

    let deadline = tokio::time::Instant::now() + ctx.shutdown_grace;
    while ctx.active_connections.load(Ordering::Acquire) > 0 {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let _ = tokio::time::timeout(deadline - now, drain_notify.notified()).await;
    }
}

const MAX_LAN_CONNECTIONS: usize = 64;
const MAX_LAN_BINARY_INFLIGHT: usize = 32;
const MAX_LAN_BINARY_BATCH_CAP: usize = 64;
const CREDENTIAL_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
];

fn offline_lan_principal(ctx: &OfflineLanServeContext, remote_peer: &VerifiedLanPeer) -> Principal {
    let mut scopes = BTreeSet::new();
    for s in DEFAULT_LAN_SCOPES {
        scopes.insert((*s).to_owned());
    }
    let fp = remote_peer.fingerprint.to_prefixed_string();
    let trust_str = match remote_peer.trust_tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    };
    let mut principal = Principal::new(
        format!("lan-peer:{}", remote_peer.peer_id),
        PrincipalKind::Service,
        ctx.assembled.config.gateway.default_tenant.clone(),
    );
    principal.scopes = scopes;
    principal.attrs.insert(
        "trust_tier".to_owned(),
        AttrValue::Text(trust_str.to_owned()),
    );
    principal.attrs.insert(
        "peer_id".to_owned(),
        AttrValue::Text(remote_peer.peer_id.clone()),
    );
    // Server-verified LAN PQC provenance (`OPS-056`, `FED-023`).
    principal.with_transport_origin(TransportOrigin::OfflineLanPqc, None, Some(&fp))
}

async fn handle_offline_lan_connection(
    tcp: TcpStream,
    ctx: OfflineLanServeContext,
    cancel: CancellationToken,
) {
    // Snapshot LanTrustStore synchronously before `.await` (`INV-02`: no mutex guard across `.await`).
    let mut scratch_store = ctx.trust_store.snapshot();
    let accept_res = Box::pin(ctx.acceptor.accept(tcp, &mut scratch_store)).await;
    // Always sync back any key-drift quarantine updates observed during verification (`FED-023`, `FED-025`).
    ctx.trust_store.merge_handshake_state(&scratch_store);

    let accepted = match accept_res {
        Ok(stream) => stream,
        Err(err) => {
            tracing::warn!(error = %err, "offline_lan PQC handshake failed");
            return;
        }
    };

    let io_timeout = Duration::from_millis(ctx.assembled.config.limits.request_deadline_ms)
        .max(Duration::from_secs(5));
    let max_body =
        usize::try_from(ctx.assembled.config.limits.max_request_body_bytes).unwrap_or(1024 * 1024);

    let mut reader = BufReader::new(accepted.stream);
    let is_gapb = tokio::select! {
        () = cancel.cancelled() => {
            let _ = write_http1_response(
                reader.get_mut(),
                json_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    NegotiatedMedia::GraphqlResponseJson,
                    "UNAVAILABLE",
                    "offline LAN peer is draining",
                ),
            )
            .await;
            return;
        }
        peek = tokio::time::timeout(io_timeout, peek_is_gapb_magic(&mut reader)) => {
            match peek {
                Ok(Ok(flag)) => flag,
                Ok(Err(err)) => {
                    let _ = write_http1_response(
                        reader.get_mut(),
                        json_error_response(
                            StatusCode::BAD_REQUEST,
                            NegotiatedMedia::GraphqlResponseJson,
                            "BAD_REQUEST",
                            &err.to_string(),
                        ),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = write_http1_response(
                        reader.get_mut(),
                        json_error_response(
                            StatusCode::REQUEST_TIMEOUT,
                            NegotiatedMedia::GraphqlResponseJson,
                            "TIMEOUT",
                            "LAN request read timed out",
                        ),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    if is_gapb {
        Box::pin(serve_offline_lan_binary_stream(
            reader,
            ctx,
            accepted.remote_peer,
            cancel,
            io_timeout,
            max_body,
        ))
        .await;
        return;
    }

    let req = tokio::select! {
        () = cancel.cancelled() => {
            let _ = write_http1_response(
                reader.get_mut(),
                json_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    NegotiatedMedia::GraphqlResponseJson,
                    "UNAVAILABLE",
                    "offline LAN peer is draining",
                ),
            )
            .await;
            return;
        }
        res = tokio::time::timeout(io_timeout, read_http1_request(&mut reader, max_body)) => {
            match res {
                Ok(Ok(r)) => r,
                Ok(Err((status, msg))) => {
                    let _ = write_http1_response(
                        reader.get_mut(),
                        json_error_response(
                            status,
                            NegotiatedMedia::GraphqlResponseJson,
                            "BAD_REQUEST",
                            &msg,
                        ),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = write_http1_response(
                        reader.get_mut(),
                        json_error_response(
                            StatusCode::REQUEST_TIMEOUT,
                            NegotiatedMedia::GraphqlResponseJson,
                            "TIMEOUT",
                            "LAN request read timed out",
                        ),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    let resp = Box::pin(dispatch_offline_lan_request(
        &ctx,
        &accepted.remote_peer,
        req,
    ))
    .await;
    let _ = write_http1_response(reader.get_mut(), resp).await;
}

async fn try_read_lan_wire_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    max_frame_bytes: usize,
) -> Result<Option<GapWireFrame>, String> {
    let mut first = [0_u8; 1];
    match stream.read(&mut first).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(err) => return Err(format!("reading LAN GAPB header failed: {err}")),
    }
    let mut header = [0_u8; GAPB_HEADER_LEN];
    header[0] = first[0];
    stream
        .read_exact(&mut header[1..])
        .await
        .map_err(|err| format!("reading LAN GAPB header failed: {err}"))?;
    let parsed = parse_frame_header(&header, max_frame_bytes).map_err(|err| err.to_string())?;
    let mut buf = Vec::with_capacity(GAPB_HEADER_LEN + parsed.payload_len.min(64 * 1024));
    buf.extend_from_slice(&header);
    let mut remaining = parsed.payload_len;
    let mut chunk = [0_u8; 8192];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .await
            .map_err(|err| format!("reading LAN GAPB payload failed: {err}"))?;
        if n == 0 {
            return Err("truncated LAN GAPB payload".to_owned());
        }
        buf.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    let (frame, _) = decode_frame(&buf, max_frame_bytes).map_err(|err| err.to_string())?;
    Ok(Some(frame))
}

fn gapb_protocol_error_frame(
    stream_id: u64,
    status: StatusCode,
    code: &str,
    message: &str,
) -> GapWireFrame {
    GapWireFrame {
        payload: Some(gap_wire_frame::Payload::Error(GapWireError {
            stream_id,
            status_code: u32::from(status.as_u16()),
            code: code.to_owned(),
            message: message.to_owned(),
        })),
    }
}

fn json_graphql_error(status: StatusCode, code: &str, message: &str) -> GraphqlResponse {
    let error_code = match (status, code) {
        (StatusCode::FORBIDDEN, _) => ErrorCode::Forbidden,
        (StatusCode::SERVICE_UNAVAILABLE, _) => ErrorCode::Overloaded,
        (_, "GRAPHQL_PARSE_FAILED") => ErrorCode::ParseError,
        _ => ErrorCode::ValidationError,
    };
    error_graphql_response(GapError::new(error_code, message))
}

fn parse_wire_json_object(
    raw: &[u8],
    max_body: usize,
    max_json_depth: usize,
    field: &str,
) -> Result<Option<Map<String, Value>>, (StatusCode, String)> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > max_body {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("GAPB `{field}` payload exceeds max_request_body_bytes"),
        ));
    }
    check_json_depth(raw, max_json_depth)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.message().to_owned()))?;
    let val: Value = serde_json::from_slice(raw)
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("invalid `{field}` JSON")))?;
    if find_spoofed_origin_in_json(&val) {
        return Err((
            StatusCode::FORBIDDEN,
            "caller-supplied transport provenance attributes are forbidden (OPS-056)".to_owned(),
        ));
    }
    match val {
        Value::Object(map) => Ok(Some(map)),
        Value::Null => Ok(None),
        _ => Err((
            StatusCode::BAD_REQUEST,
            format!("GAPB `{field}` JSON must be an object"),
        )),
    }
}

async fn execute_offline_lan_wire_request(
    ctx: &OfflineLanServeContext,
    remote_peer: &VerifiedLanPeer,
    wire_req: GapWireRequest,
    max_body: usize,
) -> GapWireResponse {
    let stream_id = wire_req.stream_id;
    let err_to_resp = |status: StatusCode, code: &str, msg: &str| GapWireResponse {
        stream_id,
        status_code: u32::from(status.as_u16()),
        body_json: Bytes::from(
            serde_json::to_vec(&json_graphql_error(status, code, msg))
                .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        content_type: "application/graphql-response+json".to_owned(),
        cache_hit: false,
    };

    if ctx.assembled.draining.load(Ordering::Acquire) {
        return err_to_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "offline LAN peer is draining",
        );
    }

    let mut headers = HeaderMap::new();
    for hdr in &wire_req.headers {
        let name_trim = hdr.key.trim();
        if name_trim.is_empty() {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(name_trim.as_bytes()) else {
            return err_to_resp(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "invalid GAPB request header name",
            );
        };
        let Ok(val) = HeaderValue::from_str(hdr.value.trim()) else {
            return err_to_resp(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "invalid GAPB request header value",
            );
        };
        headers.append(name, val);
    }

    if has_spoofed_origin_header(&headers) {
        return err_to_resp(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "caller-supplied transport provenance headers are forbidden (OPS-056)",
        );
    }

    if let Err(err) = check_lan_hop_and_loop(&headers, &ctx.local_node_id, ctx.max_hops) {
        return err_to_resp(StatusCode::FORBIDDEN, "FORBIDDEN", &err);
    }

    // Zero Token Passthrough (`SEC-011`, `FED-027`, `FED-028`): never honor or forward caller
    // bearer/session credentials on LAN peer tunnels.
    for cred in CREDENTIAL_HEADER_NAMES {
        headers.remove(*cred);
    }

    if !wire_req.idempotency_key.trim().is_empty() && !headers.contains_key("idempotency-key") {
        let Ok(val) = HeaderValue::from_str(wire_req.idempotency_key.trim()) else {
            return err_to_resp(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "invalid GAPB idempotency_key header value",
            );
        };
        headers.insert("idempotency-key", val);
    }

    if wire_req.query.len() > max_body {
        return err_to_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "BAD_REQUEST",
            "GAPB query exceeds max_request_body_bytes",
        );
    }

    let max_json_depth = ctx.assembled.app_state.config.max_json_depth;
    let variables = match parse_wire_json_object(
        &wire_req.variables_json,
        max_body,
        max_json_depth,
        "variables_json",
    ) {
        Ok(v) => v,
        Err((status, msg)) => return err_to_resp(status, "BAD_REQUEST", &msg),
    };
    let extensions = match parse_wire_json_object(
        &wire_req.extensions_json,
        max_body,
        max_json_depth,
        "extensions_json",
    ) {
        Ok(v) => v,
        Err((status, msg)) => return err_to_resp(status, "BAD_REQUEST", &msg),
    };

    let gql_req = GraphqlRequest {
        query: (!wire_req.query.trim().is_empty()).then_some(wire_req.query),
        operation_name: (!wire_req.operation_name.trim().is_empty())
            .then_some(wire_req.operation_name),
        variables: variables.unwrap_or_default(),
        extensions: extensions.unwrap_or_default(),
    };

    let principal = offline_lan_principal(ctx, remote_peer);
    let (status, resp) = Box::pin(execute_single_graphql(
        &ctx.assembled.app_state,
        &ctx.assembled.engine,
        &headers,
        gql_req,
        &principal,
    ))
    .await;

    let cache_hit = resp
        .extensions
        .get("gap")
        .and_then(|g| g.get("cacheHit"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let content_type = if wire_req.media_type.trim() == "application/json" {
        "application/json".to_owned()
    } else {
        "application/graphql-response+json".to_owned()
    };
    let body_json = Bytes::from(serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec()));
    GapWireResponse {
        stream_id,
        status_code: u32::from(status.as_u16()),
        body_json,
        content_type,
        cache_hit,
    }
}

fn encode_lan_frame_or_error(
    frame: &GapWireFrame,
    stream_id: u64,
    max_frame_cap: usize,
) -> Option<Bytes> {
    match encode_frame(frame, max_frame_cap) {
        Ok(encoded) => Some(encoded),
        Err(err) => {
            let err_frame = gapb_protocol_error_frame(
                stream_id,
                StatusCode::PAYLOAD_TOO_LARGE,
                "RESPONSE_TOO_LARGE",
                &format!("failed encoding GAPB response frame: {err}"),
            );
            encode_frame(&err_frame, max_frame_cap.max(1024)).ok()
        }
    }
}

async fn write_lan_bytes_with_timeout<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    flush: bool,
    timeout: Duration,
) -> bool {
    if !matches!(
        tokio::time::timeout(timeout, writer.write_all(bytes)).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    if flush
        && !matches!(
            tokio::time::timeout(timeout, writer.flush()).await,
            Ok(Ok(()))
        )
    {
        return false;
    }
    true
}

async fn serve_offline_lan_binary_stream<S>(
    stream: BufReader<S>,
    ctx: OfflineLanServeContext,
    remote_peer: VerifiedLanPeer,
    cancel: CancellationToken,
    io_timeout: Duration,
    max_body: usize,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let max_frame_cap = max_body.max(DEFAULT_MAX_FRAME_BYTES);
    let max_batch = usize::try_from(ctx.assembled.app_state.config.limits.max_root_fields)
        .unwrap_or(MAX_LAN_BINARY_BATCH_CAP)
        .clamp(1, MAX_LAN_BINARY_BATCH_CAP);

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(MAX_LAN_BINARY_INFLIGHT * 2);
    let inflight_permits = Arc::new(tokio::sync::Semaphore::new(MAX_LAN_BINARY_INFLIGHT));
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                break;
            }
            maybe_bytes = out_rx.recv() => {
                if let Some(bytes) = maybe_bytes {
                    if !write_lan_bytes_with_timeout(&mut write_half, &bytes, out_rx.is_empty(), io_timeout).await {
                        tasks.abort_all();
                        return;
                    }
                } else {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            read_res = tokio::time::timeout(io_timeout, try_read_lan_wire_frame(&mut read_half, max_frame_cap)), if tasks.len() < MAX_LAN_BINARY_INFLIGHT => {
                match read_res {
                    Ok(Ok(Some(frame))) => {
                        match frame.payload {
                            Some(gap_wire_frame::Payload::Ping(nonce)) => {
                                let pong = GapWireFrame {
                                    payload: Some(gap_wire_frame::Payload::Pong(nonce)),
                                };
                                if let Some(encoded) = encode_lan_frame_or_error(&pong, 0, max_frame_cap) {
                                    let _ = out_tx.send(encoded).await;
                                }
                            }
                            Some(gap_wire_frame::Payload::Request(wire_req)) => {
                                let permit = tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => break,
                                    p = Arc::clone(&inflight_permits).acquire_owned() => match p {
                                        Ok(p) => p,
                                        Err(_) => break,
                                    },
                                };
                                let req_ctx = ctx.clone();
                                let peer = remote_peer.clone();
                                let tx = out_tx.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    let sid = wire_req.stream_id;
                                    let resp = Box::pin(execute_offline_lan_wire_request(
                                        &req_ctx,
                                        &peer,
                                        wire_req,
                                        max_body,
                                    ))
                                    .await;
                                    let out = GapWireFrame {
                                        payload: Some(gap_wire_frame::Payload::Response(resp)),
                                    };
                                    if let Some(encoded) = encode_lan_frame_or_error(&out, sid, max_frame_cap) {
                                        let _ = tx.send(encoded).await;
                                    }
                                });
                            }
                            Some(gap_wire_frame::Payload::BatchRequest(batch)) => {
                                if batch.requests.len() > max_batch {
                                    let bid = batch.batch_id;
                                    let err_frame = gapb_protocol_error_frame(
                                        bid,
                                        StatusCode::UNPROCESSABLE_ENTITY,
                                        "COMPLEXITY_EXCEEDED",
                                        &format!(
                                            "GAPB batch size {} exceeds cap ({max_batch})",
                                            batch.requests.len()
                                        ),
                                    );
                                    if let Some(encoded) = encode_lan_frame_or_error(&err_frame, bid, max_frame_cap) {
                                        let _ = out_tx.send(encoded).await;
                                    }
                                } else {
                                    let req_ctx = ctx.clone();
                                    let peer = remote_peer.clone();
                                    let tx = out_tx.clone();
                                    let permits = Arc::clone(&inflight_permits);
                                    let shut_c = cancel.clone();
                                    tasks.spawn(async move {
                                        let bid = batch.batch_id;
                                        let futs = batch.requests.into_iter().map(|item| {
                                            let rctx = req_ctx.clone();
                                            let p_c = peer.clone();
                                            let perm_c = Arc::clone(&permits);
                                            let cancel_c = shut_c.clone();
                                            async move {
                                                let sid = item.stream_id;
                                                let _permit = tokio::select! {
                                                    biased;
                                                    () = cancel_c.cancelled() => {
                                                        return GapWireResponse {
                                                            stream_id: sid,
                                                            status_code: 503,
                                                            body_json: Bytes::from_static(br#"{"errors":[{"message":"LAN peer shutting down","extensions":{"code":"GAP_OVERLOADED"}}]}"#),
                                                            content_type: "application/graphql-response+json".to_owned(),
                                                            cache_hit: false,
                                                        };
                                                    }
                                                    p = perm_c.acquire_owned() => match p {
                                                        Ok(p) => p,
                                                        Err(_) => {
                                                            return GapWireResponse {
                                                                stream_id: sid,
                                                                status_code: 503,
                                                                body_json: Bytes::from_static(br#"{"errors":[{"message":"LAN inflight capacity closed","extensions":{"code":"GAP_OVERLOADED"}}]}"#),
                                                                content_type: "application/graphql-response+json".to_owned(),
                                                                cache_hit: false,
                                                            };
                                                        }
                                                    },
                                                };
                                                Box::pin(execute_offline_lan_wire_request(
                                                    &rctx,
                                                    &p_c,
                                                    item,
                                                    max_body,
                                                ))
                                                .await
                                            }
                                        });
                                        let responses = futures_util::future::join_all(futs).await;
                                        let out = GapWireFrame {
                                            payload: Some(gap_wire_frame::Payload::BatchResponse(
                                                GapWireBatchResponse {
                                                    batch_id: bid,
                                                    responses,
                                                },
                                            )),
                                        };
                                        if let Some(encoded) = encode_lan_frame_or_error(&out, bid, max_frame_cap) {
                                            let _ = tx.send(encoded).await;
                                        }
                                    });
                                }
                            }
                            _ => {
                                let err_frame = gapb_protocol_error_frame(
                                    0,
                                    StatusCode::BAD_REQUEST,
                                    "VALIDATION_ERROR",
                                    "unsupported GAPB frame payload for LAN PQC tunnel",
                                );
                                if let Some(encoded) = encode_lan_frame_or_error(&err_frame, 0, max_frame_cap) {
                                    let _ = out_tx.send(encoded).await;
                                }
                            }
                        }
                    }
                    Ok(Ok(None)) => {
                        break;
                    }
                    Ok(Err(msg)) => {
                        let err_frame = gapb_protocol_error_frame(0, StatusCode::BAD_REQUEST, "BAD_REQUEST", &msg);
                        if let Some(encoded) = encode_lan_frame_or_error(&err_frame, 0, max_frame_cap) {
                            let _ = out_tx.send(encoded).await;
                        }
                        break;
                    }
                    Err(_) => {
                        let err_frame = gapb_protocol_error_frame(0, StatusCode::REQUEST_TIMEOUT, "TIMEOUT", "LAN GAPB frame read timed out");
                        if let Some(encoded) = encode_lan_frame_or_error(&err_frame, 0, max_frame_cap) {
                            let _ = out_tx.send(encoded).await;
                        }
                        break;
                    }
                }
            }
        }
    }

    drop(out_tx);
    let drain_deadline = tokio::time::sleep(ctx.shutdown_grace);
    tokio::pin!(drain_deadline);
    loop {
        if tasks.is_empty() && out_rx.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            maybe_bytes = out_rx.recv() => {
                if let Some(bytes) = maybe_bytes {
                    if !write_lan_bytes_with_timeout(&mut write_half, &bytes, false, io_timeout).await {
                        tasks.abort_all();
                        break;
                    }
                } else if tasks.is_empty() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            () = &mut drain_deadline => {
                tasks.abort_all();
                break;
            }
        }
    }
    let _ = tokio::time::timeout(io_timeout, write_half.flush()).await;
    let _ = tokio::time::timeout(io_timeout, write_half.shutdown()).await;
}

async fn dispatch_offline_lan_request(
    ctx: &OfflineLanServeContext,
    remote_peer: &VerifiedLanPeer,
    req: ParsedLanHttpRequest,
) -> Response {
    if has_spoofed_origin_header(&req.headers) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            NegotiatedMedia::GraphqlResponseJson,
            "FORBIDDEN",
            "caller-supplied transport provenance headers are forbidden (OPS-056)",
        );
    }

    if let Err(err) = check_lan_hop_and_loop(&req.headers, &ctx.local_node_id, ctx.max_hops) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            NegotiatedMedia::GraphqlResponseJson,
            "FORBIDDEN",
            &err,
        );
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") | ("GET", "/readyz") => {
            let status_json = json!({
                "status": if ctx.assembled.draining.load(Ordering::Acquire) { "draining" } else { "ok" },
                "transport": "offline_lan_pqc",
                "peer_id": remote_peer.peer_id,
            });
            let code = if ctx.assembled.draining.load(Ordering::Acquire) {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            let mut r = Response::new(Body::from(
                serde_json::to_vec(&status_json).unwrap_or_else(|_| b"{}".to_vec()),
            ));
            *r.status_mut() = code;
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            r
        }
        ("POST", "/graphql") => {
            let principal = offline_lan_principal(ctx, remote_peer);

            let media = negotiate_accept(&req.headers, RouteLabel::Graphql)
                .unwrap_or(NegotiatedMedia::GraphqlResponseJson);

            execute_origin_stamped_graphql(
                &ctx.assembled.app_state,
                &ctx.assembled.engine,
                &req.headers,
                &req.body,
                principal,
                media,
            )
            .await
        }
        _ => json_error_response(
            StatusCode::NOT_FOUND,
            NegotiatedMedia::GraphqlResponseJson,
            "NOT_FOUND",
            "unsupported LAN PQC endpoint",
        ),
    }
}

fn check_lan_hop_and_loop(
    headers: &HeaderMap,
    local_node_id: &str,
    max_hops: usize,
) -> Result<(), String> {
    for header_name in ["x-gap-hop", "x-gap-hop-count"] {
        if let Some(raw_val) = headers.get(header_name) {
            let hop_val = raw_val
                .to_str()
                .map_err(|_| format!("invalid `{header_name}` header"))?;
            let hops = hop_val
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid `{header_name}` header"))?;
            if hops > max_hops {
                return Err(format!(
                    "LAN hop limit exceeded (`{header_name}={hops}` > `{max_hops}`)"
                ));
            }
        }
    }
    for header_name in ["x-gap-via", "x-gap-trace-path"] {
        if let Some(raw_val) = headers.get(header_name) {
            let via_val = raw_val
                .to_str()
                .map_err(|_| format!("invalid `{header_name}` header"))?;
            for hop in via_val.split(',').map(str::trim) {
                if !hop.is_empty() && hop == local_node_id {
                    return Err(format!("LAN forwarding loop detected (`{header_name}`)"));
                }
            }
        }
    }
    Ok(())
}

struct ParsedLanHttpRequest {
    method: String,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn read_http1_request<S>(
    reader: &mut S,
    max_body_bytes: usize,
) -> Result<ParsedLanHttpRequest, (StatusCode, String)>
where
    S: AsyncBufRead + Unpin,
{
    let mut header_buf = Vec::new();
    loop {
        let mut line = String::new();
        let remaining_hdr = MAX_LAN_HTTP_HEADER_BYTES.saturating_sub(header_buf.len());
        let n = reader
            .take((remaining_hdr + 1) as u64)
            .read_line(&mut line)
            .await
            .map_err(|err| (StatusCode::BAD_REQUEST, format!("read failed: {err}")))?;
        if n == 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                "unexpected EOF in HTTP request".to_owned(),
            ));
        }
        if header_buf.len() + n > MAX_LAN_HTTP_HEADER_BYTES {
            return Err((
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "HTTP request headers exceed 32 KiB limit".to_owned(),
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_buf.extend_from_slice(line.as_bytes());
    }

    let head = std::str::from_utf8(&header_buf).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "HTTP request headers must be valid UTF-8".to_owned(),
        )
    })?;
    let mut lines = head.lines();
    let request_line = lines.next().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "empty HTTP request line".to_owned(),
        )
    })?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing HTTP method".to_owned()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing request target".to_owned()))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut headers = HeaderMap::new();
    let mut content_length: Option<usize> = None;
    for raw_line in lines {
        let trimmed = raw_line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed.split_once(':').ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "malformed HTTP header line".to_owned(),
            )
        })?;
        let key_lower = k.trim().to_ascii_lowercase();
        let val_trimmed = v.trim();
        if key_lower == "transfer-encoding" {
            return Err((
                StatusCode::NOT_IMPLEMENTED,
                "`Transfer-Encoding` is forbidden on offline LAN HTTP/1.1".to_owned(),
            ));
        }
        if key_lower == "content-length" {
            if content_length.is_some() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "duplicate `Content-Length` header".to_owned(),
                ));
            }
            let parsed_len = val_trimmed.parse::<usize>().map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid `Content-Length` header".to_owned(),
                )
            })?;
            if parsed_len > max_body_bytes {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request `Content-Length` exceeds max_request_body_bytes".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(key_lower.as_bytes()),
            HeaderValue::from_str(val_trimmed),
        ) {
            headers.insert(name, val);
        }
    }

    let content_length = content_length.unwrap_or(0);
    let mut body = Vec::with_capacity(content_length.min(64 * 1024));
    if content_length > 0 {
        let mut remaining = content_length;
        let mut chunk = [0_u8; 8192];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = reader.read(&mut chunk[..want]).await.map_err(|err| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("failed reading HTTP request body: {err}"),
                )
            })?;
            if n == 0 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "truncated HTTP request body".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }
    }

    Ok(ParsedLanHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http1_response<S>(stream: &mut S, resp: Response) -> io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let (parts, body) = resp.into_parts();
    let body_bytes = to_bytes(body, 64 * 1024 * 1024)
        .await
        .map_err(|err| io::Error::other(err.to_string()))?;
    let reason = parts.status.canonical_reason().unwrap_or("OK");
    let content_type = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let head = format!(
        "HTTP/1.1 {} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        parts.status.as_u16(),
        body_bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body_bytes).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(())
}

/// Computes the deterministic SHA-256/BLAKE3 short tag for a peer public key (`INV-15`).
#[must_use]
pub fn redacted_key_tag(pk: &HybridPeerPublicKey) -> String {
    let digest = blake3_hash(pk.to_base64url().as_bytes());
    hex_encode(&digest[..8])
}
