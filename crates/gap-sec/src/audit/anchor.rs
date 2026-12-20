//! Ed25519 audit-head anchoring, multi-sink export, and truncation detection (`SEC-091`, `SEC-092`, `TM-17`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use gap_core::clock::Timestamp;
use gap_core::error::{ErrorCode, GapError, GapResult};

use crate::audit::jcs::{decode_lower_hex_32, parse_canonical_u64_str, to_rfc8785_jcs};
use crate::audit::merkle::{MerkleInclusionProof, verify_merkle_inclusion};
use crate::authn::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, MlDsa65SigningKey, MlDsa65VerifyingKey, base64_decode,
    base64_encode, base64url_decode, ct_eq, hex_decode, hex_encode, sha256,
};
use crate::authn::json::JsonValue;

/// Default interval (`10 minutes`) between signed audit head anchors (`SEC-091`).
pub const DEFAULT_ANCHOR_INTERVAL_SECS: u64 = 600;

/// Domain separation prefix included in every Ed25519 audit-anchor signature (`SEC-091`).
pub const ANCHOR_DOMAIN_SEPARATOR: &str = "gap.audit.anchor.v1:";

/// Ed25519-signed checkpoint of an audit hash chain head (`SEC-091`, `TM-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAnchor {
    /// Target chain identifier (`"system"` or `"tenant:<tenant_id>"`).
    pub chain_id: String,
    /// Chain head sequence number at anchor time.
    pub head_seq: u64,
    /// Chain head 32-byte BLAKE3 digest at `head_seq`.
    pub head_hash: [u8; 32],
    /// Gateway timestamp when the anchor was minted (`UTC`).
    pub anchored_at: Timestamp,
    /// Gateway signing key identifier.
    pub key_id: String,
    /// 64-byte RFC 8032 Ed25519 signature over [`Self::canonical_signing_bytes`].
    pub signature: [u8; 64],
}

impl AuditAnchor {
    /// Constructs deterministic domain-separated RFC 8785 JCS bytes covered by the Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `head_seq` exceeds `i64::MAX`.
    pub fn canonical_signing_bytes(
        chain_id: &str,
        head_seq: u64,
        head_hash: &[u8; 32],
        anchored_at: Timestamp,
        key_id: &str,
    ) -> GapResult<Vec<u8>> {
        let seq_i64 = i64::try_from(head_seq).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "audit anchor sequence exceeds representable range",
            )
        })?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "anchored_at".to_owned(),
            JsonValue::String(anchored_at.to_string()),
        );
        obj.insert(
            "chain_id".to_owned(),
            JsonValue::String(chain_id.to_owned()),
        );
        obj.insert(
            "head_hash_hex".to_owned(),
            JsonValue::String(hex_encode(head_hash)),
        );
        obj.insert("head_seq".to_owned(), JsonValue::Int(seq_i64));
        obj.insert("key_id".to_owned(), JsonValue::String(key_id.to_owned()));

        let canonical = JsonValue::Object(obj).to_jcs_string();
        let mut bytes = Vec::with_capacity(ANCHOR_DOMAIN_SEPARATOR.len() + canonical.len());
        bytes.extend_from_slice(ANCHOR_DOMAIN_SEPARATOR.as_bytes());
        bytes.extend_from_slice(canonical.as_bytes());
        Ok(bytes)
    }

    /// Creates and signs an [`AuditAnchor`] using the gateway Ed25519 signing key (`SEC-091`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if `chain_id` or `key_id` is empty or signing fails.
    pub fn sign(
        chain_id: impl Into<String>,
        head_seq: u64,
        head_hash: [u8; 32],
        anchored_at: Timestamp,
        key_id: impl Into<String>,
        signing_key: &Ed25519SigningKey,
    ) -> GapResult<Self> {
        let chain_id = chain_id.into();
        let key_id = key_id.into();
        if chain_id.trim().is_empty() || key_id.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "audit anchor chain_id and key_id must be non-empty",
            ));
        }
        let payload =
            Self::canonical_signing_bytes(&chain_id, head_seq, &head_hash, anchored_at, &key_id)?;
        let signature = signing_key.sign(&payload)?;
        Ok(Self {
            chain_id,
            head_seq,
            head_hash,
            anchored_at,
            key_id,
            signature,
        })
    }

    /// Verifies this anchor's Ed25519 signature against `verifying_key` (`SEC-091`, `TM-17`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] or [`ErrorCode::ValidationError`] if verification fails.
    pub fn verify_signature(&self, verifying_key: &Ed25519VerifyingKey) -> GapResult<()> {
        let payload = Self::canonical_signing_bytes(
            &self.chain_id,
            self.head_seq,
            &self.head_hash,
            self.anchored_at,
            &self.key_id,
        )?;
        verifying_key.verify(&payload, &self.signature)
    }

    /// Serializes this signed anchor into deterministic RFC 8785 JCS JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert(
            "anchored_at".to_owned(),
            JsonValue::String(self.anchored_at.to_string()),
        );
        obj.insert(
            "chain_id".to_owned(),
            JsonValue::String(self.chain_id.clone()),
        );
        obj.insert(
            "head_hash_hex".to_owned(),
            JsonValue::String(hex_encode(&self.head_hash)),
        );
        obj.insert(
            "head_seq".to_owned(),
            JsonValue::Int(i64::try_from(self.head_seq).unwrap_or(i64::MAX)),
        );
        obj.insert("key_id".to_owned(), JsonValue::String(self.key_id.clone()));
        obj.insert(
            "signature_b64".to_owned(),
            JsonValue::String(base64_encode(&self.signature)),
        );
        JsonValue::Object(obj).to_jcs_string()
    }

    /// Parses a JSON-serialized [`AuditAnchor`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if required fields are missing or malformed.
    pub fn from_json_str(raw: &str) -> GapResult<Self> {
        let val = JsonValue::parse(raw)?;
        let chain_id = val
            .get_str("chain_id")
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing anchor chain_id"))?
            .to_owned();
        let key_id = val
            .get_str("key_id")
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing anchor key_id"))?
            .to_owned();
        let seq_i64 = val
            .get_i64("head_seq")
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing anchor head_seq"))?;
        let head_seq = u64::try_from(seq_i64)
            .map_err(|_| GapError::new(ErrorCode::ValidationError, "negative anchor head_seq"))?;

        let hash_hex = val.get_str("head_hash_hex").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "missing anchor head_hash_hex")
        })?;
        let hash_bytes = hex_decode(hash_hex)?;
        let head_hash: [u8; 32] = hash_bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "anchor head_hash_hex must decode to 32 bytes",
            )
        })?;

        let anchored_raw = val.get_str("anchored_at").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "missing anchor anchored_at")
        })?;
        let anchored_at: Timestamp = anchored_raw.parse().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "invalid anchor RFC 3339 timestamp",
            )
        })?;

        let sig_b64 = val.get_str("signature_b64").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "missing anchor signature_b64")
        })?;
        let sig_bytes = base64_decode(sig_b64)?;
        let signature: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "anchor signature_b64 must decode to 64 bytes",
            )
        })?;

        Ok(Self {
            chain_id,
            head_seq,
            head_hash,
            anchored_at,
            key_id,
            signature,
        })
    }
}

/// Destination sink interface for signed audit head anchors (`SEC-091`).
pub trait AnchorSink: Send + Sync {
    /// Short identifier for diagnostics and telemetry (`file`, `syslog`, `s3`).
    fn sink_kind(&self) -> &'static str;

    /// Persists or transmits one Ed25519-signed [`AuditAnchor`].
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if writing or transmitting the anchor fails.
    fn emit_anchor(&self, anchor: &AuditAnchor) -> GapResult<()>;
}

/// Append-only local filesystem sink for Ed25519 audit anchors (`SEC-091`).
#[derive(Debug)]
pub struct FileAnchorSink {
    path: PathBuf,
    write_guard: Mutex<()>,
}

impl FileAnchorSink {
    /// Creates a [`FileAnchorSink`] appending NDJSON lines to `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_guard: Mutex::new(()),
        }
    }

    /// Path of the underlying NDJSON anchor log file.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl AnchorSink for FileAnchorSink {
    fn sink_kind(&self) -> &'static str {
        "file"
    }

    fn emit_anchor(&self, anchor: &AuditAnchor) -> GapResult<()> {
        let _guard = self
            .write_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|_| {
                GapError::new(
                    ErrorCode::Internal,
                    "failed to create audit anchor directory",
                )
            })?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| GapError::new(ErrorCode::Internal, "failed to open audit anchor file"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Ok(meta) = file.metadata() {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }

        let line = format!("{}\n", anchor.to_json_string());
        file.write_all(line.as_bytes())
            .map_err(|_| GapError::new(ErrorCode::Internal, "failed to write audit anchor line"))?;
        file.sync_all()
            .map_err(|_| GapError::new(ErrorCode::Internal, "failed to sync audit anchor file"))?;
        Ok(())
    }
}

/// Pluggable transport for RFC 5424 syslog anchor messages (`SEC-091`).
pub trait SyslogTransport: Send + Sync {
    /// Transmits one formatted RFC 5424 syslog record.
    fn send_syslog_line(&self, line: &str) -> GapResult<()>;
}

/// In-memory [`SyslogTransport`] collector for deterministic testing and integration checks.
#[derive(Debug, Default)]
pub struct InMemorySyslogTransport {
    lines: Mutex<Vec<String>>,
}

impl InMemorySyslogTransport {
    /// Creates an empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of all received RFC 5424 syslog records.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl SyslogTransport for InMemorySyslogTransport {
    fn send_syslog_line(&self, line: &str) -> GapResult<()> {
        self.lines
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(line.to_owned());
        Ok(())
    }
}

/// RFC 5424 structured syslog anchor sink (`SEC-091`).
pub struct SyslogAnchorSink<T: SyslogTransport> {
    hostname: String,
    transport: T,
}

impl<T: SyslogTransport> std::fmt::Debug for SyslogAnchorSink<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyslogAnchorSink")
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

impl<T: SyslogTransport> SyslogAnchorSink<T> {
    /// Creates a [`SyslogAnchorSink`] tagging emitted lines with `hostname`.
    #[must_use]
    pub fn new(hostname: impl Into<String>, transport: T) -> Self {
        Self {
            hostname: hostname.into(),
            transport,
        }
    }

    /// Borrows the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }
}

fn escape_sd_param_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            _ => out.push(ch),
        }
    }
    out
}

fn strip_syslog_ctl(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

impl<T: SyslogTransport> AnchorSink for SyslogAnchorSink<T> {
    fn sink_kind(&self) -> &'static str {
        "syslog"
    }

    fn emit_anchor(&self, anchor: &AuditAnchor) -> GapResult<()> {
        let json = strip_syslog_ctl(&anchor.to_json_string());
        let hostname = strip_syslog_ctl(&self.hostname);
        let chain_esc = escape_sd_param_value(&anchor.chain_id);
        let key_id_esc = escape_sd_param_value(&anchor.key_id);
        let hash_hex = hex_encode(&anchor.head_hash);
        let msg = format!(
            "<134>1 {} {} gap-gateway audit - [gapAudit@0 chain=\"{}\" seq=\"{}\" hash=\"{}\" key_id=\"{}\"] {}",
            anchor.anchored_at, hostname, chain_esc, anchor.head_seq, hash_hex, key_id_esc, json
        );
        self.transport.send_syslog_line(&msg)
    }
}

/// Uploaded S3-compatible immutable anchor object (`SEC-091`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorObjectPut {
    /// Target bucket name.
    pub bucket: String,
    /// Object key (`<prefix>/<chain_id>/<seq>-<hash>.json`).
    pub object_key: String,
    /// UTF-8 canonical JSON body.
    pub body: Vec<u8>,
    /// Lowercase hex SHA-256 content digest for object integrity verification.
    pub sha256_hex: String,
}

/// Pluggable S3-compatible object upload transport (`SEC-091`).
pub trait ObjectPutTransport: Send + Sync {
    /// Uploads an immutable object to an S3-compatible endpoint.
    fn put_object(&self, obj: AnchorObjectPut) -> GapResult<()>;
}

/// In-memory S3-compatible bucket for offline testing.
#[derive(Debug, Default)]
pub struct InMemoryObjectBucket {
    objects: Mutex<Vec<AnchorObjectPut>>,
}

impl InMemoryObjectBucket {
    /// Creates an empty bucket.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of all uploaded anchor objects.
    #[must_use]
    pub fn objects(&self) -> Vec<AnchorObjectPut> {
        self.objects
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl ObjectPutTransport for InMemoryObjectBucket {
    fn put_object(&self, obj: AnchorObjectPut) -> GapResult<()> {
        self.objects
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(obj);
        Ok(())
    }
}

/// S3-compatible WORM object sink for Ed25519 audit anchors (`SEC-091`).
pub struct S3CompatibleAnchorSink<T: ObjectPutTransport> {
    bucket: String,
    prefix: String,
    transport: T,
}

impl<T: ObjectPutTransport> std::fmt::Debug for S3CompatibleAnchorSink<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3CompatibleAnchorSink")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl<T: ObjectPutTransport> S3CompatibleAnchorSink<T> {
    /// Creates an S3-compatible anchor sink writing under `s3://<bucket>/<prefix>/...`.
    #[must_use]
    pub fn new(bucket: impl Into<String>, prefix: impl Into<String>, transport: T) -> Self {
        Self {
            bucket: bucket.into(),
            prefix: prefix.into().trim_matches('/').to_owned(),
            transport,
        }
    }

    /// Borrows the underlying object transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: ObjectPutTransport> AnchorSink for S3CompatibleAnchorSink<T> {
    fn sink_kind(&self) -> &'static str {
        "s3"
    }

    fn emit_anchor(&self, anchor: &AuditAnchor) -> GapResult<()> {
        let safe_chain = anchor.chain_id.replace(':', "/");
        let hash_hex = hex_encode(&anchor.head_hash);
        let key = if self.prefix.is_empty() {
            format!("{safe_chain}/{:020}-{hash_hex}.json", anchor.head_seq)
        } else {
            format!(
                "{}/{safe_chain}/{:020}-{hash_hex}.json",
                self.prefix, anchor.head_seq
            )
        };
        let body = anchor.to_json_string().into_bytes();
        let digest_hex = hex_encode(&sha256(&body));
        self.transport.put_object(AnchorObjectPut {
            bucket: self.bucket.clone(),
            object_key: key,
            body,
            sha256_hex: digest_hex,
        })
    }
}

/// Periodic Ed25519 anchor cadence scheduler (`default 10 min`, `SEC-091`).
#[derive(Debug, Clone)]
pub struct AnchorScheduler {
    interval_secs: u64,
    last_anchored_at: BTreeMap<String, Timestamp>,
}

impl Default for AnchorScheduler {
    fn default() -> Self {
        Self::new(DEFAULT_ANCHOR_INTERVAL_SECS)
    }
}

impl AnchorScheduler {
    /// Creates an anchor scheduler firing every `interval_secs` (minimum `1` second).
    #[must_use]
    pub fn new(interval_secs: u64) -> Self {
        Self {
            interval_secs: interval_secs.max(1),
            last_anchored_at: BTreeMap::new(),
        }
    }

    /// Configured anchor interval in seconds.
    #[must_use]
    pub const fn interval_secs(&self) -> u64 {
        self.interval_secs
    }

    /// Returns `true` when `chain_id` has never been anchored or `interval_secs` have elapsed since its last anchor.
    #[must_use]
    pub fn is_due(&self, chain_id: &str, now: Timestamp) -> bool {
        let Some(prev) = self.last_anchored_at.get(chain_id) else {
            return true;
        };
        let elapsed_nanos = now.unix_nanos().saturating_sub(prev.unix_nanos());
        elapsed_nanos >= i128::from(self.interval_secs) * 1_000_000_000
    }

    /// Marks `chain_id` as freshly anchored at `now`.
    pub fn record_anchored(&mut self, chain_id: impl Into<String>, now: Timestamp) {
        self.last_anchored_at.insert(chain_id.into(), now);
    }
}

/// Outcome of validating a local audit chain against an external Ed25519 anchor (`SEC-091`, `TM-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorVerifyStatus {
    /// Signature is valid and observed chain state contains the anchored `(head_seq, head_hash)`.
    MatchesAnchor,
    /// Anchor Ed25519 signature failed verification.
    SignatureInvalid(String),
    /// Anchor chain identifier does not match the inspected local chain.
    ChainMismatch(String),
    /// Local chain was truncated below `anchor.head_seq` (`TM-17`).
    Truncated {
        /// Sequence number recorded in the signed external anchor.
        anchor_seq: u64,
        /// Highest sequence number present locally.
        observed_head_seq: u64,
    },
    /// Local chain has a record at `anchor.head_seq`, but its digest diverges from the signed anchor (`TM-17`).
    HashRewritten {
        /// Sequence number recorded in the signed external anchor.
        anchor_seq: u64,
    },
}

/// Verifies that local chain state `(observed_chain_id, observed_head_seq, observed_hash_at_anchor_seq)`
/// has not been truncated or rewritten relative to an externally stored Ed25519 `anchor` (`SEC-091`, `TM-17`).
#[must_use]
pub fn verify_chain_against_anchor(
    anchor: &AuditAnchor,
    verifying_key: &Ed25519VerifyingKey,
    observed_chain_id: &str,
    observed_head_seq: u64,
    observed_hash_at_anchor_seq: Option<[u8; 32]>,
) -> AnchorVerifyStatus {
    if let Err(err) = anchor.verify_signature(verifying_key) {
        return AnchorVerifyStatus::SignatureInvalid(err.message().to_owned());
    }
    if anchor.chain_id != observed_chain_id {
        return AnchorVerifyStatus::ChainMismatch(format!(
            "expected chain `{}`, found `{observed_chain_id}`",
            anchor.chain_id
        ));
    }
    if observed_head_seq < anchor.head_seq {
        return AnchorVerifyStatus::Truncated {
            anchor_seq: anchor.head_seq,
            observed_head_seq,
        };
    }
    match observed_hash_at_anchor_seq {
        Some(observed_hash) if ct_eq(&observed_hash, &anchor.head_hash) => {
            AnchorVerifyStatus::MatchesAnchor
        }
        Some(_) => AnchorVerifyStatus::HashRewritten {
            anchor_seq: anchor.head_seq,
        },
        None => AnchorVerifyStatus::Truncated {
            anchor_seq: anchor.head_seq,
            observed_head_seq,
        },
    }
}

/// Domain separation prefix for `AuditAnchor` v2 signatures (`REC-004`).
pub const ANCHOR_V2_DOMAIN_SEPARATOR: &str = "gap.audit.anchor.v2:";

/// Structured anchor format tag emitted in `credentialSubject.anchorProof.anchorFormat` (`REC-004`).
pub const ANCHOR_V2_FORMAT: &str = "gap.audit.anchor.v2";

/// Ed25519-signed v1.1 epoch checkpoint committing a BLAKE3 Merkle root and keyed chain commitment (`REC-004`, `REC-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAnchorV2 {
    /// Gateway timestamp when the anchor was minted (`UTC`).
    pub anchored_at: Timestamp,
    /// Keyed 32-byte BLAKE3 chain commitment `blake3(tenant_salt || chain_storage_key)`.
    pub chain_commitment: [u8; 32],
    /// Explicit chain identifier (`None` when `pseudonymous_chain_id = true`).
    pub chain_id: Option<String>,
    /// 32-byte BLAKE3 Merkle root over `[epoch_start_seq ..= head_seq]`.
    pub epoch_merkle_root: [u8; 32],
    /// First audit sequence number included in this epoch (`prev_anchor_seq + 1`).
    pub epoch_start_seq: u64,
    /// Chain head 32-byte BLAKE3 digest at `head_seq`.
    pub head_hash: [u8; 32],
    /// Last audit sequence number included in this epoch.
    pub head_seq: u64,
    /// Gateway signing key identifier.
    pub key_id: String,
    /// 64-byte RFC 8032 Ed25519 signature over `"gap.audit.anchor.v2:" || JCS(8-field snake_case body)`.
    pub signature: [u8; 64],
}

impl AuditAnchorV2 {
    /// Constructs deterministic domain-separated RFC 8785 JCS bytes covered by the Ed25519 signature (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `key_id` is empty or `epoch_start_seq > head_seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn canonical_signing_bytes(
        anchored_at: Timestamp,
        chain_commitment: &[u8; 32],
        chain_id: Option<&str>,
        epoch_merkle_root: &[u8; 32],
        epoch_start_seq: u64,
        head_hash: &[u8; 32],
        head_seq: u64,
        key_id: &str,
    ) -> GapResult<Vec<u8>> {
        if key_id.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "audit anchor v2 key_id must be non-empty",
            ));
        }
        if epoch_start_seq > head_seq {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "audit anchor v2 epoch_start_seq cannot exceed head_seq",
            ));
        }

        let mut obj = BTreeMap::new();
        obj.insert(
            "anchored_at".to_owned(),
            JsonValue::String(anchored_at.to_string()),
        );
        obj.insert(
            "chain_commitment".to_owned(),
            JsonValue::String(hex_encode(chain_commitment)),
        );
        obj.insert(
            "chain_id".to_owned(),
            match chain_id {
                Some(id) => JsonValue::String(id.to_owned()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            "epoch_merkle_root_hex".to_owned(),
            JsonValue::String(hex_encode(epoch_merkle_root)),
        );
        obj.insert(
            "epoch_start_seq".to_owned(),
            JsonValue::String(epoch_start_seq.to_string()),
        );
        obj.insert(
            "head_hash_hex".to_owned(),
            JsonValue::String(hex_encode(head_hash)),
        );
        obj.insert(
            "head_seq".to_owned(),
            JsonValue::String(head_seq.to_string()),
        );
        obj.insert("key_id".to_owned(), JsonValue::String(key_id.to_owned()));

        let canonical = to_rfc8785_jcs(&JsonValue::Object(obj))?;
        let mut bytes = Vec::with_capacity(ANCHOR_V2_DOMAIN_SEPARATOR.len() + canonical.len());
        bytes.extend_from_slice(ANCHOR_V2_DOMAIN_SEPARATOR.as_bytes());
        bytes.extend_from_slice(canonical.as_bytes());
        Ok(bytes)
    }

    /// Creates and signs an [`AuditAnchorV2`] checkpoint (`REC-004`, `REC-008`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if inputs are invalid or Ed25519 signing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        anchored_at: Timestamp,
        chain_commitment: [u8; 32],
        chain_id: Option<String>,
        epoch_merkle_root: [u8; 32],
        epoch_start_seq: u64,
        head_hash: [u8; 32],
        head_seq: u64,
        key_id: impl Into<String>,
        signing_key: &Ed25519SigningKey,
    ) -> GapResult<Self> {
        let key_id = key_id.into();
        let payload = Self::canonical_signing_bytes(
            anchored_at,
            &chain_commitment,
            chain_id.as_deref(),
            &epoch_merkle_root,
            epoch_start_seq,
            &head_hash,
            head_seq,
            &key_id,
        )?;
        let signature = signing_key.sign(&payload)?;
        Ok(Self {
            anchored_at,
            chain_commitment,
            chain_id,
            epoch_merkle_root,
            epoch_start_seq,
            head_hash,
            head_seq,
            key_id,
            signature,
        })
    }

    /// Verifies this anchor's Ed25519 signature against `verifying_key` (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] or [`ErrorCode::ValidationError`] if verification fails.
    pub fn verify_signature(&self, verifying_key: &Ed25519VerifyingKey) -> GapResult<()> {
        let payload = Self::canonical_signing_bytes(
            self.anchored_at,
            &self.chain_commitment,
            self.chain_id.as_deref(),
            &self.epoch_merkle_root,
            self.epoch_start_seq,
            &self.head_hash,
            self.head_seq,
            &self.key_id,
        )?;
        verifying_key.verify(&payload, &self.signature)
    }

    /// Converts this signed anchor to its camelCase JSON object representation (`anchorProof.anchor`).
    #[must_use]
    pub fn to_json_value_camel(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "anchoredAt".to_owned(),
            JsonValue::String(self.anchored_at.to_string()),
        );
        obj.insert(
            "chainCommitment".to_owned(),
            JsonValue::String(hex_encode(&self.chain_commitment)),
        );
        obj.insert(
            "chainId".to_owned(),
            match self.chain_id {
                Some(ref id) => JsonValue::String(id.clone()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            "epochMerkleRootHex".to_owned(),
            JsonValue::String(hex_encode(&self.epoch_merkle_root)),
        );
        obj.insert(
            "epochStartSeq".to_owned(),
            JsonValue::String(self.epoch_start_seq.to_string()),
        );
        obj.insert(
            "headHashHex".to_owned(),
            JsonValue::String(hex_encode(&self.head_hash)),
        );
        obj.insert(
            "headSeq".to_owned(),
            JsonValue::String(self.head_seq.to_string()),
        );
        obj.insert("keyId".to_owned(), JsonValue::String(self.key_id.clone()));
        obj.insert(
            "anchorSignatureB64".to_owned(),
            JsonValue::String(base64_encode(&self.signature)),
        );
        JsonValue::Object(obj)
    }

    /// Serializes this signed anchor to canonical camelCase RFC 8785 JCS JSON.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS encoding fails.
    pub fn to_json_string_camel(&self) -> GapResult<String> {
        to_rfc8785_jcs(&self.to_json_value_camel())
    }

    /// Converts this signed anchor to its snake_case JSON object representation.
    #[must_use]
    pub fn to_json_value_snake(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "anchored_at".to_owned(),
            JsonValue::String(self.anchored_at.to_string()),
        );
        obj.insert(
            "chain_commitment".to_owned(),
            JsonValue::String(hex_encode(&self.chain_commitment)),
        );
        obj.insert(
            "chain_id".to_owned(),
            match self.chain_id {
                Some(ref id) => JsonValue::String(id.clone()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            "epoch_merkle_root_hex".to_owned(),
            JsonValue::String(hex_encode(&self.epoch_merkle_root)),
        );
        obj.insert(
            "epoch_start_seq".to_owned(),
            JsonValue::String(self.epoch_start_seq.to_string()),
        );
        obj.insert(
            "head_hash_hex".to_owned(),
            JsonValue::String(hex_encode(&self.head_hash)),
        );
        obj.insert(
            "head_seq".to_owned(),
            JsonValue::String(self.head_seq.to_string()),
        );
        obj.insert("key_id".to_owned(), JsonValue::String(self.key_id.clone()));
        obj.insert(
            "signature_b64".to_owned(),
            JsonValue::String(base64_encode(&self.signature)),
        );
        JsonValue::Object(obj)
    }

    /// Serializes this signed anchor to canonical snake_case RFC 8785 JCS JSON.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS encoding fails.
    pub fn to_json_string_snake(&self) -> GapResult<String> {
        to_rfc8785_jcs(&self.to_json_value_snake())
    }

    /// Parses an [`AuditAnchorV2`] from a [`JsonValue`] supporting both camelCase and snake_case keys.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if any field is missing or malformed.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AuditAnchor v2 must be a JSON object",
            )
        })?;

        let pick_str = |k1: &str, k2: &str| -> GapResult<&str> {
            obj.get(k1)
                .or_else(|| obj.get(k2))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        format!("AuditAnchor v2 missing/invalid `{k1}`"),
                    )
                })
        };

        let anchored_raw = pick_str("anchoredAt", "anchored_at")?;
        let anchored_at: Timestamp = anchored_raw.parse().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "AuditAnchor v2 invalid RFC 3339 anchoredAt",
            )
        })?;

        let chain_commitment =
            decode_lower_hex_32(pick_str("chainCommitment", "chain_commitment")?)?;
        let epoch_merkle_root =
            decode_lower_hex_32(pick_str("epochMerkleRootHex", "epoch_merkle_root_hex")?)?;
        let head_hash = decode_lower_hex_32(pick_str("headHashHex", "head_hash_hex")?)?;

        let epoch_start_seq =
            parse_canonical_u64_str(pick_str("epochStartSeq", "epoch_start_seq")?)?;
        let head_seq = parse_canonical_u64_str(pick_str("headSeq", "head_seq")?)?;
        if epoch_start_seq > head_seq {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "AuditAnchor v2 epoch_start_seq cannot exceed head_seq",
            ));
        }

        let chain_id = match obj.get("chainId").or_else(|| obj.get("chain_id")) {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "AuditAnchor v2 chainId must be string or null",
                ));
            }
        };

        let key_id = pick_str("keyId", "key_id")?;
        if key_id.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "AuditAnchor v2 keyId must be non-empty",
            ));
        }

        let sig_str = obj
            .get("anchorSignatureB64")
            .or_else(|| obj.get("signature_b64"))
            .or_else(|| obj.get("signature"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AuditAnchor v2 missing anchorSignatureB64",
                )
            })?;
        let sig_bytes = base64_decode(sig_str).or_else(|_| base64url_decode(sig_str))?;
        let signature: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "AuditAnchor v2 signature must decode to 64 bytes",
            )
        })?;

        Ok(Self {
            anchored_at,
            chain_commitment,
            chain_id,
            epoch_merkle_root,
            epoch_start_seq,
            head_hash,
            head_seq,
            key_id: key_id.to_owned(),
            signature,
        })
    }

    /// Parses a JSON string into an [`AuditAnchorV2`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if JSON parsing or schema validation fails.
    pub fn from_json_str(raw: &str) -> GapResult<Self> {
        let val = JsonValue::parse(raw)?;
        Self::from_json_value(&val)
    }
}

/// Structured offline anchor + Merkle inclusion proof attached to `credentialSubject.anchorProof` (`REC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorProof {
    /// Format identifier (`"gap.audit.anchor.v2"`).
    pub anchor_format: String,
    /// Ed25519-signed epoch anchor checkpoint.
    pub anchor: AuditAnchorV2,
    /// `O(log W)` BLAKE3 Merkle inclusion path from `auditRecordHash` to `epochMerkleRootHex`.
    pub inclusion: MerkleInclusionProof,
}

impl AnchorProof {
    /// Creates an [`AnchorProof`] using [`ANCHOR_V2_FORMAT`].
    #[must_use]
    pub fn new(anchor: AuditAnchorV2, inclusion: MerkleInclusionProof) -> Self {
        Self {
            anchor_format: ANCHOR_V2_FORMAT.to_owned(),
            anchor,
            inclusion,
        }
    }

    /// Serializes this [`AnchorProof`] into its camelCase JSON-LD object.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `inclusion.leaf_index` exceeds `i64::MAX`.
    pub fn to_json_value(&self) -> GapResult<JsonValue> {
        let leaf_idx_i64 = i64::try_from(self.inclusion.leaf_index).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "Merkle inclusion leafIndex exceeds JSON i64 range",
            )
        })?;
        let mut inc_obj = BTreeMap::new();
        inc_obj.insert("leafIndex".to_owned(), JsonValue::Int(leaf_idx_i64));
        inc_obj.insert(
            "siblingHashes".to_owned(),
            JsonValue::Array(
                self.inclusion
                    .sibling_hashes
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );

        let mut obj = BTreeMap::new();
        obj.insert(
            "anchorFormat".to_owned(),
            JsonValue::String(self.anchor_format.clone()),
        );
        obj.insert("anchor".to_owned(), self.anchor.to_json_value_camel());
        obj.insert("inclusion".to_owned(), JsonValue::Object(inc_obj));
        Ok(JsonValue::Object(obj))
    }

    /// Parses an [`AnchorProof`] from a JSON object.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if required fields are missing or malformed.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let anchor_format = val.get_str("anchorFormat").ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "anchorProof missing anchorFormat",
            )
        })?;
        if anchor_format != ANCHOR_V2_FORMAT {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "unsupported anchorFormat (expected gap.audit.anchor.v2)",
            ));
        }

        let anchor_val = val.get("anchor").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "anchorProof missing anchor")
        })?;
        let anchor = AuditAnchorV2::from_json_value(anchor_val)?;

        let inc_val = val.get("inclusion").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "anchorProof missing inclusion")
        })?;
        let leaf_idx_i64 = inc_val.get_i64("leafIndex").ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "anchorProof inclusion missing integer leafIndex",
            )
        })?;
        let leaf_index = u64::try_from(leaf_idx_i64).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "anchorProof inclusion leafIndex cannot be negative",
            )
        })?;
        let sibs_arr = inc_val
            .get("siblingHashes")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "anchorProof inclusion missing siblingHashes array",
                )
            })?;
        let mut sibling_hashes = Vec::with_capacity(sibs_arr.len());
        for item in sibs_arr {
            let s = item.as_str().ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "anchorProof siblingHashes elements must be 64-hex strings",
                )
            })?;
            let _ = decode_lower_hex_32(s)?;
            sibling_hashes.push(s.to_owned());
        }

        Ok(Self {
            anchor_format: anchor_format.to_owned(),
            anchor,
            inclusion: MerkleInclusionProof {
                leaf_index,
                sibling_hashes,
            },
        })
    }

    /// Verifies anchor Ed25519 signature, chain commitment match, and Merkle inclusion (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if any cryptographic or structural verification step fails.
    pub fn verify(
        &self,
        verifying_key: &Ed25519VerifyingKey,
        expected_chain_commitment: &[u8; 32],
        audit_seq: u64,
        audit_record_hash: &[u8; 32],
    ) -> GapResult<()> {
        if self.anchor_format != ANCHOR_V2_FORMAT {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "unsupported anchorFormat",
            ));
        }
        self.anchor.verify_signature(verifying_key)?;
        if !ct_eq(&self.anchor.chain_commitment, expected_chain_commitment) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "anchor chainCommitment does not match receipt auditChainCommitment",
            ));
        }
        verify_merkle_inclusion(
            audit_record_hash,
            audit_seq,
            self.anchor.epoch_start_seq,
            self.anchor.head_seq,
            &self.anchor.epoch_merkle_root,
            &self.inclusion,
        )
    }
}

/// Hybrid classical + Post-Quantum (`Ed25519 + ML-DSA-65`) `AuditAnchor` v2 checkpoint
/// (`SEC-091`, `SEC-113`, `REC-011`, `ADR-041`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridAuditAnchorV2 {
    /// Underlying canonical `AuditAnchorV2` (carries the classical Ed25519 signature).
    pub anchor: AuditAnchorV2,
    /// Base64-encoded FIPS 204 `ML-DSA-65` signature over `AuditAnchorV2::canonical_signing_bytes`.
    pub anchor_signature_pqc_b64: String,
}

impl HybridAuditAnchorV2 {
    /// Signs an [`AuditAnchorV2`] checkpoint with BOTH `Ed25519` and FIPS 204 `ML-DSA-65` (`ADR-041`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if input validation or either signature operation fails.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        anchored_at: Timestamp,
        chain_commitment: [u8; 32],
        chain_id: Option<String>,
        epoch_merkle_root: [u8; 32],
        epoch_start_seq: u64,
        head_hash: [u8; 32],
        head_seq: u64,
        key_id: impl Into<String>,
        ed_key: &Ed25519SigningKey,
        pqc_key: &MlDsa65SigningKey,
    ) -> GapResult<Self> {
        let key_id_str = key_id.into();
        let anchor = AuditAnchorV2::sign(
            anchored_at,
            chain_commitment,
            chain_id,
            epoch_merkle_root,
            epoch_start_seq,
            head_hash,
            head_seq,
            key_id_str,
            ed_key,
        )?;
        let payload = AuditAnchorV2::canonical_signing_bytes(
            anchor.anchored_at,
            &anchor.chain_commitment,
            anchor.chain_id.as_deref(),
            &anchor.epoch_merkle_root,
            anchor.epoch_start_seq,
            &anchor.head_hash,
            anchor.head_seq,
            &anchor.key_id,
        )?;
        let pqc_sig = pqc_key.sign(&payload)?;
        Ok(Self {
            anchor,
            anchor_signature_pqc_b64: base64_encode(&pqc_sig),
        })
    }

    /// Verifies BOTH the `Ed25519` and `ML-DSA-65` signatures (fail-closed if either fails).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if either signature or base64 decoding fails.
    pub fn verify_signatures(
        &self,
        ed_vk: &Ed25519VerifyingKey,
        pqc_vk: &MlDsa65VerifyingKey,
    ) -> GapResult<()> {
        let payload = AuditAnchorV2::canonical_signing_bytes(
            self.anchor.anchored_at,
            &self.anchor.chain_commitment,
            self.anchor.chain_id.as_deref(),
            &self.anchor.epoch_merkle_root,
            self.anchor.epoch_start_seq,
            &self.anchor.head_hash,
            self.anchor.head_seq,
            &self.anchor.key_id,
        )?;
        let ed_res = self.anchor.verify_signature(ed_vk);
        let pqc_sig = base64_decode(&self.anchor_signature_pqc_b64)
            .or_else(|_| base64url_decode(&self.anchor_signature_pqc_b64))?;
        let pq_res = pqc_vk.verify(&payload, &pqc_sig);
        ed_res?;
        pq_res
    }

    /// Serializes this hybrid anchor into canonical camelCase JCS JSON including `anchorSignaturePqcB64`.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS serialization fails.
    pub fn to_json_string_camel(&self) -> GapResult<String> {
        let mut val = self.anchor.to_json_value_camel();
        if let JsonValue::Object(ref mut map) = val {
            map.insert(
                "anchorSignaturePqcB64".to_owned(),
                JsonValue::String(self.anchor_signature_pqc_b64.clone()),
            );
        }
        to_rfc8785_jcs(&val)
    }

    /// Parses a [`HybridAuditAnchorV2`] from camelCase or snake_case JSON.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if JSON or required fields are malformed.
    pub fn from_json_str(raw: &str) -> GapResult<Self> {
        let val = JsonValue::parse(raw)?;
        let anchor = AuditAnchorV2::from_json_value(&val)?;
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "HybridAuditAnchorV2 must be a JSON object",
            )
        })?;
        let pqc_sig = obj
            .get("anchorSignaturePqcB64")
            .or_else(|| obj.get("pqc_signature_b64"))
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "HybridAuditAnchorV2 missing anchorSignaturePqcB64",
                )
            })?
            .to_owned();
        Ok(Self {
            anchor,
            anchor_signature_pqc_b64: pqc_sig,
        })
    }
}
