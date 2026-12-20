//! Atomic `0600` symlink-free `LanTrustStore` with constant-time TOFU fingerprint pinning,
//! drift quarantine (`INV-08`), default `TrustTier::T2` (`FED-025`), and explicit promotion /
//! revocation (`FED-024`, `FED-027`, `SEC-040`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::clock::Timestamp;
use gap_core::error::{ErrorCode, GapError};
use gap_core::snapshot::{BranchStatus, TrustTier};
use gap_core::transport_mode::EndpointUri;

use crate::audit::jcs::to_rfc8785_jcs;
use crate::authn::crypto::{MlDsa65VerifyingKey, blake3_hash, ct_eq};
use crate::authn::json::JsonValue;
use crate::manifest::{
    HybridBranchManifest, ManifestVerificationPolicy, TrustedKeyRing, verify_hybrid_branch_manifest,
};

use super::identity::{HybridPeerPublicKey, PeerFingerprint};
use super::sas::{
    SasCode, SignedPairingToken, derive_sas, validate_pairing_endpoint, validate_peer_id,
};

const TRUST_STORE_FORMAT_VERSION: i64 = 1;
const TRUST_STORE_INTEGRITY_DOMAIN: &[u8] = b"gap.lan.trust_store.v1:";
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Typed error returned by [`LanTrustStore`] pairing, verification, promotion, and persistence
/// operations (`FED-024`, `FED-025`, `FED-027`, `SEC-040`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    /// Invalid peer ID, endpoint URI, nonce, or manifest input.
    Validation(String),
    /// User-confirmed Short Authentication String (`SAS`) did not match the derived digest (`FED-024`).
    SasMismatch,
    /// Peer is not present in the trust store (or was previously revoked).
    UnknownPeer(String),
    /// Peer is quarantined due to prior key drift or administrative quarantine (`FED-024`, `INV-08`).
    PeerQuarantined {
        /// Peer identifier.
        peer_id: String,
        /// Current quarantine status (`Drift` or `Quarantined`).
        status: BranchStatus,
    },
    /// Peer was administratively disabled/revoked.
    PeerDisabled(String),
    /// Presented hybrid identity key / fingerprint diverged from the pinned TOFU record (`FED-024`, `INV-08`).
    FingerprintDrift {
        /// Peer identifier.
        peer_id: String,
        /// Pinned canonical fingerprint.
        expected: PeerFingerprint,
        /// Divergent fingerprint presented during handshake.
        observed: PeerFingerprint,
    },
    /// Attempted TOFU pairing for an already-paired `peer_id` with a different public key (`FED-024`).
    AlreadyPairedDifferentKey {
        /// Peer identifier.
        peer_id: String,
        /// Existing pinned fingerprint.
        existing: PeerFingerprint,
        /// Newly presented fingerprint.
        presented: PeerFingerprint,
    },
    /// Promoting directly to `T0` requires a verified signed `T0` hybrid manifest (`FED-025`, `SEC-060`).
    T0ManifestRequired(String),
    /// Trust store file on disk violated `0600` (`mode & 0o077 != 0`) Unix permissions (`SEC-040`).
    InsecurePermissions {
        /// File path label.
        path: String,
        /// Observed Unix permission bits (`& 0o777`).
        mode: u32,
    },
    /// Symlink or non-regular file encountered at trust store or parent path (`SEC-040`).
    SymlinkRejected(String),
    /// Trust store JSON or BLAKE3 integrity digest failed validation (`SEC-040`).
    CorruptStore(String),
    /// Underlying filesystem I/O failure.
    Io(String),
    /// Cryptographic verification error (`SEC-113`).
    Crypto(String),
}

impl PairingError {
    /// Converts this pairing error into a gateway [`GapError`] with deterministic [`ErrorCode`] mapping.
    #[must_use]
    pub fn into_gap_error(self) -> GapError {
        let code = match &self {
            Self::Validation(_)
            | Self::InsecurePermissions { .. }
            | Self::SymlinkRejected(_)
            | Self::CorruptStore(_) => ErrorCode::ValidationError,
            Self::SasMismatch | Self::UnknownPeer(_) | Self::PeerDisabled(_) | Self::Crypto(_) => {
                ErrorCode::Unauthenticated
            }
            Self::PeerQuarantined { .. } => ErrorCode::BranchQuarantined,
            Self::FingerprintDrift { .. } => ErrorCode::BranchDrift,
            Self::AlreadyPairedDifferentKey { .. } | Self::T0ManifestRequired(_) => {
                ErrorCode::Forbidden
            }
            Self::Io(_) => ErrorCode::Internal,
        };
        GapError::new(code, self.to_string())
    }
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "invalid pairing input: {msg}"),
            Self::SasMismatch => f.write_str("BLAKE3 SAS confirmation mismatch"),
            Self::UnknownPeer(id) => write!(f, "unpaired or revoked LAN peer `{id}`"),
            Self::PeerQuarantined { peer_id, status } => {
                write!(f, "LAN peer `{peer_id}` is quarantined ({status:?})")
            }
            Self::PeerDisabled(id) => write!(f, "LAN peer `{id}` is disabled"),
            Self::FingerprintDrift {
                peer_id,
                expected,
                observed,
            } => write!(
                f,
                "LAN peer `{peer_id}` hybrid fingerprint drift (expected {expected}, got {observed})"
            ),
            Self::AlreadyPairedDifferentKey {
                peer_id,
                existing,
                presented,
            } => write!(
                f,
                "LAN peer `{peer_id}` is already TOFU-pinned to {existing} (refusing overwrite with {presented})"
            ),
            Self::T0ManifestRequired(msg) => write!(f, "T0 promotion rejected: {msg}"),
            Self::InsecurePermissions { path, mode } => write!(
                f,
                "trust store `{path}` has insecure permissions {mode:#05o}; 0600 required"
            ),
            Self::SymlinkRejected(path) => {
                write!(f, "symlink or non-regular path `{path}` rejected (SEC-040)")
            }
            Self::CorruptStore(msg) => write!(f, "corrupt LAN trust store: {msg}"),
            Self::Io(msg) => write!(f, "LAN trust store I/O error: {msg}"),
            Self::Crypto(msg) => write!(f, "pairing cryptographic failure: {msg}"),
        }
    }
}

impl std::error::Error for PairingError {}

/// User-supplied SAS confirmation mode during interactive `gap hub pair` (`FED-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SasConfirmation {
    /// 6-digit numeric SAS (`"NNN-NNN"` or `"NNNNNN"`).
    Digits(String),
    /// 4-word deterministic mnemonic (`"w1-w2-w3-w4"` or space-separated).
    Mnemonic(String),
}

impl SasConfirmation {
    fn matches(&self, sas: &SasCode) -> bool {
        match self {
            Self::Digits(raw) => sas.matches_digits(raw),
            Self::Mnemonic(raw) => sas.matches_mnemonic(raw),
        }
    }
}

/// Request parameters for interactive BLAKE3 SAS TOFU pairing (`FED-024`, `FED-025`).
#[derive(Debug, Clone)]
pub struct SasPairingRequest<'a> {
    /// Unique logical peer identifier (`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`).
    pub peer_id: &'a str,
    /// Target `lan+pqc://` (or `https://` / `h3://`) endpoint URI.
    pub endpoint: &'a str,
    /// Optional explicit LAN IP pinned for DNS-independent validation (`FED-026`).
    pub pinned_ip: Option<IpAddr>,
    /// Local node's RFC 10073 hybrid public key (bound into the SAS digest).
    pub local_pk: &'a HybridPeerPublicKey,
    /// Remote peer's RFC 10073 hybrid public key to TOFU-pin.
    pub remote_pk: &'a HybridPeerPublicKey,
    /// Cryptographic pairing nonce shared during key exchange.
    pub nonce: &'a [u8],
    /// Operator-verified 6-digit or 4-word SAS confirmation.
    pub confirmation: SasConfirmation,
}

/// Persisted Trust-On-First-Use (TOFU) peer record in [`LanTrustStore`] (`FED-024`, `FED-025`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedPeerRecord {
    /// Validated logical peer identifier.
    pub peer_id: String,
    /// Validated endpoint URI (`lan+pqc://`, `https://`, or `h3://`).
    pub endpoint: EndpointUri,
    /// Optional explicit LAN IP pinned for scoped egress validation (`FED-026`).
    pub pinned_ip: Option<IpAddr>,
    /// Pinned RFC 10073 hybrid `ML-DSA-65 + Ed25519` public key (`1,984` bytes).
    pub public_key: HybridPeerPublicKey,
    /// Canonical `BLAKE3` fingerprint derived from `public_key`.
    pub fingerprint: PeerFingerprint,
    /// Effective trust tier (ALWAYS initialized to [`TrustTier::T2`] on pairing per `FED-025`).
    pub trust_tier: TrustTier,
    /// Lifecycle status (`Active`, `Drift`, `Quarantined`, or `Disabled`).
    pub status: BranchStatus,
    /// Timestamp when initial TOFU pairing succeeded.
    pub paired_at: Timestamp,
    /// Timestamp when operator promoted this peer out of `T2`, if any.
    pub promoted_at: Option<Timestamp>,
    /// Timestamp of the latest successful handshake fingerprint verification.
    pub last_verified_at: Option<Timestamp>,
    /// Timestamp when fingerprint drift quarantined this peer, if any.
    pub drift_detected_at: Option<Timestamp>,
}

impl PairedPeerRecord {
    /// Returns the effective LAN IP address pinned for this peer (explicit `pinned_ip` or literal IP host).
    #[must_use]
    pub fn effective_pinned_ip(&self) -> Option<IpAddr> {
        if let Some(ip) = self.pinned_ip {
            return Some(ip);
        }
        let host = self.endpoint.host()?;
        let stripped = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        stripped.parse::<IpAddr>().ok()
    }

    /// Returns `true` when this peer is active and not quarantined/drifted/disabled.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.status, BranchStatus::Active)
    }

    fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "peer_id".to_owned(),
            JsonValue::String(self.peer_id.clone()),
        );
        map.insert(
            "endpoint".to_owned(),
            JsonValue::String(self.endpoint.as_str().to_owned()),
        );
        if let Some(ip) = self.pinned_ip {
            map.insert("pinned_ip".to_owned(), JsonValue::String(ip.to_string()));
        }
        map.insert(
            "public_key".to_owned(),
            JsonValue::String(self.public_key.to_base64url()),
        );
        map.insert(
            "fingerprint".to_owned(),
            JsonValue::String(self.fingerprint.to_prefixed_string()),
        );
        map.insert(
            "trust_tier".to_owned(),
            JsonValue::String(trust_tier_label(self.trust_tier).to_owned()),
        );
        map.insert(
            "status".to_owned(),
            JsonValue::String(branch_status_label(self.status).to_owned()),
        );
        map.insert(
            "paired_at".to_owned(),
            JsonValue::String(self.paired_at.to_string()),
        );
        if let Some(ts) = self.promoted_at {
            map.insert("promoted_at".to_owned(), JsonValue::String(ts.to_string()));
        }
        if let Some(ts) = self.last_verified_at {
            map.insert(
                "last_verified_at".to_owned(),
                JsonValue::String(ts.to_string()),
            );
        }
        if let Some(ts) = self.drift_detected_at {
            map.insert(
                "drift_detected_at".to_owned(),
                JsonValue::String(ts.to_string()),
            );
        }
        JsonValue::Object(map)
    }

    fn from_json_value(val: &JsonValue) -> Result<Self, PairingError> {
        let peer_id = validate_peer_id(
            val.get_str("peer_id")
                .ok_or_else(|| PairingError::CorruptStore("record missing peer_id".to_owned()))?,
        )
        .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        let endpoint = validate_pairing_endpoint(
            val.get_str("endpoint")
                .ok_or_else(|| PairingError::CorruptStore("record missing endpoint".to_owned()))?,
        )
        .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        let pinned_ip =
            match val.get_str("pinned_ip") {
                Some(raw) => Some(raw.parse::<IpAddr>().map_err(|_| {
                    PairingError::CorruptStore(format!("invalid pinned_ip `{raw}`"))
                })?),
                None => None,
            };
        let public_key =
            HybridPeerPublicKey::from_base64url(val.get_str("public_key").ok_or_else(|| {
                PairingError::CorruptStore("record missing public_key".to_owned())
            })?)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        let stored_fp =
            PeerFingerprint::parse(val.get_str("fingerprint").ok_or_else(|| {
                PairingError::CorruptStore("record missing fingerprint".to_owned())
            })?)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        let computed_fp = public_key.fingerprint();
        if !stored_fp.ct_eq(&computed_fp) {
            return Err(PairingError::CorruptStore(format!(
                "stored fingerprint mismatch for peer `{peer_id}`"
            )));
        }
        let trust_tier =
            parse_trust_tier(val.get_str("trust_tier").ok_or_else(|| {
                PairingError::CorruptStore("record missing trust_tier".to_owned())
            })?)?;
        let status = parse_branch_status(
            val.get_str("status")
                .ok_or_else(|| PairingError::CorruptStore("record missing status".to_owned()))?,
        )?;
        let paired_at = val
            .get_str("paired_at")
            .ok_or_else(|| PairingError::CorruptStore("record missing paired_at".to_owned()))?
            .parse::<Timestamp>()
            .map_err(|_| PairingError::CorruptStore("invalid paired_at timestamp".to_owned()))?;
        let promoted_at = parse_opt_timestamp(val.get_str("promoted_at"), "promoted_at")?;
        let last_verified_at =
            parse_opt_timestamp(val.get_str("last_verified_at"), "last_verified_at")?;
        let drift_detected_at =
            parse_opt_timestamp(val.get_str("drift_detected_at"), "drift_detected_at")?;

        Ok(Self {
            peer_id,
            endpoint,
            pinned_ip,
            public_key,
            fingerprint: stored_fp,
            trust_tier,
            status,
            paired_at,
            promoted_at,
            last_verified_at,
            drift_detected_at,
        })
    }
}

/// Metadata returned when revoking a paired peer so callers can purge cached plans and responses
/// (`FED-027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedPeerInfo {
    /// Revoked peer identifier.
    pub peer_id: String,
    /// Endpoint URI whose TOFU pin was purged.
    pub endpoint: EndpointUri,
    /// Purged `BLAKE3` fingerprint.
    pub purged_fingerprint: PeerFingerprint,
}

/// Trust-On-First-Use (TOFU) peer ledger for offline PQC LAN peers (`FED-024`, `FED-025`, `FED-027`).
///
/// Persists peer records atomically (`0700` dir, `0600` file, symlink-free) with a `BLAKE3`
/// integrity digest, enforces constant-time fingerprint comparison rejecting key drift, defaults
/// every newly paired peer strictly to [`TrustTier::T2`], and requires explicit operator promotion
/// or revocation.
#[derive(Debug, Clone)]
pub struct LanTrustStore {
    path: Option<PathBuf>,
    peers: BTreeMap<String, PairedPeerRecord>,
}

impl Default for LanTrustStore {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl LanTrustStore {
    /// Creates an in-memory [`LanTrustStore`] (useful for deterministic unit tests).
    #[must_use]
    pub const fn new_in_memory() -> Self {
        Self {
            path: None,
            peers: BTreeMap::new(),
        }
    }

    /// Opens an existing `0600` symlink-free trust store at `path` or initializes an empty store
    /// bound to `path` (persisting atomically upon the first mutation or explicit [`Self::save`]).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if `path` or its parent is a symlink, permissions exceed `0600`, or
    /// stored bytes/integrity fail validation.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PairingError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
            && fs::symlink_metadata(parent).is_ok()
        {
            ensure_not_symlink_dir(parent)?;
        }
        match fs::symlink_metadata(&path_buf) {
            Ok(_) => Self::load(&path_buf),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path: Some(path_buf),
                peers: BTreeMap::new(),
            }),
            Err(err) => Err(PairingError::Io(format!(
                "failed to stat trust store `{}`: {err}",
                path_buf.display()
            ))),
        }
    }

    /// Strictly loads an existing trust store from `path` (`SEC-040`: symlink-free, `0600` mode,
    /// `BLAKE3` integrity verified).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] on missing file, symlink path, insecure file mode (`> 0600`),
    /// JSON parse error, or BLAKE3 integrity mismatch.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PairingError> {
        let path_buf = path.as_ref().to_path_buf();
        let label = path_buf.display().to_string();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_not_symlink_dir(parent)?;
        }

        let meta = fs::symlink_metadata(&path_buf).map_err(|err| {
            PairingError::Io(format!("failed to stat trust store `{label}`: {err}"))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PairingError::SymlinkRejected(label));
        }
        enforce_0600_file_permissions(&label, &meta)?;

        let raw_bytes = fs::read(&path_buf).map_err(|err| {
            PairingError::Io(format!("failed to read trust store `{label}`: {err}"))
        })?;
        let raw_str = std::str::from_utf8(&raw_bytes)
            .map_err(|_| PairingError::CorruptStore("trust store is not valid UTF-8".to_owned()))?;
        let root = JsonValue::parse(raw_str)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;

        if root.get_i64("format_version") != Some(TRUST_STORE_FORMAT_VERSION) {
            return Err(PairingError::CorruptStore(
                "unsupported trust store format_version".to_owned(),
            ));
        }
        let stored_integrity = root.get_str("integrity_blake3").ok_or_else(|| {
            PairingError::CorruptStore("trust store missing integrity_blake3".to_owned())
        })?;
        let stored_digest = PeerFingerprint::parse(stored_integrity)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;

        let peers_val = root
            .get("peers")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                PairingError::CorruptStore("trust store missing peers array".to_owned())
            })?;

        let mut peers = BTreeMap::new();
        for entry in peers_val {
            let record = PairedPeerRecord::from_json_value(entry)?;
            if peers.contains_key(&record.peer_id) {
                return Err(PairingError::CorruptStore(format!(
                    "duplicate peer_id `{}` in trust store",
                    record.peer_id
                )));
            }
            peers.insert(record.peer_id.clone(), record);
        }

        let expected_digest = compute_peers_integrity(&peers)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        if !stored_digest.ct_eq(&expected_digest) {
            return Err(PairingError::CorruptStore(
                "trust store integrity_blake3 digest mismatch".to_owned(),
            ));
        }

        Ok(Self {
            path: Some(path_buf),
            peers,
        })
    }

    /// Atomically persists this trust store (`0700` dir, `create_new` `0600` temp file, `sync_all`,
    /// atomic `rename`) (`SEC-040`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if no backing path is configured, a symlink is detected, or disk
    /// writes fail.
    pub fn save(&self) -> Result<(), PairingError> {
        let Some(ref path) = self.path else {
            return Err(PairingError::Validation(
                "cannot save in-memory LanTrustStore without path".to_owned(),
            ));
        };
        self.save_to(path)
    }

    /// Atomically persists a snapshot of this trust store to an explicit `path` (`SEC-040`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if `path` or its parent is a symlink or I/O fails.
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<(), PairingError> {
        let target = path.as_ref();
        let target_label = target.display().to_string();

        if let Ok(meta) = fs::symlink_metadata(target)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(PairingError::SymlinkRejected(target_label));
        }

        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        ensure_private_parent_dir(parent)?;

        let payload = self.serialize_canonical_json()?;
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lan_trust_store.json");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path).map_err(|err| {
            PairingError::Io(format!(
                "failed to create temp trust store `{}`: {err}",
                tmp_path.display()
            ))
        })?;

        let write_result = (|| -> std::io::Result<()> {
            tmp_file.write_all(payload.as_bytes())?;
            tmp_file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let perms = fs::Permissions::from_mode(0o600);
                tmp_file.set_permissions(perms)?;
            }
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(PairingError::Io(format!(
                "failed to write temp trust store `{}`: {err}",
                tmp_path.display()
            )));
        }
        drop(tmp_file);

        if let Err(err) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(PairingError::Io(format!(
                "failed to atomically rename trust store `{target_label}`: {err}"
            )));
        }

        // Best-effort parent directory metadata fsync on Unix.
        if let Ok(dir_handle) = fs::File::open(parent) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    }

    fn persist_if_backed(&self) -> Result<(), PairingError> {
        if let Some(ref path) = self.path {
            self.save_to(path)?;
        }
        Ok(())
    }

    fn serialize_canonical_json(&self) -> Result<String, PairingError> {
        let integrity = compute_peers_integrity(&self.peers)
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        let mut root = BTreeMap::new();
        root.insert(
            "format_version".to_owned(),
            JsonValue::Int(TRUST_STORE_FORMAT_VERSION),
        );
        root.insert(
            "integrity_blake3".to_owned(),
            JsonValue::String(integrity.to_hex()),
        );
        let items: Vec<JsonValue> = self
            .peers
            .values()
            .map(PairedPeerRecord::to_json_value)
            .collect();
        root.insert("peers".to_owned(), JsonValue::Array(items));
        let mut s = to_rfc8785_jcs(&JsonValue::Object(root))
            .map_err(|e| PairingError::CorruptStore(e.message().to_owned()))?;
        s.push('\n');
        Ok(s)
    }

    /// Commits a Trust-On-First-Use (TOFU) pin after verifying the interactive `BLAKE3` Short
    /// Authentication String (`SAS`) bound to both peers' hybrid keys and `nonce` (`FED-024`, `FED-025`).
    ///
    /// Newly paired peers ALWAYS default strictly to [`TrustTier::T2`] (`FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError::SasMismatch`] if SAS verification fails, [`PairingError::AlreadyPairedDifferentKey`]
    /// if `peer_id` is already pinned to a different key, or [`PairingError::Validation`] on invalid inputs.
    pub fn pair_with_sas(
        &mut self,
        req: SasPairingRequest<'_>,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let peer_id = validate_peer_id(req.peer_id)
            .map_err(|e| PairingError::Validation(e.message().to_owned()))?;
        let endpoint = validate_pairing_endpoint(req.endpoint)
            .map_err(|e| PairingError::Validation(e.message().to_owned()))?;
        let sas = derive_sas(req.local_pk, req.remote_pk, req.nonce)
            .map_err(|e| PairingError::Validation(e.message().to_owned()))?;
        if !req.confirmation.matches(&sas) {
            return Err(PairingError::SasMismatch);
        }

        self.commit_tofu_pin(peer_id, endpoint, req.pinned_ip, req.remote_pk.clone(), now)
    }

    /// Verifies a signed `gap-pair://v1/tok/...` QR pairing URI bound to `local_pk` and commits a
    /// TOFU pin defaulting strictly to [`TrustTier::T2`] (`FED-024`, `FED-025`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if token parsing, expiration, target binding, hybrid `ML-DSA-65 + Ed25519`
    /// verification, or TOFU conflict checks fail.
    pub fn pair_with_qr_token(
        &mut self,
        qr_uri: &str,
        local_pk: &HybridPeerPublicKey,
        pinned_ip: Option<IpAddr>,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let verified = SignedPairingToken::parse_and_verify(qr_uri, local_pk, now.unix_millis())
            .map_err(|e| match e.code() {
                ErrorCode::Unauthenticated => PairingError::Crypto(e.message().to_owned()),
                _ => PairingError::Validation(e.message().to_owned()),
            })?;
        self.commit_tofu_pin(
            verified.peer_id,
            verified.endpoint,
            pinned_ip,
            verified.issuer_pk,
            now,
        )
    }

    fn commit_tofu_pin(
        &mut self,
        peer_id: String,
        endpoint: EndpointUri,
        pinned_ip: Option<IpAddr>,
        remote_pk: HybridPeerPublicKey,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let fp = remote_pk.fingerprint();
        if let Some(existing) = self.peers.get(&peer_id) {
            if existing.status != BranchStatus::Active {
                return Err(PairingError::PeerQuarantined {
                    peer_id,
                    status: existing.status,
                });
            }
            if !existing.fingerprint.ct_eq(&fp)
                || !ct_eq(&existing.public_key.to_bytes(), &remote_pk.to_bytes())
            {
                return Err(PairingError::AlreadyPairedDifferentKey {
                    peer_id,
                    existing: existing.fingerprint,
                    presented: fp,
                });
            }
        }

        let record = PairedPeerRecord {
            peer_id: peer_id.clone(),
            endpoint,
            pinned_ip,
            public_key: remote_pk,
            fingerprint: fp,
            // Mandatory `T2` default quarantine for all newly paired TOFU LAN peers (`FED-025`).
            trust_tier: TrustTier::T2,
            status: BranchStatus::Active,
            paired_at: now,
            promoted_at: None,
            last_verified_at: Some(now),
            drift_detected_at: None,
        };
        let mut next = self.peers.clone();
        next.insert(peer_id.clone(), record);
        self.apply_peers_mutation(next)?;
        self.peers
            .get(&peer_id)
            .ok_or(PairingError::UnknownPeer(peer_id))
    }

    fn apply_peers_mutation(
        &mut self,
        next_peers: BTreeMap<String, PairedPeerRecord>,
    ) -> Result<(), PairingError> {
        let prev = std::mem::replace(&mut self.peers, next_peers);
        if let Err(err) = self.persist_if_backed() {
            self.peers = prev;
            return Err(err);
        }
        Ok(())
    }

    /// Verifies a peer's presented RFC 10073 hybrid public key against the pinned TOFU record in
    /// constant time (`FED-024`, `INV-08`).
    ///
    /// On key or fingerprint mismatch, immediately quarantines the peer as [`BranchStatus::Drift`]
    /// (demoting `trust_tier` back to [`TrustTier::T2`] and persisting atomically) and fails closed
    /// with [`PairingError::FingerprintDrift`].
    ///
    /// # Errors
    ///
    /// Returns [`PairingError::UnknownPeer`], [`PairingError::PeerQuarantined`],
    /// [`PairingError::PeerDisabled`], or [`PairingError::FingerprintDrift`].
    pub fn verify_peer_public_key(
        &mut self,
        peer_id: &str,
        presented_pk: &HybridPeerPublicKey,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let existing = self
            .peers
            .get(peer_id)
            .cloned()
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;

        match existing.status {
            BranchStatus::Active => {}
            status @ (BranchStatus::Drift | BranchStatus::Quarantined) => {
                return Err(PairingError::PeerQuarantined {
                    peer_id: peer_id.to_owned(),
                    status,
                });
            }
            BranchStatus::Disabled => return Err(PairingError::PeerDisabled(peer_id.to_owned())),
        }

        let presented_fp = presented_pk.fingerprint();
        let fp_match = existing.fingerprint.ct_eq(&presented_fp);
        let pk_match = ct_eq(&existing.public_key.to_bytes(), &presented_pk.to_bytes());
        if !(fp_match && pk_match) {
            let mut drifted = existing.clone();
            drifted.status = BranchStatus::Drift;
            drifted.trust_tier = TrustTier::T2;
            drifted.drift_detected_at = Some(now);
            let mut next = self.peers.clone();
            next.insert(peer_id.to_owned(), drifted);
            self.apply_peers_mutation(next)?;
            return Err(PairingError::FingerprintDrift {
                peer_id: peer_id.to_owned(),
                expected: existing.fingerprint,
                observed: presented_fp,
            });
        }

        if let Some(rec) = self.peers.get_mut(peer_id) {
            rec.last_verified_at = Some(now);
        }
        self.peers
            .get(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))
    }

    /// Verifies a presented [`PeerFingerprint`] in constant time without mutating disk state on match,
    /// while quarantining [`BranchStatus::Drift`] and persisting immediately on mismatch (`FED-024`, `INV-08`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError::UnknownPeer`], [`PairingError::PeerQuarantined`],
    /// [`PairingError::PeerDisabled`], or [`PairingError::FingerprintDrift`].
    pub fn verify_peer_fingerprint(
        &mut self,
        peer_id: &str,
        presented_fp: &PeerFingerprint,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let existing = self
            .peers
            .get(peer_id)
            .cloned()
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;

        match existing.status {
            BranchStatus::Active => {}
            status @ (BranchStatus::Drift | BranchStatus::Quarantined) => {
                return Err(PairingError::PeerQuarantined {
                    peer_id: peer_id.to_owned(),
                    status,
                });
            }
            BranchStatus::Disabled => return Err(PairingError::PeerDisabled(peer_id.to_owned())),
        }

        if !existing.fingerprint.ct_eq(presented_fp) {
            let mut drifted = existing.clone();
            drifted.status = BranchStatus::Drift;
            drifted.trust_tier = TrustTier::T2;
            drifted.drift_detected_at = Some(now);
            let mut next = self.peers.clone();
            next.insert(peer_id.to_owned(), drifted);
            self.apply_peers_mutation(next)?;
            return Err(PairingError::FingerprintDrift {
                peer_id: peer_id.to_owned(),
                expected: existing.fingerprint,
                observed: *presented_fp,
            });
        }

        self.peers
            .get(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))
    }

    /// Performs a read-only constant-time check against a paired peer's pinned fingerprint (`FED-024`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if the peer is unknown, quarantined, disabled, or the fingerprint diverges.
    pub fn check_peer_fingerprint_readonly(
        &self,
        peer_id: &str,
        presented_fp: &PeerFingerprint,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let existing = self
            .peers
            .get(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;
        match existing.status {
            BranchStatus::Active => {}
            status @ (BranchStatus::Drift | BranchStatus::Quarantined) => {
                return Err(PairingError::PeerQuarantined {
                    peer_id: peer_id.to_owned(),
                    status,
                });
            }
            BranchStatus::Disabled => return Err(PairingError::PeerDisabled(peer_id.to_owned())),
        }
        if !existing.fingerprint.ct_eq(presented_fp) {
            return Err(PairingError::FingerprintDrift {
                peer_id: peer_id.to_owned(),
                expected: existing.fingerprint,
                observed: *presented_fp,
            });
        }
        Ok(existing)
    }

    /// Explicitly promotes an active paired peer from [`TrustTier::T2`] to [`TrustTier::T1`]
    /// (`FED-025`, `SEC-061`).
    ///
    /// Refuses promotion if the peer is unknown, disabled, or quarantined (`Drift`/`Quarantined`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if the peer does not exist or is not in [`BranchStatus::Active`].
    pub fn promote(
        &mut self,
        peer_id: &str,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let mut updated = self
            .peers
            .get(peer_id)
            .cloned()
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;
        match updated.status {
            BranchStatus::Active => {}
            status @ (BranchStatus::Drift | BranchStatus::Quarantined) => {
                return Err(PairingError::PeerQuarantined {
                    peer_id: peer_id.to_owned(),
                    status,
                });
            }
            BranchStatus::Disabled => return Err(PairingError::PeerDisabled(peer_id.to_owned())),
        }
        if updated.trust_tier == TrustTier::T2 {
            updated.trust_tier = TrustTier::T1;
            updated.promoted_at = Some(now);
        }
        let mut next = self.peers.clone();
        next.insert(peer_id.to_owned(), updated);
        self.apply_peers_mutation(next)?;
        self.peers
            .get(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))
    }

    /// Explicitly promotes an active paired peer to [`TrustTier::T0`] ONLY after verifying a signed
    /// organization `HybridBranchManifest` (`FED-025`, `SEC-060`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError`] if the peer is unknown/quarantined or manifest verification does
    /// not yield a verified `T0` outcome.
    pub fn promote_with_verified_t0(
        &mut self,
        peer_id: &str,
        manifest: &HybridBranchManifest,
        keyring: &TrustedKeyRing,
        pqc_keys: &BTreeMap<String, MlDsa65VerifyingKey>,
        policy: &ManifestVerificationPolicy,
        now: Timestamp,
    ) -> Result<&PairedPeerRecord, PairingError> {
        let mut updated = self
            .peers
            .get(peer_id)
            .cloned()
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;
        match updated.status {
            BranchStatus::Active => {}
            status @ (BranchStatus::Drift | BranchStatus::Quarantined) => {
                return Err(PairingError::PeerQuarantined {
                    peer_id: peer_id.to_owned(),
                    status,
                });
            }
            BranchStatus::Disabled => return Err(PairingError::PeerDisabled(peer_id.to_owned())),
        }
        if manifest.manifest.branch_id != peer_id {
            return Err(PairingError::T0ManifestRequired(format!(
                "manifest branch_id `{}` does not match peer `{peer_id}`",
                manifest.manifest.branch_id
            )));
        }
        let outcome = verify_hybrid_branch_manifest(manifest, keyring, pqc_keys, policy)
            .map_err(|e| PairingError::T0ManifestRequired(e.to_string()))?;
        if outcome.trust_tier != TrustTier::T0 || !outcome.signature_verified {
            return Err(PairingError::T0ManifestRequired(
                "manifest did not verify as TrustTier::T0".to_owned(),
            ));
        }
        updated.trust_tier = TrustTier::T0;
        updated.promoted_at = Some(now);
        let mut next = self.peers.clone();
        next.insert(peer_id.to_owned(), updated);
        self.apply_peers_mutation(next)?;
        self.peers
            .get(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))
    }

    /// Immediately revokes `peer_id` (`gap hub unpair`), purging its TOFU fingerprint and public
    /// key from the trust store and persisting atomically (`FED-027`).
    ///
    /// # Errors
    ///
    /// Returns [`PairingError::UnknownPeer`] if `peer_id` is not present, or [`PairingError::Io`]
    /// if persistence fails.
    pub fn revoke(&mut self, peer_id: &str) -> Result<RevokedPeerInfo, PairingError> {
        if !self.peers.contains_key(peer_id) {
            return Err(PairingError::UnknownPeer(peer_id.to_owned()));
        }
        let mut next = self.peers.clone();
        let removed = next
            .remove(peer_id)
            .ok_or_else(|| PairingError::UnknownPeer(peer_id.to_owned()))?;
        self.apply_peers_mutation(next)?;
        Ok(RevokedPeerInfo {
            peer_id: removed.peer_id,
            endpoint: removed.endpoint,
            purged_fingerprint: removed.fingerprint,
        })
    }

    /// Looks up a paired peer record by `peer_id`.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<&PairedPeerRecord> {
        self.peers.get(peer_id)
    }

    /// Returns all paired peer records ordered by `peer_id`.
    #[must_use]
    pub fn list(&self) -> Vec<&PairedPeerRecord> {
        self.peers.values().collect()
    }

    /// Returns the number of records in the trust store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Returns `true` if no peers are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Returns pinned LAN IP addresses of all currently [`BranchStatus::Active`] paired peers
    /// (`FED-026`). Quarantined/drifted/disabled peers are excluded automatically.
    #[must_use]
    pub fn active_paired_ips(&self) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        for rec in self.peers.values() {
            if rec.is_active()
                && let Some(ip) = rec.effective_pinned_ip()
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
        }
        ips
    }
}

fn compute_peers_integrity(
    peers: &BTreeMap<String, PairedPeerRecord>,
) -> gap_core::error::GapResult<PeerFingerprint> {
    let items: Vec<JsonValue> = peers
        .values()
        .map(PairedPeerRecord::to_json_value)
        .collect();
    let jcs = to_rfc8785_jcs(&JsonValue::Array(items))?;
    let mut preimage = Vec::with_capacity(TRUST_STORE_INTEGRITY_DOMAIN.len() + jcs.len());
    preimage.extend_from_slice(TRUST_STORE_INTEGRITY_DOMAIN);
    preimage.extend_from_slice(jcs.as_bytes());
    Ok(PeerFingerprint::from_bytes(blake3_hash(&preimage)))
}

fn ensure_not_symlink_dir(dir: &Path) -> Result<(), PairingError> {
    let label = dir.display().to_string();
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| PairingError::Io(format!("failed to stat directory `{label}`: {err}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PairingError::SymlinkRejected(label));
    }
    Ok(())
}

fn ensure_private_parent_dir(dir: &Path) -> Result<(), PairingError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PairingError::SymlinkRejected(dir.display().to_string()));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|create_err| {
                PairingError::Io(format!(
                    "failed to create directory `{}`: {create_err}",
                    dir.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
            ensure_not_symlink_dir(dir)
        }
        Err(err) => Err(PairingError::Io(format!(
            "failed to stat directory `{}`: {err}",
            dir.display()
        ))),
    }
}

fn enforce_0600_file_permissions(
    path_label: &str,
    meta: &fs::Metadata,
) -> Result<(), PairingError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(PairingError::InsecurePermissions {
                path: path_label.to_owned(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = (path_label, meta);
    Ok(())
}

const fn trust_tier_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    }
}

fn parse_trust_tier(raw: &str) -> Result<TrustTier, PairingError> {
    match raw {
        "T0" => Ok(TrustTier::T0),
        "T1" => Ok(TrustTier::T1),
        "T2" => Ok(TrustTier::T2),
        _ => Err(PairingError::CorruptStore(format!(
            "invalid trust_tier `{raw}`"
        ))),
    }
}

const fn branch_status_label(status: BranchStatus) -> &'static str {
    match status {
        BranchStatus::Active => "ACTIVE",
        BranchStatus::Drift => "DRIFT",
        BranchStatus::Quarantined => "QUARANTINED",
        BranchStatus::Disabled => "DISABLED",
    }
}

fn parse_branch_status(raw: &str) -> Result<BranchStatus, PairingError> {
    match raw {
        "ACTIVE" => Ok(BranchStatus::Active),
        "DRIFT" => Ok(BranchStatus::Drift),
        "QUARANTINED" => Ok(BranchStatus::Quarantined),
        "DISABLED" => Ok(BranchStatus::Disabled),
        _ => Err(PairingError::CorruptStore(format!(
            "invalid branch status `{raw}`"
        ))),
    }
}

fn parse_opt_timestamp(
    raw: Option<&str>,
    field: &'static str,
) -> Result<Option<Timestamp>, PairingError> {
    match raw {
        None => Ok(None),
        Some(s) => s
            .parse::<Timestamp>()
            .map(Some)
            .map_err(|_| PairingError::CorruptStore(format!("invalid {field} timestamp"))),
    }
}
