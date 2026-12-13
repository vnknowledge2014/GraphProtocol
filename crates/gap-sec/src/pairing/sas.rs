//! Canonical `BLAKE3` Short Authentication String (`SAS`), 4-word deterministic mnemonic,
//! and signed `gap-pair://v1/...` QR pairing tokens bound to both peers' public keys (`FED-024`).

use std::collections::BTreeMap;

use fips203::traits::{Encaps as _, KeyGen as _, SerDes as _};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::transport_mode::{EndpointScheme, EndpointUri};

use crate::audit::jcs::to_rfc8785_jcs;
use crate::authn::crypto::{base64url_decode, base64url_encode, blake3_hash, ct_eq, hex_encode};
use crate::authn::json::JsonValue;

use super::identity::{
    HybridPeerKeypair, HybridPeerPublicKey, HybridPeerSignature, PeerFingerprint,
};

const SAS_DOMAIN: &[u8] = b"gap.lan.pairing.sas.v1:";
const QR_TOKEN_PREFIX: &str = "gap-pair://v1/tok/";
const SAS_QR_URI_PREFIX: &str = "gap-pair://v1/sas?";
const QR_PAIR_SIGNING_CONTEXT: &[u8] = b"gap.lan.qr-pair.v1";

/// Minimum pairing nonce byte length enforced on QR pairing tokens (`128` bits).
pub const MIN_PAIRING_NONCE_BYTES: usize = 16;

/// Maximum pairing nonce byte length accepted by SAS / QR helpers.
pub const MAX_PAIRING_NONCE_BYTES: usize = 128;

/// Maximum lifetime (`24 h`) allowed for a signed QR pairing token (`FED-024`).
pub const MAX_QR_TOKEN_TTL_MS: i64 = 86_400_000;

/// Maximum URI length accepted when parsing `gap-pair://v1/...` payloads.
pub const MAX_PAIRING_QR_URI_BYTES: usize = 16_384;

/// 256 unambiguous lowercase words (8 bits per word => 32 bits entropy across 4 words, zero modulo bias).
#[rustfmt::skip]
pub const SAS_WORDLIST: [&str; 256] = [
    "acorn", "adobe", "agate", "alder", "amber", "anchor", "anise", "anvil",
    "apple", "apron", "arbor", "arrow", "aspen", "atlas", "audio", "aurora",
    "azure", "badge", "basil", "beacon", "beech", "berry", "birch", "bison",
    "blaze", "bloom", "board", "bough", "boxer", "brave", "bread", "briar",
    "brick", "bride", "brief", "brisk", "broad", "brook", "broom", "brush",
    "cabin", "cable", "cacao", "cadet", "cairn", "camel", "canal", "candy",
    "canoe", "canyon", "caper", "cargo", "carol", "carry", "cedar", "cello",
    "chalk", "champ", "charm", "chart", "chase", "cheek", "chess", "chest",
    "chief", "chill", "chime", "china", "choir", "chord", "cider", "cigar",
    "cinch", "civic", "claim", "clamp", "clang", "clasp", "clean", "clear",
    "clerk", "click", "cliff", "climb", "cloak", "clock", "cloud", "clove",
    "coach", "coast", "cobra", "cocoa", "comet", "coral", "cornet", "couch",
    "court", "cover", "craft", "crane", "crate", "creek", "crest", "crisp",
    "cross", "crowd", "crown", "crumb", "crust", "cubic", "curry", "curve",
    "cycle", "dairy", "daisy", "dance", "datum", "delta", "depot", "derby",
    "diner", "disco", "diver", "dizzy", "dodge", "donor", "dozen", "draft",
    "drain", "drake", "drama", "drape", "drawn", "dream", "drift", "drill",
    "drink", "drive", "drone", "drops", "druid", "dryer", "eagle", "early",
    "earth", "easel", "ebony", "echo", "eddy", "elder", "ember", "emerald",
    "empty", "enact", "entry", "envoy", "epoch", "equal", "equip", "essay",
    "ether", "evoke", "exact", "exert", "exile", "extra", "fable", "facet",
    "faint", "fairy", "faith", "fancy", "farce", "feast", "fence", "ferry",
    "fetch", "fiber", "field", "fiery", "fifth", "fifty", "finch", "first",
    "fjord", "flame", "flank", "flare", "flash", "flask", "fleet", "flesh",
    "flick", "flint", "float", "flock", "flood", "floor", "flora", "flour",
    "fluid", "fluke", "flute", "focus", "foggy", "folio", "force", "forge",
    "forth", "forum", "fossil", "found", "foyer", "frame", "frank", "fresh",
    "front", "frost", "fruit", "fudge", "fully", "fungi", "gable", "gaily",
    "gamma", "gauge", "gavel", "gecko", "genie", "genre", "ghost", "giant",
    "giddy", "gipsy", "glade", "gland", "glare", "glass", "gleam", "glide",
    "glint", "globe", "gloom", "glory", "gloss", "glove", "glyph", "gnome",
    "grape", "gravel", "green", "grill", "grove", "guess", "guide", "harbor",
];

/// Canonical `BLAKE3` Short Authentication String (`SAS`) bound to both peers' hybrid public keys
/// and the session nonce (`FED-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasCode {
    /// 6-digit human verification string formatted as `NNN-NNN`.
    pub digits: String,
    /// Deterministic 4-word mnemonic drawn from [`SAS_WORDLIST`].
    pub words: [String; 4],
    /// Hyphen-joined 4-word mnemonic (`w0-w1-w2-w3`).
    pub mnemonic: String,
    /// Canonical `gap-pair://v1/sas?...` QR URI encoding both fingerprints, nonce, and SAS digest.
    pub qr_uri: String,
    /// Raw 32-byte `BLAKE3` SAS digest.
    pub digest: [u8; 32],
}

impl SasCode {
    /// Constant-time comparison against a user-entered 6-digit SAS (`"NNN-NNN"` or `"NNNNNN"`).
    #[must_use]
    pub fn matches_digits(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        let Some(norm) = normalize_six_digit_sas(trimmed) else {
            return false;
        };
        ct_eq(self.digits.as_bytes(), norm.as_bytes())
    }

    /// Constant-time comparison against a user-entered 4-word mnemonic (hyphen or space separated).
    #[must_use]
    pub fn matches_mnemonic(&self, candidate: &str) -> bool {
        let words: Vec<String> = candidate
            .trim()
            .split(['-', ' ', '\t'])
            .filter(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if words.len() != 4 {
            return false;
        }
        let joined = words.join("-");
        ct_eq(self.mnemonic.as_bytes(), joined.as_bytes())
    }
}

fn normalize_six_digit_sas(raw: &str) -> Option<String> {
    let digits_only: String = if let Some((left, right)) = raw.split_once('-') {
        if left.len() != 3 || right.len() != 3 {
            return None;
        }
        format!("{left}{right}")
    } else if raw.len() == 6 {
        raw.to_owned()
    } else {
        return None;
    };
    if !digits_only.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}-{}", &digits_only[..3], &digits_only[3..]))
}

/// Generates a fresh 32-byte pairing nonce from the OS CSPRNG (`FED-024`).
///
/// # Errors
///
/// Returns [`ErrorCode::Internal`] if OS randomness fails.
pub fn generate_pairing_nonce() -> GapResult<[u8; 32]> {
    let (ek, _dk) = fips203::ml_kem_768::KG::try_keygen()
        .map_err(|_| GapError::new(ErrorCode::Internal, "OS CSPRNG keygen failed"))?;
    let (ss, _ct) = ek
        .try_encaps()
        .map_err(|_| GapError::new(ErrorCode::Internal, "OS CSPRNG encaps failed"))?;
    Ok(blake3_hash(&ss.into_bytes()))
}

/// Derives a canonical, symmetric `BLAKE3` Short Authentication String (`SAS`) bound to both peers'
/// RFC 10073 hybrid public keys and `nonce` (`FED-024`).
///
/// Both peers derive the exact same 6-digit `NNN-NNN`, 4-word mnemonic, and `gap-pair://v1/...` QR
/// URI regardless of argument ordering `(local_pk, remote_pk)` vs `(remote_pk, local_pk)`.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `nonce` is empty or exceeds [`MAX_PAIRING_NONCE_BYTES`].
pub fn derive_sas(
    local_pk: &HybridPeerPublicKey,
    remote_pk: &HybridPeerPublicKey,
    nonce: &[u8],
) -> GapResult<SasCode> {
    if nonce.is_empty() || nonce.len() > MAX_PAIRING_NONCE_BYTES {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "pairing nonce must be 1..=128 bytes",
        ));
    }

    let local_bytes = local_pk.to_bytes();
    let remote_bytes = remote_pk.to_bytes();
    let local_fp = local_pk.fingerprint();
    let remote_fp = remote_pk.fingerprint();

    let (fp_lo, bytes_lo, fp_hi, bytes_hi) = if local_bytes <= remote_bytes {
        (local_fp, local_bytes, remote_fp, remote_bytes)
    } else {
        (remote_fp, remote_bytes, local_fp, local_bytes)
    };

    let mut preimage =
        Vec::with_capacity(SAS_DOMAIN.len() + 12 + bytes_lo.len() + bytes_hi.len() + nonce.len());
    preimage.extend_from_slice(SAS_DOMAIN);
    push_len_prefixed(&mut preimage, &bytes_lo);
    push_len_prefixed(&mut preimage, &bytes_hi);
    push_len_prefixed(&mut preimage, nonce);

    let digest = blake3_hash(&preimage);
    let num = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]) % 1_000_000;
    let digits = format!("{:03}-{:03}", num / 1_000, num % 1_000);

    let words = [
        SAS_WORDLIST[usize::from(digest[8])].to_owned(),
        SAS_WORDLIST[usize::from(digest[9])].to_owned(),
        SAS_WORDLIST[usize::from(digest[10])].to_owned(),
        SAS_WORDLIST[usize::from(digest[11])].to_owned(),
    ];
    let mnemonic = words.join("-");

    let qr_uri = format!(
        "{SAS_QR_URI_PREFIX}a={}&b={}&n={}&d={}",
        fp_lo.to_hex(),
        fp_hi.to_hex(),
        base64url_encode(nonce),
        hex_encode(&digest)
    );

    Ok(SasCode {
        digits,
        words,
        mnemonic,
        qr_uri,
        digest,
    })
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Signed `gap-pair://v1/tok/...` QR pairing token bound to both peers' public keys (`FED-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPairingToken {
    /// Logical peer identifier proposed by the issuer.
    pub peer_id: String,
    /// Target `lan+pqc://` (or `https://` / `h3://`) endpoint URI validated by [`EndpointUri`].
    pub endpoint: EndpointUri,
    /// Issuer's RFC 10073 hybrid `ML-DSA-65 + Ed25519` public identity key.
    pub issuer_pk: HybridPeerPublicKey,
    /// Canonical `BLAKE3` fingerprint of the intended pairing counterparty (`FED-024`).
    pub target_fingerprint: PeerFingerprint,
    /// Cryptographic pairing nonce (`>= 16` bytes).
    pub nonce: Vec<u8>,
    /// Token issuance time in Unix milliseconds.
    pub issued_at_unix_ms: i64,
    /// Token expiration time in Unix milliseconds.
    pub expires_at_unix_ms: i64,
    /// Hybrid `ML-DSA-65 + Ed25519` signature over canonical JCS payload bytes.
    pub signature: HybridPeerSignature,
}

/// Verified result returned by [`SignedPairingToken::parse_and_verify`] (`FED-024`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQrPairing {
    /// Validated peer identifier.
    pub peer_id: String,
    /// Validated peer endpoint URI.
    pub endpoint: EndpointUri,
    /// Verified RFC 10073 hybrid public key of the issuing peer.
    pub issuer_pk: HybridPeerPublicKey,
    /// Canonical `BLAKE3` fingerprint of `issuer_pk`.
    pub issuer_fingerprint: PeerFingerprint,
    /// Validated cryptographic nonce.
    pub nonce: Vec<u8>,
    /// Bound `BLAKE3` SAS derived from `(issuer_pk, target_pk, nonce)`.
    pub sas: SasCode,
}

impl SignedPairingToken {
    /// Issues and hybrid-signs a QR pairing token bound to both `issuer`'s keypair and
    /// `target_pk` (`FED-024`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `peer_id`, `endpoint`, `nonce`, or timestamps
    /// violate validation rules, or [`GapError`] if signing fails.
    pub fn issue(
        peer_id: impl Into<String>,
        endpoint: &str,
        issuer: &HybridPeerKeypair,
        target_pk: &HybridPeerPublicKey,
        nonce: Vec<u8>,
        issued_at_unix_ms: i64,
        ttl_ms: i64,
    ) -> GapResult<Self> {
        let peer_id = validate_peer_id(&peer_id.into())?;
        let parsed_ep = validate_pairing_endpoint(endpoint)?;
        if nonce.len() < MIN_PAIRING_NONCE_BYTES || nonce.len() > MAX_PAIRING_NONCE_BYTES {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing nonce must be 16..=128 bytes",
            ));
        }
        if ttl_ms <= 0 || ttl_ms > MAX_QR_TOKEN_TTL_MS {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing token TTL must be in 1..=86_400_000 ms",
            ));
        }
        let expires_at_unix_ms = issued_at_unix_ms
            .checked_add(ttl_ms)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "QR token expiry overflow"))?;
        let issuer_pk = issuer.public_key()?;
        let target_fingerprint = target_pk.fingerprint();
        let canonical = canonical_qr_payload_bytes(
            &peer_id,
            &parsed_ep,
            &issuer_pk,
            &target_fingerprint,
            &nonce,
            issued_at_unix_ms,
            expires_at_unix_ms,
        )?;
        let signature = issuer.sign_with_context(QR_PAIR_SIGNING_CONTEXT, &canonical)?;
        Ok(Self {
            peer_id,
            endpoint: parsed_ep,
            issuer_pk,
            target_fingerprint,
            nonce,
            issued_at_unix_ms,
            expires_at_unix_ms,
            signature,
        })
    }

    /// Encodes this signed token as a `gap-pair://v1/tok/<payload_b64url>.<sig_b64url>` QR URI.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if canonical encoding fails.
    pub fn to_qr_uri(&self) -> GapResult<String> {
        let payload = canonical_qr_payload_bytes(
            &self.peer_id,
            &self.endpoint,
            &self.issuer_pk,
            &self.target_fingerprint,
            &self.nonce,
            self.issued_at_unix_ms,
            self.expires_at_unix_ms,
        )?;
        Ok(format!(
            "{QR_TOKEN_PREFIX}{}.{}",
            base64url_encode(&payload),
            self.signature.to_base64url()
        ))
    }

    /// Parses a `gap-pair://v1/tok/...` QR URI and verifies expiration, target public key binding,
    /// and BOTH `ML-DSA-65` + `Ed25519` hybrid signatures (`FED-024`, `SEC-113`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on malformed URI/payload or expired token, and
    /// [`ErrorCode::Unauthenticated`] on target binding mismatch or signature failure.
    pub fn parse_and_verify(
        uri: &str,
        expected_target_pk: &HybridPeerPublicKey,
        now_unix_ms: i64,
    ) -> GapResult<VerifiedQrPairing> {
        let trimmed = uri.trim();
        if trimmed.len() > MAX_PAIRING_QR_URI_BYTES
            || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "invalid or oversized QR pairing URI",
            ));
        }
        let Some(rest) = trimmed.strip_prefix(QR_TOKEN_PREFIX) else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing URI must start with `gap-pair://v1/tok/`",
            ));
        };
        let Some((payload_b64, sig_b64)) = rest.split_once('.') else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing token must contain `<payload>.<signature>`",
            ));
        };
        if sig_b64.contains('.') {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "unexpected extra segment in QR pairing token",
            ));
        }

        let payload_bytes = base64url_decode(payload_b64)?;
        let signature = HybridPeerSignature::from_base64url(sig_b64)?;
        let payload_str = std::str::from_utf8(&payload_bytes).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "QR pairing payload is not valid UTF-8",
            )
        })?;
        let val = JsonValue::parse(payload_str)?;
        if val.get_i64("v") != Some(1) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "unsupported QR pairing token version",
            ));
        }
        if val.get_str("alg") != Some(super::identity::RFC10073_HYBRID_ALG) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "QR pairing token requires RFC 10073 MLDSA65-Ed25519 signature",
            ));
        }
        let peer_id = validate_peer_id(val.get_str("peer_id").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "QR payload missing peer_id")
        })?)?;
        let endpoint = validate_pairing_endpoint(val.get_str("endpoint").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "QR payload missing endpoint")
        })?)?;
        let issuer_pk =
            HybridPeerPublicKey::from_base64url(val.get_str("issuer_pk").ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "QR payload missing issuer_pk")
            })?)?;
        let target_fingerprint =
            PeerFingerprint::parse(val.get_str("target_fp").ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "QR payload missing target_fp")
            })?)?;
        let nonce = base64url_decode(val.get_str("nonce").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "QR payload missing nonce")
        })?)?;
        if nonce.len() < MIN_PAIRING_NONCE_BYTES || nonce.len() > MAX_PAIRING_NONCE_BYTES {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing nonce out of bounds",
            ));
        }
        let issued_at_unix_ms = val.get_i64("iat_ms").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "QR payload missing iat_ms")
        })?;
        let expires_at_unix_ms = val.get_i64("exp_ms").ok_or_else(|| {
            GapError::new(ErrorCode::ValidationError, "QR payload missing exp_ms")
        })?;

        if expires_at_unix_ms <= issued_at_unix_ms
            || expires_at_unix_ms - issued_at_unix_ms > MAX_QR_TOKEN_TTL_MS
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "QR pairing token lifetime out of bounds",
            ));
        }
        if now_unix_ms > expires_at_unix_ms {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "QR pairing token has expired",
            ));
        }
        if now_unix_ms < issued_at_unix_ms.saturating_sub(300_000) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "QR pairing token is not yet valid",
            ));
        }

        // Bind strictly to the local verifier's public key in constant time (`FED-024`).
        let expected_target_fp = expected_target_pk.fingerprint();
        if !target_fingerprint.ct_eq(&expected_target_fp) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "QR pairing token target fingerprint does not match local peer identity",
            ));
        }

        // Reconstruct canonical JCS bytes from parsed fields before verifying BOTH signatures.
        let canonical = canonical_qr_payload_bytes(
            &peer_id,
            &endpoint,
            &issuer_pk,
            &target_fingerprint,
            &nonce,
            issued_at_unix_ms,
            expires_at_unix_ms,
        )?;
        issuer_pk.verify_with_context(QR_PAIR_SIGNING_CONTEXT, &canonical, &signature)?;

        let issuer_fingerprint = issuer_pk.fingerprint();
        let sas = derive_sas(&issuer_pk, expected_target_pk, &nonce)?;
        Ok(VerifiedQrPairing {
            peer_id,
            endpoint,
            issuer_pk,
            issuer_fingerprint,
            nonce,
            sas,
        })
    }
}

fn canonical_qr_payload_bytes(
    peer_id: &str,
    endpoint: &EndpointUri,
    issuer_pk: &HybridPeerPublicKey,
    target_fingerprint: &PeerFingerprint,
    nonce: &[u8],
    issued_at_unix_ms: i64,
    expires_at_unix_ms: i64,
) -> GapResult<Vec<u8>> {
    let mut map = BTreeMap::new();
    map.insert("v".to_owned(), JsonValue::Int(1));
    map.insert(
        "alg".to_owned(),
        JsonValue::String(super::identity::RFC10073_HYBRID_ALG.to_owned()),
    );
    map.insert("peer_id".to_owned(), JsonValue::String(peer_id.to_owned()));
    map.insert(
        "endpoint".to_owned(),
        JsonValue::String(endpoint.as_str().to_owned()),
    );
    map.insert(
        "issuer_pk".to_owned(),
        JsonValue::String(issuer_pk.to_base64url()),
    );
    map.insert(
        "target_fp".to_owned(),
        JsonValue::String(target_fingerprint.to_prefixed_string()),
    );
    map.insert(
        "nonce".to_owned(),
        JsonValue::String(base64url_encode(nonce)),
    );
    map.insert("iat_ms".to_owned(), JsonValue::Int(issued_at_unix_ms));
    map.insert("exp_ms".to_owned(), JsonValue::Int(expires_at_unix_ms));
    Ok(to_rfc8785_jcs(&JsonValue::Object(map))?.into_bytes())
}

pub(crate) fn validate_peer_id(raw: &str) -> GapResult<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || trimmed.contains("..") {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "invalid peer_id (expected 1..=63 ASCII [A-Za-z0-9._-] without `..`)",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_pairing_endpoint(raw: &str) -> GapResult<EndpointUri> {
    let parsed = EndpointUri::parse(raw.trim())
        .map_err(|e| GapError::new(ErrorCode::ValidationError, e.to_string()))?;
    if !matches!(
        parsed.scheme(),
        EndpointScheme::LanPqc | EndpointScheme::Https | EndpointScheme::H3
    ) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "LAN peer pairing endpoint must use lan+pqc://, https://, or h3://",
        ));
    }
    Ok(parsed)
}
