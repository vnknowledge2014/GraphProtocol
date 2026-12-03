//! Portable W3C Verifiable Credentials v2.0 (`eddsa-jcs-2022`) Execution Receipts,
//! `PendingReceipt`, `SEC-041` redaction, and `SEC-023` rule-oracle suppression
//! (`REC-001`..`REC-005`, `REC-007`..`REC-010`).

use std::collections::BTreeMap;
use std::fmt;

use gap_core::clock::Timestamp;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TaskId;

use crate::audit::anchor::{AnchorProof, AuditAnchorV2};
use crate::audit::jcs::{
    decode_lower_hex_32, is_lower_hex_64, multibase_b58_decode, multibase_b58_encode,
    parse_canonical_u64_str, to_rfc8785_jcs,
};
use crate::authn::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, base64url_decode, blake3_hash, ct_eq, hex_encode,
    sha256,
};
use crate::authn::json::JsonValue;
use crate::vault::redactor::{
    AUTH_PROSE_STATUS_WORDS, BearerEqSep, QuotedEscapeStep, Redactor, SENSITIVE_KEY_NAMES,
    bearer_sep_end, classify_bearer_eq_sep, consume_bare_stars_credential_tokens,
    consume_scheme_trailing_tokens, consume_trailing_special_cred_and_param_tokens,
    continue_auth_header_chain_for_sep, find_embedded_jwt_span, is_auth_param_kv_token,
    is_json_escaped_string_close, is_nested_json_value_terminator,
    is_trailing_even_backslashes_after_bearer, kv_key_end_after_optional_quote,
    looks_like_json_string_close, scan_after_redacted_token, scan_post_stars_delimited_quotes,
    scan_quoted_auth_credential_detail, scan_unquoted_auth_first_token_end,
    scan_unquoted_bearer_token_end, scan_unquoted_kv_end, skip_json_hws_forward,
    skip_json_ws_and_escaped_newlines, step_quoted_value_backslash,
};

/// W3C Verifiable Credentials v2.0 base JSON-LD context (`REC-001`).
pub const VC_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
/// GAP Execution Receipt JSON-LD context (`REC-001`).
pub const GAP_RECEIPT_CONTEXT: &str = "https://gap.protocol/ns/receipt/v1";
/// W3C PROV-O namespace URI (`REC-001`).
pub const PROV_O_CONTEXT: &str = "http://www.w3.org/ns/prov#";
/// Required W3C VC base type (`REC-001`).
pub const VC_TYPE: &str = "VerifiableCredential";
/// GAP Execution Receipt VC type (`REC-001`).
pub const GAP_RECEIPT_TYPE: &str = "GapExecutionReceipt";
/// W3C Data Integrity proof type (`REC-001`).
pub const DATA_INTEGRITY_TYPE: &str = "DataIntegrityProof";
/// W3C Data Integrity cryptosuite (`REC-001`, `REC-002`).
pub const EDDSA_JCS_2022_CRYPTOSUITE: &str = "eddsa-jcs-2022";
/// Required Data Integrity proofPurpose (`REC-001`).
pub const ASSERTION_METHOD_PURPOSE: &str = "assertionMethod";

const FORBIDDEN_ORACLE_KEY: &str = "determining_policies";

/// Deterministic authorization/execution decision recorded in a receipt (`REC-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptDecision {
    /// Request permitted (`ALLOW`).
    Allow,
    /// Partial permission (`PARTIAL_ALLOW`).
    PartialAllow,
    /// Request denied (`DENY`).
    Deny,
}

impl ReceiptDecision {
    /// Canonical uppercase string wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::PartialAllow => "PARTIAL_ALLOW",
            Self::Deny => "DENY",
        }
    }

    fn parse(raw: &str) -> GapResult<Self> {
        match raw {
            "ALLOW" => Ok(Self::Allow),
            "PARTIAL_ALLOW" => Ok(Self::PartialAllow),
            "DENY" => Ok(Self::Deny),
            _ => Err(GapError::new(
                ErrorCode::ValidationError,
                "invalid receipt decision (expected ALLOW, PARTIAL_ALLOW, or DENY)",
            )),
        }
    }
}

/// Actor principal classification for `REC-005` pseudonymization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorPrincipalKind {
    /// Human user subject (must always be hashed or opaque surrogate).
    Human,
    /// Autonomous agent principal.
    Agent,
    /// Service / workload identity.
    Service,
}

/// Per-branch and operation snapshot pinning in `credentialSubject.branches[]` (`REC-003`, `REC-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptBranchBinding {
    /// Generation-stable branch UUIDv7.
    pub branch_uid: String,
    /// Human-readable branch slug.
    pub branch_id: String,
    /// Trust tier label (`T0`, `T1`, `T2`).
    pub trust_tier: String,
    /// 64-char lowercase hex BLAKE3 digest of branch spec.
    pub spec_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of pinned description (`INV-08`).
    pub pinned_desc_hash: String,
    /// Qualified operation identifier `<branch>.<op>`.
    pub operation_id: String,
    /// 64-char lowercase hex BLAKE3 digest of operation description.
    pub operation_desc_hash: String,
}

/// Optional approval reference (`REC-003`, `NGC-032`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalProofRef {
    /// Approval gate UUIDv7.
    pub approval_id: String,
    /// Pseudonymized / opaque approver identifier.
    pub decided_by: String,
    /// RFC 3339 UTC decision timestamp.
    pub decided_at: String,
    /// 64-char lowercase hex BLAKE3 digest of the Ed25519 `ApprovalProof`.
    pub approval_signature_hash: String,
}

/// Cross-step Rule-of-Two taint summary (`REC-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TaintSummary {
    /// Whether any untrusted branch input entered dataflow.
    pub untrusted_input: bool,
    /// Whether sensitive data was accessed.
    pub sensitive_access: bool,
    /// Whether a side-effecting mutation executed.
    pub side_effect: bool,
}

/// Federated sub-receipt digest reference (`FED-011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubReceiptRef {
    /// Peer node identifier.
    pub peer_node_id: String,
    /// 64-char lowercase hex BLAKE3 digest of peer spec.
    pub peer_spec_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of peer result.
    pub peer_result_hash: String,
}

/// Typed `credentialSubject` binding tuple (`REC-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptCredentialSubject {
    /// Execution subject URN (`urn:gap:exec:<requestId>`).
    pub id: String,
    /// 64-char lowercase hex `blake3(tenant_salt || chain_storage_key)`.
    pub audit_chain_commitment: String,
    /// Request correlation identifier.
    pub request_id: String,
    /// Snapshot generation (`u64`, serialized as canonical base-10 string).
    pub snapshot_generation: u64,
    /// 64-char lowercase hex BLAKE3 digest of `Snapshot.branch_set_hash`.
    pub branch_set_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of compiled `Plan` or `PipelinePlan`.
    pub plan_hash: String,
    /// Policy version integer (`u64`, serialized as canonical base-10 string).
    pub policy_version_u64: u64,
    /// 64-char lowercase hex BLAKE3 digest of `CompiledPolicySet`.
    pub policy_version_hex: String,
    /// Deterministic decision (`ALLOW`, `PARTIAL_ALLOW`, `DENY`).
    pub decision: ReceiptDecision,
    /// Outermost-first non-PII delegation chain (`REC-005`).
    pub actor_chain: Vec<String>,
    /// Optional approval proof reference (`NGC-032`).
    pub approval_proof_ref: Option<ApprovalProofRef>,
    /// Touched `(branch, operation)` bindings ordered by `(branchId, operationId)`.
    pub branches: Vec<ReceiptBranchBinding>,
    /// 64-char lowercase hex `canonical_args_hash`.
    pub args_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of JCS `{ data, errors }`.
    pub result_hash: String,
    /// Optional Rule-of-Two taint summary (`REC-009`).
    pub taint_summary: Option<TaintSummary>,
    /// Audit record sequence number (`u64`, serialized as canonical base-10 string).
    pub audit_seq: u64,
    /// 64-char lowercase hex BLAKE3 digest of previous audit record.
    pub audit_prev_hash: String,
    /// 64-char lowercase hex BLAKE3 digest of this audit record.
    pub audit_record_hash: String,
    /// Optional offline `AuditAnchor` v2 + Merkle inclusion proof (`REC-004`).
    pub anchor_proof: Option<AnchorProof>,
    /// Optional federated sub-receipt references (`FED-011`).
    pub sub_receipts: Option<Vec<SubReceiptRef>>,
}

/// W3C Data Integrity proof block (`REC-001`, `REC-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataIntegrityProof {
    /// Proof type (`"DataIntegrityProof"`).
    pub type_: String,
    /// Cryptosuite (`"eddsa-jcs-2022"`).
    pub cryptosuite: String,
    /// RFC 3339 UTC creation timestamp.
    pub created: String,
    /// Verification method URI (e.g. `<issuer>#<key_id>`).
    pub verification_method: String,
    /// Purpose (`"assertionMethod"`).
    pub proof_purpose: String,
    /// Multibase signature (`"z<base58btc>"`).
    pub proof_value: String,
}

/// Unsigned input to [`sign_execution_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedExecutionReceipt {
    /// Optional explicit VC URN (`urn:uuid:<UUIDv7>`); auto-generated if `None`.
    pub id: Option<String>,
    /// Gateway issuer DID/URI (`REC-001`).
    pub issuer: String,
    /// Credential validity start timestamp (`validFrom`).
    pub valid_from: Timestamp,
    /// Immutable execution binding payload.
    pub credential_subject: ReceiptCredentialSubject,
}

/// Signed W3C VC v2.0 `GapExecutionReceipt` (`REC-001`..`REC-005`, `REC-008`, `REC-009`).
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionReceipt {
    /// JSON-LD `@context` array.
    pub context: JsonValue,
    /// Credential URN (`urn:uuid:<UUIDv7>`).
    pub id: String,
    /// VC type list (`["VerifiableCredential", "GapExecutionReceipt"]`).
    pub types: Vec<String>,
    /// Gateway issuer DID/URI.
    pub issuer: String,
    /// RFC 3339 UTC `validFrom`.
    pub valid_from: String,
    /// Bound execution facts.
    pub credential_subject: ReceiptCredentialSubject,
    /// W3C Data Integrity `eddsa-jcs-2022` proof.
    pub proof: DataIntegrityProof,
}

/// Provisional receipt returned immediately in `BATCHED_ASYNC` read mode (`REC-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReceipt {
    /// Status marker (`"PENDING"`).
    pub receipt_status: String,
    /// Provisional receipt UUID/URN.
    pub receipt_id: String,
    /// Request correlation identifier.
    pub request_id: String,
    /// 64-char lowercase hex BLAKE3 digest of compiled `Plan`.
    pub plan_hash: String,
    /// Retrieval URI for the finalized VC receipt once the batch commits.
    pub pending_anchor_uri: String,
    /// Optional task identifier if bound to a durable task.
    pub task_id: Option<String>,
}

/// Typed classification for offline receipt verification (`REC-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptVerifyErrorKind {
    /// Malformed JSON syntax (`gap receipt verify` exit `1`).
    ParseError,
    /// Invalid public key or verification config (`gap receipt verify` exit `2`).
    InvalidKeyOrConfig,
    /// Cryptographic signature, Merkle proof, schema, or security policy failure (`gap receipt verify` exit `3`).
    VerificationFailed,
}

/// Detailed verification failure with stable CLI exit-code mapping (`REC-010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptVerifyError {
    /// Failure category for CLI exit-code dispatch.
    pub kind: ReceiptVerifyErrorKind,
    /// Sanitized diagnostic message.
    pub message: String,
}

impl fmt::Display for ReceiptVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReceiptVerifyError {}

impl From<ReceiptVerifyError> for GapError {
    fn from(err: ReceiptVerifyError) -> Self {
        let code = match err.kind {
            ReceiptVerifyErrorKind::ParseError => ErrorCode::ParseError,
            ReceiptVerifyErrorKind::InvalidKeyOrConfig => ErrorCode::ValidationError,
            ReceiptVerifyErrorKind::VerificationFailed => ErrorCode::Unauthenticated,
        };
        Self::new(code, err.message)
    }
}

/// Verification options for [`verify_execution_receipt_json`] (`REC-010`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptVerifyOptions {
    /// Optional external trusted [`AuditAnchorV2`] checkpoint (`--anchor`).
    pub anchor: Option<AuditAnchorV2>,
    /// Require both `--anchor` and `credentialSubject.anchorProof` to verify (`--require-anchor`).
    pub require_anchor: bool,
    /// Expected 64-hex `specHash` on at least one bound branch (`--expected-spec-hash`).
    pub expected_spec_hash: Option<String>,
    /// Expected 64-hex `policyVersionHex` or canonical `policyVersionU64` (`--expected-policy-version`).
    pub expected_policy_version: Option<String>,
    /// Accept `u<base64url>` multibase proofValue in addition to `z<base58btc>`.
    pub allow_base64url_multibase: bool,
}

/// Verified metadata extracted from a valid [`ExecutionReceipt`].
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedReceiptInfo {
    /// Parsed and cryptographically verified receipt.
    pub receipt: ExecutionReceipt,
    /// `true` iff an `AuditAnchorV2` + `MerkleInclusionProof` was present and verified.
    pub anchor_verified: bool,
}

/// Returns the default W3C VC v2.0 + GAP Receipt + PROV-O `@context` array (`REC-001`).
#[must_use]
pub fn default_receipt_context() -> JsonValue {
    let mut prov = BTreeMap::new();
    prov.insert(
        "prov".to_owned(),
        JsonValue::String(PROV_O_CONTEXT.to_owned()),
    );
    JsonValue::Array(vec![
        JsonValue::String(VC_V2_CONTEXT.to_owned()),
        JsonValue::String(GAP_RECEIPT_CONTEXT.to_owned()),
        JsonValue::Object(prov),
    ])
}

fn find_embedded_jwt(s: &str, start_from: usize) -> Option<(usize, usize)> {
    find_embedded_jwt_span(s, start_from)
}

fn scrub_embedded_jwts(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while let Some((start, end)) = find_embedded_jwt(input, pos) {
        out.push_str(&input[pos..start]);
        out.push_str("***");
        pos = end;
    }
    out.push_str(&input[pos..]);
    out
}

const PEM_BEGIN_LOWER: &str = "-----begin ";
const PEM_END_LOWER: &str = "-----end ";

fn has_pem_begin_marker(s: &str) -> bool {
    s.to_ascii_lowercase().contains(PEM_BEGIN_LOWER)
}

fn is_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
}

fn scrub_generic_pem_blocks(input: &str) -> String {
    const DASHES: &str = "-----";

    let lower = input.to_ascii_lowercase();
    if !lower.contains(PEM_BEGIN_LOWER) {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while let Some(rel_start) = lower[pos..].find(PEM_BEGIN_LOWER) {
        let start = pos + rel_start;
        let label_start = start + PEM_BEGIN_LOWER.len();
        let Some(rel_close) = input[label_start..].find(DASHES) else {
            out.push_str(&input[pos..start]);
            out.push_str("***");
            pos = input.len();
            break;
        };
        let label = &input[label_start..label_start + rel_close];
        if !is_pem_label(label) {
            out.push_str(&input[pos..label_start]);
            pos = label_start;
            continue;
        }
        let after_begin = label_start + rel_close + DASHES.len();
        let block_end = if let Some(end_rel) = lower[after_begin..].find(PEM_END_LOWER) {
            let end_label_start = after_begin + end_rel + PEM_END_LOWER.len();
            if let Some(end_close_rel) = input[end_label_start..].find(DASHES) {
                let end_label = &input[end_label_start..end_label_start + end_close_rel];
                if is_pem_label(end_label) {
                    end_label_start + end_close_rel + DASHES.len()
                } else {
                    input.len()
                }
            } else {
                input.len()
            }
        } else {
            input.len()
        };
        out.push_str(&input[pos..start]);
        out.push_str("***");
        pos = block_end;
    }
    out.push_str(&input[pos..]);
    out
}

fn authority_end_offset(after_scheme: &str) -> usize {
    after_scheme
        .char_indices()
        .find(|&(_, ch)| matches!(ch, '/' | '?' | '#' | '"' | '\'') || ch.is_whitespace())
        .map_or(after_scheme.len(), |(idx, _)| idx)
}

fn has_raw_url_userinfo(s: &str) -> bool {
    let mut pos = 0;
    while let Some(rel) = s[pos..].find("://") {
        let after_start = pos + rel + 3;
        let after = &s[after_start..];
        let auth_end = authority_end_offset(after);
        let authority = &after[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if !userinfo.is_empty() && userinfo != "***" && userinfo != "***:***" {
                return true;
            }
        }
        pos = after_start;
    }
    false
}

fn scrub_supplemental_url_userinfo(input: &str) -> String {
    if !input.contains("://") {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        let after_scheme = &rest[prefix_end..];
        let auth_end = authority_end_offset(after_scheme);
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if !userinfo.is_empty() && userinfo != "***" && userinfo != "***:***" {
                out.push_str("***");
                out.push_str(&authority[at_pos..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[auth_end..];
    }
    out.push_str(rest);
    out
}

fn is_bearer_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
}

pub(super) fn has_unredacted_bearer_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let lower = s.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut i = 0;
    while i + 6 < lower_bytes.len() {
        if lower_bytes[i..].starts_with(b"bearer")
            && is_bearer_boundary(bytes, i)
            && let Some(mut j) = bearer_sep_end(s, bytes, i + 6).or_else(|| {
                match classify_bearer_eq_sep(bytes, i + 6) {
                    BearerEqSep::NotEq => None,
                    BearerEqSep::TripleEqEnd(_) | BearerEqSep::AssignValStart(_) => Some(i + 6),
                }
            })
        {
            match classify_bearer_eq_sep(bytes, j) {
                BearerEqSep::NotEq => {}
                BearerEqSep::TripleEqEnd(end) => {
                    i = end;
                    continue;
                }
                BearerEqSep::AssignValStart(val_start) => {
                    j = val_start;
                }
            }
            if j < bytes.len() {
                if matches!(bytes[j], b'"' | b'\'') {
                    if looks_like_json_string_close(bytes, j) {
                        i = j + 1;
                        continue;
                    }
                    let quote = bytes[j];
                    let tok_start = j + 1;
                    let mut k = tok_start;
                    while k < bytes.len()
                        && bytes[k] != quote
                        && !matches!(bytes[k], b'\r' | b'\n' | b'\0')
                    {
                        if quote == b'\''
                            && bytes[k] == b'"'
                            && looks_like_json_string_close(bytes, k)
                        {
                            break;
                        }
                        if bytes[k] == b'\\' {
                            match step_quoted_value_backslash(bytes, k, quote) {
                                QuotedEscapeStep::Advance(next) => {
                                    k = next;
                                }
                                QuotedEscapeStep::Break(stop) => {
                                    k = stop;
                                    break;
                                }
                            }
                        } else {
                            k += 1;
                        }
                    }
                    if k < bytes.len() && bytes[k] == quote {
                        if scan_post_stars_delimited_quotes(bytes, k + 1) > k + 1
                            || consume_trailing_special_cred_and_param_tokens(
                                bytes,
                                lower_bytes,
                                k + 1,
                                false,
                            ) > k + 1
                            || (!s[tok_start..k].trim().is_empty()
                                && &bytes[tok_start..k] != b"***")
                        {
                            return true;
                        }
                        i = k + 1;
                        continue;
                    }
                    if k > tok_start
                        && !s[tok_start..k].trim().is_empty()
                        && &bytes[tok_start..k] != b"***"
                    {
                        return true;
                    }
                } else if bytes[j] == b'\\'
                    && scan_quoted_auth_credential_detail(bytes, j).is_some()
                {
                    return true;
                } else if bytes[j..].starts_with(b"***") {
                    let after_redacted = j + 3;
                    if scan_after_redacted_token(bytes, after_redacted).is_some()
                        || scan_unquoted_bearer_token_end(s, bytes, after_redacted) > after_redacted
                        || consume_trailing_special_cred_and_param_tokens(
                            bytes,
                            lower_bytes,
                            after_redacted,
                            false,
                        ) > after_redacted
                    {
                        return true;
                    }
                } else if is_json_escaped_string_close(bytes, j) {
                    i = j + 1;
                    continue;
                } else if is_trailing_even_backslashes_after_bearer(s, bytes, j) {
                    let mut after = j;
                    while after < bytes.len() && bytes[after] == b'\\' {
                        after += 1;
                    }
                    i = after;
                    continue;
                } else {
                    let next_ws = skip_json_ws_and_escaped_newlines(bytes, j);
                    if next_ws > j {
                        i = next_ws;
                        continue;
                    }
                    if !matches!(bytes[j], b',' | b';' | b'&' | b')' | b']' | b'}') {
                        return true;
                    }
                }
            }
            i = j;
            continue;
        }
        if let Some(ch) = s[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn scrub_supplemental_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 6 < lower_bytes.len()
            && lower_bytes[i..].starts_with(b"bearer")
            && is_bearer_boundary(bytes, i)
            && let Some(mut j) = bearer_sep_end(input, bytes, i + 6).or_else(|| {
                match classify_bearer_eq_sep(bytes, i + 6) {
                    BearerEqSep::NotEq => None,
                    BearerEqSep::TripleEqEnd(_) | BearerEqSep::AssignValStart(_) => Some(i + 6),
                }
            })
        {
            match classify_bearer_eq_sep(bytes, j) {
                BearerEqSep::NotEq => {}
                BearerEqSep::TripleEqEnd(end) => {
                    out.push_str(&input[i..end]);
                    i = end;
                    continue;
                }
                BearerEqSep::AssignValStart(val_start) => {
                    j = val_start;
                }
            }
            if j < bytes.len() {
                if matches!(bytes[j], b'"' | b'\'') {
                    if !looks_like_json_string_close(bytes, j) {
                        let quote = bytes[j];
                        let tok_start = j + 1;
                        let mut k = tok_start;
                        while k < bytes.len()
                            && bytes[k] != quote
                            && !matches!(bytes[k], b'\r' | b'\n' | b'\0')
                        {
                            if quote == b'\''
                                && bytes[k] == b'"'
                                && looks_like_json_string_close(bytes, k)
                            {
                                break;
                            }
                            if bytes[k] == b'\\' {
                                match step_quoted_value_backslash(bytes, k, quote) {
                                    QuotedEscapeStep::Advance(next) => {
                                        k = next;
                                    }
                                    QuotedEscapeStep::Break(stop) => {
                                        k = stop;
                                        break;
                                    }
                                }
                            } else {
                                k += 1;
                            }
                        }
                        if k < bytes.len() && bytes[k] == quote {
                            let mut after_chain = scan_post_stars_delimited_quotes(bytes, k + 1);
                            after_chain = consume_trailing_special_cred_and_param_tokens(
                                bytes,
                                lower_bytes,
                                after_chain,
                                false,
                            );
                            if after_chain > k + 1 {
                                out.push_str(&input[i..j]);
                                out.push_str("***");
                                i = after_chain;
                                continue;
                            }
                            if k > tok_start && !input[tok_start..k].trim().is_empty() {
                                out.push_str(&input[i..tok_start]);
                                out.push_str("***");
                                out.push(quote as char);
                                i = k + 1;
                                continue;
                            }
                            out.push_str(&input[i..=k]);
                            i = k + 1;
                            continue;
                        }
                        if k > tok_start && !input[tok_start..k].trim().is_empty() {
                            out.push_str(&input[i..j]);
                            out.push_str("***");
                            i = k;
                            continue;
                        }
                    }
                } else if let Some(scan) = scan_quoted_auth_credential_detail(bytes, j)
                    && bytes[j] == b'\\'
                {
                    let mut after_chain = scan_post_stars_delimited_quotes(bytes, scan.end);
                    after_chain = consume_trailing_special_cred_and_param_tokens(
                        bytes,
                        lower_bytes,
                        after_chain,
                        false,
                    );
                    out.push_str(&input[i..j]);
                    out.push_str("***");
                    i = after_chain;
                    continue;
                } else if bytes[j..].starts_with(b"***") {
                    let after_redacted = j + 3;
                    if let Some(end) = scan_after_redacted_token(bytes, after_redacted) {
                        let end = consume_trailing_special_cred_and_param_tokens(
                            bytes,
                            lower_bytes,
                            end,
                            false,
                        );
                        out.push_str(&input[i..j]);
                        out.push_str("***");
                        i = end;
                        continue;
                    }
                    let k = scan_unquoted_bearer_token_end(input, bytes, after_redacted);
                    let end = if k > after_redacted {
                        consume_trailing_special_cred_and_param_tokens(bytes, lower_bytes, k, false)
                    } else {
                        consume_trailing_special_cred_and_param_tokens(
                            bytes,
                            lower_bytes,
                            after_redacted,
                            false,
                        )
                    };
                    out.push_str(&input[i..j]);
                    out.push_str("***");
                    i = end;
                    continue;
                } else if is_json_escaped_string_close(bytes, j) {
                    // Enclosing JSON string closing quote after `Bearer ` — leave intact.
                } else if is_trailing_even_backslashes_after_bearer(input, bytes, j) {
                    // Trailing even backslashes after `Bearer ` — leave intact to match `Redactor`.
                } else {
                    let k = scan_unquoted_bearer_token_end(input, bytes, j);
                    if k > j {
                        let end = consume_trailing_special_cred_and_param_tokens(
                            bytes,
                            lower_bytes,
                            k,
                            false,
                        );
                        out.push_str(&input[i..j]);
                        if &bytes[j..end] == b"***" {
                            out.push_str(&input[j..end]);
                        } else {
                            out.push_str("***");
                        }
                        i = end;
                        continue;
                    }
                }
            }
            out.push_str(&input[i..j]);
            i = j;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_redacted_email_or_userinfo_at(tok: &str, at_idx: usize) -> bool {
    let left = &tok[..at_idx];
    let right = &tok[at_idx + 1..];
    let clean_left = left.trim_start_matches(['"', '\'', '(', '[', '{', '<']);
    let clean_right = right.trim_end_matches(['"', '\'', ')', ']', '}', '>', ',', ';', '.']);
    if clean_left == "***" && clean_right == "***" {
        return true;
    }
    (left.ends_with("://***") || left.ends_with("://***:***")) && !right.is_empty()
}

fn contains_email_pattern(raw: &str) -> bool {
    if !raw.contains('@') {
        return false;
    }
    for tok in raw.split_whitespace() {
        for (at_idx, _) in tok.match_indices('@') {
            let left = &tok[..at_idx];
            let right = &tok[at_idx + 1..];
            if !left.is_empty()
                && !left.ends_with('@')
                && !right.is_empty()
                && !right.starts_with('@')
                && !is_redacted_email_or_userinfo_at(tok, at_idx)
            {
                return true;
            }
        }
    }
    false
}

fn scrub_emails_in_metadata(input: &str) -> String {
    if !input.contains('@') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    for (idx, ch) in input.char_indices() {
        if ch.is_whitespace() {
            if pos < idx {
                let tok = &input[pos..idx];
                if contains_email_pattern(tok) {
                    out.push_str("***@***");
                } else {
                    out.push_str(tok);
                }
            }
            out.push(ch);
            pos = idx + ch.len_utf8();
        }
    }
    if pos < input.len() {
        let tok = &input[pos..];
        if contains_email_pattern(tok) {
            out.push_str("***@***");
        } else {
            out.push_str(tok);
        }
    }
    out
}

fn scrub_supplemental_secrets(input: &str) -> String {
    let pem_scrubbed = scrub_generic_pem_blocks(input);
    let jwt_scrubbed = scrub_embedded_jwts(&pem_scrubbed);
    scrub_supplemental_url_userinfo(&jwt_scrubbed)
}

fn redact_and_scrub(raw: &str, redactor: &Redactor) -> String {
    // Run Redactor::redact_text first so structured KV, auth-param, and JSON-escaped
    // patterns are scrubbed cleanly before supplemental Bearer/PEM/JWT/userinfo passes.
    let redacted = redactor.redact_text(raw);
    let bearer_scrubbed = scrub_supplemental_bearer_tokens(&redacted);
    scrub_supplemental_secrets(&bearer_scrubbed)
}

fn looks_like_email(raw: &str) -> bool {
    contains_email_pattern(raw)
}

fn is_already_pseudonymous_human(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("human:sha256:") {
        return is_lower_hex_64(hex);
    }
    s.starts_with("human:usr_") && !s.contains('@')
}

/// Pseudonymizes an actor identifier so plaintext emails/PII never enter `actorChain` (`REC-005`).
#[must_use]
pub fn pseudonymize_actor_id(kind: ActorPrincipalKind, raw_id: &str, tenant_salt: &[u8]) -> String {
    let trimmed = raw_id.trim();
    if kind == ActorPrincipalKind::Human || trimmed.contains('@') {
        if is_already_pseudonymous_human(trimmed) {
            return trimmed.to_owned();
        }
        let mut buf = Vec::with_capacity(tenant_salt.len() + 1 + trimmed.len());
        buf.extend_from_slice(tenant_salt);
        buf.push(b':');
        buf.extend_from_slice(trimmed.as_bytes());
        let digest = sha256(&buf);
        return format!("human:sha256:{}", hex_encode(&digest));
    }

    let scrubbed = redact_and_scrub(trimmed, &Redactor::new());
    match kind {
        ActorPrincipalKind::Agent => {
            let core = scrubbed.strip_prefix("agent:").unwrap_or(&scrubbed);
            format!("agent:{core}")
        }
        ActorPrincipalKind::Service => {
            let core = scrubbed.strip_prefix("service:").unwrap_or(&scrubbed);
            format!("service:{core}")
        }
        ActorPrincipalKind::Human => unreachable!(),
    }
}

/// Computes `blake3(operation || 0x00 || JCS(args))` matching `approval.rs` and `crypto.py` (`REC-003`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `args` cannot be serialized as RFC 8785 JCS.
pub fn canonical_receipt_args_hash(operation: &str, args: &JsonValue) -> GapResult<[u8; 32]> {
    let jcs = to_rfc8785_jcs(args)?;
    let mut payload = Vec::with_capacity(operation.len() + 1 + jcs.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(jcs.as_bytes());
    Ok(blake3_hash(&payload))
}

/// Computes `blake3(JCS({ data, errors }))` for `credentialSubject.resultHash` (`REC-003`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if response fields cannot be serialized as RFC 8785 JCS.
pub fn canonical_receipt_result_hash(
    data: &JsonValue,
    errors: Option<&JsonValue>,
) -> GapResult<[u8; 32]> {
    let mut obj = BTreeMap::new();
    obj.insert("data".to_owned(), data.clone());
    if let Some(errs) = errors {
        obj.insert("errors".to_owned(), errs.clone());
    } else {
        obj.insert("errors".to_owned(), JsonValue::Null);
    }
    let jcs = to_rfc8785_jcs(&JsonValue::Object(obj))?;
    Ok(blake3_hash(jcs.as_bytes()))
}

/// Computes the exact 64-byte W3C `eddsa-jcs-2022` signing input (`REC-002`):
/// `SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))` with zero custom prefix.
///
/// Copies `"@context"` from `unsecured_doc` into `proof_options` during canonicalization if absent,
/// matching `tests/e2e_m8/harness/crypto.py` and W3C Data Integrity `eddsa-jcs-2022`.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `proof_options` is not an object or JCS fails.
pub fn eddsa_jcs_2022_signing_input(
    unsecured_doc: &JsonValue,
    proof_options: &JsonValue,
) -> GapResult<[u8; 64]> {
    let mut opts_map = proof_options
        .as_object()
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "proofOptions must be a JSON object",
            )
        })?
        .clone();
    opts_map.remove("proofValue");
    if !opts_map.contains_key("@context")
        && let Some(ctx) = unsecured_doc.get("@context")
    {
        opts_map.insert("@context".to_owned(), ctx.clone());
    }

    let mut doc_map = unsecured_doc
        .as_object()
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "unsecuredDocument must be a JSON object",
            )
        })?
        .clone();
    doc_map.remove("proof");

    let opts_jcs = to_rfc8785_jcs(&JsonValue::Object(opts_map))?;
    let doc_jcs = to_rfc8785_jcs(&JsonValue::Object(doc_map))?;

    let opts_hash = sha256(opts_jcs.as_bytes());
    let doc_hash = sha256(doc_jcs.as_bytes());

    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(&opts_hash);
    out[32..].copy_from_slice(&doc_hash);
    Ok(out)
}

impl PendingReceipt {
    /// Creates a validated provisional [`PendingReceipt`] (`REC-007`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if identifiers are empty or `plan_hash` is not 64 lowercase hex.
    pub fn new(
        receipt_id: impl Into<String>,
        request_id: impl Into<String>,
        plan_hash: impl Into<String>,
        pending_anchor_uri: impl Into<String>,
        task_id: Option<String>,
    ) -> GapResult<Self> {
        let receipt_id = receipt_id.into();
        let request_id = request_id.into();
        let plan_hash = plan_hash.into();
        let pending_anchor_uri = pending_anchor_uri.into();

        if receipt_id.trim().is_empty()
            || request_id.trim().is_empty()
            || pending_anchor_uri.trim().is_empty()
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "PendingReceipt identifiers and URI must be non-empty",
            ));
        }
        if !is_lower_hex_64(&plan_hash) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "PendingReceipt planHash must be 64-char lowercase hex",
            ));
        }
        let redactor = Redactor::new();
        Ok(Self {
            receipt_status: "PENDING".to_owned(),
            receipt_id: scrub_emails_in_metadata(&redact_and_scrub(&receipt_id, &redactor)),
            request_id: scrub_emails_in_metadata(&redact_and_scrub(&request_id, &redactor)),
            plan_hash,
            pending_anchor_uri: scrub_emails_in_metadata(&redact_and_scrub(
                &pending_anchor_uri,
                &redactor,
            )),
            task_id: task_id.map(|t| scrub_emails_in_metadata(&redact_and_scrub(&t, &redactor))),
        })
    }

    /// Serializes this [`PendingReceipt`] to a [`JsonValue`], scrubbing all string fields (`SEC-041`, `REC-007`).
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let redactor = Redactor::new();
        let scrub = |raw: &str| scrub_emails_in_metadata(&redact_and_scrub(raw, &redactor));
        let mut map = BTreeMap::new();
        map.insert(
            "receiptStatus".to_owned(),
            JsonValue::String(scrub(&self.receipt_status)),
        );
        map.insert(
            "receiptId".to_owned(),
            JsonValue::String(scrub(&self.receipt_id)),
        );
        map.insert(
            "requestId".to_owned(),
            JsonValue::String(scrub(&self.request_id)),
        );
        map.insert(
            "planHash".to_owned(),
            JsonValue::String(scrub(&self.plan_hash)),
        );
        map.insert(
            "pendingAnchorUri".to_owned(),
            JsonValue::String(scrub(&self.pending_anchor_uri)),
        );
        if let Some(ref tid) = self.task_id {
            map.insert("taskId".to_owned(), JsonValue::String(scrub(tid)));
        }
        JsonValue::Object(map)
    }

    /// Serializes this [`PendingReceipt`] to canonical RFC 8785 JCS JSON.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS encoding fails.
    pub fn to_json_string(&self) -> GapResult<String> {
        to_rfc8785_jcs(&self.to_json_value())
    }
}

fn sanitize_base_str(raw: &str, redactor: &Redactor) -> GapResult<String> {
    if raw.contains(FORBIDDEN_ORACLE_KEY) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt metadata must not contain determining_policies",
        ));
    }
    let scrubbed = redact_and_scrub(raw, redactor);
    if scrubbed.contains(FORBIDDEN_ORACLE_KEY) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt metadata must not contain determining_policies",
        ));
    }
    Ok(scrubbed)
}

fn sanitize_required_base_str(field: &str, raw: &str, redactor: &Redactor) -> GapResult<String> {
    if raw.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("receipt field `{field}` must be non-empty"),
        ));
    }
    let cleaned = sanitize_base_str(raw, redactor)?;
    if cleaned.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("receipt field `{field}` must be non-empty"),
        ));
    }
    Ok(cleaned)
}

fn sanitize_required_str(field: &str, raw: &str, redactor: &Redactor) -> GapResult<String> {
    let base = sanitize_required_base_str(field, raw, redactor)?;
    let scrubbed = scrub_emails_in_metadata(&base);
    if scrubbed.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("receipt field `{field}` must be non-empty"),
        ));
    }
    Ok(scrubbed)
}

fn require_hex64(field: &str, value: &str) -> GapResult<()> {
    if !is_lower_hex_64(value) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("receipt field `{field}` must be 64-char lowercase hex"),
        ));
    }
    Ok(())
}

fn validate_anchor_proof(
    ap: &AnchorProof,
    audit_chain_commitment: &str,
    audit_seq: u64,
    audit_record_hash: &str,
    verifying_key: &Ed25519VerifyingKey,
    redactor: &Redactor,
) -> GapResult<()> {
    if ap.anchor_format != crate::audit::anchor::ANCHOR_V2_FORMAT {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "anchorProof.anchorFormat must be `gap.audit.anchor.v2`",
        ));
    }
    if ap.anchor.epoch_start_seq > ap.anchor.head_seq {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "anchorProof.anchor.epochStartSeq cannot exceed headSeq",
        ));
    }
    if ap.anchor.key_id.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "anchorProof.anchor.keyId must be non-empty",
        ));
    }
    let check_signed_str = |field: &str, raw: &str| -> GapResult<()> {
        if raw.contains(FORBIDDEN_ORACLE_KEY) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("anchorProof `{field}` must not contain determining_policies"),
            ));
        }
        if string_has_raw_secret_pattern(raw) || redactor.redact_text(raw) != raw {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("anchorProof `{field}` must not contain PII or credential patterns"),
            ));
        }
        Ok(())
    };
    check_signed_str("anchor.keyId", &ap.anchor.key_id)?;
    if let Some(ref chain_id) = ap.anchor.chain_id {
        check_signed_str("anchor.chainId", chain_id)?;
    }
    for sib in &ap.inclusion.sibling_hashes {
        require_hex64("anchorProof.inclusion.siblingHashes[]", sib)?;
    }
    if i64::try_from(ap.inclusion.leaf_index).is_err() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "anchorProof.inclusion.leafIndex exceeds JSON i64 range",
        ));
    }
    let chain_comm_bytes = decode_lower_hex_32(audit_chain_commitment)?;
    if !ct_eq(&ap.anchor.chain_commitment, &chain_comm_bytes) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "anchorProof.anchor.chainCommitment does not match receipt auditChainCommitment",
        ));
    }
    let record_hash_bytes = decode_lower_hex_32(audit_record_hash)?;
    crate::audit::merkle::verify_merkle_inclusion(
        &record_hash_bytes,
        audit_seq,
        ap.anchor.epoch_start_seq,
        ap.anchor.head_seq,
        &ap.anchor.epoch_merkle_root,
        &ap.inclusion,
    )
    .map_err(|e| GapError::new(ErrorCode::ValidationError, e.message()))?;
    ap.anchor
        .verify_signature(verifying_key)
        .map_err(|e| GapError::new(ErrorCode::ValidationError, e.message()))?;
    Ok(())
}

impl ReceiptCredentialSubject {
    fn sanitize_and_validate(
        &mut self,
        verifying_key: &Ed25519VerifyingKey,
        redactor: &Redactor,
    ) -> GapResult<()> {
        if self.id.trim().is_empty() || self.request_id.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "credentialSubject id and requestId must be non-empty",
            ));
        }
        self.id = sanitize_required_str("credentialSubject.id", &self.id, redactor)?;
        self.request_id =
            sanitize_required_str("credentialSubject.requestId", &self.request_id, redactor)?;

        require_hex64("auditChainCommitment", &self.audit_chain_commitment)?;
        require_hex64("branchSetHash", &self.branch_set_hash)?;
        require_hex64("planHash", &self.plan_hash)?;
        require_hex64("policyVersionHex", &self.policy_version_hex)?;
        require_hex64("argsHash", &self.args_hash)?;
        require_hex64("resultHash", &self.result_hash)?;
        require_hex64("auditPrevHash", &self.audit_prev_hash)?;
        require_hex64("auditRecordHash", &self.audit_record_hash)?;

        if self.actor_chain.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "credentialSubject actorChain must be non-empty",
            ));
        }
        for actor in &mut self.actor_chain {
            let cleaned =
                sanitize_required_base_str("credentialSubject.actorChain[]", actor, redactor)?;
            if looks_like_email(&cleaned) {
                // Enforce REC-005: never emit plaintext emails in actorChain.
                let digest = sha256(format!("gap.actor.pii:{cleaned}").as_bytes());
                *actor = format!("human:sha256:{}", hex_encode(&digest));
            } else {
                *actor = cleaned;
            }
        }

        if let Some(ref mut appr) = self.approval_proof_ref {
            appr.approval_id =
                sanitize_required_str("approvalProofRef.approvalId", &appr.approval_id, redactor)?;
            appr.decided_by = sanitize_required_base_str(
                "approvalProofRef.decidedBy",
                &appr.decided_by,
                redactor,
            )?;
            if looks_like_email(&appr.decided_by) {
                let digest = sha256(format!("gap.actor.pii:{}", appr.decided_by).as_bytes());
                appr.decided_by = format!("human:sha256:{}", hex_encode(&digest));
            }
            let _ = appr.decided_at.parse::<Timestamp>().map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "approvalProofRef decidedAt must be RFC 3339 UTC",
                )
            })?;
            require_hex64("approvalSignatureHash", &appr.approval_signature_hash)?;
        }

        if self.branches.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "credentialSubject branches must be non-empty",
            ));
        }
        for br in &mut self.branches {
            br.branch_uid =
                sanitize_required_str("branches[].branchUid", &br.branch_uid, redactor)?;
            br.branch_id = sanitize_required_str("branches[].branchId", &br.branch_id, redactor)?;
            br.trust_tier =
                sanitize_required_str("branches[].trustTier", &br.trust_tier, redactor)?;
            br.operation_id =
                sanitize_required_str("branches[].operationId", &br.operation_id, redactor)?;
            require_hex64("branches[].specHash", &br.spec_hash)?;
            require_hex64("branches[].pinnedDescHash", &br.pinned_desc_hash)?;
            require_hex64("branches[].operationDescHash", &br.operation_desc_hash)?;
        }
        self.branches
            .sort_by(|a, b| (&a.branch_id, &a.operation_id).cmp(&(&b.branch_id, &b.operation_id)));

        if let Some(ref ap) = self.anchor_proof {
            validate_anchor_proof(
                ap,
                &self.audit_chain_commitment,
                self.audit_seq,
                &self.audit_record_hash,
                verifying_key,
                redactor,
            )?;
        }

        if let Some(ref mut subs) = self.sub_receipts {
            for sub in subs {
                sub.peer_node_id =
                    sanitize_required_str("subReceipts[].peerNodeId", &sub.peer_node_id, redactor)?;
                require_hex64("subReceipts[].peerSpecHash", &sub.peer_spec_hash)?;
                require_hex64("subReceipts[].peerResultHash", &sub.peer_result_hash)?;
            }
        }

        Ok(())
    }

    fn to_json_value(&self) -> GapResult<JsonValue> {
        let mut map = BTreeMap::new();
        map.insert("id".to_owned(), JsonValue::String(self.id.clone()));
        map.insert(
            "auditChainCommitment".to_owned(),
            JsonValue::String(self.audit_chain_commitment.clone()),
        );
        map.insert(
            "requestId".to_owned(),
            JsonValue::String(self.request_id.clone()),
        );
        map.insert(
            "snapshotGeneration".to_owned(),
            JsonValue::String(self.snapshot_generation.to_string()),
        );
        map.insert(
            "branchSetHash".to_owned(),
            JsonValue::String(self.branch_set_hash.clone()),
        );
        map.insert(
            "planHash".to_owned(),
            JsonValue::String(self.plan_hash.clone()),
        );
        map.insert(
            "policyVersionU64".to_owned(),
            JsonValue::String(self.policy_version_u64.to_string()),
        );
        map.insert(
            "policyVersionHex".to_owned(),
            JsonValue::String(self.policy_version_hex.clone()),
        );
        map.insert(
            "decision".to_owned(),
            JsonValue::String(self.decision.as_str().to_owned()),
        );
        map.insert(
            "actorChain".to_owned(),
            JsonValue::Array(
                self.actor_chain
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        map.insert(
            "approvalProofRef".to_owned(),
            match &self.approval_proof_ref {
                None => JsonValue::Null,
                Some(appr) => {
                    let mut am = BTreeMap::new();
                    am.insert(
                        "approvalId".to_owned(),
                        JsonValue::String(appr.approval_id.clone()),
                    );
                    am.insert(
                        "decidedBy".to_owned(),
                        JsonValue::String(appr.decided_by.clone()),
                    );
                    am.insert(
                        "decidedAt".to_owned(),
                        JsonValue::String(appr.decided_at.clone()),
                    );
                    am.insert(
                        "approvalSignatureHash".to_owned(),
                        JsonValue::String(appr.approval_signature_hash.clone()),
                    );
                    JsonValue::Object(am)
                }
            },
        );
        let branch_vals: Vec<JsonValue> = self
            .branches
            .iter()
            .map(|b| {
                let mut bm = BTreeMap::new();
                bm.insert(
                    "branchUid".to_owned(),
                    JsonValue::String(b.branch_uid.clone()),
                );
                bm.insert(
                    "branchId".to_owned(),
                    JsonValue::String(b.branch_id.clone()),
                );
                bm.insert(
                    "trustTier".to_owned(),
                    JsonValue::String(b.trust_tier.clone()),
                );
                bm.insert(
                    "specHash".to_owned(),
                    JsonValue::String(b.spec_hash.clone()),
                );
                bm.insert(
                    "pinnedDescHash".to_owned(),
                    JsonValue::String(b.pinned_desc_hash.clone()),
                );
                bm.insert(
                    "operationId".to_owned(),
                    JsonValue::String(b.operation_id.clone()),
                );
                bm.insert(
                    "operationDescHash".to_owned(),
                    JsonValue::String(b.operation_desc_hash.clone()),
                );
                JsonValue::Object(bm)
            })
            .collect();
        map.insert("branches".to_owned(), JsonValue::Array(branch_vals));
        map.insert(
            "argsHash".to_owned(),
            JsonValue::String(self.args_hash.clone()),
        );
        map.insert(
            "resultHash".to_owned(),
            JsonValue::String(self.result_hash.clone()),
        );
        if let Some(taint) = self.taint_summary {
            let mut tm = BTreeMap::new();
            tm.insert(
                "untrustedInput".to_owned(),
                JsonValue::Bool(taint.untrusted_input),
            );
            tm.insert(
                "sensitiveAccess".to_owned(),
                JsonValue::Bool(taint.sensitive_access),
            );
            tm.insert("sideEffect".to_owned(), JsonValue::Bool(taint.side_effect));
            map.insert("taintSummary".to_owned(), JsonValue::Object(tm));
        }
        map.insert(
            "auditSeq".to_owned(),
            JsonValue::String(self.audit_seq.to_string()),
        );
        map.insert(
            "auditPrevHash".to_owned(),
            JsonValue::String(self.audit_prev_hash.clone()),
        );
        map.insert(
            "auditRecordHash".to_owned(),
            JsonValue::String(self.audit_record_hash.clone()),
        );
        if let Some(ref ap) = self.anchor_proof {
            map.insert("anchorProof".to_owned(), ap.to_json_value()?);
        }
        if let Some(ref subs) = self.sub_receipts {
            let sub_vals: Vec<JsonValue> = subs
                .iter()
                .map(|s| {
                    let mut sm = BTreeMap::new();
                    sm.insert(
                        "peerNodeId".to_owned(),
                        JsonValue::String(s.peer_node_id.clone()),
                    );
                    sm.insert(
                        "peerSpecHash".to_owned(),
                        JsonValue::String(s.peer_spec_hash.clone()),
                    );
                    sm.insert(
                        "peerResultHash".to_owned(),
                        JsonValue::String(s.peer_result_hash.clone()),
                    );
                    JsonValue::Object(sm)
                })
                .collect();
            map.insert("subReceipts".to_owned(), JsonValue::Array(sub_vals));
        }
        Ok(JsonValue::Object(map))
    }
}

impl DataIntegrityProof {
    fn to_json_value(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("type".to_owned(), JsonValue::String(self.type_.clone()));
        map.insert(
            "cryptosuite".to_owned(),
            JsonValue::String(self.cryptosuite.clone()),
        );
        map.insert(
            "created".to_owned(),
            JsonValue::String(self.created.clone()),
        );
        map.insert(
            "verificationMethod".to_owned(),
            JsonValue::String(self.verification_method.clone()),
        );
        map.insert(
            "proofPurpose".to_owned(),
            JsonValue::String(self.proof_purpose.clone()),
        );
        map.insert(
            "proofValue".to_owned(),
            JsonValue::String(self.proof_value.clone()),
        );
        JsonValue::Object(map)
    }
}

impl ExecutionReceipt {
    fn unsecured_json_value(&self) -> GapResult<JsonValue> {
        let mut map = BTreeMap::new();
        map.insert("@context".to_owned(), self.context.clone());
        map.insert("id".to_owned(), JsonValue::String(self.id.clone()));
        map.insert(
            "type".to_owned(),
            JsonValue::Array(self.types.iter().cloned().map(JsonValue::String).collect()),
        );
        map.insert("issuer".to_owned(), JsonValue::String(self.issuer.clone()));
        map.insert(
            "validFrom".to_owned(),
            JsonValue::String(self.valid_from.clone()),
        );
        map.insert(
            "credentialSubject".to_owned(),
            self.credential_subject.to_json_value()?,
        );
        Ok(JsonValue::Object(map))
    }

    /// Serializes this signed receipt as a W3C VC v2.0 [`JsonValue`].
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if any field cannot be converted to JSON.
    pub fn to_json_value(&self) -> GapResult<JsonValue> {
        let mut val = self.unsecured_json_value()?;
        if let JsonValue::Object(ref mut map) = val {
            map.insert("proof".to_owned(), self.proof.to_json_value());
        }
        Ok(val)
    }

    /// Serializes this signed receipt into canonical RFC 8785 JCS JSON-LD.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS encoding fails.
    pub fn to_json_string(&self) -> GapResult<String> {
        to_rfc8785_jcs(&self.to_json_value()?)
    }
}

fn has_non_empty_urn_uuid_suffix(id: &str) -> bool {
    id.strip_prefix("urn:uuid:")
        .is_some_and(|suffix| !suffix.trim().is_empty())
}

/// Signs an [`UnsignedExecutionReceipt`] into a W3C VC v2.0 [`ExecutionReceipt`] using `eddsa-jcs-2022` (`REC-001`..`REC-005`).
///
/// # Errors
///
/// Returns [`GapError`] if validation, redaction, JCS serialization, or Ed25519 signing fails.
pub fn sign_execution_receipt(
    mut unsigned: UnsignedExecutionReceipt,
    signing_key: &Ed25519SigningKey,
    verification_method: &str,
    created: Timestamp,
    redactor: Option<&Redactor>,
) -> GapResult<ExecutionReceipt> {
    let default_redactor = Redactor::new();
    let active_redactor = redactor.unwrap_or(&default_redactor);

    if unsigned.issuer.trim().is_empty() || verification_method.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt issuer and verificationMethod must be non-empty",
        ));
    }

    let issuer = sanitize_required_str("issuer", &unsigned.issuer, active_redactor)?;
    let vm = sanitize_required_str("verificationMethod", verification_method, active_redactor)?;
    let id = match unsigned.id.take() {
        Some(raw_id) => {
            if !has_non_empty_urn_uuid_suffix(&raw_id) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "receipt id must start with `urn:uuid:`",
                ));
            }
            let cleaned_id = sanitize_required_str("id", &raw_id, active_redactor)?;
            if !has_non_empty_urn_uuid_suffix(&cleaned_id) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "receipt id must start with `urn:uuid:`",
                ));
            }
            cleaned_id
        }
        None => format!("urn:uuid:{}", TaskId::new_v7()),
    };

    let verifying_key = signing_key.verifying_key()?;
    unsigned
        .credential_subject
        .sanitize_and_validate(&verifying_key, active_redactor)?;

    let context = default_receipt_context();
    let valid_from = unsigned.valid_from.to_string();
    let created_str = created.to_string();

    let mut unsecured_map = BTreeMap::new();
    unsecured_map.insert("@context".to_owned(), context.clone());
    unsecured_map.insert("id".to_owned(), JsonValue::String(id.clone()));
    unsecured_map.insert(
        "type".to_owned(),
        JsonValue::Array(vec![
            JsonValue::String(VC_TYPE.to_owned()),
            JsonValue::String(GAP_RECEIPT_TYPE.to_owned()),
        ]),
    );
    unsecured_map.insert("issuer".to_owned(), JsonValue::String(issuer.clone()));
    unsecured_map.insert(
        "validFrom".to_owned(),
        JsonValue::String(valid_from.clone()),
    );
    unsecured_map.insert(
        "credentialSubject".to_owned(),
        unsigned.credential_subject.to_json_value()?,
    );
    let unsecured_doc = JsonValue::Object(unsecured_map);

    let mut proof_opts_map = BTreeMap::new();
    proof_opts_map.insert(
        "type".to_owned(),
        JsonValue::String(DATA_INTEGRITY_TYPE.to_owned()),
    );
    proof_opts_map.insert(
        "cryptosuite".to_owned(),
        JsonValue::String(EDDSA_JCS_2022_CRYPTOSUITE.to_owned()),
    );
    proof_opts_map.insert("created".to_owned(), JsonValue::String(created_str.clone()));
    proof_opts_map.insert(
        "verificationMethod".to_owned(),
        JsonValue::String(vm.clone()),
    );
    proof_opts_map.insert(
        "proofPurpose".to_owned(),
        JsonValue::String(ASSERTION_METHOD_PURPOSE.to_owned()),
    );
    proof_opts_map.insert("@context".to_owned(), context.clone());
    let proof_options = JsonValue::Object(proof_opts_map);

    if contains_forbidden_security_oracle(&unsecured_doc)
        || contains_forbidden_security_oracle(&proof_options)
    {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt violates SEC-023 by containing determining_policies",
        ));
    }
    if contains_raw_secret_pattern(&unsecured_doc) || contains_raw_secret_pattern(&proof_options) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt violates REC-005/SEC-041 by containing raw credential or PII pattern",
        ));
    }

    let signing_input = eddsa_jcs_2022_signing_input(&unsecured_doc, &proof_options)?;
    let sig = signing_key.sign(&signing_input)?;
    let proof_value = multibase_b58_encode(&sig);

    Ok(ExecutionReceipt {
        context,
        id,
        types: vec![VC_TYPE.to_owned(), GAP_RECEIPT_TYPE.to_owned()],
        issuer,
        valid_from,
        credential_subject: unsigned.credential_subject,
        proof: DataIntegrityProof {
            type_: DATA_INTEGRITY_TYPE.to_owned(),
            cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE.to_owned(),
            created: created_str,
            verification_method: vm,
            proof_purpose: ASSERTION_METHOD_PURPOSE.to_owned(),
            proof_value,
        },
    })
}

fn verify_err(kind: ReceiptVerifyErrorKind, msg: impl Into<String>) -> ReceiptVerifyError {
    ReceiptVerifyError {
        kind,
        message: msg.into(),
    }
}

fn contains_forbidden_security_oracle(val: &JsonValue) -> bool {
    match val {
        JsonValue::String(s) => s.contains(FORBIDDEN_ORACLE_KEY),
        JsonValue::Array(items) => items.iter().any(contains_forbidden_security_oracle),
        JsonValue::Object(map) => map
            .iter()
            .any(|(k, v)| k == FORBIDDEN_ORACLE_KEY || contains_forbidden_security_oracle(v)),
        _ => false,
    }
}

pub(super) fn has_unredacted_kv_assignment(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let bytes = s.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let mut found_key: Option<(&str, usize)> = None;
        for &key in SENSITIVE_KEY_NAMES {
            let kb = key.as_bytes();
            if lower_bytes[i..].starts_with(kb)
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                let after = i + kb.len();
                let sep_start =
                    skip_json_hws_forward(bytes, kv_key_end_after_optional_quote(bytes, after));
                if bytes.get(sep_start) == Some(&b':') {
                    found_key = Some((key, sep_start));
                    break;
                }
                if bytes.get(sep_start) == Some(&b'=') {
                    let sep_idx = if bytes.get(sep_start + 1) == Some(&b'=') {
                        if bytes.get(sep_start + 2) == Some(&b'=') {
                            continue;
                        }
                        sep_start + 1
                    } else {
                        sep_start
                    };
                    found_key = Some((key, sep_idx));
                    break;
                }
            }
        }

        if let Some((matched_key, sep_idx)) = found_key {
            let sep_byte = bytes[sep_idx];
            let j = skip_json_hws_forward(bytes, sep_idx + 1);
            if j < bytes.len() {
                if matches!(bytes[j], b'"' | b'\'') {
                    if looks_like_json_string_close(bytes, j) {
                        i = j + 1;
                        continue;
                    }
                    let quote = bytes[j];
                    let val_start = j + 1;
                    let mut k = val_start;
                    while k < bytes.len()
                        && bytes[k] != quote
                        && !matches!(bytes[k], b'\r' | b'\n' | b'\0')
                    {
                        if quote == b'\''
                            && bytes[k] == b'"'
                            && looks_like_json_string_close(bytes, k)
                        {
                            break;
                        }
                        if bytes[k] == b'\\' {
                            match step_quoted_value_backslash(bytes, k, quote) {
                                QuotedEscapeStep::Advance(next) => {
                                    k = next;
                                }
                                QuotedEscapeStep::Break(stop) => {
                                    k = stop;
                                    break;
                                }
                            }
                        } else {
                            k += 1;
                        }
                    }
                    let is_auth_header =
                        matches!(matched_key, "authorization" | "proxy-authorization");
                    let inner = &s[val_start..k];
                    let closed = k < bytes.len() && bytes[k] == quote;
                    if (!closed && !inner.is_empty())
                        || (!inner.is_empty() && inner != "***")
                        || (closed
                            && (scan_post_stars_delimited_quotes(bytes, k + 1) > k + 1
                                || (is_auth_header
                                    && (continue_auth_header_chain_for_sep(
                                        bytes,
                                        lower_bytes,
                                        k + 1,
                                        sep_byte,
                                    ) > k + 1
                                        || consume_scheme_trailing_tokens(
                                            bytes,
                                            lower_bytes,
                                            k + 1,
                                            sep_byte == b'=',
                                        ) > k + 1))
                                || (!is_auth_header
                                    && consume_bare_stars_credential_tokens(
                                        bytes,
                                        lower_bytes,
                                        k + 1,
                                        sep_byte,
                                    ) > k + 1)))
                    {
                        return true;
                    }
                    i = if closed { k + 1 } else { k };
                    continue;
                }
                if bytes[j] == b'\\'
                    && let Some(scan) = scan_quoted_auth_credential_detail(bytes, j)
                {
                    let inner = &bytes[scan.open_quote_end..scan.close_quote_start];
                    if sep_byte == b':'
                        && scan.esc_depth.is_some()
                        && scan.closed_cleanly
                        && scan.quote == b'"'
                        && (inner == b"***" || inner.is_empty())
                        && is_nested_json_value_terminator(bytes, scan.end)
                    {
                        i = scan.end;
                        continue;
                    }
                    return true;
                }
                if bytes[j..].starts_with(b"***") {
                    let after_redacted = j + 3;
                    if scan_after_redacted_token(bytes, after_redacted).is_some() {
                        return true;
                    }
                    if consume_bare_stars_credential_tokens(
                        bytes,
                        lower_bytes,
                        after_redacted,
                        sep_byte,
                    ) > after_redacted
                    {
                        return true;
                    }
                    let k = if skip_json_ws_and_escaped_newlines(bytes, after_redacted)
                        > after_redacted
                    {
                        after_redacted
                    } else {
                        scan_unquoted_kv_end(bytes, after_redacted)
                    };
                    if k > after_redacted {
                        return true;
                    }
                    i = after_redacted;
                    continue;
                }
                let is_auth_header = matches!(matched_key, "authorization" | "proxy-authorization");
                if is_auth_header {
                    let auth_tok_end = scan_unquoted_auth_first_token_end(bytes, j);
                    if auth_tok_end > j && is_auth_param_kv_token(bytes, j, auth_tok_end, "") {
                        return true;
                    }
                }
                // `Bearer ...` is validated by `has_unredacted_bearer_token` (so `"Bearer ***"` stays valid),
                // except any chained schemes/params on `Authorization` / `Proxy-Authorization` or trailing secrets after `Bearer ...`.
                if lower_bytes[j..].starts_with(b"bearer")
                    && let Some(b_arg) = bearer_sep_end(s, bytes, j + 6).or_else(|| {
                        match classify_bearer_eq_sep(bytes, j + 6) {
                            BearerEqSep::NotEq => None,
                            BearerEqSep::TripleEqEnd(_) | BearerEqSep::AssignValStart(_) => {
                                Some(j + 6)
                            }
                        }
                    })
                {
                    let arg_pos = match classify_bearer_eq_sep(bytes, b_arg) {
                        BearerEqSep::NotEq => Some(b_arg),
                        BearerEqSep::TripleEqEnd(_) => return true,
                        BearerEqSep::AssignValStart(v) => Some(v),
                    };
                    if let Some(b_arg) = arg_pos
                        && b_arg < bytes.len()
                    {
                        if bytes[b_arg..].starts_with(b"***") {
                            let after_stars = b_arg + 3;
                            if scan_after_redacted_token(bytes, after_stars).is_some()
                                || consume_scheme_trailing_tokens(
                                    bytes,
                                    lower_bytes,
                                    after_stars,
                                    !is_auth_header || sep_byte == b'=',
                                ) > after_stars
                                || (is_auth_header
                                    && continue_auth_header_chain_for_sep(
                                        bytes,
                                        lower_bytes,
                                        after_stars,
                                        sep_byte,
                                    ) > after_stars)
                            {
                                return true;
                            }
                        } else if matches!(bytes[b_arg], b'"' | b'\'')
                            && !looks_like_json_string_close(bytes, b_arg)
                        {
                            if !is_auth_header {
                                return true;
                            }
                            let quote = bytes[b_arg];
                            let mut k = b_arg + 1;
                            while k < bytes.len()
                                && bytes[k] != quote
                                && !matches!(bytes[k], b'\r' | b'\n' | b'\0')
                            {
                                if quote == b'\''
                                    && bytes[k] == b'"'
                                    && looks_like_json_string_close(bytes, k)
                                {
                                    break;
                                }
                                if bytes[k] == b'\\' {
                                    match step_quoted_value_backslash(bytes, k, quote) {
                                        QuotedEscapeStep::Advance(next) => k = next,
                                        QuotedEscapeStep::Break(stop) => {
                                            k = stop;
                                            break;
                                        }
                                    }
                                } else {
                                    k += 1;
                                }
                            }
                            if k < bytes.len() && bytes[k] == quote {
                                let after_q = scan_post_stars_delimited_quotes(bytes, k + 1);
                                if after_q > k + 1
                                    || consume_scheme_trailing_tokens(
                                        bytes,
                                        lower_bytes,
                                        after_q,
                                        sep_byte == b'=',
                                    ) > after_q
                                    || continue_auth_header_chain_for_sep(
                                        bytes,
                                        lower_bytes,
                                        after_q,
                                        sep_byte,
                                    ) > after_q
                                {
                                    return true;
                                }
                            }
                        } else if bytes[b_arg] == b'\\'
                            && let Some(scan) = scan_quoted_auth_credential_detail(bytes, b_arg)
                        {
                            if !is_auth_header {
                                return true;
                            }
                            let after_q = scan_post_stars_delimited_quotes(bytes, scan.end);
                            if after_q > scan.end
                                || consume_scheme_trailing_tokens(
                                    bytes,
                                    lower_bytes,
                                    after_q,
                                    sep_byte == b'=',
                                ) > after_q
                                || continue_auth_header_chain_for_sep(
                                    bytes,
                                    lower_bytes,
                                    after_q,
                                    sep_byte,
                                ) > after_q
                            {
                                return true;
                            }
                        } else {
                            let tok_end = scan_unquoted_bearer_token_end(s, bytes, b_arg);
                            if tok_end > b_arg {
                                if !is_auth_header {
                                    return true;
                                }
                                if is_auth_param_kv_token(bytes, b_arg, tok_end, "bearer")
                                    || consume_scheme_trailing_tokens(
                                        bytes,
                                        lower_bytes,
                                        tok_end,
                                        sep_byte == b'=',
                                    ) > tok_end
                                    || continue_auth_header_chain_for_sep(
                                        bytes,
                                        lower_bytes,
                                        tok_end,
                                        sep_byte,
                                    ) > tok_end
                                {
                                    return true;
                                }
                            }
                        }
                    }
                    i = j + 6;
                    continue;
                }
                let val_start = j;
                let j = scan_unquoted_kv_end(bytes, val_start);
                if j > val_start {
                    let is_auth_header =
                        matches!(matched_key, "authorization" | "proxy-authorization");
                    let first_tok_lower = &lower[val_start..j];
                    if is_auth_header
                        && sep_byte == b':'
                        && AUTH_PROSE_STATUS_WORDS.contains(&first_tok_lower)
                    {
                        i = j;
                        continue;
                    }
                    if &bytes[val_start..j] != b"***" {
                        return true;
                    }
                }
                i = j;
                continue;
            }
        }

        if let Some(ch) = s[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn string_has_raw_secret_pattern(s: &str) -> bool {
    has_unredacted_bearer_token(s)
        || has_pem_begin_marker(s)
        || find_embedded_jwt(s, 0).is_some()
        || has_raw_url_userinfo(s)
        || contains_email_pattern(s)
        || has_unredacted_kv_assignment(s)
        || crate::vault::contains_builtin_secret_pattern(s)
}

fn contains_raw_secret_pattern(val: &JsonValue) -> bool {
    match val {
        JsonValue::String(s) => string_has_raw_secret_pattern(s),
        JsonValue::Array(items) => items.iter().any(contains_raw_secret_pattern),
        JsonValue::Object(map) => map
            .iter()
            .any(|(k, v)| string_has_raw_secret_pattern(k) || contains_raw_secret_pattern(v)),
        _ => false,
    }
}

fn parse_req_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<&'a str, ReceiptVerifyError> {
    obj.get(field)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("missing or empty string field `{field}`"),
            )
        })
}

fn parse_req_hex64(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<String, ReceiptVerifyError> {
    let raw = parse_req_str(obj, field)?;
    if !is_lower_hex_64(raw) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("field `{field}` must be 64-char lowercase hex"),
        ));
    }
    Ok(raw.to_owned())
}

fn parse_req_u64_str(
    obj: &BTreeMap<String, JsonValue>,
    field: &str,
) -> Result<u64, ReceiptVerifyError> {
    let Some(val) = obj.get(field) else {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("missing u64 string field `{field}`"),
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("field `{field}` must be a canonical base-10 string, not a JSON number"),
        ));
    };
    parse_canonical_u64_str(s).map_err(|e| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("invalid canonical u64 string `{field}`: {}", e.message()),
        )
    })
}

/// Offline verification of a serialized W3C VC v2.0 `GapExecutionReceipt` (`REC-001`..`REC-005`, `REC-008`, `REC-010`).
///
/// Validates JSON syntax, W3C VC v2.0 envelope, `SEC-023`/`SEC-041` privacy invariants,
/// canonical base-10 string `u64` fields, 64-char hex BLAKE3 digests, `eddsa-jcs-2022` Ed25519
/// signature over the exact parsed JSON-LD document, and optional `AuditAnchorV2` Merkle inclusion.
///
/// # Errors
///
/// Returns [`ReceiptVerifyError`] categorized into [`ReceiptVerifyErrorKind::ParseError`],
/// [`ReceiptVerifyErrorKind::InvalidKeyOrConfig`], or [`ReceiptVerifyErrorKind::VerificationFailed`].
pub fn verify_execution_receipt_json(
    raw_json: &str,
    verifying_key: &Ed25519VerifyingKey,
    opts: &ReceiptVerifyOptions,
) -> Result<VerifiedReceiptInfo, ReceiptVerifyError> {
    if let Some(ref spec_hex) = opts.expected_spec_hash
        && !is_lower_hex_64(spec_hex)
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::InvalidKeyOrConfig,
            "expected_spec_hash must be 64-char lowercase hex",
        ));
    }
    if let Some(ref pol_ver) = opts.expected_policy_version
        && !is_lower_hex_64(pol_ver)
        && parse_canonical_u64_str(pol_ver).is_err()
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::InvalidKeyOrConfig,
            "expected_policy_version must be 64-char lowercase hex or canonical u64 string",
        ));
    }

    let root_val = JsonValue::parse(raw_json)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::ParseError, e.message()))?;

    if contains_forbidden_security_oracle(&root_val) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt violates SEC-023 by containing `determining_policies`",
        ));
    }
    if contains_raw_secret_pattern(&root_val) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt violates REC-005/SEC-041 by containing raw credential pattern",
        ));
    }

    let root_obj = root_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt JSON must be an object",
        )
    })?;

    // Validate @context
    let ctx_val = root_obj.get("@context").ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt missing `@context`",
        )
    })?;
    let ctx_arr = ctx_val.as_array().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `@context` must be an array",
        )
    })?;
    let has_vc_v2 = ctx_arr.iter().any(|v| v.as_str() == Some(VC_V2_CONTEXT));
    let has_gap_ctx = ctx_arr
        .iter()
        .any(|v| v.as_str() == Some(GAP_RECEIPT_CONTEXT));
    if !has_vc_v2 || !has_gap_ctx {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `@context` must pin credentials/v2 and gap receipt/v1",
        ));
    }

    // Validate top-level VC v2.0 fields
    let id = parse_req_str(root_obj, "id")?.to_owned();
    if !has_non_empty_urn_uuid_suffix(&id) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `id` must start with `urn:uuid:`",
        ));
    }
    if root_obj.contains_key("issuanceDate") {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "W3C VC v2.0 receipt must use `validFrom`, not `issuanceDate`",
        ));
    }
    let types_arr = root_obj
        .get("type")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt missing `type` array",
            )
        })?;
    let types: Vec<String> = types_arr
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    if types.len() != types_arr.len() || types != [VC_TYPE.to_owned(), GAP_RECEIPT_TYPE.to_owned()]
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `type` must be [\"VerifiableCredential\", \"GapExecutionReceipt\"]",
        ));
    }

    let issuer = parse_req_str(root_obj, "issuer")?.to_owned();
    let valid_from = parse_req_str(root_obj, "validFrom")?.to_owned();
    let _ = valid_from.parse::<Timestamp>().map_err(|_| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `validFrom` must be RFC 3339 UTC",
        )
    })?;

    // Validate `proof` block and verify `eddsa-jcs-2022` signature over raw parsed JSON-LD
    let proof_val = root_obj.get("proof").ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt missing `proof`",
        )
    })?;
    let proof_obj = proof_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `proof` must be an object",
        )
    })?;

    let p_type = parse_req_str(proof_obj, "type")?;
    let p_suite = parse_req_str(proof_obj, "cryptosuite")?;
    let p_purpose = parse_req_str(proof_obj, "proofPurpose")?;
    let p_created = parse_req_str(proof_obj, "created")?;
    let p_vm = parse_req_str(proof_obj, "verificationMethod")?;
    let p_value = parse_req_str(proof_obj, "proofValue")?;

    if p_type != DATA_INTEGRITY_TYPE
        || p_suite != EDDSA_JCS_2022_CRYPTOSUITE
        || p_purpose != ASSERTION_METHOD_PURPOSE
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt proof must be DataIntegrityProof / eddsa-jcs-2022 / assertionMethod",
        ));
    }
    let _ = p_created.parse::<Timestamp>().map_err(|_| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt proof.created must be RFC 3339 UTC",
        )
    })?;

    if p_value.len() > 128 {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "proofValue exceeds maximum Ed25519 signature encoding length",
        ));
    }

    let sig_bytes = if p_value.starts_with('z') {
        multibase_b58_decode(p_value).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("invalid base58btc proofValue: {}", e.message()),
            )
        })?
    } else if opts.allow_base64url_multibase
        && let Some(rest) = p_value.strip_prefix('u')
    {
        base64url_decode(rest).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("invalid base64url proofValue: {}", e.message()),
            )
        })?
    } else {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "unsupported or invalid multibase proofValue prefix",
        ));
    };

    if sig_bytes.len() != 64 {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "proofValue signature must decode to 64 bytes",
        ));
    }

    let signing_input = eddsa_jcs_2022_signing_input(&root_val, proof_val).map_err(|e| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("JCS canonicalization failed: {}", e.message()),
        )
    })?;
    verifying_key
        .verify(&signing_input, &sig_bytes)
        .map_err(|_| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "eddsa-jcs-2022 Ed25519 signature verification failed",
            )
        })?;

    // Validate `credentialSubject` fields
    let subj_obj = root_obj
        .get("credentialSubject")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt missing `credentialSubject` object",
            )
        })?;

    let subj_id = parse_req_str(subj_obj, "id")?.to_owned();
    let audit_chain_commitment = parse_req_hex64(subj_obj, "auditChainCommitment")?;
    let request_id = parse_req_str(subj_obj, "requestId")?.to_owned();
    let snapshot_generation = parse_req_u64_str(subj_obj, "snapshotGeneration")?;
    let branch_set_hash = parse_req_hex64(subj_obj, "branchSetHash")?;
    let plan_hash = parse_req_hex64(subj_obj, "planHash")?;
    let policy_version_u64 = parse_req_u64_str(subj_obj, "policyVersionU64")?;
    let policy_version_hex = parse_req_hex64(subj_obj, "policyVersionHex")?;
    let decision = ReceiptDecision::parse(parse_req_str(subj_obj, "decision")?)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::VerificationFailed, e.message()))?;

    let actors_arr = subj_obj
        .get("actorChain")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "credentialSubject missing actorChain array",
            )
        })?;
    if actors_arr.is_empty() {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "credentialSubject actorChain must be non-empty",
        ));
    }
    let mut actor_chain = Vec::with_capacity(actors_arr.len());
    for a in actors_arr {
        let Some(s) = a.as_str() else {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "actorChain entries must be strings",
            ));
        };
        if s.trim().is_empty() || looks_like_email(s) {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "actorChain contains empty or plaintext PII email entry",
            ));
        }
        actor_chain.push(s.to_owned());
    }

    let approval_proof_ref = match subj_obj.get("approvalProofRef") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Object(am)) => {
            let approval_id = parse_req_str(am, "approvalId")?.to_owned();
            let decided_by = parse_req_str(am, "decidedBy")?.to_owned();
            if looks_like_email(&decided_by) {
                return Err(verify_err(
                    ReceiptVerifyErrorKind::VerificationFailed,
                    "approvalProofRef.decidedBy must not contain plaintext email PII",
                ));
            }
            let decided_at = parse_req_str(am, "decidedAt")?.to_owned();
            let _ = decided_at.parse::<Timestamp>().map_err(|_| {
                verify_err(
                    ReceiptVerifyErrorKind::VerificationFailed,
                    "approvalProofRef.decidedAt must be RFC 3339 UTC",
                )
            })?;
            let approval_signature_hash = parse_req_hex64(am, "approvalSignatureHash")?;
            Some(ApprovalProofRef {
                approval_id,
                decided_by,
                decided_at,
                approval_signature_hash,
            })
        }
        Some(_) => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "approvalProofRef must be an object or null",
            ));
        }
    };

    let branches_arr = subj_obj
        .get("branches")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "credentialSubject missing branches array",
            )
        })?;
    if branches_arr.is_empty() {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "credentialSubject branches must be non-empty",
        ));
    }
    let mut branches = Vec::with_capacity(branches_arr.len());
    for b_val in branches_arr {
        let bm = b_val.as_object().ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "branches[] elements must be objects",
            )
        })?;
        branches.push(ReceiptBranchBinding {
            branch_uid: parse_req_str(bm, "branchUid")?.to_owned(),
            branch_id: parse_req_str(bm, "branchId")?.to_owned(),
            trust_tier: parse_req_str(bm, "trustTier")?.to_owned(),
            spec_hash: parse_req_hex64(bm, "specHash")?,
            pinned_desc_hash: parse_req_hex64(bm, "pinnedDescHash")?,
            operation_id: parse_req_str(bm, "operationId")?.to_owned(),
            operation_desc_hash: parse_req_hex64(bm, "operationDescHash")?,
        });
    }
    for pair in branches.windows(2) {
        if (&pair[0].branch_id, &pair[0].operation_id) > (&pair[1].branch_id, &pair[1].operation_id)
        {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "branches[] must be sorted deterministically by (branchId, operationId)",
            ));
        }
    }

    let args_hash = parse_req_hex64(subj_obj, "argsHash")?;
    let result_hash = parse_req_hex64(subj_obj, "resultHash")?;

    let taint_summary = match subj_obj.get("taintSummary") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Object(tm)) => {
            let untrusted_input = tm
                .get("untrustedInput")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| {
                    verify_err(
                        ReceiptVerifyErrorKind::VerificationFailed,
                        "taintSummary.untrustedInput must be bool",
                    )
                })?;
            let sensitive_access = tm
                .get("sensitiveAccess")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| {
                    verify_err(
                        ReceiptVerifyErrorKind::VerificationFailed,
                        "taintSummary.sensitiveAccess must be bool",
                    )
                })?;
            let side_effect = tm
                .get("sideEffect")
                .and_then(JsonValue::as_bool)
                .ok_or_else(|| {
                    verify_err(
                        ReceiptVerifyErrorKind::VerificationFailed,
                        "taintSummary.sideEffect must be bool",
                    )
                })?;
            Some(TaintSummary {
                untrusted_input,
                sensitive_access,
                side_effect,
            })
        }
        Some(_) => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "taintSummary must be an object or null",
            ));
        }
    };

    let audit_seq = parse_req_u64_str(subj_obj, "auditSeq")?;
    let audit_prev_hash = parse_req_hex64(subj_obj, "auditPrevHash")?;
    let audit_record_hash = parse_req_hex64(subj_obj, "auditRecordHash")?;

    let anchor_proof = match subj_obj.get("anchorProof") {
        None | Some(JsonValue::Null) => None,
        Some(ap_val) => Some(AnchorProof::from_json_value(ap_val).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("invalid anchorProof: {}", e.message()),
            )
        })?),
    };

    let sub_receipts = match subj_obj.get("subReceipts") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let sm = item.as_object().ok_or_else(|| {
                    verify_err(
                        ReceiptVerifyErrorKind::VerificationFailed,
                        "subReceipts[] entries must be objects",
                    )
                })?;
                out.push(SubReceiptRef {
                    peer_node_id: parse_req_str(sm, "peerNodeId")?.to_owned(),
                    peer_spec_hash: parse_req_hex64(sm, "peerSpecHash")?,
                    peer_result_hash: parse_req_hex64(sm, "peerResultHash")?,
                });
            }
            Some(out)
        }
        Some(_) => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "subReceipts must be an array",
            ));
        }
    };

    // Optional expected spec/policy assertions (`REC-010`)
    if let Some(ref expected_spec) = opts.expected_spec_hash
        && !branches.iter().any(|b| &b.spec_hash == expected_spec)
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt branches do not match expected_spec_hash",
        ));
    }
    if let Some(ref expected_pol) = opts.expected_policy_version
        && &policy_version_hex != expected_pol
        && &policy_version_u64.to_string() != expected_pol
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt policyVersion does not match expected_policy_version",
        ));
    }

    // Anchor & Merkle inclusion verification (`REC-004`, `REC-010`)
    if opts.require_anchor && opts.anchor.is_none() {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "`--require-anchor` requires an external `--anchor` checkpoint",
        ));
    }
    if opts.require_anchor && anchor_proof.is_none() {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "`--require-anchor` failed because receipt lacks `credentialSubject.anchorProof`",
        ));
    }

    let chain_comm_bytes = decode_lower_hex_32(&audit_chain_commitment)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::VerificationFailed, e.message()))?;
    let record_hash_bytes = decode_lower_hex_32(&audit_record_hash)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::VerificationFailed, e.message()))?;

    let mut anchor_verified = false;
    if let Some(ref ext_anchor) = opts.anchor {
        ext_anchor.verify_signature(verifying_key).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("external AuditAnchor v2 signature failed: {}", e.message()),
            )
        })?;
        if !ct_eq(&ext_anchor.chain_commitment, &chain_comm_bytes) {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "external AuditAnchor v2 chainCommitment mismatch",
            ));
        }
        let Some(ref ap) = anchor_proof else {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "external `--anchor` provided but receipt has no `credentialSubject.anchorProof`",
            ));
        };
        if ap.anchor != *ext_anchor {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt anchorProof.anchor does not match trusted `--anchor` checkpoint",
            ));
        }
        ap.verify(
            verifying_key,
            &chain_comm_bytes,
            audit_seq,
            &record_hash_bytes,
        )
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::VerificationFailed, e.message()))?;
        anchor_verified = true;
    } else if let Some(ref ap) = anchor_proof {
        ap.verify(
            verifying_key,
            &chain_comm_bytes,
            audit_seq,
            &record_hash_bytes,
        )
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::VerificationFailed, e.message()))?;
        anchor_verified = true;
    }

    Ok(VerifiedReceiptInfo {
        receipt: ExecutionReceipt {
            context: ctx_val.clone(),
            id,
            types,
            issuer,
            valid_from,
            credential_subject: ReceiptCredentialSubject {
                id: subj_id,
                audit_chain_commitment,
                request_id,
                snapshot_generation,
                branch_set_hash,
                plan_hash,
                policy_version_u64,
                policy_version_hex,
                decision,
                actor_chain,
                approval_proof_ref,
                branches,
                args_hash,
                result_hash,
                taint_summary,
                audit_seq,
                audit_prev_hash,
                audit_record_hash,
                anchor_proof,
                sub_receipts,
            },
            proof: DataIntegrityProof {
                type_: p_type.to_owned(),
                cryptosuite: p_suite.to_owned(),
                created: p_created.to_owned(),
                verification_method: p_vm.to_owned(),
                proof_purpose: p_purpose.to_owned(),
                proof_value: p_value.to_owned(),
            },
        },
        anchor_verified,
    })
}
