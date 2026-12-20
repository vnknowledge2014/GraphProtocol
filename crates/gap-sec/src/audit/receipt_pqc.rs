//! Post-Quantum (`ML-DSA-65`) and Hybrid (`Ed25519 + ML-DSA-65`) W3C Verifiable Credentials v2.0
//! Data Integrity Execution Receipts (`REC-011`, `SEC-113`, `ADR-041`).

use std::collections::BTreeMap;

use gap_core::clock::Timestamp;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TaskId;

use crate::audit::jcs::{is_lower_hex_64, multibase_b58_decode, to_rfc8785_jcs};
use crate::audit::receipt::{
    ASSERTION_METHOD_PURPOSE, DATA_INTEGRITY_TYPE, DataIntegrityProof, EDDSA_JCS_2022_CRYPTOSUITE,
    ExecutionReceipt, GAP_RECEIPT_CONTEXT, GAP_RECEIPT_TYPE, ReceiptVerifyError,
    ReceiptVerifyErrorKind, ReceiptVerifyOptions, UnsignedExecutionReceipt, VC_TYPE, VC_V2_CONTEXT,
    VerifiedReceiptInfo, contains_forbidden_security_oracle, contains_unredacted_receipt_content,
    default_receipt_context, eddsa_jcs_2022_signing_input, has_non_empty_urn_uuid_suffix,
    parse_req_str, sanitize_required_str, sign_execution_receipt,
    verify_credential_subject_and_anchor, verify_err, verify_execution_receipt_json,
};
use crate::authn::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, MLDSA65_SIG_LEN, MlDsa65SigningKey,
    MlDsa65VerifyingKey, base64url_decode, base64url_encode,
};
use crate::authn::json::JsonValue;
use crate::vault::Redactor;

/// W3C Data Integrity cryptosuite identifier for FIPS 204 `ML-DSA-65` over RFC 8785 JCS (`REC-011`).
pub const MLDSA65_JCS_2026_CRYPTOSUITE: &str = "mldsa65-jcs-2026";
/// W3C Data Integrity hybrid profile label pairing `eddsa-jcs-2022` and `mldsa65-jcs-2026` (`REC-011`).
pub const HYBRID_ED25519_MLDSA65_JCS_2026_CRYPTOSUITE: &str = "ed25519-mldsa65-jcs-2026";

const MAX_MLDSA65_PROOF_VALUE_CHARS: usize = 8192;

/// W3C Verifiable Credential v2.0 execution receipt carrying dual classical (`eddsa-jcs-2022`)
/// and post-quantum (`mldsa65-jcs-2026`) Data Integrity proofs (`REC-011`, `ADR-041`).
#[derive(Debug, Clone, PartialEq)]
pub struct HybridExecutionReceipt {
    /// Classical `eddsa-jcs-2022` signed receipt body and primary proof.
    pub classical: ExecutionReceipt,
    /// Post-quantum FIPS 204 `mldsa65-jcs-2026` Data Integrity proof over the identical unsecured document.
    pub pqc_proof: DataIntegrityProof,
}

impl HybridExecutionReceipt {
    /// Serializes this dual-proof receipt into a W3C VC v2.0 [`JsonValue`] (`"proof": [classical, pqc]`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JSON serialization fails.
    pub fn to_json_value(&self) -> GapResult<JsonValue> {
        let mut val = self.classical.unsecured_json_value()?;
        if let JsonValue::Object(ref mut map) = val {
            map.insert(
                "proof".to_owned(),
                JsonValue::Array(vec![
                    self.classical.proof.to_json_value(),
                    self.pqc_proof.to_json_value(),
                ]),
            );
        }
        Ok(val)
    }

    /// Serializes this dual-proof receipt into canonical RFC 8785 JCS JSON-LD.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if JCS encoding fails.
    pub fn to_json_string(&self) -> GapResult<String> {
        to_rfc8785_jcs(&self.to_json_value()?)
    }
}

/// Verification options for [`verify_execution_receipt_pqc_json`] (`REC-010`, `REC-011`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PqcReceiptVerifyOptions {
    /// Classical verification options (anchor, spec hash, policy version).
    pub base: ReceiptVerifyOptions,
    /// Optional FIPS 204 `ML-DSA-65` verifying key used to validate `mldsa65-jcs-2026` proofs.
    pub pqc_pubkey: Option<MlDsa65VerifyingKey>,
    /// When `true`, reject receipts lacking a valid `mldsa65-jcs-2026` post-quantum proof (`REC-011`).
    pub require_pqc: bool,
}

impl From<ReceiptVerifyOptions> for PqcReceiptVerifyOptions {
    fn from(base: ReceiptVerifyOptions) -> Self {
        Self {
            base,
            pqc_pubkey: None,
            require_pqc: false,
        }
    }
}

/// Encodes an [`MlDsa65VerifyingKey`] as an IETF `AKP` JWK JSON string (`alg = "ML-DSA-65"`).
#[must_use]
pub fn encode_mldsa65_jwk(vk: &MlDsa65VerifyingKey, kid: Option<&str>) -> String {
    let mut map = BTreeMap::new();
    map.insert("alg".to_owned(), JsonValue::String("ML-DSA-65".to_owned()));
    if let Some(k) = kid {
        map.insert("kid".to_owned(), JsonValue::String(k.to_owned()));
    }
    map.insert("kty".to_owned(), JsonValue::String("AKP".to_owned()));
    map.insert(
        "pub".to_owned(),
        JsonValue::String(base64url_encode(vk.as_bytes())),
    );
    to_rfc8785_jcs(&JsonValue::Object(map)).unwrap_or_default()
}

/// Decodes an [`MlDsa65VerifyingKey`] from an IETF `AKP` JWK JSON string (`alg = "ML-DSA-65"`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if JSON, `kty`, `alg`, or key length is invalid.
pub fn decode_mldsa65_jwk(raw: &str) -> GapResult<MlDsa65VerifyingKey> {
    let val = JsonValue::parse(raw)?;
    if val.get_str("kty") != Some("AKP") || val.get_str("alg") != Some("ML-DSA-65") {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "expected AKP / ML-DSA-65 JWK",
        ));
    }
    let pub_b64 = val.get_str("pub").ok_or_else(|| {
        GapError::new(
            ErrorCode::ValidationError,
            "missing 'pub' material in ML-DSA-65 JWK",
        )
    })?;
    let bytes = base64url_decode(pub_b64)?;
    MlDsa65VerifyingKey::from_bytes(&bytes)
}

fn build_mldsa65_proof(
    unsecured_doc: &JsonValue,
    context: &JsonValue,
    pqc_key: &MlDsa65SigningKey,
    verification_method: &str,
    created_str: &str,
) -> GapResult<DataIntegrityProof> {
    let mut proof_opts_map = BTreeMap::new();
    proof_opts_map.insert(
        "type".to_owned(),
        JsonValue::String(DATA_INTEGRITY_TYPE.to_owned()),
    );
    proof_opts_map.insert(
        "cryptosuite".to_owned(),
        JsonValue::String(MLDSA65_JCS_2026_CRYPTOSUITE.to_owned()),
    );
    proof_opts_map.insert(
        "created".to_owned(),
        JsonValue::String(created_str.to_owned()),
    );
    proof_opts_map.insert(
        "verificationMethod".to_owned(),
        JsonValue::String(verification_method.to_owned()),
    );
    proof_opts_map.insert(
        "proofPurpose".to_owned(),
        JsonValue::String(ASSERTION_METHOD_PURPOSE.to_owned()),
    );
    proof_opts_map.insert("@context".to_owned(), context.clone());
    let proof_options = JsonValue::Object(proof_opts_map);

    let signing_input = eddsa_jcs_2022_signing_input(unsecured_doc, &proof_options)?;
    let sig = pqc_key.sign(&signing_input)?;
    let proof_value = format!("u{}", base64url_encode(&sig));
    Ok(DataIntegrityProof {
        type_: DATA_INTEGRITY_TYPE.to_owned(),
        cryptosuite: MLDSA65_JCS_2026_CRYPTOSUITE.to_owned(),
        created: created_str.to_owned(),
        verification_method: verification_method.to_owned(),
        proof_purpose: ASSERTION_METHOD_PURPOSE.to_owned(),
        proof_value,
    })
}

/// Signs an [`UnsignedExecutionReceipt`] strictly with FIPS 204 `ML-DSA-65` (`mldsa65-jcs-2026`, `REC-011`).
///
/// # Errors
///
/// Returns [`GapError`] if validation, redaction, JCS canonicalization, or `ML-DSA-65` signing fails.
pub fn sign_execution_receipt_mldsa65(
    mut unsigned: UnsignedExecutionReceipt,
    signing_key: &MlDsa65SigningKey,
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
            let cleaned = sanitize_required_str("id", &raw_id, active_redactor)?;
            if !has_non_empty_urn_uuid_suffix(&cleaned) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "receipt id must start with `urn:uuid:`",
                ));
            }
            cleaned
        }
        None => format!("urn:uuid:{}", TaskId::new_v7()),
    };

    unsigned
        .credential_subject
        .sanitize_and_validate_with_optional_anchor(None, active_redactor)?;

    let context = default_receipt_context();
    let valid_from = unsigned.valid_from.to_string();
    let created_str = created.to_string();

    let receipt_stub = ExecutionReceipt {
        context: context.clone(),
        id,
        types: vec![VC_TYPE.to_owned(), GAP_RECEIPT_TYPE.to_owned()],
        issuer,
        valid_from,
        credential_subject: unsigned.credential_subject,
        proof: DataIntegrityProof {
            type_: DATA_INTEGRITY_TYPE.to_owned(),
            cryptosuite: MLDSA65_JCS_2026_CRYPTOSUITE.to_owned(),
            created: created_str.clone(),
            verification_method: vm.clone(),
            proof_purpose: ASSERTION_METHOD_PURPOSE.to_owned(),
            proof_value: String::new(),
        },
    };
    let unsecured_doc = receipt_stub.unsecured_json_value()?;
    if contains_forbidden_security_oracle(&unsecured_doc) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt violates SEC-023 by containing determining_policies",
        ));
    }
    if contains_unredacted_receipt_content(&unsecured_doc, active_redactor) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "receipt violates REC-005/SEC-041 by containing raw credential or PII pattern",
        ));
    }

    let proof = build_mldsa65_proof(&unsecured_doc, &context, signing_key, &vm, &created_str)?;
    Ok(ExecutionReceipt {
        proof,
        ..receipt_stub
    })
}

/// Signs an [`UnsignedExecutionReceipt`] with BOTH classical `eddsa-jcs-2022` and post-quantum
/// FIPS 204 `mldsa65-jcs-2026` proofs (`REC-011`, `ADR-041`).
///
/// # Errors
///
/// Returns [`GapError`] if validation, redaction, or either signature operation fails.
pub fn sign_execution_receipt_hybrid(
    unsigned: UnsignedExecutionReceipt,
    ed_key: &Ed25519SigningKey,
    pqc_key: &MlDsa65SigningKey,
    ed_verification_method: &str,
    pqc_verification_method: &str,
    created: Timestamp,
    redactor: Option<&Redactor>,
) -> GapResult<HybridExecutionReceipt> {
    let default_redactor = Redactor::new();
    let active_redactor = redactor.unwrap_or(&default_redactor);
    if pqc_verification_method.trim().is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "PQC verificationMethod must be non-empty",
        ));
    }
    let pqc_vm = sanitize_required_str(
        "pqcVerificationMethod",
        pqc_verification_method,
        active_redactor,
    )?;
    let classical = sign_execution_receipt(
        unsigned,
        ed_key,
        ed_verification_method,
        created,
        Some(active_redactor),
    )?;
    let unsecured_doc = classical.unsecured_json_value()?;
    let created_str = created.to_string();
    let pqc_proof = build_mldsa65_proof(
        &unsecured_doc,
        &classical.context,
        pqc_key,
        &pqc_vm,
        &created_str,
    )?;
    Ok(HybridExecutionReceipt {
        classical,
        pqc_proof,
    })
}

fn find_proof_by_cryptosuite<'a>(
    root_obj: &'a BTreeMap<String, JsonValue>,
    suite: &str,
) -> Result<&'a JsonValue, ReceiptVerifyError> {
    let raw_proof = root_obj.get("proof").ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt missing `proof`",
        )
    })?;
    match raw_proof {
        JsonValue::Object(_) if raw_proof.get_str("cryptosuite") == Some(suite) => Ok(raw_proof),
        JsonValue::Array(arr) => arr
            .iter()
            .find(|item| item.get_str("cryptosuite") == Some(suite))
            .ok_or_else(|| {
                verify_err(
                    ReceiptVerifyErrorKind::VerificationFailed,
                    format!("receipt proof array missing `{suite}` proof"),
                )
            }),
        _ => Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("receipt missing `{suite}` proof"),
        )),
    }
}

fn verify_mldsa65_proof_against_doc(
    root_val: &JsonValue,
    proof_val: &JsonValue,
    pqc_vk: &MlDsa65VerifyingKey,
) -> Result<DataIntegrityProof, ReceiptVerifyError> {
    let proof_obj = proof_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "PQC proof entry must be an object",
        )
    })?;
    let p_type = parse_req_str(proof_obj, "type")?;
    let p_suite = parse_req_str(proof_obj, "cryptosuite")?;
    let p_purpose = parse_req_str(proof_obj, "proofPurpose")?;
    let p_created = parse_req_str(proof_obj, "created")?;
    let p_vm = parse_req_str(proof_obj, "verificationMethod")?;
    let p_value = parse_req_str(proof_obj, "proofValue")?;

    if p_type != DATA_INTEGRITY_TYPE
        || p_suite != MLDSA65_JCS_2026_CRYPTOSUITE
        || p_purpose != ASSERTION_METHOD_PURPOSE
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "PQC proof must be DataIntegrityProof / mldsa65-jcs-2026 / assertionMethod",
        ));
    }
    let _ = p_created.parse::<Timestamp>().map_err(|_| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "PQC proof.created must be RFC 3339 UTC",
        )
    })?;
    if p_value.len() > MAX_MLDSA65_PROOF_VALUE_CHARS {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "PQC proofValue exceeds maximum encoding length",
        ));
    }

    let sig_bytes = if let Some(rest) = p_value.strip_prefix('u') {
        base64url_decode(rest).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("invalid base64url PQC proofValue: {}", e.message()),
            )
        })?
    } else if p_value.starts_with('z') {
        multibase_b58_decode(p_value).map_err(|e| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("invalid base58btc PQC proofValue: {}", e.message()),
            )
        })?
    } else {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "unsupported PQC multibase proofValue prefix (expected 'u' or 'z')",
        ));
    };

    if sig_bytes.len() != MLDSA65_SIG_LEN {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "mldsa65-jcs-2026 proofValue must decode to 3309 bytes",
        ));
    }

    let signing_input = eddsa_jcs_2022_signing_input(root_val, proof_val).map_err(|e| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            format!("JCS canonicalization failed: {}", e.message()),
        )
    })?;
    pqc_vk.verify(&signing_input, &sig_bytes).map_err(|_| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "mldsa65-jcs-2026 ML-DSA-65 signature verification failed",
        )
    })?;

    Ok(DataIntegrityProof {
        type_: p_type.to_owned(),
        cryptosuite: p_suite.to_owned(),
        created: p_created.to_owned(),
        verification_method: p_vm.to_owned(),
        proof_purpose: p_purpose.to_owned(),
        proof_value: p_value.to_owned(),
    })
}

/// Validates a pure `mldsa65-jcs-2026` W3C VC v2.0 execution receipt offline (`REC-011`).
///
/// Validates envelope invariants (`@context`, `type`, `validFrom`, `id`), `SEC-023` rule-oracle
/// prohibition, `SEC-041` redaction fixed-point check, canonical `credentialSubject` hashes, and
/// the FIPS 204 `ML-DSA-65` signature over RFC 8785 JCS canonical bytes.
///
/// # Errors
///
/// Returns [`ReceiptVerifyError`] if parsing, privacy checks, schema checks, or ML-DSA-65 verification fail.
pub fn verify_execution_receipt_mldsa65_json(
    raw_json: &str,
    pqc_vk: &MlDsa65VerifyingKey,
) -> Result<DataIntegrityProof, ReceiptVerifyError> {
    let root_val = JsonValue::parse(raw_json)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::ParseError, e.message()))?;
    if contains_forbidden_security_oracle(&root_val) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt violates SEC-023 by containing `determining_policies`",
        ));
    }
    let default_redactor = Redactor::new();
    if contains_unredacted_receipt_content(&root_val, &default_redactor) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt violates REC-005/SEC-041 by containing raw credential or PII pattern",
        ));
    }
    let root_obj = root_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt JSON must be an object",
        )
    })?;

    let ctx_arr = root_obj
        .get("@context")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt missing `@context` array",
            )
        })?;
    if !ctx_arr.iter().any(|v| v.as_str() == Some(VC_V2_CONTEXT))
        || !ctx_arr
            .iter()
            .any(|v| v.as_str() == Some(GAP_RECEIPT_CONTEXT))
    {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `@context` must pin credentials/v2 and gap receipt/v1",
        ));
    }

    let id = parse_req_str(root_obj, "id")?;
    if !has_non_empty_urn_uuid_suffix(id) {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `id` must start with `urn:uuid:`",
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
    let types: Vec<&str> = types_arr.iter().filter_map(JsonValue::as_str).collect();
    if types.len() != types_arr.len() || types != [VC_TYPE, GAP_RECEIPT_TYPE] {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `type` must be [\"VerifiableCredential\", \"GapExecutionReceipt\"]",
        ));
    }
    let _issuer = parse_req_str(root_obj, "issuer")?;
    let valid_from = parse_req_str(root_obj, "validFrom")?;
    let _ = valid_from.parse::<Timestamp>().map_err(|_| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt `validFrom` must be RFC 3339 UTC",
        )
    })?;

    let subj = root_obj
        .get("credentialSubject")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt missing `credentialSubject`",
            )
        })?;
    for hex_field in [
        "auditChainCommitment",
        "branchSetHash",
        "planHash",
        "policyVersionHex",
        "argsHash",
        "resultHash",
        "auditPrevHash",
        "auditRecordHash",
    ] {
        let val = parse_req_str(subj, hex_field)?;
        if !is_lower_hex_64(val) {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                format!("field `{hex_field}` must be 64-char lowercase hex"),
            ));
        }
    }

    let proof_val = find_proof_by_cryptosuite(root_obj, MLDSA65_JCS_2026_CRYPTOSUITE)?;
    verify_mldsa65_proof_against_doc(&root_val, proof_val, pqc_vk)
}

/// Validates a hybrid `[eddsa-jcs-2022, mldsa65-jcs-2026]` receipt offline, requiring BOTH the
/// classical Ed25519 proof and the FIPS 204 `ML-DSA-65` proof to verify cleanly (`REC-011`).
///
/// # Errors
///
/// Returns [`ReceiptVerifyError`] if either proof or any VC/anchor invariant fails.
pub fn verify_execution_receipt_hybrid_json(
    raw_json: &str,
    ed_vk: &Ed25519VerifyingKey,
    pqc_vk: &MlDsa65VerifyingKey,
    opts: &ReceiptVerifyOptions,
) -> Result<(VerifiedReceiptInfo, DataIntegrityProof), ReceiptVerifyError> {
    let info = verify_execution_receipt_json(raw_json, ed_vk, opts)?;
    let root_val = JsonValue::parse(raw_json)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::ParseError, e.message()))?;
    let root_obj = root_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt JSON must be an object",
        )
    })?;
    let proof_val = find_proof_by_cryptosuite(root_obj, MLDSA65_JCS_2026_CRYPTOSUITE)?;
    let pqc_proof = verify_mldsa65_proof_against_doc(&root_val, proof_val, pqc_vk)?;
    Ok((info, pqc_proof))
}

/// Dispatches receipt verification across classical (`eddsa-jcs-2022`), pure PQC (`mldsa65-jcs-2026`),
/// and hybrid multi-proof receipts based on [`PqcReceiptVerifyOptions`] (`REC-010`, `REC-011`).
///
/// # Errors
///
/// Returns [`ReceiptVerifyError`] if required keys are missing or signature verification fails.
pub fn verify_execution_receipt_pqc_json(
    raw_json: &str,
    ed_vk: Option<&Ed25519VerifyingKey>,
    opts: &PqcReceiptVerifyOptions,
) -> Result<(Option<VerifiedReceiptInfo>, Option<DataIntegrityProof>), ReceiptVerifyError> {
    let root_val = JsonValue::parse(raw_json)
        .map_err(|e| verify_err(ReceiptVerifyErrorKind::ParseError, e.message()))?;
    let root_obj = root_val.as_object().ok_or_else(|| {
        verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt JSON must be an object",
        )
    })?;
    let has_ed = find_proof_by_cryptosuite(root_obj, EDDSA_JCS_2022_CRYPTOSUITE).is_ok();
    let has_pqc = find_proof_by_cryptosuite(root_obj, MLDSA65_JCS_2026_CRYPTOSUITE).is_ok();

    if opts.require_pqc && !has_pqc {
        return Err(verify_err(
            ReceiptVerifyErrorKind::VerificationFailed,
            "receipt lacks required FIPS 204 `mldsa65-jcs-2026` post-quantum proof",
        ));
    }

    let pqc_proof = match (has_pqc, &opts.pqc_pubkey) {
        (true, Some(pqc_vk)) => Some(verify_execution_receipt_mldsa65_json(raw_json, pqc_vk)?),
        (true, None) if opts.require_pqc => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::InvalidKeyOrConfig,
                "`--require-pqc` requires `--pqc-pubkey` for `mldsa65-jcs-2026` verification",
            ));
        }
        _ => None,
    };

    let ed_info = match (has_ed, ed_vk) {
        (true, Some(vk)) => Some(verify_execution_receipt_json(raw_json, vk, &opts.base)?),
        (true, None) if opts.pqc_pubkey.is_none() || opts.base.anchor.is_some() => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::InvalidKeyOrConfig,
                "Ed25519 `--pubkey` required to verify `eddsa-jcs-2022` / anchor proof",
            ));
        }
        (false, _) if pqc_proof.is_none() => {
            return Err(verify_err(
                ReceiptVerifyErrorKind::VerificationFailed,
                "receipt carries neither valid `eddsa-jcs-2022` nor `mldsa65-jcs-2026` proof",
            ));
        }
        _ => None,
    };

    // Unconditionally enforce structural, spec/policy pin, and anchor checks even on PQC-only paths (`REC-010`, `REC-011`).
    if ed_info.is_none() {
        let _ = verify_credential_subject_and_anchor(root_obj, ed_vk, &opts.base)?;
    }

    Ok((ed_info, pqc_proof))
}
