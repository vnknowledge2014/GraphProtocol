//! Signed audit anchoring (`SEC-091`), truncation verification (`TM-17`), and W3C `PROV-O` export (`SEC-093`).

pub mod anchor;
pub mod jcs;
pub mod merkle;
pub mod provo;
pub mod receipt;
pub mod receipt_pqc;
#[cfg(test)]
mod tests;

pub use anchor::{
    ANCHOR_DOMAIN_SEPARATOR, ANCHOR_V2_DOMAIN_SEPARATOR, ANCHOR_V2_FORMAT, AnchorObjectPut,
    AnchorProof, AnchorScheduler, AnchorSink, AnchorVerifyStatus, AuditAnchor, AuditAnchorV2,
    DEFAULT_ANCHOR_INTERVAL_SECS, FileAnchorSink, HybridAuditAnchorV2, InMemoryObjectBucket,
    InMemorySyslogTransport, ObjectPutTransport, S3CompatibleAnchorSink, SyslogAnchorSink,
    SyslogTransport, verify_chain_against_anchor,
};
pub use jcs::{
    b58_decode, b58_encode, decode_ed25519_jwk, decode_ed25519_pubkey_auto,
    decode_ed25519_spki_pem, decode_lower_hex_32, encode_ed25519_jwk, encode_ed25519_spki_pem,
    is_canonical_u64_str, is_lower_hex_64, multibase_b58_decode, multibase_b58_encode,
    parse_canonical_u64_str, to_rfc8785_jcs,
};
pub use merkle::{
    MerkleInclusionProof, build_merkle_inclusion, build_merkle_root, compute_chain_commitment,
    verify_merkle_inclusion,
};
pub use provo::{ProvAuditRecord, export_prov_jsonld};
pub use receipt::{
    ASSERTION_METHOD_PURPOSE, ActorPrincipalKind, ApprovalProofRef, DATA_INTEGRITY_TYPE,
    DataIntegrityProof, EDDSA_JCS_2022_CRYPTOSUITE, ExecutionReceipt, GAP_RECEIPT_CONTEXT,
    GAP_RECEIPT_TYPE, PROV_O_CONTEXT, PendingReceipt, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyError, ReceiptVerifyErrorKind,
    ReceiptVerifyOptions, SubReceiptRef, TaintSummary, UnsignedExecutionReceipt, VC_TYPE,
    VC_V2_CONTEXT, VerifiedReceiptInfo, canonical_receipt_args_hash, canonical_receipt_result_hash,
    default_receipt_context, eddsa_jcs_2022_signing_input, pseudonymize_actor_id,
    sign_execution_receipt, verify_execution_receipt_json,
};
pub use receipt_pqc::{
    HYBRID_ED25519_MLDSA65_JCS_2026_CRYPTOSUITE, HybridExecutionReceipt,
    MLDSA65_JCS_2026_CRYPTOSUITE, PqcReceiptVerifyOptions, decode_mldsa65_jwk, encode_mldsa65_jwk,
    sign_execution_receipt_hybrid, sign_execution_receipt_mldsa65,
    verify_execution_receipt_hybrid_json, verify_execution_receipt_mldsa65_json,
    verify_execution_receipt_pqc_json,
};
