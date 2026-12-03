//! Adversarial verification scenarios 1–3: Execution Receipts (`REC-001`..`REC-010`, `INV-02`, `INV-09`, `INV-15`, `SEC-023`, `SEC-041`).

use std::time::Instant;

use axum::http::StatusCode;
use gap_core::clock::Timestamp;
use gap_core::ids::TenantId;
use gap_sec::audit::{
    ActorPrincipalKind, AnchorProof, AuditAnchorV2, PendingReceipt, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyErrorKind, ReceiptVerifyOptions,
    TaintSummary, UnsignedExecutionReceipt, build_merkle_inclusion, compute_chain_commitment,
    pseudonymize_actor_id, sign_execution_receipt, verify_execution_receipt_json,
};
use gap_sec::crypto::{Ed25519SigningKey, blake3_hash, hex_encode};
use gap_sec::vault::{Redactor, SecretString};
use gap_server::runtime_m8::{load_or_create_signing_key, resolve_state_dir};
use gap_store::audit::{AuditChain, AuditEntry, AuditSequencerConfig, NonBlockingAuditSequencer};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::helpers::{assemble_adv_gateway, post_json};

fn hex32(byte: u8) -> String {
    hex_encode(&[byte; 32])
}

// spec: REC-001, REC-002, REC-003, REC-010
#[test]
fn m8_adv_receipt_tamper_jcs_u64_precision_and_key_confusion() {
    let sk = Ed25519SigningKey::from_seed([0x41_u8; 32]).unwrap();
    let vk = sk.verifying_key().unwrap();
    let wrong_vk = Ed25519SigningKey::from_seed([0x99_u8; 32])
        .unwrap()
        .verifying_key()
        .unwrap();
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let salt = [0x55_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");
    let leaves: Vec<[u8; 32]> = (0_u8..4_u8).map(|i| blake3_hash(&[i + 10])).collect();
    let (root, inclusion) = build_merkle_inclusion(&leaves, 2).unwrap();
    let anchor =
        AuditAnchorV2::sign(ts, chain_comm, None, root, 1, leaves[3], 4, "gw-adv-1", &sk).unwrap();
    let anchor_proof = AnchorProof::new(anchor.clone(), inclusion);

    // u64 > 2^53 - 1 (`11407336381152755713`) must round-trip losslessly as canonical base-10 string.
    let big_u64 = 11_407_336_381_152_755_713_u64;
    let unsigned = UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.gap.local".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:adv-rec-1".to_owned(),
            audit_chain_commitment: hex_encode(&chain_comm),
            request_id: "adv-rec-1".to_owned(),
            snapshot_generation: big_u64,
            branch_set_hash: hex32(0x11),
            plan_hash: hex32(0x22),
            policy_version_u64: big_u64 - 1,
            policy_version_hex: hex32(0x33),
            decision: ReceiptDecision::Allow,
            actor_chain: vec!["agent:planner".to_owned()],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "shop".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex32(0x41),
                pinned_desc_hash: hex32(0x42),
                operation_id: "shop.orders".to_owned(),
                operation_desc_hash: hex32(0x43),
            }],
            args_hash: hex32(0x61),
            result_hash: hex32(0x62),
            taint_summary: Some(TaintSummary::default()),
            audit_seq: 3,
            audit_prev_hash: hex32(0x71),
            audit_record_hash: hex_encode(&leaves[2]),
            anchor_proof: Some(anchor_proof),
            sub_receipts: None,
        },
    };
    let signed = sign_execution_receipt(
        unsigned,
        &sk,
        "did:web:gateway.gap.local#gw-adv-1",
        ts,
        None,
    )
    .unwrap();
    let json_str = signed.to_json_string().unwrap();
    assert!(json_str.contains("\"snapshotGeneration\":\"11407336381152755713\""));
    assert!(json_str.contains("\"policyVersionU64\":\"11407336381152755712\""));

    let opts = ReceiptVerifyOptions {
        anchor: Some(anchor),
        require_anchor: true,
        ..ReceiptVerifyOptions::default()
    };
    let ok = verify_execution_receipt_json(&json_str, &vk, &opts).unwrap();
    assert!(ok.anchor_verified);

    // Reject numeric (non-string) policyVersionU64.
    let numeric_policy = json_str.replacen("\"11407336381152755712\"", "11407336381152755712", 1);
    assert_eq!(
        verify_execution_receipt_json(&numeric_policy, &vk, &opts)
            .unwrap_err()
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // Reject wrong verifying key (key confusion).
    assert_eq!(
        verify_execution_receipt_json(&json_str, &wrong_vk, &opts)
            .unwrap_err()
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // Single-byte tampering across planHash, policyVersionHex, auditRecordHash, operationDescHash,
    // proofValue, and anchorProof.inclusion.siblingHashes.
    for (needle, replacement) in [
        (hex32(0x22), hex32(0x23)),
        (hex32(0x33), hex32(0x34)),
        (hex32(0x43), hex32(0x44)),
        (hex_encode(&leaves[2]), hex_encode(&leaves[1])),
    ] {
        let tampered = json_str.replacen(&needle, &replacement, 1);
        assert_ne!(tampered, json_str);
        assert_eq!(
            verify_execution_receipt_json(&tampered, &vk, &opts)
                .unwrap_err()
                .kind,
            ReceiptVerifyErrorKind::VerificationFailed
        );
    }

    let mut val: Value = serde_json::from_str(&json_str).unwrap();
    let pv = val["proof"]["proofValue"].as_str().unwrap().to_owned();
    let mut pv_bytes = pv.into_bytes();
    let last_idx = pv_bytes.len() - 1;
    pv_bytes[last_idx] = if pv_bytes[last_idx] == b'1' {
        b'2'
    } else {
        b'1'
    };
    val["proof"]["proofValue"] = Value::String(String::from_utf8(pv_bytes).unwrap());
    assert_eq!(
        verify_execution_receipt_json(&val.to_string(), &vk, &opts)
            .unwrap_err()
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // Tampered Merkle inclusion sibling hash fails verification.
    let mut bad_merkle: Value = serde_json::from_str(&json_str).unwrap();
    bad_merkle["credentialSubject"]["anchorProof"]["inclusion"]["siblingHashes"][0] =
        Value::String(hex32(0xFF));
    assert_eq!(
        verify_execution_receipt_json(&bad_merkle.to_string(), &vk, &opts)
            .unwrap_err()
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );
}

// spec: REC-005, INV-15, SEC-023, SEC-041
#[tokio::test]
async fn m8_adv_receipt_zero_secrets_pii_and_cedar_rule_oracle_suppression() {
    let dir = TempDir::new().unwrap();
    let canary_sk = "sk-canary-secret-token-998877";
    let (_assembled, app, _mutated, _qcalls, sf) =
        assemble_adv_gateway(&dir, None, true, true, "T0", true, Some(canary_sk)).await;

    let state_dir = resolve_state_dir(&sf);
    let (sk, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let vk = sk.verifying_key().unwrap();

    // Live /graphql request with executionReceipt enabled under principal `alice-reader`.
    let (status, body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"], "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let receipt = &body["extensions"]["gap"]["receipt"];
    assert!(receipt.is_object(), "receipt missing: {body}");
    assert!(
        receipt["credentialSubject"]["actorChain"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "actorChain must be populated and pseudonymized: {receipt}"
    );
    let receipt_str = serde_json::to_string(receipt).unwrap();

    // Zero raw upstream secrets (`canary_sk`) and zero Cedar policy rule IDs in live receipt JSON.
    assert!(!receipt_str.contains(canary_sk));
    assert!(!receipt_str.contains("determining_policies"));
    assert!(!receipt_str.contains("permit-scoped-readers"));
    assert!(!receipt_str.contains("forbid-"));
    verify_execution_receipt_json(&receipt_str, &vk, &ReceiptVerifyOptions::default()).unwrap();

    // Unit-level Redactor + SEC-023 oracle check with canary secrets & Cedar rule ID injection.
    let canary_ak = "AKIACANARYSECRETKEY99";
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::new(canary_sk.to_owned()));
    redactor.register_secret(&SecretString::new(canary_ak.to_owned()));
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let salt = [0x12_u8; 32];
    let mut unsigned = UnsignedExecutionReceipt {
        id: None,
        issuer: format!("did:web:gw.local/{canary_sk}"),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: format!("urn:gap:exec:req-{canary_ak}"),
            audit_chain_commitment: hex32(0x10),
            request_id: format!("req-{canary_ak}"),
            snapshot_generation: 1,
            branch_set_hash: hex32(0x11),
            plan_hash: hex32(0x22),
            policy_version_u64: 1,
            policy_version_hex: hex32(0x33),
            decision: ReceiptDecision::Allow,
            actor_chain: vec![pseudonymize_actor_id(
                ActorPrincipalKind::Human,
                "alice@example.com",
                &salt,
            )],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "shop".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex32(0x41),
                pinned_desc_hash: hex32(0x42),
                operation_id: "shop.orders".to_owned(),
                operation_desc_hash: hex32(0x43),
            }],
            args_hash: hex32(0x61),
            result_hash: hex32(0x62),
            taint_summary: None,
            audit_seq: 1,
            audit_prev_hash: hex32(0x71),
            audit_record_hash: hex32(0x72),
            anchor_proof: None,
            sub_receipts: None,
        },
    };
    let signed = sign_execution_receipt(
        unsigned.clone(),
        &sk,
        "did:web:gw.local#k1",
        ts,
        Some(&redactor),
    )
    .unwrap();
    let redacted_json = signed.to_json_string().unwrap();
    assert!(!redacted_json.contains(canary_sk));
    assert!(!redacted_json.contains(canary_ak));
    assert!(!redacted_json.contains("alice@example.com"));

    // Injecting `determining_policies` inside metadata must fail signing/verification.
    unsigned.issuer = "did:web:gw.local/determining_policies".to_owned();
    assert!(sign_execution_receipt(unsigned, &sk, "did:web:gw.local#k1", ts, None).is_err());

    let mut poisoned: Value = serde_json::from_str(&redacted_json).unwrap();
    poisoned["credentialSubject"]["determining_policies"] = json!(["permit-scoped-readers"]);
    let poisoned_json = serde_json::to_string(&poisoned).unwrap();
    assert_eq!(
        verify_execution_receipt_json(&poisoned_json, &vk, &ReceiptVerifyOptions::default())
            .unwrap_err()
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );
}

// spec: REC-004, REC-007, REC-008, INV-02, INV-09
#[tokio::test]
async fn m8_adv_receipt_cross_tenant_merkle_isolation_and_nonblocking_pending_read() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _qcalls, _sf) =
        assemble_adv_gateway(&dir, None, false, true, "T0", false, None).await;

    // 1. Cross-tenant isolation (`acme` vs `beta`): distinct auditChainCommitment and
    //    pseudonymous chainId == null; swapping anchorProof across tenants fails verification.
    let sk = Ed25519SigningKey::from_seed([0x51_u8; 32]).unwrap();
    let vk = sk.verifying_key().unwrap();
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let acme_comm = compute_chain_commitment(&[0xA1; 32], "tenant:acme");
    let beta_comm = compute_chain_commitment(&[0xB2; 32], "tenant:beta");
    assert_ne!(acme_comm, beta_comm);

    let acme_leaves = vec![blake3_hash(b"acme-1"), blake3_hash(b"acme-2")];
    let (acme_root, acme_inc) = build_merkle_inclusion(&acme_leaves, 0).unwrap();
    let acme_anchor = AuditAnchorV2::sign(
        ts,
        acme_comm,
        None,
        acme_root,
        1,
        acme_leaves[1],
        2,
        "gw-k1",
        &sk,
    )
    .unwrap();
    assert!(acme_anchor.chain_id.is_none());

    let acme_proof = AnchorProof::new(acme_anchor.clone(), acme_inc);
    let beta_unsigned = UnsignedExecutionReceipt {
        id: None,
        issuer: "did:web:gw.local".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:beta-1".to_owned(),
            audit_chain_commitment: hex_encode(&beta_comm),
            request_id: "beta-1".to_owned(),
            snapshot_generation: 1,
            branch_set_hash: hex32(0x11),
            plan_hash: hex32(0x22),
            policy_version_u64: 1,
            policy_version_hex: hex32(0x33),
            decision: ReceiptDecision::Allow,
            actor_chain: vec!["agent:beta".to_owned()],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "shop".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex32(0x41),
                pinned_desc_hash: hex32(0x42),
                operation_id: "shop.orders".to_owned(),
                operation_desc_hash: hex32(0x43),
            }],
            args_hash: hex32(0x61),
            result_hash: hex32(0x62),
            taint_summary: None,
            audit_seq: 1,
            audit_prev_hash: hex32(0x71),
            audit_record_hash: hex_encode(&acme_leaves[0]),
            anchor_proof: Some(acme_proof.clone()),
            sub_receipts: None,
        },
    };
    let sign_mismatch_err = sign_execution_receipt(
        beta_unsigned.clone(),
        &sk,
        "did:web:gw.local#gw-k1",
        ts,
        None,
    )
    .unwrap_err();
    assert_eq!(
        sign_mismatch_err.code(),
        gap_core::error::ErrorCode::ValidationError
    );

    let mut beta_clean = beta_unsigned;
    beta_clean.credential_subject.anchor_proof = None;
    let mut acme_unsigned = beta_clean.clone();
    let beta_signed =
        sign_execution_receipt(beta_clean, &sk, "did:web:gw.local#gw-k1", ts, None).unwrap();
    let beta_json = beta_signed.to_json_string().unwrap();
    let err = verify_execution_receipt_json(
        &beta_json,
        &vk,
        &ReceiptVerifyOptions {
            anchor: Some(acme_anchor),
            require_anchor: true,
            ..ReceiptVerifyOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // Tampering/swapping a valid `acme` `anchorProof` JSON into `beta`'s signed VC JSON must fail verification.
    acme_unsigned.credential_subject.id = "urn:gap:exec:acme-1".to_owned();
    acme_unsigned.credential_subject.audit_chain_commitment = hex_encode(&acme_comm);
    acme_unsigned.credential_subject.request_id = "acme-1".to_owned();
    acme_unsigned.credential_subject.anchor_proof = Some(acme_proof);
    let acme_signed_json: Value = serde_json::from_str(
        &sign_execution_receipt(acme_unsigned, &sk, "did:web:gw.local#gw-k1", ts, None)
            .unwrap()
            .to_json_string()
            .unwrap(),
    )
    .unwrap();
    let mut tampered_doc: Value = serde_json::from_str(&beta_json).unwrap();
    tampered_doc["credentialSubject"]["anchorProof"] =
        acme_signed_json["credentialSubject"]["anchorProof"].clone();
    let tampered_err = verify_execution_receipt_json(
        &serde_json::to_string(&tampered_doc).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        tampered_err.kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // 2. Non-blocking BATCHED_ASYNC HTTP /graphql read emits PendingReceipt (`receiptStatus: PENDING`).
    let (status, body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body["extensions"]["gap"]["receipt"]["receiptStatus"],
        "PENDING"
    );

    // 3. Direct NonBlockingAuditSequencer BATCHED_ASYNC enqueue does not block on writer flush.
    let seq_dir = TempDir::new().unwrap();
    let mut seq_cfg = AuditSequencerConfig::file(seq_dir.path().join("seq.db"));
    seq_cfg.batch_window_ms = 50;
    let seq = NonBlockingAuditSequencer::open(seq_cfg).unwrap();
    let t0 = Instant::now();
    let tenant_acme = TenantId::new("acme").unwrap();
    let pending_out = seq
        .append_standard_async(
            &AuditChain::Tenant(tenant_acme.scope()),
            &AuditEntry {
                ts,
                actor_chain: vec!["agent:adv".to_owned()],
                action: "query.shop.orders".to_owned(),
                resource: "shop.orders".to_owned(),
                decision: "ALLOW".to_owned(),
                details_json: "{}".to_owned(),
            },
            "req-seq-adv-1",
            hex32(0x22),
            "urn:gap:receipt:seq-adv-1",
            None,
        )
        .unwrap();
    assert!(t0.elapsed().as_millis() < 25);
    let pending = PendingReceipt::new(
        &pending_out.pending.receipt_id,
        &pending_out.pending.request_id,
        &pending_out.pending.plan_hash,
        &pending_out.pending.pending_anchor_uri,
        None,
    )
    .unwrap();
    assert_eq!(pending.receipt_status, "PENDING");
    seq.flush().unwrap();
    let _ = pending_out.completion.wait().unwrap();
}
