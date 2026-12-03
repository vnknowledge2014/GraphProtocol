//! Criterion microbenchmarks for `gap-sec` Execution Receipts & AuditAnchor v2 (`REC-001`, `REC-002`, `REC-004`, `REC-007`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use gap_core::clock::Timestamp;
use gap_sec::audit::{
    ActorPrincipalKind, AnchorProof, AuditAnchorV2, PendingReceipt, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyOptions, TaintSummary,
    UnsignedExecutionReceipt, build_merkle_inclusion, compute_chain_commitment,
    pseudonymize_actor_id, sign_execution_receipt, verify_execution_receipt_json,
};
use gap_sec::crypto::{Ed25519SigningKey, blake3_hash, hex_encode};

fn sample_hex(byte: u8) -> String {
    hex_encode(&[byte; 32])
}

fn build_unsigned_receipt(
    ts: Timestamp,
    audit_seq: u64,
    audit_record_hash: String,
    anchor_proof: Option<AnchorProof>,
) -> UnsignedExecutionReceipt {
    let salt = [0x55_u8; 32];
    let chain_comm = hex_encode(&compute_chain_commitment(&salt, "tenant:acme"));
    UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.gap.local".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:01934f1a-7c10-7000-8000-000000000001".to_owned(),
            audit_chain_commitment: chain_comm,
            request_id: "01934f1a-7c10-7000-8000-000000000001".to_owned(),
            snapshot_generation: 42,
            branch_set_hash: sample_hex(0x11),
            plan_hash: sample_hex(0x22),
            policy_version_u64: 7,
            policy_version_hex: sample_hex(0x33),
            decision: ReceiptDecision::Allow,
            actor_chain: vec![
                "agent:planner-1".to_owned(),
                pseudonymize_actor_id(ActorPrincipalKind::Human, "alice@example.com", &salt),
            ],
            approval_proof_ref: None,
            branches: vec![
                ReceiptBranchBinding {
                    branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                    branch_id: "kb_vec".to_owned(),
                    trust_tier: "T1".to_owned(),
                    spec_hash: sample_hex(0x41),
                    pinned_desc_hash: sample_hex(0x42),
                    operation_id: "kb_vec.searchVectors".to_owned(),
                    operation_desc_hash: sample_hex(0x43),
                },
                ReceiptBranchBinding {
                    branch_uid: "01930000-0000-7000-8000-000000000002".to_owned(),
                    branch_id: "shop".to_owned(),
                    trust_tier: "T0".to_owned(),
                    spec_hash: sample_hex(0x51),
                    pinned_desc_hash: sample_hex(0x52),
                    operation_id: "shop.orders".to_owned(),
                    operation_desc_hash: sample_hex(0x53),
                },
            ],
            args_hash: sample_hex(0x61),
            result_hash: sample_hex(0x62),
            taint_summary: Some(TaintSummary {
                untrusted_input: true,
                sensitive_access: false,
                side_effect: false,
            }),
            audit_seq,
            audit_prev_hash: sample_hex(0x71),
            audit_record_hash,
            anchor_proof,
            sub_receipts: None,
        },
    }
}

fn bench_receipts(c: &mut Criterion) {
    // spec: REC-001, REC-002, REC-004, REC-007
    let Ok(sk) = Ed25519SigningKey::from_seed([0x42_u8; 32]) else {
        return;
    };
    let Ok(vk) = sk.verifying_key() else {
        return;
    };
    let Ok(ts) = Timestamp::from_unix_millis(1_763_730_000_000) else {
        return;
    };
    let vm = "did:web:gateway.gap.local#gw-ed25519-1";

    let unsigned = build_unsigned_receipt(ts, 1, sample_hex(0x72), None);
    let Ok(signed) = sign_execution_receipt(unsigned.clone(), &sk, vm, ts, None) else {
        return;
    };
    let Ok(signed_json) = signed.to_json_string() else {
        return;
    };

    // Build 16-leaf Merkle epoch for AuditAnchor v2 verification (`REC-004`).
    let salt = [0x55_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");
    let leaves: Vec<[u8; 32]> = (0_u8..16_u8).map(|i| blake3_hash(&[i + 1])).collect();
    let Ok((root, inclusion)) = build_merkle_inclusion(&leaves, 5) else {
        return;
    };
    let Ok(anchor) = AuditAnchorV2::sign(
        ts,
        chain_comm,
        None,
        root,
        1,
        leaves[15],
        16,
        "gw-ed25519-1",
        &sk,
    ) else {
        return;
    };
    let anchor_proof = AnchorProof::new(anchor.clone(), inclusion);
    let anchored_unsigned =
        build_unsigned_receipt(ts, 6, hex_encode(&leaves[5]), Some(anchor_proof));
    let Ok(anchored_signed) = sign_execution_receipt(anchored_unsigned, &sk, vm, ts, None) else {
        return;
    };
    let Ok(anchored_json) = anchored_signed.to_json_string() else {
        return;
    };

    let default_opts = ReceiptVerifyOptions::default();
    let anchor_opts = ReceiptVerifyOptions {
        anchor: Some(anchor),
        require_anchor: true,
        ..ReceiptVerifyOptions::default()
    };
    let plan_hex = sample_hex(0x22);

    let mut group = c.benchmark_group("receipts");

    group.bench_function("receipt_sign_eddsa_jcs_2022", |b| {
        b.iter(|| {
            if let Ok(r) = sign_execution_receipt(
                black_box(unsigned.clone()),
                black_box(&sk),
                black_box(vm),
                black_box(ts),
                None,
            ) {
                let _ = black_box(r.to_json_string());
            }
        });
    });

    group.bench_function("receipt_verify_eddsa_jcs_2022", |b| {
        b.iter(|| {
            let res = verify_execution_receipt_json(
                black_box(&signed_json),
                black_box(&vk),
                black_box(&default_opts),
            );
            let _ = black_box(res.is_ok());
        });
    });

    group.bench_function("receipt_verify_anchored_v2", |b| {
        b.iter(|| {
            let res = verify_execution_receipt_json(
                black_box(&anchored_json),
                black_box(&vk),
                black_box(&anchor_opts),
            );
            let _ = black_box(res.is_ok());
        });
    });

    group.bench_function("pending_receipt_batched_async", |b| {
        b.iter(|| {
            if let Ok(pending) = PendingReceipt::new(
                black_box("01934f1a-7c80-7a10-9c22-44118822aabb"),
                black_box("req-bench-1"),
                black_box(plan_hex.as_str()),
                black_box("urn:gap:receipt:01934f1a-7c80-7a10-9c22-44118822aabb"),
                None,
            ) {
                let _ = black_box(pending.to_json_string());
            }
        });
    });

    group.finish();
}

criterion_group!(benches, bench_receipts);
criterion_main!(benches);
