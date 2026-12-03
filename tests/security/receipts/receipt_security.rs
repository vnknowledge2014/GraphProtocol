// Comprehensive offline verification CLI & security test suite for W3C VC v2.0
// Execution Receipts (`WP-M8-04`, `REC-001`..`REC-005`, `REC-008`, `REC-010`,
// `SEC-023`, `SEC-041`, `INV-09`, `INV-15`).
// ADR-029

use std::fs;
use std::process::Command;

use gap_cli::commands::{
    EXIT_CONFIG_ERROR, EXIT_NOT_FOUND, EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_SECURITY_DENIED,
    run_with_io,
};
use gap_core::clock::Timestamp;
use gap_sec::audit::{
    ActorPrincipalKind, AnchorProof, AuditAnchorV2, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, UnsignedExecutionReceipt, build_merkle_inclusion,
    compute_chain_commitment, decode_ed25519_pubkey_auto, encode_ed25519_jwk,
    encode_ed25519_spki_pem, pseudonymize_actor_id, sign_execution_receipt,
};
use gap_sec::crypto::{
    Ed25519SigningKey, base64_encode, base64url_encode, blake3_hash, hex_encode,
};
use serde_json::{Value, json};
use tempfile::TempDir;

async fn run_cli(args: &[&str]) -> (i32, String, String) {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("gap");
    full.extend_from_slice(args);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_io(full, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn test_signing_key(tag: &[u8]) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(blake3_hash(tag)).unwrap()
}

struct SampleBundle {
    sk: Ed25519SigningKey,
    pem_pubkey: String,
    jwk_pubkey: String,
    receipt_json: String,
    anchor: AuditAnchorV2,
    anchor_json: String,
    spec_hash: String,
    policy_version_hex: String,
    policy_version_u64: u64,
}

fn build_anchored_sample(
    leaf_count: usize,
    leaf_index: usize,
    pseudonymous_chain_id: bool,
    snapshot_generation: u64,
    policy_version_u64: u64,
) -> SampleBundle {
    let sk = test_signing_key(b"wp-m8-04-primary-signing-key");
    let vk = sk.verifying_key().unwrap();
    let pem_pubkey = encode_ed25519_spki_pem(&vk);
    let jwk_pubkey = encode_ed25519_jwk(&vk, Some("gw-ed25519-test"));

    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let chain_comm = compute_chain_commitment(b"tenant-acme-salt", "tenant:acme");

    let mut leaves = Vec::with_capacity(leaf_count);
    for idx in 0..leaf_count {
        leaves.push(blake3_hash(format!("audit-record-{idx}").as_bytes()));
    }
    let epoch_start_seq = 90_001_u64;
    let audit_seq = epoch_start_seq + (leaf_index as u64);
    let head_seq = epoch_start_seq + ((leaf_count as u64) - 1);
    let (epoch_root, inclusion) = build_merkle_inclusion(&leaves, leaf_index).unwrap();

    let chain_id = if pseudonymous_chain_id {
        None
    } else {
        Some("tenant:acme".to_owned())
    };
    let anchor = AuditAnchorV2::sign(
        ts,
        chain_comm,
        chain_id,
        epoch_root,
        epoch_start_seq,
        leaves[leaf_count - 1],
        head_seq,
        "gw-ed25519-test",
        &sk,
    )
    .unwrap();
    let anchor_json = anchor.to_json_string_camel().unwrap();

    let spec_hash = hex_encode(&blake3_hash(b"kb-spec-v1"));
    let policy_version_hex = hex_encode(&blake3_hash(b"compiled-cedar-v1"));
    let prev_hash = if leaf_index > 0 {
        hex_encode(&leaves[leaf_index - 1])
    } else {
        hex_encode(&blake3_hash(b"audit-record-prev"))
    };

    let unsigned = UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:01934f1a-7c10-7000-8000-000000000001".to_owned(),
            audit_chain_commitment: hex_encode(&chain_comm),
            request_id: "01934f1a-7c10-7000-8000-000000000001".to_owned(),
            snapshot_generation,
            branch_set_hash: hex_encode(&blake3_hash(b"branch-set")),
            plan_hash: hex_encode(&blake3_hash(b"plan-hash")),
            policy_version_u64,
            policy_version_hex: policy_version_hex.clone(),
            decision: ReceiptDecision::Allow,
            actor_chain: vec![
                "agent:planner-1".to_owned(),
                pseudonymize_actor_id(
                    ActorPrincipalKind::Human,
                    "alice@example.com",
                    b"tenant-acme-salt",
                ),
            ],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000009".to_owned(),
                branch_id: "kb-vectors".to_owned(),
                trust_tier: "T1".to_owned(),
                spec_hash: spec_hash.clone(),
                pinned_desc_hash: hex_encode(&blake3_hash(b"pinned-desc")),
                operation_id: "kb-vectors.searchVectors".to_owned(),
                operation_desc_hash: hex_encode(&blake3_hash(b"op-desc")),
            }],
            args_hash: hex_encode(&blake3_hash(b"args-canonical")),
            result_hash: hex_encode(&blake3_hash(b"result-canonical")),
            taint_summary: None,
            audit_seq,
            audit_prev_hash: prev_hash,
            audit_record_hash: hex_encode(&leaves[leaf_index]),
            anchor_proof: Some(AnchorProof::new(anchor.clone(), inclusion)),
            sub_receipts: None,
        },
    };
    let receipt = sign_execution_receipt(
        unsigned,
        &sk,
        "did:web:gateway.example.com#gw-ed25519-test",
        ts,
        None,
    )
    .unwrap();
    let receipt_json = receipt.to_json_string().unwrap();

    SampleBundle {
        sk,
        pem_pubkey,
        jwk_pubkey,
        receipt_json,
        anchor,
        anchor_json,
        spec_hash,
        policy_version_hex,
        policy_version_u64,
    }
}

fn re_sign_value(mut doc: Value, sk: &Ed25519SigningKey) -> String {
    use gap_sec::audit::{eddsa_jcs_2022_signing_input, multibase_b58_encode};
    use gap_sec::json::JsonValue;

    let mut proof_opts = doc["proof"].clone();
    if let Some(obj) = proof_opts.as_object_mut() {
        obj.remove("proofValue");
        obj.insert("@context".to_owned(), doc["@context"].clone());
    }
    let mut unsecured = doc.clone();
    if let Some(obj) = unsecured.as_object_mut() {
        obj.remove("proof");
    }
    let j_unsecured = JsonValue::parse(&unsecured.to_string()).unwrap();
    let j_proof_opts = JsonValue::parse(&proof_opts.to_string()).unwrap();
    let input = eddsa_jcs_2022_signing_input(&j_unsecured, &j_proof_opts).unwrap();
    let sig = sk.sign(&input).unwrap();
    doc["proof"]["proofValue"] = Value::String(multibase_b58_encode(&sig));
    serde_json::to_string(&doc).unwrap()
}

// spec: REC-010, REC-002
#[tokio::test]
async fn cli_verify_exit_code_matrix_0_through_4_and_1bit_tamper() {
    let tmp = TempDir::new().unwrap();
    let sample = build_anchored_sample(5, 2, true, 412, 11_407_336_381_152_755_713);

    let rcp_path = tmp.path().join("valid.receipt.json");
    let pem_path = tmp.path().join("pub.pem");
    let jwk_path = tmp.path().join("pub.jwk");
    fs::write(&rcp_path, &sample.receipt_json).unwrap();
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();
    fs::write(&jwk_path, &sample.jwk_pubkey).unwrap();

    // 0: valid with PEM and JWK
    for pub_path in [&pem_path, &jwk_path] {
        let (code, stdout, stderr) = run_cli(&[
            "--json",
            "receipt",
            "verify",
            rcp_path.to_str().unwrap(),
            "--pubkey",
            pub_path.to_str().unwrap(),
        ])
        .await;
        assert_eq!(code, EXIT_OK, "stdout={stdout}\nstderr={stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["valid"], true);
        assert_eq!(v["anchor_verified"], true);
        assert_eq!(v["decision"], "ALLOW");
    }

    // 1: malformed receipt JSON
    let bad_json_path = tmp.path().join("bad.json");
    fs::write(&bad_json_path, "{not-json").unwrap();
    let (code1, _, _) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        bad_json_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code1, EXIT_RUNTIME_ERROR);

    // 2: malformed pubkey file
    let bad_pub_path = tmp.path().join("bad.pem");
    fs::write(&bad_pub_path, "not a pem or jwk").unwrap();
    let (code2, _, _) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        bad_pub_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code2, EXIT_CONFIG_ERROR);

    // 3: 1-bit tamper on resultHash, argsHash, planHash, branchSetHash, specHash, proofValue, wrong pubkey
    let orig_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    fn flip_hex_char(s: &str) -> String {
        let mut chars: Vec<char> = s.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        chars.into_iter().collect()
    }

    type ValueMutator = Box<dyn Fn(&mut Value)>;
    let tamper_paths: Vec<(&str, ValueMutator)> = vec![
        (
            "resultHash",
            Box::new(|d| {
                let s = d["credentialSubject"]["resultHash"].as_str().unwrap().to_owned();
                d["credentialSubject"]["resultHash"] = Value::String(flip_hex_char(&s));
            }),
        ),
        (
            "argsHash",
            Box::new(|d| {
                let s = d["credentialSubject"]["argsHash"].as_str().unwrap().to_owned();
                d["credentialSubject"]["argsHash"] = Value::String(flip_hex_char(&s));
            }),
        ),
        (
            "planHash",
            Box::new(|d| {
                let s = d["credentialSubject"]["planHash"].as_str().unwrap().to_owned();
                d["credentialSubject"]["planHash"] = Value::String(flip_hex_char(&s));
            }),
        ),
        (
            "branchSetHash",
            Box::new(|d| {
                let s = d["credentialSubject"]["branchSetHash"].as_str().unwrap().to_owned();
                d["credentialSubject"]["branchSetHash"] = Value::String(flip_hex_char(&s));
            }),
        ),
        (
            "specHash",
            Box::new(|d| {
                let s = d["credentialSubject"]["branches"][0]["specHash"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                d["credentialSubject"]["branches"][0]["specHash"] =
                    Value::String(flip_hex_char(&s));
            }),
        ),
        (
            "decision",
            Box::new(|d| {
                d["credentialSubject"]["decision"] = Value::String("DENY".to_owned());
            }),
        ),
        (
            "proofValue",
            Box::new(|d| {
                let pv = d["proof"]["proofValue"].as_str().unwrap().to_owned();
                let mut bytes = pv.into_bytes();
                let last = bytes.len() - 1;
                bytes[last] = if bytes[last] == b'1' { b'2' } else { b'1' };
                d["proof"]["proofValue"] = Value::String(String::from_utf8(bytes).unwrap());
            }),
        ),
        (
            "cryptosuite",
            Box::new(|d| {
                d["proof"]["cryptosuite"] = Value::String("eddsa-rdfc-2022".to_owned());
            }),
        ),
    ];

    for (label, mutate) in tamper_paths {
        let mut tampered = orig_doc.clone();
        mutate(&mut tampered);
        let t_path = tmp.path().join(format!("tampered-{label}.json"));
        fs::write(&t_path, serde_json::to_string(&tampered).unwrap()).unwrap();
        let (code3, out3, _) = run_cli(&[
            "--json",
            "receipt",
            "verify",
            t_path.to_str().unwrap(),
            "--pubkey",
            pem_path.to_str().unwrap(),
        ])
        .await;
        assert_eq!(code3, EXIT_SECURITY_DENIED, "tamper={label} out={out3}");
        let v3: Value = serde_json::from_str(&out3).unwrap();
        assert_eq!(v3["valid"], false);
        assert_eq!(v3["ok"], false);
    }

    // Wrong pubkey -> exit 3
    let wrong_sk = test_signing_key(b"wrong-signer");
    let wrong_pem_path = tmp.path().join("wrong.pem");
    fs::write(
        &wrong_pem_path,
        encode_ed25519_spki_pem(&wrong_sk.verifying_key().unwrap()),
    )
    .unwrap();
    let (wrong_code, _, _) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        wrong_pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(wrong_code, EXIT_SECURITY_DENIED);

    // 4: missing receipt / missing pubkey / missing anchor -> exit 4
    let (miss_rcp, _, _) = run_cli(&[
        "receipt",
        "verify",
        tmp.path().join("missing.json").to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_rcp, EXIT_NOT_FOUND);

    let (miss_pub, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        tmp.path().join("missing.pem").to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_pub, EXIT_NOT_FOUND);

    let (miss_anc, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        tmp.path().join("missing-anchor.json").to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_anc, EXIT_NOT_FOUND);
}

// spec: REC-010, REC-003
#[tokio::test]
async fn cli_verify_enforces_canonical_base10_u64_strings_above_js_safe_int() {
    let tmp = TempDir::new().unwrap();
    let sample = build_anchored_sample(3, 1, true, 9_007_199_254_740_993, u64::MAX);

    let rcp_path = tmp.path().join("u64_max.json");
    let pem_path = tmp.path().join("pub.pem");
    fs::write(&rcp_path, &sample.receipt_json).unwrap();
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();

    let (ok_code, ok_out, ok_err) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(ok_code, EXIT_OK, "out={ok_out}\nerr={ok_err}");
    let v: Value = serde_json::from_str(&ok_out).unwrap();
    assert_eq!(v["snapshot_generation"], "9007199254740993");
    assert_eq!(v["policy_version_u64"], "18446744073709551615");

    // Re-signed receipt with JSON integer instead of canonical string MUST fail (exit 3)
    let mut num_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    num_doc["credentialSubject"]["snapshotGeneration"] = json!(9_007_199_254_740_993_u64);
    let num_path = tmp.path().join("num_u64.json");
    fs::write(&num_path, re_sign_value(num_doc, &sample.sk)).unwrap();
    let (num_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        num_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(num_code, EXIT_SECURITY_DENIED);

    // Re-signed receipt with leading zero "01" MUST fail (exit 3)
    let mut lz_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    lz_doc["credentialSubject"]["snapshotGeneration"] = Value::String("01".to_owned());
    let lz_path = tmp.path().join("lz_u64.json");
    fs::write(&lz_path, re_sign_value(lz_doc, &sample.sk)).unwrap();
    let (lz_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        lz_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(lz_code, EXIT_SECURITY_DENIED);
}

// spec: REC-010, REC-004, REC-008, INV-09
#[tokio::test]
async fn cli_verify_audit_anchor_v2_odd_merkle_pseudonymous_and_tamper_cases() {
    let tmp = TempDir::new().unwrap();
    let pem_path = tmp.path().join("pub.pem");

    // Verify odd-leaf Merkle trees (5 and 7 leaves) with pseudonymous_chain_id = true (chainId: null)
    for (leaves, idx) in [(5_usize, 4_usize), (7_usize, 3_usize)] {
        let sample = build_anchored_sample(leaves, idx, true, 100, 200);
        assert!(sample.anchor.chain_id.is_none());
        let anchor_val: Value = serde_json::from_str(&sample.anchor_json).unwrap();
        assert!(anchor_val["chainId"].is_null());

        let rcp_path = tmp.path().join(format!("rcp-{leaves}-{idx}.json"));
        let anc_path = tmp.path().join(format!("anc-{leaves}-{idx}.json"));
        fs::write(&rcp_path, &sample.receipt_json).unwrap();
        fs::write(&anc_path, &sample.anchor_json).unwrap();
        fs::write(&pem_path, &sample.pem_pubkey).unwrap();

        let (code, out, err) = run_cli(&[
            "--json",
            "receipt",
            "verify",
            rcp_path.to_str().unwrap(),
            "--pubkey",
            pem_path.to_str().unwrap(),
            "--anchor",
            anc_path.to_str().unwrap(),
            "--require-anchor",
        ])
        .await;
        assert_eq!(code, EXIT_OK, "leaves={leaves} out={out} err={err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["valid"], true);
        assert_eq!(v["anchor_verified"], true);
    }

    let sample = build_anchored_sample(7, 3, true, 100, 200);
    let rcp_path = tmp.path().join("rcp-base.json");
    let anc_path = tmp.path().join("anc-base.json");
    fs::write(&rcp_path, &sample.receipt_json).unwrap();
    fs::write(&anc_path, &sample.anchor_json).unwrap();
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();

    // --require-anchor without --anchor -> exit 3
    let (no_anc_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(no_anc_code, EXIT_SECURITY_DENIED);

    // Invalid --anchor JSON -> exit 2
    let bad_anc_path = tmp.path().join("bad-anchor.json");
    fs::write(&bad_anc_path, "{broken").unwrap();
    let (bad_anc_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        bad_anc_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(bad_anc_code, EXIT_CONFIG_ERROR);

    // Tampered anchorSignatureB64 in external --anchor -> exit 3
    let mut bad_sig_anc: Value = serde_json::from_str(&sample.anchor_json).unwrap();
    bad_sig_anc["anchorSignatureB64"] = Value::String(base64_encode(&[0x55_u8; 64]));
    let bad_sig_anc_path = tmp.path().join("bad-sig-anchor.json");
    fs::write(
        &bad_sig_anc_path,
        serde_json::to_string(&bad_sig_anc).unwrap(),
    )
    .unwrap();
    let (bad_sig_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        bad_sig_anc_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(bad_sig_code, EXIT_SECURITY_DENIED);

    // Swapped Merkle siblingHashes (re-signed receipt) -> exit 3
    let mut swapped_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    let sibs = swapped_doc["credentialSubject"]["anchorProof"]["inclusion"]["siblingHashes"]
        .as_array()
        .unwrap()
        .clone();
    assert!(sibs.len() >= 2);
    let mut reversed = sibs;
    reversed.swap(0, 1);
    swapped_doc["credentialSubject"]["anchorProof"]["inclusion"]["siblingHashes"] =
        Value::Array(reversed);
    let swapped_path = tmp.path().join("swapped-sibs.json");
    fs::write(&swapped_path, re_sign_value(swapped_doc, &sample.sk)).unwrap();
    let (swap_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        swapped_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anc_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(swap_code, EXIT_SECURITY_DENIED);

    // Wrong leafIndex (re-signed receipt) -> exit 3
    let mut wrong_idx_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    wrong_idx_doc["credentialSubject"]["anchorProof"]["inclusion"]["leafIndex"] = json!(0);
    let wrong_idx_path = tmp.path().join("wrong-idx.json");
    fs::write(&wrong_idx_path, re_sign_value(wrong_idx_doc, &sample.sk)).unwrap();
    let (idx_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        wrong_idx_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anc_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(idx_code, EXIT_SECURITY_DENIED);

    // Truncated headSeq < auditSeq -> exit 3
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).unwrap();
    let trunc_anchor = AuditAnchorV2::sign(
        ts,
        sample.anchor.chain_commitment,
        None,
        sample.anchor.epoch_merkle_root,
        sample.anchor.epoch_start_seq,
        sample.anchor.head_hash,
        sample.anchor.epoch_start_seq, // < audit_seq (epoch_start_seq + 3)
        "gw-ed25519-test",
        &sample.sk,
    )
    .unwrap();
    let trunc_anc_path = tmp.path().join("trunc-anchor.json");
    fs::write(&trunc_anc_path, trunc_anchor.to_json_string_camel().unwrap()).unwrap();
    let (trunc_code, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        trunc_anc_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(trunc_code, EXIT_SECURITY_DENIED);
}

// spec: REC-010
#[tokio::test]
async fn cli_verify_expected_spec_hash_and_policy_version_pinning() {
    let tmp = TempDir::new().unwrap();
    let sample = build_anchored_sample(2, 0, true, 10, 999);

    let rcp_path = tmp.path().join("rcp.json");
    let pem_path = tmp.path().join("pub.pem");
    fs::write(&rcp_path, &sample.receipt_json).unwrap();
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();

    // Matching expected-spec-hash and expected-policy-version (hex and canonical u64) -> exit 0
    for pol in [
        sample.policy_version_hex.as_str(),
        &sample.policy_version_u64.to_string(),
    ] {
        let (ok, _, err) = run_cli(&[
            "receipt",
            "verify",
            rcp_path.to_str().unwrap(),
            "--pubkey",
            pem_path.to_str().unwrap(),
            "--expected-spec-hash",
            &sample.spec_hash,
            "--expected-policy-version",
            pol,
        ])
        .await;
        assert_eq!(ok, EXIT_OK, "pol={pol} err={err}");
    }

    // Mismatched expected-spec-hash -> exit 3
    let wrong_hex = "0".repeat(64);
    let (spec_miss, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--expected-spec-hash",
        &wrong_hex,
    ])
    .await;
    assert_eq!(spec_miss, EXIT_SECURITY_DENIED);

    // Mismatched expected-policy-version -> exit 3
    let (pol_miss, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--expected-policy-version",
        "12345",
    ])
    .await;
    assert_eq!(pol_miss, EXIT_SECURITY_DENIED);

    // Malformed expected-spec-hash / expected-policy-version -> exit 2
    let (bad_spec_flag, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--expected-spec-hash",
        "not-hex",
    ])
    .await;
    assert_eq!(bad_spec_flag, EXIT_CONFIG_ERROR);

    let (bad_pol_flag, _, _) = run_cli(&[
        "receipt",
        "verify",
        rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--expected-policy-version",
        "01",
    ])
    .await;
    assert_eq!(bad_pol_flag, EXIT_CONFIG_ERROR);
}

// spec: REC-010, REC-005, SEC-023, SEC-041, INV-15
#[tokio::test]
async fn cli_verify_rejects_sec023_sec041_leaks_and_pubkey_export_never_leaks_secret_canary() {
    let tmp = TempDir::new().unwrap();
    let sample = build_anchored_sample(2, 0, true, 10, 42);
    let pem_path = tmp.path().join("pub.pem");
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();

    // Inject determining_policies (SEC-023), Bearer, JWT, PEM key, userinfo, plaintext email (SEC-041)
    type LeakMutator = Box<dyn Fn(&mut Value)>;
    let leak_cases: Vec<(&str, LeakMutator)> = vec![
        (
            "sec023-determining-policies",
            Box::new(|d| {
                d["credentialSubject"]["determining_policies"] = json!(["policy-id-1"]);
            }),
        ),
        (
            "sec041-bearer",
            Box::new(|d| {
                d["credentialSubject"]["actorChain"] =
                    json!(["agent:Bearer super-secret-tok-999"]);
            }),
        ),
        (
            "sec041-jwt",
            Box::new(|d| {
                d["credentialSubject"]["actorChain"] = json!([
                    "agent:eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart"
                ]);
            }),
        ),
        (
            "sec041-pem",
            Box::new(|d| {
                d["credentialSubject"]["actorChain"] =
                    json!(["agent:-----BEGIN PRIVATE KEY-----abc"]);
            }),
        ),
        (
            "sec041-userinfo",
            Box::new(|d| {
                d["issuer"] = Value::String("https://admin:hunter2@gw.internal".to_owned());
            }),
        ),
        (
            "sec041-email",
            Box::new(|d| {
                d["credentialSubject"]["actorChain"] = json!(["alice@example.com"]);
            }),
        ),
    ];

    for (label, mutate) in leak_cases {
        let mut doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
        mutate(&mut doc);
        let p = tmp.path().join(format!("{label}.json"));
        fs::write(&p, re_sign_value(doc, &sample.sk)).unwrap();
        let (code, _, _) = run_cli(&[
            "--json",
            "receipt",
            "verify",
            p.to_str().unwrap(),
            "--pubkey",
            pem_path.to_str().unwrap(),
        ])
        .await;
        assert_eq!(code, EXIT_SECURITY_DENIED, "leak case={label}");
    }

    // Secret canary in signing_key_secret file must NEVER be echoed in stdout/stderr on decode failure (`INV-15`)
    let canary = "CANARY!RAW_SECRET DO_NOT_LEAK_XYZ_987654321";
    let canary_file = tmp.path().join("bad-signing.key");
    fs::write(&canary_file, canary).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&canary_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cfg_path = tmp.path().join("gap-canary.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"prod\"\n[audit]\nsigning_key_secret = \"file://{}\"\n",
            canary_file.display()
        ),
    )
    .unwrap();

    let (exp_code, exp_out, exp_err) = run_cli(&[
        "--json",
        "receipt",
        "pubkey",
        "export",
        "--config",
        cfg_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(exp_code, EXIT_CONFIG_ERROR);
    assert!(!exp_out.contains(canary), "canary leaked in stdout");
    assert!(!exp_err.contains(canary), "canary leaked in stderr");
}

// spec: REC-010, INV-15
#[test]
fn cli_binary_pubkey_export_env_secret_and_gap_config_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let sk = test_signing_key(b"binary-env-secret-seed");
    let expected_vk = sk.verifying_key().unwrap();
    let seed_hex = hex_encode(&blake3_hash(b"binary-env-secret-seed"));

    let cfg_path = tmp.path().join("gap.toml");
    fs::write(
        &cfg_path,
        r#"
profile = "prod"
[audit]
key_id = "env-key-1"
signing_key_secret = "env://TEST_RECEIPT_SIGNING_KEY"
"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_gap"))
        .args(["receipt", "pubkey", "export", "--format", "pem"])
        .env("GAP_CONFIG", &cfg_path)
        .env("TEST_RECEIPT_SIGNING_KEY", &seed_hex)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "status={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let exported_pem = String::from_utf8(out.stdout).unwrap();
    let decoded = decode_ed25519_pubkey_auto(&exported_pem).unwrap();
    assert_eq!(decoded.as_bytes(), expected_vk.as_bytes());
}

// spec: REC-010, REC-001, INV-15
#[tokio::test]
async fn cli_pubkey_export_key_formats_symlink_rejection_vault_rejection_and_multibase_u() {
    let tmp = TempDir::new().unwrap();
    let seed = blake3_hash(b"direct-key-format-test");
    let sk = Ed25519SigningKey::from_seed(seed).unwrap();
    let expected_vk = sk.verifying_key().unwrap();

    // 1. Direct --key with PKCS#8 Ed25519 PEM, 64-hex seed, base64url seed, SPKI PEM, OKP JWK
    let mut pkcs8_der = Vec::with_capacity(48);
    pkcs8_der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8_der.extend_from_slice(&seed);
    let pkcs8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64_encode(&pkcs8_der)
    );

    let key_cases = [
        ("pkcs8.pem", pkcs8_pem),
        ("seed.hex", hex_encode(&seed)),
        ("seed.b64u", base64url_encode(&seed)),
        ("spki.pem", encode_ed25519_spki_pem(&expected_vk)),
        ("pub.jwk", encode_ed25519_jwk(&expected_vk, Some("k-direct"))),
    ];

    for (name, content) in key_cases {
        let p = tmp.path().join(name);
        fs::write(&p, content).unwrap();
        let (code, out, err) = run_cli(&[
            "receipt",
            "pubkey",
            "export",
            "--key",
            p.to_str().unwrap(),
            "--format",
            "jwk",
            "--kid",
            "k-override",
        ])
        .await;
        assert_eq!(code, EXIT_OK, "key={name} err={err}");
        let jwk: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(jwk["kid"], "k-override");
        assert_eq!(
            decode_ed25519_pubkey_auto(&out).unwrap().as_bytes(),
            expected_vk.as_bytes()
        );
    }

    // Missing --key -> exit 4; malformed --key -> exit 2
    let (miss_key, _, _) = run_cli(&[
        "receipt",
        "pubkey",
        "export",
        "--key",
        tmp.path().join("no-such-key").to_str().unwrap(),
    ])
    .await;
    assert_eq!(miss_key, EXIT_NOT_FOUND);

    let bad_key = tmp.path().join("bad.key");
    fs::write(&bad_key, "not-a-valid-key").unwrap();
    let (bad_key_code, _, _) = run_cli(&[
        "receipt",
        "pubkey",
        "export",
        "--key",
        bad_key.to_str().unwrap(),
    ])
    .await;
    assert_eq!(bad_key_code, EXIT_CONFIG_ERROR);

    // 2. vault:// in audit.signing_key_secret -> exit 2
    let vault_cfg = tmp.path().join("vault-gap.toml");
    fs::write(
        &vault_cfg,
        "profile = \"prod\"\n[audit]\nsigning_key_secret = \"vault://kv/receipt\"\n",
    )
    .unwrap();
    let (vault_code, _, _) = run_cli(&[
        "receipt",
        "pubkey",
        "export",
        "--config",
        vault_cfg.to_str().unwrap(),
    ])
    .await;
    assert_eq!(vault_code, EXIT_CONFIG_ERROR);

    // 3. Symlink receipt-signing.key rejected -> exit 2
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_ws = tmp.path().join("sym-ws");
        fs::create_dir_all(sym_ws.join(".gap")).unwrap();
        let real_key = tmp.path().join("real.key");
        fs::write(&real_key, hex_encode(&seed)).unwrap();
        symlink(&real_key, sym_ws.join(".gap/receipt-signing.key")).unwrap();
        let sym_cfg = sym_ws.join("gap.toml");
        fs::write(&sym_cfg, "profile = \"prod\"\n").unwrap();
        let (sym_code, _, _) = run_cli(&[
            "receipt",
            "pubkey",
            "export",
            "--config",
            sym_cfg.to_str().unwrap(),
        ])
        .await;
        assert_eq!(sym_code, EXIT_CONFIG_ERROR);
    }

    // 4. u<base64url> multibase proofValue requires --allow-base64url-multibase
    let sample = build_anchored_sample(2, 0, true, 10, 42);
    let pem_path = tmp.path().join("sample.pem");
    fs::write(&pem_path, &sample.pem_pubkey).unwrap();

    let mut u_doc: Value = serde_json::from_str(&sample.receipt_json).unwrap();
    let mut proof_opts = u_doc["proof"].clone();
    proof_opts.as_object_mut().unwrap().remove("proofValue");
    proof_opts
        .as_object_mut()
        .unwrap()
        .insert("@context".to_owned(), u_doc["@context"].clone());
    let mut unsecured = u_doc.clone();
    unsecured.as_object_mut().unwrap().remove("proof");
    let j_unsecured = gap_sec::json::JsonValue::parse(&unsecured.to_string()).unwrap();
    let j_proof_opts = gap_sec::json::JsonValue::parse(&proof_opts.to_string()).unwrap();
    let signing_input =
        gap_sec::audit::eddsa_jcs_2022_signing_input(&j_unsecured, &j_proof_opts).unwrap();
    let sig = sample.sk.sign(&signing_input).unwrap();
    u_doc["proof"]["proofValue"] = Value::String(format!("u{}", base64url_encode(&sig)));
    let u_rcp_path = tmp.path().join("u-multibase.json");
    fs::write(&u_rcp_path, serde_json::to_string(&u_doc).unwrap()).unwrap();

    let (u_reject, _, _) = run_cli(&[
        "receipt",
        "verify",
        u_rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(u_reject, EXIT_SECURITY_DENIED);

    let (u_allow, _, err_u) = run_cli(&[
        "receipt",
        "verify",
        u_rcp_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--allow-base64url-multibase",
    ])
    .await;
    assert_eq!(u_allow, EXIT_OK, "err={err_u}");
}

// spec: REC-004, REC-010
#[tokio::test]
async fn cli_verify_merkle_one_leaf_three_leaf_odd_promotion_and_empty_proof_boundary() {
    use gap_sec::audit::build_merkle_root;

    let tmp = TempDir::new().unwrap();

    // 1. 1-leaf tree: root == leaf hash, empty sibling_hashes is valid for 1-leaf epoch!
    let leaf0 = blake3_hash(b"audit-record-0");
    let root_1 = build_merkle_root(&[leaf0]).unwrap();
    assert_eq!(root_1, leaf0, "1-leaf Merkle root must equal the leaf hash");
    let one_leaf = build_anchored_sample(1, 0, true, 1, 1);
    let rcp_1_path = tmp.path().join("one_leaf_rcp.json");
    let anc_1_path = tmp.path().join("one_leaf_anc.json");
    let pem_path = tmp.path().join("pub.pem");
    fs::write(&rcp_1_path, &one_leaf.receipt_json).unwrap();
    fs::write(&anc_1_path, &one_leaf.anchor_json).unwrap();
    fs::write(&pem_path, &one_leaf.pem_pubkey).unwrap();
    let (code_1, out_1, err_1) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        rcp_1_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anc_1_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(code_1, EXIT_OK, "1-leaf verify failed: out={out_1} err={err_1}");

    // 2. 3-leaf tree: index 2 (odd trailing node) is promoted unchanged across level 0 and verified at CLI.
    let three_leaf_odd = build_anchored_sample(3, 2, true, 1, 1);
    let rcp_3_path = tmp.path().join("three_leaf_odd_rcp.json");
    let anc_3_path = tmp.path().join("three_leaf_odd_anc.json");
    fs::write(&rcp_3_path, &three_leaf_odd.receipt_json).unwrap();
    fs::write(&anc_3_path, &three_leaf_odd.anchor_json).unwrap();
    let (code_3, out_3, err_3) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        rcp_3_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anc_3_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(code_3, EXIT_OK, "3-leaf odd-promotion verify failed: out={out_3} err={err_3}");

    // 3. Re-signed 3-leaf receipt whose inclusion.siblingHashes is replaced with empty array [] MUST fail (exit 3)!
    let mut empty_proof_doc: Value = serde_json::from_str(&three_leaf_odd.receipt_json).unwrap();
    empty_proof_doc["credentialSubject"]["anchorProof"]["inclusion"]["siblingHashes"] = json!([]);
    let empty_proof_path = tmp.path().join("empty_merkle_proof_rcp.json");
    fs::write(
        &empty_proof_path,
        re_sign_value(empty_proof_doc, &three_leaf_odd.sk),
    )
    .unwrap();
    let (code_empty, out_empty, _) = run_cli(&[
        "--json",
        "receipt",
        "verify",
        empty_proof_path.to_str().unwrap(),
        "--pubkey",
        pem_path.to_str().unwrap(),
        "--anchor",
        anc_3_path.to_str().unwrap(),
        "--require-anchor",
    ])
    .await;
    assert_eq!(
        code_empty, EXIT_SECURITY_DENIED,
        "empty merkleProof on 3-leaf anchor must fail with EXIT_SECURITY_DENIED: out={out_empty}"
    );
}
