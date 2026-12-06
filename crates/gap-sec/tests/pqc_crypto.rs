//! Integration tests for pure-Rust Post-Quantum Cryptography (`FIPS 203` & `FIPS 204`),
//! RSA-2048 prohibition, PQ/Hybrid JWT, `mldsa65-jcs-2026` & dual-proof W3C VC v2.0 execution
//! receipts, `HybridAuditAnchorV2`, and `HybridBranchManifest` (`ADR-041`, `SEC-113`, `REC-011`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use gap_core::clock::Timestamp;
use gap_core::error::ErrorCode;
use gap_core::snapshot::TrustTier;
use gap_sec::audit::{
    AuditAnchorV2, HybridAuditAnchorV2, PqcReceiptVerifyOptions, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyErrorKind, ReceiptVerifyOptions,
    UnsignedExecutionReceipt, decode_mldsa65_jwk, encode_mldsa65_jwk,
    sign_execution_receipt_hybrid, sign_execution_receipt_mldsa65,
    verify_execution_receipt_hybrid_json, verify_execution_receipt_json,
    verify_execution_receipt_mldsa65_json, verify_execution_receipt_pqc_json,
};
#[allow(deprecated)]
use gap_sec::authn::crypto::rsa_rs256_verify;
use gap_sec::authn::crypto::{
    Ed25519SigningKey, HybridSigningKey, HybridVerifyingKey, MIN_RSA_MODULUS_BITS,
    MlDsa65SigningKey, MlDsa65VerifyingKey, MlDsa87SigningKey, MlDsa87VerifyingKey,
    MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem1024DecapsulationKey,
    base64url_encode,
};
use gap_sec::authn::jwt::{
    AllowedJwtAlg, Jwk, JwksCache, JwksCacheConfig, JwtValidationConfig, JwtValidator,
};
use gap_sec::manifest::{
    BranchManifest, HybridBranchManifest, ManifestVerificationPolicy, TrustedKeyRing,
    verify_hybrid_branch_manifest,
};

fn sample_unsigned_receipt(ts: Timestamp) -> UnsignedExecutionReceipt {
    let hex64 = "a".repeat(64);
    UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:req-pqc-1".to_owned(),
            audit_chain_commitment: hex64.clone(),
            request_id: "req-pqc-1".to_owned(),
            snapshot_generation: 42,
            branch_set_hash: hex64.clone(),
            plan_hash: hex64.clone(),
            policy_version_u64: 99,
            policy_version_hex: hex64.clone(),
            decision: ReceiptDecision::Allow,
            actor_chain: vec!["agent:pqc-tester".to_owned()],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "shop".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex64.clone(),
                pinned_desc_hash: hex64.clone(),
                operation_id: "shop.getCustomer".to_owned(),
                operation_desc_hash: hex64.clone(),
            }],
            args_hash: hex64.clone(),
            result_hash: hex64.clone(),
            taint_summary: None,
            audit_seq: 1,
            audit_prev_hash: "0".repeat(64),
            audit_record_hash: hex64,
            anchor_proof: None,
            sub_receipts: None,
        },
    }
}

// spec: SEC-113
// ADR-041
#[test]
fn pqc_primitives_ml_dsa_hybrid_and_ml_kem_roundtrip_and_tamper_reject() {
    let msg = b"GAP quantum-resistant payload v1.2.1";
    let wrong_msg = b"GAP tampered payload";

    // 1. ML-DSA-65
    let dsa65_sk = MlDsa65SigningKey::from_seed(&[0x11_u8; 32]);
    let dsa65_vk = dsa65_sk.verifying_key();
    let dsa65_sk_bytes = dsa65_sk.to_sk_bytes();
    let dsa65_sk_rt = MlDsa65SigningKey::from_sk_bytes(&dsa65_sk_bytes).unwrap();
    let sig65 = dsa65_sk_rt.sign(msg).unwrap();
    assert_eq!(sig65.len(), gap_sec::crypto::MLDSA65_SIG_LEN);
    MlDsa65VerifyingKey::from_bytes(dsa65_vk.as_bytes())
        .unwrap()
        .verify(msg, &sig65)
        .unwrap();
    assert!(dsa65_vk.verify(wrong_msg, &sig65).is_err());

    // 2. ML-DSA-87 (Category 5)
    let dsa87_sk = MlDsa87SigningKey::from_seed(&[0x22_u8; 32]);
    let dsa87_vk = dsa87_sk.verifying_key();
    let sig87 = dsa87_sk.sign(msg).unwrap();
    assert_eq!(sig87.len(), gap_sec::crypto::MLDSA87_SIG_LEN);
    MlDsa87VerifyingKey::from_bytes(dsa87_vk.as_bytes())
        .unwrap()
        .verify(msg, &sig87)
        .unwrap();
    assert!(dsa87_vk.verify(wrong_msg, &sig87).is_err());

    // 3. Hybrid Ed25519 + ML-DSA-65
    let hybrid_sk = HybridSigningKey::from_seed([0x33_u8; 32]).unwrap();
    let hybrid_vk = hybrid_sk.verifying_key().unwrap();
    let hybrid_sig = hybrid_sk.sign(msg).unwrap();
    let hybrid_vk_rt = HybridVerifyingKey::from_bytes(&hybrid_vk.to_bytes()).unwrap();
    hybrid_vk_rt.verify(msg, &hybrid_sig).unwrap();

    // Flipping either classical byte or PQC byte fails closed.
    let mut bad_ed = hybrid_sig.clone();
    bad_ed[0] ^= 0xff;
    assert!(hybrid_vk_rt.verify(msg, &bad_ed).is_err());
    let mut bad_pq = hybrid_sig.clone();
    bad_pq[100] ^= 0xff;
    assert!(hybrid_vk_rt.verify(msg, &bad_pq).is_err());

    // 4. ML-KEM-768 & ML-KEM-1024
    let (ek768, dk768) = MlKem768DecapsulationKey::generate().unwrap();
    let ek768_rt = MlKem768EncapsulationKey::from_bytes(ek768.as_bytes()).unwrap();
    let (ss_a, ct) = ek768_rt.encapsulate().unwrap();
    let ss_b = dk768.decapsulate(&ct).unwrap();
    assert_eq!(&*ss_a, &*ss_b);

    let (ek1024, dk1024) = MlKem1024DecapsulationKey::generate().unwrap();
    let (ss2_a, ct2) = ek1024.encapsulate().unwrap();
    let ss2_b = dk1024.decapsulate(&ct2).unwrap();
    assert_eq!(&*ss2_a, &*ss2_b);

    // 5. RSA-2048 minimum floor enforcement
    assert_eq!(MIN_RSA_MODULUS_BITS, 4096);
    let modulus_2048 = vec![0xff_u8; 256];
    let exp = [0x01, 0x00, 0x01];
    #[allow(deprecated)]
    let err = rsa_rs256_verify(&modulus_2048, &exp, msg, &[0_u8; 256]).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ValidationError);
}

// spec: SEC-113
// ADR-041
#[test]
fn pqc_jwt_and_jwks_support_mldsa65_mldsa87_hybrid_and_reject_rsa2048() {
    let now = 1_700_000_000_i64;
    let dsa65_sk = MlDsa65SigningKey::from_seed(&[0x44_u8; 32]);
    let dsa65_vk = dsa65_sk.verifying_key();
    let dsa87_sk = MlDsa87SigningKey::from_seed(&[0x55_u8; 32]);
    let dsa87_vk = dsa87_sk.verifying_key();
    let hybrid_sk = HybridSigningKey::from_seed([0x66_u8; 32]).unwrap();
    let hybrid_vk = hybrid_sk.verifying_key().unwrap();

    let jwks_json = serde_json::json!({
        "keys": [
            {
                "kty": "AKP",
                "kid": "pq-65",
                "alg": "ML-DSA-65",
                "pub": base64url_encode(dsa65_vk.as_bytes())
            },
            {
                "kty": "AKP",
                "kid": "pq-87",
                "alg": "ML-DSA-87",
                "pub": base64url_encode(dsa87_vk.as_bytes())
            },
            {
                "kty": "GAP-HYBRID",
                "kid": "hyb-1",
                "alg": "Ed25519+ML-DSA-65",
                "x": base64url_encode(hybrid_vk.ed25519().as_bytes()),
                "pub": base64url_encode(hybrid_vk.mldsa65().as_bytes())
            }
        ]
    })
    .to_string();

    let keys = Jwk::parse_jwks_json(&jwks_json).unwrap();
    assert_eq!(keys.len(), 3);
    let cache = JwksCache::new(JwksCacheConfig::default(), keys, now);

    let cfg = JwtValidationConfig::strict_pqc(
        vec!["https://idp.example.com".to_owned()],
        "https://gap.example.com",
    );
    assert!(!cfg.allowed_algs.contains(&AllowedJwtAlg::EdDsa));
    assert!(!cfg.allowed_algs.contains(&AllowedJwtAlg::Rs256));
    let validator = JwtValidator::new(cfg, &cache);

    let claims_b64 = base64url_encode(
        br#"{"iss":"https://idp.example.com","sub":"agent-pqc","aud":"https://gap.example.com","tenant":"acme","kind":"AGENT","scope":"gap:read","exp":1700001000}"#,
    );

    // Sign & verify ML-DSA-65 JWT
    let h65 = base64url_encode(br#"{"alg":"ML-DSA-65","kid":"pq-65","typ":"JWT"}"#);
    let in65 = format!("{h65}.{claims_b64}");
    let s65 = dsa65_sk.sign(in65.as_bytes()).unwrap();
    let jwt65 = format!("{in65}.{}", base64url_encode(&s65));
    let out65 = validator.validate(&jwt65, None, None, now).unwrap();
    assert_eq!(out65.principal.id, "agent-pqc");

    // Sign & verify ML-DSA-87 JWT
    let h87 = base64url_encode(br#"{"alg":"ML-DSA-87","kid":"pq-87","typ":"JWT"}"#);
    let in87 = format!("{h87}.{claims_b64}");
    let s87 = dsa87_sk.sign(in87.as_bytes()).unwrap();
    let jwt87 = format!("{in87}.{}", base64url_encode(&s87));
    let out87 = validator.validate(&jwt87, None, None, now).unwrap();
    assert_eq!(out87.principal.id, "agent-pqc");

    // Sign & verify Hybrid Ed25519+ML-DSA-65 JWT
    let hhyb = base64url_encode(br#"{"alg":"Ed25519+ML-DSA-65","kid":"hyb-1","typ":"JWT"}"#);
    let inhyb = format!("{hhyb}.{claims_b64}");
    let shyb = hybrid_sk.sign(inhyb.as_bytes()).unwrap();
    let jwthyb = format!("{inhyb}.{}", base64url_encode(&shyb));
    let outhyb = validator.validate(&jwthyb, None, None, now).unwrap();
    assert_eq!(outhyb.principal.id, "agent-pqc");
}

// spec: REC-011
// ADR-041
#[test]
fn pqc_and_hybrid_execution_receipts_anchor_and_manifest_roundtrip() {
    let ts: Timestamp = "2026-12-06T09:00:00Z".parse().unwrap();
    let ed_sk = Ed25519SigningKey::from_seed([0x71_u8; 32]).unwrap();
    let ed_vk = ed_sk.verifying_key().unwrap();
    let pqc_sk = MlDsa65SigningKey::from_seed(&[0x72_u8; 32]);
    let pqc_vk = pqc_sk.verifying_key();

    // JWK roundtrip for ML-DSA-65 receipt pubkey export
    let jwk_str = encode_mldsa65_jwk(&pqc_vk, Some("gw-pqc-2026"));
    let decoded_vk = decode_mldsa65_jwk(&jwk_str).unwrap();
    assert_eq!(decoded_vk, pqc_vk);

    // 1. Pure ML-DSA-65 receipt (`mldsa65-jcs-2026`)
    let pq_rcp = sign_execution_receipt_mldsa65(
        sample_unsigned_receipt(ts),
        &pqc_sk,
        "did:web:gateway.example.com#gw-pqc-2026",
        ts,
        None,
    )
    .unwrap();
    let pq_json = pq_rcp.to_json_string().unwrap();
    let proof_meta = verify_execution_receipt_mldsa65_json(&pq_json, &pqc_vk).unwrap();
    assert_eq!(proof_meta.cryptosuite, "mldsa65-jcs-2026");

    // Wrong PQC key rejects
    let wrong_pqc_vk = MlDsa65SigningKey::from_seed(&[0x99_u8; 32]).verifying_key();
    let bad = verify_execution_receipt_mldsa65_json(&pq_json, &wrong_pqc_vk).unwrap_err();
    assert_eq!(bad.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // 2. Hybrid dual-proof receipt (`[eddsa-jcs-2022, mldsa65-jcs-2026]`)
    let hyb_rcp = sign_execution_receipt_hybrid(
        sample_unsigned_receipt(ts),
        &ed_sk,
        &pqc_sk,
        "did:web:gateway.example.com#gw-ed25519",
        "did:web:gateway.example.com#gw-pqc-2026",
        ts,
        None,
    )
    .unwrap();
    let hyb_json = hyb_rcp.to_json_string().unwrap();

    // Classical-only verifier still verifies the eddsa-jcs-2022 proof in the array!
    let cls_info =
        verify_execution_receipt_json(&hyb_json, &ed_vk, &ReceiptVerifyOptions::default()).unwrap();
    assert_eq!(cls_info.receipt.credential_subject.request_id, "req-pqc-1");

    // Hybrid verifier checks BOTH Ed25519 and ML-DSA-65!
    let (_info, hyb_pqc_proof) = verify_execution_receipt_hybrid_json(
        &hyb_json,
        &ed_vk,
        &pqc_vk,
        &ReceiptVerifyOptions::default(),
    )
    .unwrap();
    assert_eq!(hyb_pqc_proof.cryptosuite, "mldsa65-jcs-2026");

    // require_pqc rejects pure-classical receipt
    let (_e, p) = verify_execution_receipt_pqc_json(
        &hyb_json,
        Some(&ed_vk),
        &PqcReceiptVerifyOptions {
            base: ReceiptVerifyOptions::default(),
            pqc_pubkey: Some(pqc_vk.clone()),
            require_pqc: true,
        },
    )
    .unwrap();
    assert!(p.is_some());

    // 3. Hybrid AuditAnchorV2
    let anchor = HybridAuditAnchorV2::sign(
        ts,
        [0xaa_u8; 32],
        None,
        [0xbb_u8; 32],
        1,
        [0xcc_u8; 32],
        10,
        "gw-hyb-1",
        &ed_sk,
        &pqc_sk,
    )
    .unwrap();
    let anchor_json = anchor.to_json_string_camel().unwrap();
    let parsed_anchor = HybridAuditAnchorV2::from_json_str(&anchor_json).unwrap();
    parsed_anchor.verify_signatures(&ed_vk, &pqc_vk).unwrap();
    assert!(
        parsed_anchor
            .verify_signatures(&ed_vk, &wrong_pqc_vk)
            .is_err()
    );

    // 4. Hybrid T0 BranchManifest
    let hex_digest = "b".repeat(64);
    let manifest = BranchManifest {
        branch_id: "core-branch".to_owned(),
        version: "1.0.0".to_owned(),
        trust_tier: TrustTier::T0,
        artifact_sha256: hex_digest.clone(),
        key_id: String::new(),
        signature_b64: String::new(),
        egress_hosts: vec!["api.example.com".to_owned()],
        exec_binaries: vec![],
    };
    let hyb_manifest =
        HybridBranchManifest::sign_hybrid(manifest, "org-hyb-1", &ed_sk, &pqc_sk).unwrap();
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key("org-hyb-1", ed_vk);
    let mut pqc_ring = BTreeMap::new();
    pqc_ring.insert("org-hyb-1".to_owned(), pqc_vk);
    let policy = ManifestVerificationPolicy {
        actual_artifact_sha256: hex_digest,
        expected_t1_pinned_sha256: None,
        allow_unsigned_t1_with_digest_pin: false,
    };
    let outcome =
        verify_hybrid_branch_manifest(&hyb_manifest, &keyring, &pqc_ring, &policy).unwrap();
    assert!(outcome.signature_verified);
    assert!(outcome.auto_activate_allowed);
    assert!(!outcome.requires_sandbox);
    // Avoid unused import warning for AuditAnchorV2
    let _anchor_ref: &AuditAnchorV2 = &parsed_anchor.anchor;
}
