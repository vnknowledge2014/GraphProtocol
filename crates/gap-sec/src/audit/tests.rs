//! Unit tests for `gap-sec::audit` (`SEC-091`, `SEC-092`, `SEC-093`, `INV-14`, `TM-17`).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use gap_core::clock::Timestamp;

use crate::authn::crypto::{Ed25519SigningKey, blake3_hash, hex_encode, sha256};
use crate::authn::json::JsonValue;

use super::*;

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn create(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// spec: SEC-091, TM-17, INV-14
#[test]
fn audit_anchor_ed25519_sinks_cadence_and_truncation_detection() {
    let seed = [0x42u8; 32];
    let signing = Ed25519SigningKey::from_seed(seed).expect("signing key");
    let verifying = signing.verifying_key().expect("verifying key");

    let t0 = Timestamp::from_unix_millis(1_700_000_000_000).expect("t0");
    let head_hash = blake3_hash(b"chain-head-at-seq-42");

    // Scheduler enforces default 10-minute (600 s) cadence.
    let mut scheduler = AnchorScheduler::default();
    assert_eq!(scheduler.interval_secs(), DEFAULT_ANCHOR_INTERVAL_SECS);
    assert!(scheduler.is_due("tenant:acme", t0));
    scheduler.record_anchored("tenant:acme", t0);

    let t_plus_5m = Timestamp::from_unix_millis(1_700_000_300_000).expect("5m");
    assert!(!scheduler.is_due("tenant:acme", t_plus_5m));

    let t_plus_10m = Timestamp::from_unix_millis(1_700_000_600_000).expect("10m");
    assert!(scheduler.is_due("tenant:acme", t_plus_10m));

    // Sign and JSON-roundtrip anchor.
    let anchor = AuditAnchor::sign("tenant:acme", 42, head_hash, t0, "gw-key-1", &signing)
        .expect("sign anchor");
    anchor.verify_signature(&verifying).expect("verify sig");

    let json = anchor.to_json_string();
    let parsed = AuditAnchor::from_json_str(&json).expect("parse anchor");
    assert_eq!(parsed, anchor);

    // Emit to File, Syslog (RFC 5424), and S3-compatible sinks.
    let temp = TempTestDir::create("gap-audit-anchor");
    let anchor_file = temp.0.join("anchors.ndjson");
    let file_sink = FileAnchorSink::new(&anchor_file);
    assert_eq!(file_sink.sink_kind(), "file");
    file_sink.emit_anchor(&anchor).expect("file emit");
    let file_contents = fs::read_to_string(file_sink.path()).expect("read anchor file");
    assert!(file_contents.contains("\"chain_id\":\"tenant:acme\""));

    let syslog_sink = SyslogAnchorSink::new("gw-edge-01", InMemorySyslogTransport::new());
    assert_eq!(syslog_sink.sink_kind(), "syslog");
    syslog_sink.emit_anchor(&anchor).expect("syslog emit");
    let syslog_lines = syslog_sink.transport().lines();
    assert_eq!(syslog_lines.len(), 1);
    assert!(syslog_lines[0].starts_with("<134>1 "));
    assert!(syslog_lines[0].contains("chain=\"tenant:acme\""));
    assert!(syslog_lines[0].contains("seq=\"42\""));

    let s3_sink = S3CompatibleAnchorSink::new(
        "gap-audit-worm",
        "prod/anchors",
        InMemoryObjectBucket::new(),
    );
    assert_eq!(s3_sink.sink_kind(), "s3");
    s3_sink.emit_anchor(&anchor).expect("s3 emit");
    let objs = s3_sink.transport().objects();
    assert_eq!(objs.len(), 1);
    assert!(
        objs[0]
            .object_key
            .starts_with("prod/anchors/tenant/acme/00000000000000000042-")
    );
    assert_eq!(objs[0].sha256_hex, hex_encode(&sha256(&objs[0].body)));

    // Truncation / hash rewrite detection against anchor (`TM-17`).
    assert_eq!(
        verify_chain_against_anchor(&anchor, &verifying, "tenant:acme", 50, Some(head_hash)),
        AnchorVerifyStatus::MatchesAnchor
    );
    assert_eq!(
        verify_chain_against_anchor(&anchor, &verifying, "tenant:acme", 41, None),
        AnchorVerifyStatus::Truncated {
            anchor_seq: 42,
            observed_head_seq: 41,
        }
    );
    assert_eq!(
        verify_chain_against_anchor(&anchor, &verifying, "tenant:acme", 42, Some([0xFF; 32])),
        AnchorVerifyStatus::HashRewritten { anchor_seq: 42 }
    );

    // Wrong key rejects forged anchor.
    let other_verifying = Ed25519SigningKey::from_seed([0x99u8; 32])
        .expect("other")
        .verifying_key()
        .expect("vk");
    assert!(matches!(
        verify_chain_against_anchor(
            &anchor,
            &other_verifying,
            "tenant:acme",
            42,
            Some(head_hash)
        ),
        AnchorVerifyStatus::SignatureInvalid(_)
    ));
}

// spec: SEC-093, SEC-092
#[test]
fn audit_prov_jsonld_export_maps_activities_agents_delegation_and_entities() {
    let ts1 = Timestamp::from_unix_millis(1_700_000_001_000).expect("ts1");
    let ts2 = Timestamp::from_unix_millis(1_700_000_002_000).expect("ts2");
    let records = vec![
        ProvAuditRecord {
            chain_id: "tenant:acme".to_owned(),
            seq: 1,
            ts: ts1,
            actor_chain: vec!["agent:planner".to_owned(), "user:alice".to_owned()],
            action: "execute.getOrder".to_owned(),
            resource: "crm.Order/101".to_owned(),
            decision: "ALLOW".to_owned(),
            entity_hash_hex: hex_encode(&blake3_hash(b"order-101")),
            record_hash_hex: hex_encode(&blake3_hash(b"rec-1")),
        },
        ProvAuditRecord {
            chain_id: "tenant:acme".to_owned(),
            seq: 2,
            ts: ts2,
            actor_chain: vec!["agent:planner".to_owned(), "user:alice".to_owned()],
            action: "mutate.refundOrder".to_owned(),
            resource: "crm.Order/101".to_owned(),
            decision: "ALLOW".to_owned(),
            entity_hash_hex: hex_encode(&blake3_hash(b"refund-101")),
            record_hash_hex: hex_encode(&blake3_hash(b"rec-2")),
        },
    ];

    let jsonld = export_prov_jsonld(&records);
    let parsed = JsonValue::parse(&jsonld).expect("valid PROV-O JSON-LD");
    let ctx = parsed.get("@context").expect("@context");
    assert_eq!(ctx.get_str("prov"), Some("http://www.w3.org/ns/prov#"));
    assert_eq!(ctx.get_str("gap"), Some("https://gap.protocol/ns/audit#"));

    let graph = parsed
        .get("@graph")
        .and_then(JsonValue::as_array)
        .expect("@graph array");
    let activity_count = graph
        .iter()
        .filter(|n| n.get_str("@type") == Some("prov:Activity"))
        .count();
    let entity_count = graph
        .iter()
        .filter(|n| n.get_str("@type") == Some("prov:Entity"))
        .count();
    let delegated_agents = graph
        .iter()
        .filter(|n| {
            n.get_str("@type") == Some("prov:Agent")
                && n.get("prov:actedOnBehalfOf").and_then(|d| d.get_str("@id"))
                    == Some("urn:gap:agent:user:alice")
        })
        .count();

    assert_eq!(activity_count, 2);
    assert_eq!(entity_count, 2);
    assert_eq!(delegated_agents, 1);
}

fn sample_hex(byte: u8) -> String {
    hex_encode(&[byte; 32])
}

fn sample_unsigned_receipt(
    snapshot_gen: u64,
    policy_ver_u64: u64,
    audit_seq: u64,
    anchor_proof: Option<AnchorProof>,
) -> UnsignedExecutionReceipt {
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let salt = [0x55_u8; 32];
    let chain_comm = hex_encode(&compute_chain_commitment(&salt, "tenant:acme"));
    UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:01934f1a-7c10-7000-8000-000000000001".to_owned(),
            audit_chain_commitment: chain_comm,
            request_id: "01934f1a-7c10-7000-8000-000000000001".to_owned(),
            snapshot_generation: snapshot_gen,
            branch_set_hash: sample_hex(0x11),
            plan_hash: sample_hex(0x22),
            policy_version_u64: policy_ver_u64,
            policy_version_hex: sample_hex(0x33),
            decision: ReceiptDecision::Allow,
            actor_chain: vec![
                "agent:planner-1".to_owned(),
                pseudonymize_actor_id(ActorPrincipalKind::Human, "alice@example.com", &salt),
            ],
            approval_proof_ref: None,
            branches: vec![
                ReceiptBranchBinding {
                    branch_uid: "01930000-0000-7000-8000-000000000002".to_owned(),
                    branch_id: "zeta_shop".to_owned(),
                    trust_tier: "T2".to_owned(),
                    spec_hash: sample_hex(0x41),
                    pinned_desc_hash: sample_hex(0x42),
                    operation_id: "zeta_shop.list".to_owned(),
                    operation_desc_hash: sample_hex(0x43),
                },
                ReceiptBranchBinding {
                    branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                    branch_id: "alpha_shop".to_owned(),
                    trust_tier: "T0".to_owned(),
                    spec_hash: sample_hex(0x51),
                    pinned_desc_hash: sample_hex(0x52),
                    operation_id: "alpha_shop.get".to_owned(),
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
            audit_record_hash: sample_hex(0x72),
            anchor_proof,
            sub_receipts: None,
        },
    }
}

// spec: REC-004, REC-008
#[test]
fn audit_anchor_v2_sign_verify_pseudonymous_and_dual_case_parse() {
    let sk = Ed25519SigningKey::from_seed([0x31_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_600_000).expect("ts");
    let salt = [0x99_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");

    let leaves: Vec<[u8; 32]> = (0..5_u8).map(|i| blake3_hash(&[i + 1])).collect();
    let (root, inclusion) = build_merkle_inclusion(&leaves, 2).expect("merkle");
    let anchor = AuditAnchorV2::sign(
        ts,
        chain_comm,
        None, // pseudonymous_chain_id = true
        root,
        90_001,
        leaves[4],
        90_005,
        "gw-ed25519-2026-11",
        &sk,
    )
    .expect("sign anchor v2");

    anchor.verify_signature(&vk).expect("verify v2");
    let camel_json = anchor.to_json_string_camel().expect("camel json");
    assert!(camel_json.contains("\"chainId\":null"));
    assert!(camel_json.contains("\"epochStartSeq\":\"90001\""));
    assert_eq!(
        AuditAnchorV2::from_json_str(&camel_json).expect("parse camel"),
        anchor
    );

    let snake_json = anchor.to_json_string_snake().expect("snake json");
    assert!(snake_json.contains("\"chain_id\":null"));
    assert_eq!(
        AuditAnchorV2::from_json_str(&snake_json).expect("parse snake"),
        anchor
    );

    let proof = AnchorProof::new(anchor, inclusion);
    proof
        .verify(&vk, &chain_comm, 90_003, &leaves[2])
        .expect("anchor proof valid");
    assert!(proof.verify(&vk, &chain_comm, 90_004, &leaves[2]).is_err());
}

// spec: REC-001, REC-002, REC-003, REC-009, REC-010
#[test]
fn execution_receipt_eddsa_jcs_2022_u64_strings_and_tamper_detection() {
    let sk = Ed25519SigningKey::from_seed([0x77_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let unsigned = sample_unsigned_receipt(9_007_199_254_740_993, u64::MAX, 42, None);
    let signed = sign_execution_receipt(
        unsigned,
        &sk,
        "did:web:gateway.example.com#gw-ed25519-2026-11",
        ts,
        None,
    )
    .expect("sign receipt");

    assert_eq!(
        signed.types,
        vec!["VerifiableCredential", "GapExecutionReceipt"]
    );
    assert!(signed.proof.proof_value.starts_with('z'));
    // Branches sorted deterministically by (branchId, operationId).
    assert_eq!(
        signed.credential_subject.branches[0].branch_id,
        "alpha_shop"
    );
    assert_eq!(signed.credential_subject.branches[1].branch_id, "zeta_shop");

    let json_str = signed.to_json_string().expect("serialize receipt");
    assert!(json_str.contains("\"snapshotGeneration\":\"9007199254740993\""));
    assert!(json_str.contains("\"policyVersionU64\":\"18446744073709551615\""));
    assert!(json_str.contains("\"validFrom\":"));
    assert!(!json_str.contains("issuanceDate"));
    assert!(!json_str.contains("determining_policies"));

    let verified = verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
        .expect("verify receipt");
    assert!(!verified.anchor_verified);

    // 1-bit tamper on resultHash must fail with VerificationFailed.
    let tampered_hash = json_str.replacen(&sample_hex(0x62), &sample_hex(0x63), 1);
    let err = verify_execution_receipt_json(&tampered_hash, &vk, &ReceiptVerifyOptions::default())
        .expect_err("tampered resultHash");
    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // Numeric u64 field must be rejected even if re-signed or modified.
    let numeric_u64 = json_str.replacen("\"9007199254740993\"", "9007199254740993", 1);
    let err_num =
        verify_execution_receipt_json(&numeric_u64, &vk, &ReceiptVerifyOptions::default())
            .expect_err("numeric u64");
    assert_eq!(err_num.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // Wrong verifying key must fail.
    let other_vk = Ed25519SigningKey::from_seed([0x88_u8; 32])
        .expect("sk2")
        .verifying_key()
        .expect("vk2");
    let err_vk =
        verify_execution_receipt_json(&json_str, &other_vk, &ReceiptVerifyOptions::default())
            .expect_err("wrong vk");
    assert_eq!(err_vk.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // Malformed JSON yields ParseError.
    let err_parse = verify_execution_receipt_json("{bad", &vk, &ReceiptVerifyOptions::default())
        .expect_err("bad json");
    assert_eq!(err_parse.kind, ReceiptVerifyErrorKind::ParseError);
}

// spec: REC-004, REC-010
#[test]
fn execution_receipt_require_anchor_and_expected_hashes() {
    let sk = Ed25519SigningKey::from_seed([0x21_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let salt = [0x55_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");
    let leaves: Vec<[u8; 32]> = (0..4_u8)
        .map(|i| {
            if i == 2 {
                [0x72_u8; 32]
            } else {
                blake3_hash(&[i])
            }
        })
        .collect();
    let (root, inclusion) = build_merkle_inclusion(&leaves, 2).expect("inc");
    let anchor = AuditAnchorV2::sign(ts, chain_comm, None, root, 10, leaves[3], 13, "gw-k1", &sk)
        .expect("anchor");
    let proof = AnchorProof::new(anchor.clone(), inclusion);
    let unsigned = sample_unsigned_receipt(1, 2, 12, Some(proof));
    let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#gw-k1", ts, None).expect("sign");
    let json_str = signed.to_json_string().expect("json");

    // require_anchor without external anchor must fail.
    let err_missing = verify_execution_receipt_json(
        &json_str,
        &vk,
        &ReceiptVerifyOptions {
            require_anchor: true,
            ..ReceiptVerifyOptions::default()
        },
    )
    .expect_err("require_anchor without anchor");
    assert_eq!(err_missing.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // With external anchor + matching spec/policy hashes, succeeds.
    let ok = verify_execution_receipt_json(
        &json_str,
        &vk,
        &ReceiptVerifyOptions {
            anchor: Some(anchor),
            require_anchor: true,
            expected_spec_hash: Some(sample_hex(0x41)),
            expected_policy_version: Some(sample_hex(0x33)),
            allow_base64url_multibase: false,
        },
    )
    .expect("valid anchored receipt");
    assert!(ok.anchor_verified);
}

// spec: REC-005, REC-007, SEC-023, SEC-041
#[test]
fn execution_receipt_redacts_secrets_blocks_determining_policies_and_builds_pending_receipt() {
    use crate::vault::Redactor;
    use crate::vault::secret::SecretString;

    let sk = Ed25519SigningKey::from_seed([0x33_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = Redactor::new();
    let canary = "gap_canary_client_secret_987654";
    redactor.register_secret(&SecretString::new(canary.to_owned()));

    let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
    unsigned.issuer = format!("did:web:gw.example/{canary}");
    unsigned.credential_subject.actor_chain = vec![
        "agent:planner".to_owned(),
        "alice.confidential@example.com".to_owned(),
    ];
    let signed =
        sign_execution_receipt(unsigned, &sk, "did:web:gw.example#k1", ts, Some(&redactor))
            .expect("sign redacted");
    let json_str = signed.to_json_string().expect("json");
    assert!(!json_str.contains(canary));
    assert!(!json_str.contains("alice.confidential@example.com"));
    assert!(!json_str.contains("determining_policies"));
    assert!(
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default()).is_ok()
    );

    // Injecting `determining_policies` into receipt JSON must fail verification (`SEC-023`).
    let mut val = JsonValue::parse(&json_str).expect("parse");
    if let JsonValue::Object(ref mut map) = val
        && let Some(JsonValue::Object(subj)) = map.get_mut("credentialSubject")
    {
        subj.insert(
            "determining_policies".to_owned(),
            JsonValue::Array(vec![JsonValue::String("forbid-secret".to_owned())]),
        );
    }
    let poisoned = to_rfc8785_jcs(&val).expect("jcs");
    let err_oracle =
        verify_execution_receipt_json(&poisoned, &vk, &ReceiptVerifyOptions::default())
            .expect_err("oracle rejected");
    assert_eq!(err_oracle.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // PendingReceipt (`REC-007`)
    let pending = PendingReceipt::new(
        "01934f1a-7c80-7a10-9c22-44118822aabb",
        "req-1",
        sample_hex(0x22),
        "urn:gap:receipt:01934f1a-7c80-7a10-9c22-44118822aabb",
        Some("task-1".to_owned()),
    )
    .expect("pending receipt");
    let pjson = pending.to_json_string().expect("pending json");
    assert!(pjson.contains("\"receiptStatus\":\"PENDING\""));
    assert!(pjson.contains("\"planHash\":"));
}

fn sign_raw_vc_json_with_secret_payload(
    sk: &Ed25519SigningKey,
    request_id: &str,
    actor_chain: Vec<&str>,
    decided_by: Option<&str>,
) -> String {
    use std::collections::BTreeMap;

    let context = default_receipt_context();
    let mut subj = BTreeMap::new();
    subj.insert(
        "id".to_owned(),
        JsonValue::String("urn:gap:exec:probe-raw-1".to_owned()),
    );
    subj.insert(
        "auditChainCommitment".to_owned(),
        JsonValue::String(sample_hex(0x10)),
    );
    subj.insert(
        "requestId".to_owned(),
        JsonValue::String(request_id.to_owned()),
    );
    subj.insert(
        "snapshotGeneration".to_owned(),
        JsonValue::String("1".to_owned()),
    );
    subj.insert(
        "branchSetHash".to_owned(),
        JsonValue::String(sample_hex(0x11)),
    );
    subj.insert("planHash".to_owned(), JsonValue::String(sample_hex(0x22)));
    subj.insert(
        "policyVersionU64".to_owned(),
        JsonValue::String("2".to_owned()),
    );
    subj.insert(
        "policyVersionHex".to_owned(),
        JsonValue::String(sample_hex(0x33)),
    );
    subj.insert("decision".to_owned(), JsonValue::String("ALLOW".to_owned()));
    subj.insert(
        "actorChain".to_owned(),
        JsonValue::Array(
            actor_chain
                .into_iter()
                .map(|s| JsonValue::String(s.to_owned()))
                .collect(),
        ),
    );
    subj.insert(
        "approvalProofRef".to_owned(),
        match decided_by {
            None => JsonValue::Null,
            Some(who) => {
                let mut appr = BTreeMap::new();
                appr.insert(
                    "approvalId".to_owned(),
                    JsonValue::String("apr-1".to_owned()),
                );
                appr.insert("decidedBy".to_owned(), JsonValue::String(who.to_owned()));
                appr.insert(
                    "decidedAt".to_owned(),
                    JsonValue::String("2026-11-21T13:00:00Z".to_owned()),
                );
                appr.insert(
                    "approvalSignatureHash".to_owned(),
                    JsonValue::String(sample_hex(0x44)),
                );
                JsonValue::Object(appr)
            }
        },
    );

    let mut br = BTreeMap::new();
    br.insert(
        "branchUid".to_owned(),
        JsonValue::String("01930000-0000-7000-8000-000000000001".to_owned()),
    );
    br.insert("branchId".to_owned(), JsonValue::String("shop".to_owned()));
    br.insert("trustTier".to_owned(), JsonValue::String("T1".to_owned()));
    br.insert("specHash".to_owned(), JsonValue::String(sample_hex(0x51)));
    br.insert(
        "pinnedDescHash".to_owned(),
        JsonValue::String(sample_hex(0x52)),
    );
    br.insert(
        "operationId".to_owned(),
        JsonValue::String("shop.get".to_owned()),
    );
    br.insert(
        "operationDescHash".to_owned(),
        JsonValue::String(sample_hex(0x53)),
    );
    subj.insert(
        "branches".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(br)]),
    );
    subj.insert("argsHash".to_owned(), JsonValue::String(sample_hex(0x61)));
    subj.insert("resultHash".to_owned(), JsonValue::String(sample_hex(0x62)));
    subj.insert("auditSeq".to_owned(), JsonValue::String("1".to_owned()));
    subj.insert(
        "auditPrevHash".to_owned(),
        JsonValue::String(sample_hex(0x71)),
    );
    subj.insert(
        "auditRecordHash".to_owned(),
        JsonValue::String(sample_hex(0x72)),
    );

    let mut unsecured = BTreeMap::new();
    unsecured.insert("@context".to_owned(), context.clone());
    unsecured.insert(
        "id".to_owned(),
        JsonValue::String("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
    );
    unsecured.insert(
        "type".to_owned(),
        JsonValue::Array(vec![
            JsonValue::String(VC_TYPE.to_owned()),
            JsonValue::String(GAP_RECEIPT_TYPE.to_owned()),
        ]),
    );
    unsecured.insert(
        "issuer".to_owned(),
        JsonValue::String("did:web:gateway.example.com".to_owned()),
    );
    unsecured.insert(
        "validFrom".to_owned(),
        JsonValue::String("2026-11-21T13:00:00Z".to_owned()),
    );
    unsecured.insert("credentialSubject".to_owned(), JsonValue::Object(subj));
    let unsecured_doc = JsonValue::Object(unsecured.clone());

    let mut proof_opts = BTreeMap::new();
    proof_opts.insert(
        "type".to_owned(),
        JsonValue::String(DATA_INTEGRITY_TYPE.to_owned()),
    );
    proof_opts.insert(
        "cryptosuite".to_owned(),
        JsonValue::String(EDDSA_JCS_2022_CRYPTOSUITE.to_owned()),
    );
    proof_opts.insert(
        "created".to_owned(),
        JsonValue::String("2026-11-21T13:00:00Z".to_owned()),
    );
    proof_opts.insert(
        "verificationMethod".to_owned(),
        JsonValue::String("did:web:gateway.example.com#k1".to_owned()),
    );
    proof_opts.insert(
        "proofPurpose".to_owned(),
        JsonValue::String(ASSERTION_METHOD_PURPOSE.to_owned()),
    );
    proof_opts.insert("@context".to_owned(), context);

    let signing_input =
        eddsa_jcs_2022_signing_input(&unsecured_doc, &JsonValue::Object(proof_opts.clone()))
            .expect("signing input");
    let sig = sk.sign(&signing_input).expect("sign");

    proof_opts.remove("@context");
    proof_opts.insert(
        "proofValue".to_owned(),
        JsonValue::String(multibase_b58_encode(&sig)),
    );
    unsecured.insert("proof".to_owned(), JsonValue::Object(proof_opts));
    to_rfc8785_jcs(&JsonValue::Object(unsecured)).expect("jcs")
}

// spec: REC-005, SEC-041
#[test]
fn execution_receipt_bearer_redaction_roundtrip_and_raw_bearer_rejection() {
    let sk = Ed25519SigningKey::from_seed([0x44_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    // Signing input containing Bearer token must scrub secret and pass verifier self-roundtrip.
    let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
    unsigned.credential_subject.request_id = "req-Bearer supersecretbearer123-end".to_owned();
    let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None).expect("sign");
    let json_str = signed.to_json_string().expect("json");
    assert!(!json_str.contains("supersecretbearer123"));
    assert!(json_str.contains("Bearer ***"));
    let verified = verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
        .expect("redacted Bearer *** must verify");
    assert!(!verified.anchor_verified);

    // Unredacted Bearer token in signed VC JSON must be rejected at verify time.
    let raw_bearer_vc = sign_raw_vc_json_with_secret_payload(
        &sk,
        "Bearer mysecret123",
        vec!["agent:planner-1"],
        None,
    );
    let err_raw =
        verify_execution_receipt_json(&raw_bearer_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err("raw Bearer token must be rejected");
    assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

    // Partially redacted Bearer ***rawsecret must also be rejected.
    let sneaky_bearer_vc = sign_raw_vc_json_with_secret_payload(
        &sk,
        "Bearer ***mysecret123",
        vec!["agent:planner-1"],
        None,
    );
    let err_sneaky =
        verify_execution_receipt_json(&sneaky_bearer_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err("sneaky Bearer ***secret must be rejected");
    assert_eq!(err_sneaky.kind, ReceiptVerifyErrorKind::VerificationFailed);
}

// spec: REC-005, SEC-041
#[test]
fn execution_receipt_scrubs_and_rejects_embedded_jwts_pem_and_url_userinfo() {
    let sk = Ed25519SigningKey::from_seed([0x45_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let prefixed_jwt = "tok=eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
    let eya_jwt = "req-eyJhbGciOiJub25lIn0.eyAiMSI6MX0.c2lnbmF0dXJl";
    let url_userinfo = "https://admin:hunter2@db.internal/x";
    let pgp_pem = "prefix -----BEGIN PGP PRIVATE KEY BLOCK-----\nmQENBFtest\n-----END PGP PRIVATE KEY BLOCK----- suffix";

    // Sign-time scrubbing for every pattern + successful verify roundtrip.
    for (label, raw) in [
        ("prefixed_jwt", prefixed_jwt),
        ("eya_jwt", eya_jwt),
        ("url_userinfo", url_userinfo),
        ("pgp_pem", pgp_pem),
    ] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed =
            sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None).expect("sign");
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains("c2lnbmF0dXJl")
                && !json_str.contains("hunter2")
                && !json_str.contains("PGP PRIVATE KEY"),
            "secret leaked on sign for {label}: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("redacted {label} failed verify: {e}"));
    }

    // Verify-time strict rejection for unredacted raw payloads.
    for (label, raw) in [
        ("prefixed_jwt", prefixed_jwt),
        ("eya_jwt", eya_jwt),
        ("url_userinfo", url_userinfo),
        ("pgp_pem", pgp_pem),
    ] {
        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        let Err(err) =
            verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
        else {
            panic!("expected rejection for raw {label}");
        };
        assert_eq!(
            err.kind,
            ReceiptVerifyErrorKind::VerificationFailed,
            "expected VerificationFailed for raw {label}"
        );
    }

    // Verify redacted URL userinfo (`https://***@...`) and redacted email (`***@***`) are accepted.
    let mut redacted_url_unsigned = sample_unsigned_receipt(1, 2, 1, None);
    redacted_url_unsigned.credential_subject.request_id = "https://***@db.internal/x".to_owned();
    let redacted_url_signed =
        sign_execution_receipt(redacted_url_unsigned, &sk, "did:web:gw#k1", ts, None)
            .expect("sign redacted url");
    verify_execution_receipt_json(
        &redacted_url_signed.to_json_string().expect("json"),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("redacted URL userinfo https://***@... must verify");

    let mut redacted_email_unsigned = sample_unsigned_receipt(1, 2, 1, None);
    redacted_email_unsigned.credential_subject.request_id = "***@***".to_owned();
    let redacted_email_signed =
        sign_execution_receipt(redacted_email_unsigned, &sk, "did:web:gw#k1", ts, None)
            .expect("sign redacted email");
    verify_execution_receipt_json(
        &redacted_email_signed.to_json_string().expect("json"),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("redacted email ***@*** must verify");

    // Verify bare "urn:uuid:" without suffix and oversized proofValue (>128 chars) are rejected.
    let mut bare_id_unsigned = sample_unsigned_receipt(1, 2, 1, None);
    bare_id_unsigned.id = Some("urn:uuid:".to_owned());
    assert!(sign_execution_receipt(bare_id_unsigned, &sk, "did:web:gw#k1", ts, None).is_err());

    let valid_signed = sign_execution_receipt(
        sample_unsigned_receipt(1, 2, 1, None),
        &sk,
        "did:web:gw#k1",
        ts,
        None,
    )
    .expect("sign");
    let mut oversized_val =
        JsonValue::parse(&valid_signed.to_json_string().expect("json")).expect("parse");
    if let JsonValue::Object(ref mut map) = oversized_val
        && let Some(JsonValue::Object(proof_obj)) = map.get_mut("proof")
    {
        proof_obj.insert(
            "proofValue".to_owned(),
            JsonValue::String(format!("z{}", "1".repeat(200))),
        );
    }
    let oversized_json = to_rfc8785_jcs(&oversized_val).expect("jcs");
    let Err(err_oversized) =
        verify_execution_receipt_json(&oversized_json, &vk, &ReceiptVerifyOptions::default())
    else {
        panic!("oversized proofValue must be rejected");
    };
    assert_eq!(
        err_oversized.kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );
}

// spec: REC-005, SEC-041
#[test]
fn execution_receipt_pseudonymizes_and_rejects_space_and_dotless_emails() {
    let sk = Ed25519SigningKey::from_seed([0x46_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    // Sign-time pseudonymization in actorChain, decidedBy, and scrubbing in general metadata.
    let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
    unsigned.credential_subject.request_id = "req alice@example.com".to_owned();
    unsigned.credential_subject.actor_chain = vec![
        "user alice@example.com".to_owned(),
        "alice@localhost".to_owned(),
    ];
    unsigned.credential_subject.approval_proof_ref = Some(ApprovalProofRef {
        approval_id: "apr-1".to_owned(),
        decided_by: "user bob@localhost".to_owned(),
        decided_at: "2026-11-21T13:00:00Z".to_owned(),
        approval_signature_hash: sample_hex(0x44),
    });

    let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None).expect("sign");
    for actor in &signed.credential_subject.actor_chain {
        assert!(actor.starts_with("human:sha256:"));
    }
    let appr = signed
        .credential_subject
        .approval_proof_ref
        .as_ref()
        .expect("appr");
    assert!(appr.decided_by.starts_with("human:sha256:"));

    let json_str = signed.to_json_string().expect("json");
    assert!(!json_str.contains("alice@example.com"));
    assert!(!json_str.contains("alice@localhost"));
    assert!(!json_str.contains("bob@localhost"));
    verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
        .expect("pseudonymized receipt must verify");

    // Verify-time rejection across actorChain, decidedBy, and general metadata.
    let raw_actor_space =
        sign_raw_vc_json_with_secret_payload(&sk, "req-ok", vec!["user alice@example.com"], None);
    assert_eq!(
        verify_execution_receipt_json(&raw_actor_space, &vk, &ReceiptVerifyOptions::default())
            .expect_err("space email in actorChain rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    let raw_actor_local =
        sign_raw_vc_json_with_secret_payload(&sk, "req-ok", vec!["alice@localhost"], None);
    assert_eq!(
        verify_execution_receipt_json(&raw_actor_local, &vk, &ReceiptVerifyOptions::default())
            .expect_err("localhost email in actorChain rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    let raw_decided_by = sign_raw_vc_json_with_secret_payload(
        &sk,
        "req-ok",
        vec!["agent:planner-1"],
        Some("user bob@localhost"),
    );
    assert_eq!(
        verify_execution_receipt_json(&raw_decided_by, &vk, &ReceiptVerifyOptions::default())
            .expect_err("space/localhost email in decidedBy rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    let raw_meta_email = sign_raw_vc_json_with_secret_payload(
        &sk,
        "user alice@example.com",
        vec!["agent:planner-1"],
        None,
    );
    assert_eq!(
        verify_execution_receipt_json(&raw_meta_email, &vk, &ReceiptVerifyOptions::default())
            .expect_err("email in metadata rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );
}

// spec: REC-005, SEC-041
#[test]
fn execution_receipt_iteration3_bearer_ws_quoted_pem_and_eya_header_jwt_parity() {
    let sk = Ed25519SigningKey::from_seed([0x47_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    // 1. "bearer\tsecret" roundtrip (scrubs to "bearer\t***", passes verify) and raw rejection.
    let mut unsigned_tab = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_tab.credential_subject.request_id = "bearer\tsecret".to_owned();
    let signed_tab =
        sign_execution_receipt(unsigned_tab, &sk, "did:web:gw#k1", ts, None).expect("sign tab");
    assert_eq!(signed_tab.credential_subject.request_id, "bearer\t***");
    let json_tab = signed_tab.to_json_string().expect("json tab");
    assert!(!json_tab.contains("secret"));
    verify_execution_receipt_json(&json_tab, &vk, &ReceiptVerifyOptions::default())
        .expect("scrubbed bearer\\t*** must verify");

    let raw_tab_vc =
        sign_raw_vc_json_with_secret_payload(&sk, "bearer\tsecret", vec!["agent:planner-1"], None);
    assert_eq!(
        verify_execution_receipt_json(&raw_tab_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err("raw bearer\\tsecret rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // 2. "Authorization:\tBEARER\tsecret" roundtrip (must scrub "secret" before KV scrub).
    let mut unsigned_auth_tab = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_auth_tab.credential_subject.request_id = "Authorization:\tBEARER\tsecret".to_owned();
    let signed_auth_tab = sign_execution_receipt(unsigned_auth_tab, &sk, "did:web:gw#k1", ts, None)
        .expect("sign auth tab");
    let json_auth_tab = signed_auth_tab.to_json_string().expect("json auth tab");
    assert!(
        !json_auth_tab.contains("secret"),
        "Authorization:\\tBEARER\\tsecret leaked: {json_auth_tab}"
    );
    verify_execution_receipt_json(&json_auth_tab, &vk, &ReceiptVerifyOptions::default())
        .expect("scrubbed Authorization:\\tBEARER\\t*** must verify");

    let raw_auth_tab_vc = sign_raw_vc_json_with_secret_payload(
        &sk,
        "Authorization:\tBEARER\tsecret",
        vec!["agent:planner-1"],
        None,
    );
    assert_eq!(
        verify_execution_receipt_json(&raw_auth_tab_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err("raw Authorization:\\tBEARER\\tsecret rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // Also confirm PendingReceipt scrubs "Authorization:\tBEARER\tsecret" and "bearer\tsecret".
    let pending = PendingReceipt::new(
        "bearer\tsecret",
        "Authorization:\tBEARER\tsecret",
        sample_hex(0x22),
        "urn:gap:receipt:1",
        None,
    )
    .expect("pending");
    let pending_json = pending.to_json_string().expect("pending json");
    assert!(!pending_json.contains("secret"));

    // 3. Quoted and newline Bearer tokens: sign-time scrub + roundtrip AND raw verify rejection.
    for (label, raw) in [
        ("quoted_double", "Bearer \"mysecret\""),
        ("quoted_single", "Bearer 'mysecret'"),
        ("quoted_tab", "Bearer\t\"mysecret\""),
        ("newline", "Bearer\nmysecret"),
    ] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed =
            sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None).expect("sign");
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains("mysecret"),
            "bearer secret leaked for {label}: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        assert_eq!(
            verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("raw {label} must be rejected"))
                .kind,
            ReceiptVerifyErrorKind::VerificationFailed
        );
    }

    // Quoted redacted Bearer "***" is accepted, while quoted Bearer "***mysecret" is rejected.
    let mut unsigned_quoted_ok = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_quoted_ok.credential_subject.request_id = "Bearer \"***\"".to_owned();
    let signed_quoted_ok =
        sign_execution_receipt(unsigned_quoted_ok, &sk, "did:web:gw#k1", ts, None).expect("sign");
    verify_execution_receipt_json(
        &signed_quoted_ok.to_json_string().expect("json"),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("Bearer \"***\" must verify");

    let raw_sneaky_quoted = sign_raw_vc_json_with_secret_payload(
        &sk,
        "Bearer \"***mysecret\"",
        vec!["agent:planner-1"],
        None,
    );
    assert_eq!(
        verify_execution_receipt_json(&raw_sneaky_quoted, &vk, &ReceiptVerifyOptions::default())
            .expect_err("Bearer \"***mysecret\" must be rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // 4. Hyphenated & lowercase PEM labels: sign-time scrub + roundtrip AND raw verify rejection.
    let age_pem =
        "-----BEGIN AGE-SECRET-KEY-----\nAGE-SECRET-KEY-1TEST\n-----END AGE-SECRET-KEY-----";
    let lower_pem = "-----BEGIN pgp private key-----\nABCDEF\n-----END pgp private key-----";
    for (label, raw) in [("age_pem", age_pem), ("lower_pem", lower_pem)] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed =
            sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None).expect("sign");
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains("BEGIN")
                && !json_str.contains("AGE-SECRET-KEY-1TEST")
                && !json_str.contains("ABCDEF"),
            "PEM secret leaked for {label}: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        assert_eq!(
            verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("raw {label} must be rejected"))
                .kind,
            ReceiptVerifyErrorKind::VerificationFailed
        );
    }

    // 5. eyA-header JWT: sign-time scrub + roundtrip AND raw verify rejection.
    let eya_header_jwt = "eyAiYWxnIjoiSFMyNTYifQ.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
    let mut unsigned_jwt = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_jwt.credential_subject.request_id = eya_header_jwt.to_owned();
    let signed_jwt =
        sign_execution_receipt(unsigned_jwt, &sk, "did:web:gw#k1", ts, None).expect("sign jwt");
    let json_jwt = signed_jwt.to_json_string().expect("json jwt");
    assert!(!json_jwt.contains("c2lnbmF0dXJl"));
    verify_execution_receipt_json(&json_jwt, &vk, &ReceiptVerifyOptions::default())
        .expect("scrubbed eyA-header JWT must verify");

    let raw_jwt_vc =
        sign_raw_vc_json_with_secret_payload(&sk, eya_header_jwt, vec!["agent:planner-1"], None);
    assert_eq!(
        verify_execution_receipt_json(&raw_jwt_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err("raw eyA-header JWT must be rejected")
            .kind,
        ReceiptVerifyErrorKind::VerificationFailed
    );

    // Verify large repeated "eyJ" input does not trigger O(n^2) slowdown.
    let repeated_eyj = "eyJ".repeat(20_000);
    let mut unsigned_large = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_large.credential_subject.request_id = repeated_eyj;
    let signed_large =
        sign_execution_receipt(unsigned_large, &sk, "did:web:gw#k1", ts, None).expect("sign large");
    verify_execution_receipt_json(
        &signed_large.to_json_string().expect("json large"),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("non-JWT repeated eyJ must verify quickly");
}

// spec: REC-005, SEC-041, INV-15
#[test]
fn execution_receipt_scrubs_and_rejects_vtab_ff_nbsp_bearer_and_e30_ws_jwt() {
    let sk = Ed25519SigningKey::from_seed([0x48_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = crate::vault::Redactor::new();

    let cases = [
        (
            "bearer_tab",
            "req-Bearer\tsecret_tab_token",
            "secret_tab_token",
        ),
        (
            "bearer_vtab",
            "req-Bearer\x0Bsecret_vtab_token",
            "secret_vtab_token",
        ),
        (
            "bearer_ff",
            "req-Bearer\x0Csecret_ff_token",
            "secret_ff_token",
        ),
        (
            "bearer_nbsp",
            "req-Bearer\u{00A0}secret_nbsp_token",
            "secret_nbsp_token",
        ),
        (
            "jwt_e30",
            "req-eyJhbGciOiJIUzI1NiJ9.e30.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        (
            "jwt_ws_ih",
            "req-IHsiYWxnIjoiSFMyNTYifQ.IHsiaWQiOjF9.sig_ws_ih_canary",
            "sig_ws_ih_canary",
        ),
    ];

    for (label, raw, canary) in cases {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("sign failed for {label}: {e}"));
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains(canary),
            "{label}: canary `{canary}` leaked in signed receipt: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw {label} must be rejected at verify time"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: REC-005, REC-007, SEC-041, INV-15
#[test]
fn execution_receipt_and_pending_receipt_scrub_and_reject_jwe_padded_jwt_spaced_kv_bearer_pem() {
    let sk = Ed25519SigningKey::from_seed([0x49_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = crate::vault::Redactor::new();

    let cases = [
        (
            "dir_jwe",
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv1234.cipher1234.tag1234",
            &["eyJhbGciOiJkaXIi", "iv1234", "cipher1234", "tag1234"][..],
        ),
        (
            "five_seg_jwe_valid_b64",
            "eyJhbGciOiJSU0EtT0FFUCJ9.encKey12.iv1234.cipher1234.tag1234",
            &[
                "eyJhbGciOiJSU0EtT0FFUCJ9",
                "encKey12",
                "iv1234",
                "cipher1234",
                "tag1234",
            ],
        ),
        (
            "five_seg_jwe_9char",
            "eyJhbGciOiJSU0EtT0FFUCJ9.encKey123.iv1234.cipher1234.tag1234",
            &[
                "eyJhbGciOiJSU0EtT0FFUCJ9",
                "encKey123",
                "iv1234",
                "cipher1234",
                "tag1234",
            ],
        ),
        (
            "prefixed_padded_jwt",
            "v1_eyJ0eXAiOiJKV1QifQ==.eyJzdWIiOiIxIn0.c2ln",
            &["eyJ0eXAiOiJKV1QifQ==", "eyJzdWIiOiIxIn0", "c2ln"],
        ),
        (
            "json_kv_spaced_colon",
            "\"authorization\" : \"super-secret-value-123\"",
            &["super-secret-value-123"],
        ),
        (
            "quoted_bearer_space",
            "Bearer \"tok1 tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "lowercase_pem",
            "-----begin private key-----\nMIIBVQIBADAN\n-----end private key-----",
            &["begin private key", "MIIBVQIBADAN", "end private key"],
        ),
    ];

    for (label, raw, canaries) in cases {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("sign failed for {label}: {e}"));
        let json_str = signed.to_json_string().expect("json");
        for canary in canaries {
            assert!(
                !json_str.contains(canary),
                "{label}: canary `{canary}` leaked in signed receipt: {json_str}"
            );
        }
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw {label} must be rejected at verify time"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let pending = PendingReceipt::new(
            format!("rcp-{raw}"),
            format!("req-{raw}"),
            sample_hex(0x22),
            format!("urn:gap:receipt:{raw}"),
            Some(raw.to_owned()),
        )
        .unwrap_or_else(|e| panic!("PendingReceipt::new failed for {label}: {e}"));
        let pending_json = pending.to_json_string().expect("pending json");
        for canary in canaries {
            assert!(
                !pending_json.contains(canary),
                "{label}: PendingReceipt leaked `{canary}`: {pending_json}"
            );
        }
    }
}

// spec: REC-005, SEC-041, INV-15
#[test]
fn receipt_and_pending_receipt_scrub_and_reject_jwt_after_long_alnum_prefix() {
    let sk = Ed25519SigningKey::from_seed([0x83_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = crate::vault::Redactor::new();

    let jwt = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ.c2lnbmF0dXJlMTIz";
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    for (label, raw) in [
        ("70_A_jwt", format!("{}{jwt}", "A".repeat(70))),
        ("hex64_ident_jwt", format!("{hex64}req01{jwt}")),
    ] {
        let pending = PendingReceipt::new(
            format!("rcp-{raw}"),
            raw.clone(),
            sample_hex(0x22),
            format!("urn:gap:receipt:{raw}"),
            Some(raw.clone()),
        )
        .unwrap_or_else(|e| panic!("PendingReceipt::new failed for {label}: {e}"));
        let pending_json = pending.to_json_string().expect("pending json");
        for canary in [
            "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ",
            "c2lnbmF0dXJlMTIz",
        ] {
            assert!(
                !pending_json.contains(canary),
                "{label}: PendingReceipt leaked `{canary}`: {pending_json}"
            );
        }

        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.clone();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("sign failed for {label}: {e}"));
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains("c2lnbmF0dXJlMTIz"),
            "{label}: signed receipt leaked JWT: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw {label} must be rejected at verify time"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: REC-005, REC-010, SEC-041, INV-15
#[test]
fn verify_execution_receipt_json_rejects_raw_builtin_secret_patterns() {
    let sk = Ed25519SigningKey::from_seed([0x91_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = crate::vault::Redactor::new();

    for (label, secret) in [
        ("aws_akia", "AKIAIOSFODNN7EXAMPLE"),
        ("github_ghp", "ghp_1234567890abcdef1234567890abcdef"),
        ("openai_sk", "sk-proj_1234567890abcdef1234"),
        ("google_aiza", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt"),
        ("slack_xoxb", "xoxb-123456789012-1234567890123-abcdef"),
    ] {
        // sign_execution_receipt must scrub the builtin credential so the emitted receipt verifies.
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = secret.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("sign failed for {label}: {e}"));
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains(secret),
            "{label}: builtin secret leaked in signed receipt: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("scrubbed {label} failed verify: {e}"));

        // Any raw signed VC embedding the unredacted builtin credential must be rejected by verify.
        let raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, secret, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw builtin secret `{label}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: REC-005, SEC-041
#[test]
fn verify_execution_receipt_json_rejects_raw_credentials_in_object_keys() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x92_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let valid_signed = sign_execution_receipt(
        sample_unsigned_receipt(1, 2, 1, None),
        &sk,
        "did:web:gw#k1",
        ts,
        None,
    )
    .expect("sign base receipt");
    let base_val = JsonValue::parse(&valid_signed.to_json_string().expect("json")).expect("parse");

    for (label, secret_key) in [
        ("aws_key_top", "AKIAIOSFODNN7EXAMPLE"),
        ("github_key_nested", "ghp_1234567890abcdef1234567890abcdef"),
        ("url_userinfo_key", "https://alice:s3cr3t@db.internal/x"),
        ("bearer_key", "Bearer tok_secret_key_value"),
        ("kv_key", "api_key=supersecretvalue123"),
    ] {
        let mut doc_map = base_val.as_object().expect("root obj").clone();
        doc_map.remove("proof");
        if label.contains("nested") {
            let mut inner = BTreeMap::new();
            inner.insert(
                secret_key.to_owned(),
                JsonValue::String("benign_value".to_owned()),
            );
            doc_map.insert("extraMeta".to_owned(), JsonValue::Object(inner));
        } else {
            doc_map.insert(
                secret_key.to_owned(),
                JsonValue::String("benign_value".to_owned()),
            );
        }

        let unsecured = JsonValue::Object(doc_map.clone());
        let context = default_receipt_context();
        let mut proof_opts = BTreeMap::new();
        proof_opts.insert(
            "type".to_owned(),
            JsonValue::String("DataIntegrityProof".to_owned()),
        );
        proof_opts.insert(
            "cryptosuite".to_owned(),
            JsonValue::String("eddsa-jcs-2022".to_owned()),
        );
        proof_opts.insert(
            "created".to_owned(),
            JsonValue::String("2026-11-21T13:00:00Z".to_owned()),
        );
        proof_opts.insert(
            "verificationMethod".to_owned(),
            JsonValue::String("did:web:gw#k1".to_owned()),
        );
        proof_opts.insert(
            "proofPurpose".to_owned(),
            JsonValue::String("assertionMethod".to_owned()),
        );
        proof_opts.insert("@context".to_owned(), context);

        let opts_val = JsonValue::Object(proof_opts.clone());
        let signing_input =
            eddsa_jcs_2022_signing_input(&unsecured, &opts_val).expect("signing input");
        let sig = sk.sign(&signing_input).expect("sign");
        let mut proof_obj = proof_opts;
        proof_obj.remove("@context");
        proof_obj.insert(
            "proofValue".to_owned(),
            JsonValue::String(crate::audit::multibase_b58_encode(&sig)),
        );
        doc_map.insert("proof".to_owned(), JsonValue::Object(proof_obj));
        let forged_json = to_rfc8785_jcs(&JsonValue::Object(doc_map)).expect("jcs");

        let err =
            verify_execution_receipt_json(&forged_json, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("secret in key `{label}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: REC-005, SEC-023, SEC-041
#[test]
fn sign_execution_receipt_rejects_tainted_anchor_proof_consistently_with_verify() {
    use gap_core::error::ErrorCode;

    let sk = Ed25519SigningKey::from_seed([0x93_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let salt = [0x55_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");

    let leaves = [blake3_hash(b"leaf-0"), blake3_hash(b"leaf-1")];
    let (root, inclusion) = build_merkle_inclusion(&leaves, 0).expect("inclusion");

    // 1. Tainted chain_id / key_id cases (SEC-023 oracle, email PII, bearer/builtin secrets, registered secret).
    let custom_redactor = crate::vault::Redactor::new();
    custom_redactor.register_secret(&crate::vault::secret::SecretString::new(
        "custom_vault_secret_value_999".to_owned(),
    ));

    let bad_anchors = [
        (
            "oracle_chain_id",
            Some("chain:determining_policies:acme".to_owned()),
            "gw-k1".to_owned(),
        ),
        (
            "email_chain_id",
            Some("tenant:alice@example.com".to_owned()),
            "gw-k1".to_owned(),
        ),
        (
            "bearer_key_id",
            Some("tenant:acme".to_owned()),
            "Bearer sk_live_abcdefgh12345678".to_owned(),
        ),
        (
            "builtin_key_id",
            Some("tenant:acme".to_owned()),
            "AKIAIOSFODNN7EXAMPLE".to_owned(),
        ),
        ("oracle_key_id", None, "key-determining_policies".to_owned()),
        (
            "registered_secret_chain_id",
            Some("tenant:custom_vault_secret_value_999".to_owned()),
            "gw-k1".to_owned(),
        ),
    ];

    for (label, chain_id, key_id) in bad_anchors {
        let anchor =
            AuditAnchorV2::sign(ts, chain_comm, chain_id, root, 1, leaves[1], 2, key_id, &sk)
                .expect("sign anchor");
        let mut unsigned =
            sample_unsigned_receipt(1, 2, 1, Some(AnchorProof::new(anchor, inclusion.clone())));
        unsigned.credential_subject.audit_record_hash = hex_encode(&leaves[0]);
        let err =
            sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&custom_redactor))
                .expect_err(&format!(
                    "tainted anchor_proof `{label}` must be rejected before signing"
                ));
        assert_eq!(err.code(), ErrorCode::ValidationError);
    }

    // 2. Invalid anchor_format or non-hex64 sibling_hashes must also be rejected.
    let clean_anchor = AuditAnchorV2::sign(
        ts,
        chain_comm,
        Some("tenant:acme".to_owned()),
        root,
        1,
        leaves[1],
        2,
        "gw-k1",
        &sk,
    )
    .expect("clean anchor");

    let mut bad_format = AnchorProof::new(clean_anchor.clone(), inclusion.clone());
    bad_format.anchor_format = "bad.format:determining_policies".to_owned();
    let mut unsigned_fmt = sample_unsigned_receipt(1, 2, 1, Some(bad_format));
    unsigned_fmt.credential_subject.audit_record_hash = hex_encode(&leaves[0]);
    assert_eq!(
        sign_execution_receipt(unsigned_fmt, &sk, "did:web:gw#k1", ts, None)
            .expect_err("bad anchorFormat must be rejected")
            .code(),
        ErrorCode::ValidationError
    );

    let mut bad_sib = AnchorProof::new(clean_anchor.clone(), inclusion.clone());
    bad_sib.inclusion.sibling_hashes = vec!["not-hex64-alice@example.com".to_owned()];
    let mut unsigned_sib = sample_unsigned_receipt(1, 2, 1, Some(bad_sib));
    unsigned_sib.credential_subject.audit_record_hash = hex_encode(&leaves[0]);
    assert_eq!(
        sign_execution_receipt(unsigned_sib, &sk, "did:web:gw#k1", ts, None)
            .expect_err("non-hex64 siblingHash must be rejected")
            .code(),
        ErrorCode::ValidationError
    );

    // 3. Clean AuditAnchorV2 + MerkleInclusionProof signs cleanly and passes verify_execution_receipt_json.
    let mut unsigned_ok = sample_unsigned_receipt(
        1,
        2,
        1,
        Some(AnchorProof::new(clean_anchor.clone(), inclusion)),
    );
    unsigned_ok.credential_subject.audit_record_hash = hex_encode(&leaves[0]);
    let signed_ok = sign_execution_receipt(
        unsigned_ok,
        &sk,
        "did:web:gw#k1",
        ts,
        Some(&custom_redactor),
    )
    .expect("clean anchored receipt must sign");
    let json_ok = signed_ok.to_json_string().expect("json");
    let verified = verify_execution_receipt_json(
        &json_ok,
        &vk,
        &ReceiptVerifyOptions {
            anchor: Some(clean_anchor),
            require_anchor: true,
            ..ReceiptVerifyOptions::default()
        },
    )
    .expect("clean anchored receipt must verify");
    assert!(verified.anchor_verified);
}

// spec: REC-001, REC-003, REC-004, REC-010
#[test]
fn sign_execution_receipt_rejects_whitespace_required_fields_and_invalid_anchor_bindings() {
    use gap_core::error::ErrorCode;

    let sk = Ed25519SigningKey::from_seed([0x94_u8; 32]).expect("sk");
    let other_sk = Ed25519SigningKey::from_seed([0x95_u8; 32]).expect("other sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    // 1. Whitespace-only or empty required fields must be rejected at sign time.
    for blank in ["", "   \t\n "] {
        let mut ws_actor = sample_unsigned_receipt(1, 2, 1, None);
        ws_actor.credential_subject.actor_chain = vec![blank.to_owned()];
        assert_eq!(
            sign_execution_receipt(ws_actor, &sk, "did:web:gw#k1", ts, None)
                .expect_err("blank actorChain entry must fail at sign time")
                .code(),
            ErrorCode::ValidationError
        );

        let mut ws_appr_id = sample_unsigned_receipt(1, 2, 1, None);
        ws_appr_id.credential_subject.approval_proof_ref = Some(ApprovalProofRef {
            approval_id: blank.to_owned(),
            decided_by: "approver-1".to_owned(),
            decided_at: ts.to_string(),
            approval_signature_hash: sample_hex(0x81),
        });
        assert_eq!(
            sign_execution_receipt(ws_appr_id, &sk, "did:web:gw#k1", ts, None)
                .expect_err("blank approvalId must fail at sign time")
                .code(),
            ErrorCode::ValidationError
        );

        let mut ws_appr_by = sample_unsigned_receipt(1, 2, 1, None);
        ws_appr_by.credential_subject.approval_proof_ref = Some(ApprovalProofRef {
            approval_id: "appr-1".to_owned(),
            decided_by: blank.to_owned(),
            decided_at: ts.to_string(),
            approval_signature_hash: sample_hex(0x81),
        });
        assert_eq!(
            sign_execution_receipt(ws_appr_by, &sk, "did:web:gw#k1", ts, None)
                .expect_err("blank decidedBy must fail at sign time")
                .code(),
            ErrorCode::ValidationError
        );

        for (field, mutator) in [
            (
                "branch_uid",
                Box::new(|b: &mut ReceiptBranchBinding, s: &str| b.branch_uid = s.to_owned())
                    as Box<dyn Fn(&mut ReceiptBranchBinding, &str)>,
            ),
            (
                "branch_id",
                Box::new(|b: &mut ReceiptBranchBinding, s: &str| b.branch_id = s.to_owned()),
            ),
            (
                "trust_tier",
                Box::new(|b: &mut ReceiptBranchBinding, s: &str| b.trust_tier = s.to_owned()),
            ),
            (
                "operation_id",
                Box::new(|b: &mut ReceiptBranchBinding, s: &str| b.operation_id = s.to_owned()),
            ),
        ] {
            let mut ws_br = sample_unsigned_receipt(1, 2, 1, None);
            mutator(&mut ws_br.credential_subject.branches[0], blank);
            assert_eq!(
                sign_execution_receipt(ws_br, &sk, "did:web:gw#k1", ts, None)
                    .expect_err(&format!("blank `{field}` must fail at sign time"))
                    .code(),
                ErrorCode::ValidationError
            );
        }

        let mut ws_sub = sample_unsigned_receipt(1, 2, 1, None);
        ws_sub.credential_subject.sub_receipts = Some(vec![SubReceiptRef {
            peer_node_id: blank.to_owned(),
            peer_spec_hash: sample_hex(0x91),
            peer_result_hash: sample_hex(0x92),
        }]);
        assert_eq!(
            sign_execution_receipt(ws_sub, &sk, "did:web:gw#k1", ts, None)
                .expect_err("blank subReceipts[].peerNodeId must fail at sign time")
                .code(),
            ErrorCode::ValidationError
        );
    }

    // 2. AnchorProof bindings (chainCommitment, audit_seq window, Merkle inclusion, anchor sig)
    //    must be validated at sign time so signed receipts never fail verify_execution_receipt_json.
    let salt = [0x55_u8; 32];
    let chain_comm = compute_chain_commitment(&salt, "tenant:acme");
    let other_comm = compute_chain_commitment(&salt, "tenant:other");
    let leaves = [
        blake3_hash(b"leaf-10"),
        blake3_hash(b"leaf-11"),
        blake3_hash(b"leaf-12"),
    ];
    let (root, inclusion) = build_merkle_inclusion(&leaves, 1).expect("merkle");
    let valid_anchor =
        AuditAnchorV2::sign(ts, chain_comm, None, root, 10, leaves[2], 12, "gw-k1", &sk)
            .expect("valid anchor");

    // 2a. Mismatched audit_record_hash vs Merkle leaf/root
    let mut bad_record_hash = sample_unsigned_receipt(
        1,
        2,
        11,
        Some(AnchorProof::new(valid_anchor.clone(), inclusion.clone())),
    );
    bad_record_hash.credential_subject.audit_record_hash = hex_encode(&[0xAA_u8; 32]);
    assert_eq!(
        sign_execution_receipt(bad_record_hash, &sk, "did:web:gw#k1", ts, None)
            .expect_err("mismatched auditRecordHash must fail at sign time")
            .code(),
        ErrorCode::ValidationError
    );

    // 2b. audit_seq outside [epoch_start_seq, head_seq]
    for bad_seq in [9_u64, 13_u64] {
        let mut bad_seq_rcp = sample_unsigned_receipt(
            1,
            2,
            bad_seq,
            Some(AnchorProof::new(valid_anchor.clone(), inclusion.clone())),
        );
        bad_seq_rcp.credential_subject.audit_record_hash = hex_encode(&leaves[1]);
        assert_eq!(
            sign_execution_receipt(bad_seq_rcp, &sk, "did:web:gw#k1", ts, None)
                .expect_err("out-of-window auditSeq must fail at sign time")
                .code(),
            ErrorCode::ValidationError
        );
    }

    // 2c. Mismatched audit_chain_commitment vs anchor.chain_commitment
    let wrong_comm_anchor =
        AuditAnchorV2::sign(ts, other_comm, None, root, 10, leaves[2], 12, "gw-k1", &sk)
            .expect("wrong comm anchor");
    let mut bad_comm_rcp = sample_unsigned_receipt(
        1,
        2,
        11,
        Some(AnchorProof::new(wrong_comm_anchor, inclusion.clone())),
    );
    bad_comm_rcp.credential_subject.audit_record_hash = hex_encode(&leaves[1]);
    assert_eq!(
        sign_execution_receipt(bad_comm_rcp, &sk, "did:web:gw#k1", ts, None)
            .expect_err("mismatched chainCommitment must fail at sign time")
            .code(),
        ErrorCode::ValidationError
    );

    // 2d. Anchor signed with a different key that verify_execution_receipt_json(&vk) would reject
    let wrong_sig_anchor = AuditAnchorV2::sign(
        ts, chain_comm, None, root, 10, leaves[2], 12, "gw-k1", &other_sk,
    )
    .expect("wrong sig anchor");
    let mut bad_sig_rcp = sample_unsigned_receipt(
        1,
        2,
        11,
        Some(AnchorProof::new(wrong_sig_anchor, inclusion.clone())),
    );
    bad_sig_rcp.credential_subject.audit_record_hash = hex_encode(&leaves[1]);
    assert_eq!(
        sign_execution_receipt(bad_sig_rcp, &sk, "did:web:gw#k1", ts, None)
            .expect_err("anchor signed with non-matching key must fail at sign time")
            .code(),
        ErrorCode::ValidationError
    );

    // 3. Valid receipt with approvalProofRef, subReceipts, and consistent AnchorProof signs and verifies.
    let mut ok_rcp = sample_unsigned_receipt(
        1,
        2,
        11,
        Some(AnchorProof::new(valid_anchor.clone(), inclusion)),
    );
    ok_rcp.credential_subject.audit_record_hash = hex_encode(&leaves[1]);
    ok_rcp.credential_subject.approval_proof_ref = Some(ApprovalProofRef {
        approval_id: "appr-valid-1".to_owned(),
        decided_by: "reviewer@example.com".to_owned(),
        decided_at: ts.to_string(),
        approval_signature_hash: sample_hex(0x88),
    });
    ok_rcp.credential_subject.sub_receipts = Some(vec![SubReceiptRef {
        peer_node_id: "peer-eu-1".to_owned(),
        peer_spec_hash: sample_hex(0x91),
        peer_result_hash: sample_hex(0x92),
    }]);

    let signed = sign_execution_receipt(ok_rcp, &sk, "did:web:gw#k1", ts, None)
        .expect("valid receipt with approval, subReceipts, and anchor must sign");
    let json = signed.to_json_string().expect("jcs");
    let verified = verify_execution_receipt_json(
        &json,
        &vk,
        &ReceiptVerifyOptions {
            anchor: Some(valid_anchor),
            require_anchor: true,
            ..ReceiptVerifyOptions::default()
        },
    )
    .expect("signed receipt must pass verify_execution_receipt_json");
    assert!(verified.anchor_verified);
}

// spec: REC-001, REC-003
#[test]
fn sign_and_verify_reject_whitespace_only_urn_uuid_receipt_id() {
    use std::collections::BTreeMap;

    use gap_core::error::ErrorCode;

    let sk = Ed25519SigningKey::from_seed([0x96_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let valid_signed = sign_execution_receipt(
        sample_unsigned_receipt(1, 2, 1, None),
        &sk,
        "did:web:gw#k1",
        ts,
        None,
    )
    .expect("sign valid receipt");
    let base_val = JsonValue::parse(&valid_signed.to_json_string().expect("json")).expect("parse");

    for bad_id in ["urn:uuid:", "urn:uuid:   ", "urn:uuid:\t\n", "not-a-urn"] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.id = Some(bad_id.to_owned());
        assert_eq!(
            sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                .expect_err(&format!("sign must reject invalid receipt id `{bad_id:?}`"))
                .code(),
            ErrorCode::ValidationError
        );

        let mut doc_map = base_val.as_object().expect("root obj").clone();
        doc_map.remove("proof");
        doc_map.insert("id".to_owned(), JsonValue::String(bad_id.to_owned()));
        let unsecured = JsonValue::Object(doc_map.clone());
        let context = default_receipt_context();
        let mut proof_opts = BTreeMap::new();
        proof_opts.insert(
            "type".to_owned(),
            JsonValue::String("DataIntegrityProof".to_owned()),
        );
        proof_opts.insert(
            "cryptosuite".to_owned(),
            JsonValue::String("eddsa-jcs-2022".to_owned()),
        );
        proof_opts.insert(
            "created".to_owned(),
            JsonValue::String("2026-11-21T13:00:00Z".to_owned()),
        );
        proof_opts.insert(
            "verificationMethod".to_owned(),
            JsonValue::String("did:web:gw#k1".to_owned()),
        );
        proof_opts.insert(
            "proofPurpose".to_owned(),
            JsonValue::String("assertionMethod".to_owned()),
        );
        proof_opts.insert("@context".to_owned(), context);
        let signing_input =
            eddsa_jcs_2022_signing_input(&unsecured, &JsonValue::Object(proof_opts.clone()))
                .expect("signing input");
        let sig = sk.sign(&signing_input).expect("sign");
        proof_opts.remove("@context");
        proof_opts.insert(
            "proofValue".to_owned(),
            JsonValue::String(crate::audit::multibase_b58_encode(&sig)),
        );
        doc_map.insert("proof".to_owned(), JsonValue::Object(proof_opts));
        let forged_json = to_rfc8785_jcs(&JsonValue::Object(doc_map)).expect("jcs");

        let err =
            verify_execution_receipt_json(&forged_json, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!(
                    "verify_execution_receipt_json must reject invalid receipt id `{bad_id:?}`"
                ));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: SEC-041, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_json_embedded_bearer_kv_trailing_space_and_idempotency() {
    let sk = Ed25519SigningKey::from_seed([0x97_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    // 1. PendingReceipt::new + to_json_string must scrub standalone JSON-escaped Bearer and
    //    preserve valid JSON for trailing-space Bearer / Authorization cases without leaks.
    let pending_cases = [
        (
            "pending_standalone_bearer_kv",
            r#"{"err": "upstream Bearer token=\"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"][..],
        ),
        (
            "pending_standalone_bearer_escaped",
            r#"{"err": "upstream Bearer \"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "pending_standalone_bearer_three_bs",
            r#"{"err": "upstream Bearer \\\"secret_123\\\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "pending_trailing_space_bearer_json",
            r#"{"err": "Bearer ", "pub": "ok"}"#,
            r#"{"err": "Bearer ", "pub": "ok"}"#,
            &[],
        ),
        (
            "pending_trailing_space_auth_bearer_json",
            r#"{"err": "Authorization: Bearer ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["Bearer"],
        ),
        (
            "pending_auth_bearer_kv_json",
            r#"{"err": "Authorization: Bearer token=\"secret_123\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Bearer", "secret_123"],
        ),
    ];

    for (label, raw, expected_inner, canaries) in pending_cases {
        let pending = PendingReceipt::new(
            raw.to_owned(),
            raw.to_owned(),
            sample_hex(0x42),
            "urn:gap:receipt:pending-json",
            None,
        )
        .unwrap_or_else(|e| panic!("{label}: PendingReceipt::new failed: {e}"));
        assert_eq!(
            pending.request_id, expected_inner,
            "{label}: unexpected request_id"
        );
        assert!(
            JsonValue::parse(&pending.request_id).is_ok(),
            "{label}: inner request_id is not valid JSON: {}",
            pending.request_id
        );
        let pjson = pending.to_json_string().expect("pending json");
        let parsed = JsonValue::parse(&pjson).expect("valid outer pending json");
        assert_eq!(
            parsed
                .as_object()
                .and_then(|m| m.get("requestId"))
                .and_then(JsonValue::as_str),
            Some(expected_inner),
            "{label}: to_json_string must stay idempotent"
        );
        for canary in canaries {
            assert!(
                !pjson.contains(canary),
                "{label}: PendingReceipt leaked `{canary}` in {pjson}"
            );
        }
    }

    // 2. sign_execution_receipt + verify_execution_receipt_json roundtrip on JSON-embedded
    //    Authorization / Bearer headers (Secondary Reviewer Finding 2).
    let roundtrip_cases = [
        (
            "rcpt_auth_bearer_kv",
            r#"{"err": "Authorization: Bearer token=\"secret_123\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Bearer", "secret_123"][..],
        ),
        (
            "rcpt_auth_bearer_trailing_space",
            r#"{"err": "Authorization: Bearer ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["Bearer"],
        ),
        (
            "rcpt_standalone_bearer_trailing_space",
            r#"{"err": "Bearer ", "pub": "ok"}"#,
            r#"{"err": "Bearer ", "pub": "ok"}"#,
            &[],
        ),
        (
            "rcpt_standalone_bearer_escaped",
            r#"{"err": "upstream Bearer \"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "rcpt_standalone_bearer_kv",
            r#"{"err": "upstream Bearer token=\"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "rcpt_digest_three_bs_sibling",
            r#"{"err": "Authorization: Digest username=\\\"alice\\\\\\\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "rcpt_pretty_trailing_space_bearer",
            "{\n  \"err\": \"Authorization: Bearer \"\n}",
            "{\n  \"err\": \"Authorization: *** \"\n}",
            &["Bearer"],
        ),
    ];

    for (label, raw, expected_req_id, canaries) in roundtrip_cases {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label}: sign_execution_receipt failed: {e}"));
        assert_eq!(
            signed.credential_subject.request_id, expected_req_id,
            "{label}: unexpected sanitized request_id"
        );
        assert!(
            JsonValue::parse(&signed.credential_subject.request_id).is_ok(),
            "{label}: sanitized request_id is not valid JSON"
        );
        let json_str = signed.to_json_string().expect("receipt json");
        for canary in canaries {
            assert!(
                !json_str.contains(canary),
                "{label}: receipt JSON leaked `{canary}` in {json_str}"
            );
        }
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label}: verify_execution_receipt_json failed: {e}"));
    }

    // 3. Raw unredacted standalone JSON-escaped Bearer inside a signed receipt MUST still be rejected.
    for raw_secret in [
        r#"{"err": "upstream Bearer \"secret_123\""}"#,
        r#"{"err": "upstream Bearer token=\"secret_123\""}"#,
        r#"{"err": "Authorization: Bearer \"secret_123\""}"#,
    ] {
        let raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, raw_secret, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw secret `{raw_secret}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_json_escaped_kv_trailing_empty_and_reject_leaks() {
    let sk = Ed25519SigningKey::from_seed([0x98_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let cases = [
        (
            "kv_token_json_escaped_compact",
            r#"{"err":"token=\"secret_123\""}"#,
            r#"{"err":"token=***"}"#,
            &["secret_123"][..],
        ),
        (
            "kv_password_multiword_json_escaped",
            r#"{"err": "password=\"my secret pass\"", "pub": "ok"}"#,
            r#"{"err": "password=***", "pub": "ok"}"#,
            &["my secret pass", "my", "secret"],
        ),
        (
            "kv_api_key_json_escaped",
            r#"{"err": "api_key=\"sk_test_xyz\"", "pub": "ok"}"#,
            r#"{"err": "api_key=***", "pub": "ok"}"#,
            &["sk_test_xyz"],
        ),
        (
            "kv_secret_json_escaped",
            r#"{"err": "secret=\"top_secret\"", "pub": "ok"}"#,
            r#"{"err": "secret=***", "pub": "ok"}"#,
            &["top_secret"],
        ),
        (
            "kv_cookie_json_escaped",
            r#"{"err": "cookie=\"sid=abc\"", "pub": "ok"}"#,
            r#"{"err": "cookie=***", "pub": "ok"}"#,
            &["sid=abc", "abc"],
        ),
        (
            "kv_token_three_bs_json_escaped",
            r#"{"err": "token=\\\"secret_123\\\"", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_token_single_quote_json_escaped",
            r#"{"err": "token=\'secret_123\'", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_auth_quoted_multiword_json_escaped",
            r#"{"err": "Authorization: \"a_sec b_sec c_sec\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["a_sec", "b_sec", "c_sec"],
        ),
        (
            "kv_token_escaped_already_redacted",
            r#"{"err": "token=\"***\"", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_unclosed_single_quote_sibling_apostrophe",
            r#"{"err": "token='secret_123", "pub": "don't"}"#,
            r#"{"err": "token=***", "pub": "don't"}"#,
            &["secret_123"],
        ),
        (
            "kv_trailing_empty_token",
            r#"{"err": "token=", "pub": "ok"}"#,
            r#"{"err": "token=", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_trailing_space_password",
            r#"{"err": "password: ", "pub": "ok"}"#,
            r#"{"err": "password: ", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_trailing_space_auth",
            r#"{"err": "Authorization: ", "pub": "ok"}"#,
            r#"{"err": "Authorization: ", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_json_key_empty_val_preserved",
            r#"{"token": "", "pub": "ok"}"#,
            r#"{"token": "***", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_clean_redacted",
            r#"{"err": "token=***", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_json_key_clean_redacted",
            r#"{"token": "***", "pub": "ok"}"#,
            r#"{"token": "***", "pub": "ok"}"#,
            &[],
        ),
    ];

    for (label, raw, expected, canaries) in cases {
        let pending = PendingReceipt::new(
            raw.to_owned(),
            raw.to_owned(),
            sample_hex(0x43),
            "urn:gap:receipt:pending-kv",
            None,
        )
        .unwrap_or_else(|e| panic!("{label}: PendingReceipt::new failed: {e}"));
        assert_eq!(pending.request_id, expected, "{label}: pending request_id");
        assert!(
            JsonValue::parse(&pending.request_id).is_ok(),
            "{label}: pending request_id invalid JSON: {}",
            pending.request_id
        );
        let pjson = pending.to_json_string().expect("pending json");
        let parsed = JsonValue::parse(&pjson).expect("valid outer pending json");
        assert_eq!(
            parsed
                .as_object()
                .and_then(|m| m.get("requestId"))
                .and_then(JsonValue::as_str),
            Some(expected),
            "{label}: pending to_json_string not idempotent"
        );
        for canary in canaries {
            assert!(
                !pjson.contains(canary),
                "{label}: PendingReceipt leaked `{canary}` in {pjson}"
            );
        }

        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label}: sign_execution_receipt failed: {e}"));
        assert_eq!(
            signed.credential_subject.request_id, expected,
            "{label}: signed request_id"
        );
        assert!(
            JsonValue::parse(&signed.credential_subject.request_id).is_ok(),
            "{label}: signed request_id invalid JSON"
        );
        let json_str = signed.to_json_string().expect("receipt json");
        for canary in canaries {
            assert!(
                !json_str.contains(canary),
                "{label}: signed receipt leaked `{canary}` in {json_str}"
            );
        }
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label}: verify_execution_receipt_json failed: {e}"));
    }

    // Raw unredacted or post-`***` leaked KV/Bearer payloads MUST be rejected by verify_execution_receipt_json.
    for raw_secret in [
        r#"{"err":"token=\"secret_123\""}"#,
        r#"{"err":"password=\"my secret pass\"","pub":"ok"}"#,
        r#"{"err": "token=\\\"secret_123\\\"", "pub": "ok"}"#,
        r#"{"err": "token=***\"secret_123\"", "pub": "ok"}"#,
        r#"{"err":"token=***"secret_123\""}"#,
        r#"{"err": "token=***secret_123", "pub": "ok"}"#,
        r#"{"err": "token='secret_123", "pub": "don't"}"#,
        r#"{"err": "Bearer ***\"secret_123\"", "pub": "ok"}"#,
    ] {
        let raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, raw_secret, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw secret `{raw_secret}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_multilevel_json_escaped_prose_and_bearer_stars() {
    let sk = Ed25519SigningKey::from_seed([0x99_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let roundtrip_cases = [
        (
            "double_json_kv_spaced",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\\\", \\\"password\\\": \\\"my secret pass\\\", \\\"pub\\\": \\\"ok\\\"}\"}","pub":"ok"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***, \\\"password\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}","pub":"ok"}"#,
            &["secret_123", "my secret pass", "my", "secret"][..],
        ),
        (
            "double_json_auth_bearer",
            r#"{"err":"{\"upstream\":\"{\\\"Authorization\\\": \\\"Bearer secret_123\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"Authorization\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_standalone_bearer",
            r#"{"err":"{\"upstream\":\"{\\\"err\\\": \\\"Bearer \\\\\\\"secret_123\\\\\\\"\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"err\\\": \\\"Bearer ***\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_digest",
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: Digest username=\\\\\\\"admin\\\\\\\", realm=\\\\\\\"api\\\\\\\"\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: ***\\\"}\"}"}"#,
            &["Digest", "admin"],
        ),
        (
            "triple_json_kv",
            r#"{"err":"{\"l1\":\"{\\\"l2\\\":\\\"{\\\\\\\"token\\\\\\\": \\\\\\\"secret_123\\\\\\\", \\\\\\\"password\\\\\\\": \\\\\\\"my secret pass\\\\\\\", \\\\\\\"pub\\\\\\\": \\\\\\\"ok\\\\\\\"}\\\"}\"}"}"#,
            r#"{"err":"{\"l1\":\"{\\\"l2\\\":\\\"{\\\\\\\"token\\\\\\\": ***, \\\\\\\"password\\\\\\\": ***, \\\\\\\"pub\\\\\\\": \\\\\\\"ok\\\\\\\"}\\\"}\"}"}"#,
            &["secret_123", "my secret pass", "my", "secret"],
        ),
        (
            "double_json_unclosed_preserves_outer",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\",\"pub\":\"ok\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***\",\"pub\":\"ok\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_trailing_backslash",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"sec\\\\\\\\\\\" , \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": *** , \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["sec"],
        ),
        (
            "prose_auth_failed",
            "authorization: failed for user",
            "authorization: failed for user",
            &[],
        ),
        (
            "prose_auth_denied",
            "Authorization: denied by policy",
            "Authorization: denied by policy",
            &[],
        ),
        (
            "prose_auth_required",
            "Authorization: required for endpoint",
            "Authorization: required for endpoint",
            &[],
        ),
        (
            "prose_proxy_auth_disabled",
            "proxy-authorization: disabled",
            "proxy-authorization: disabled",
            &[],
        ),
        (
            "prose_auth_nested_json",
            r#"{"err":"{\"msg\":\"Authorization: failed\"}"}"#,
            r#"{"err":"{\"msg\":\"Authorization: failed\"}"}"#,
            &[],
        ),
        (
            "bearer_four_stars",
            "Bearer ****tok_123",
            "Bearer ***",
            &["tok_123", "****"],
        ),
        ("bearer_clean_redacted", "Bearer ***", "Bearer ***", &[]),
    ];

    for (label, raw, expected, canaries) in roundtrip_cases {
        let pending = PendingReceipt::new(
            raw.to_owned(),
            raw.to_owned(),
            sample_hex(0x45),
            "urn:gap:receipt:pending-multilevel",
            None,
        )
        .unwrap_or_else(|e| panic!("{label}: PendingReceipt::new failed: {e}"));
        assert_eq!(pending.request_id, expected, "{label}: pending request_id");
        if raw.trim_start().starts_with('{') {
            assert!(
                JsonValue::parse(&pending.request_id).is_ok(),
                "{label}: pending request_id invalid JSON: {}",
                pending.request_id
            );
        }
        let pjson = pending.to_json_string().expect("pending json");
        for canary in canaries {
            assert!(
                !pjson.contains(canary),
                "{label}: PendingReceipt leaked `{canary}` in {pjson}"
            );
        }

        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label}: sign_execution_receipt failed: {e}"));
        assert_eq!(
            signed.credential_subject.request_id, expected,
            "{label}: signed request_id"
        );
        if raw.trim_start().starts_with('{') {
            assert!(
                JsonValue::parse(&signed.credential_subject.request_id).is_ok(),
                "{label}: signed request_id invalid JSON"
            );
        }
        let json_str = signed.to_json_string().expect("receipt json");
        for canary in canaries {
            assert!(
                !json_str.contains(canary),
                "{label}: signed receipt leaked `{canary}` in {json_str}"
            );
        }
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label}: verify_execution_receipt_json failed: {e}"));
    }

    for raw_secret in [
        r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\\\", \\\"password\\\": \\\"my secret pass\\\", \\\"pub\\\": \\\"ok\\\"}\"}","pub":"ok"}"#,
        r#"{"err":"{\"upstream\":\"{\\\"Authorization\\\": \\\"Bearer secret_123\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
        r#"{"err":"{\"upstream\":\"{\\\"err\\\": \\\"Bearer \\\\\\\"secret_123\\\\\\\"\\\"}\"}"}"#,
        r#"{"err":"{\"l1\":\"{\\\"l2\\\":\\\"{\\\\\\\"token\\\\\\\": \\\\\\\"secret_123\\\\\\\"}\\\"}\"}"}"#,
        r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\",\"pub\":\"ok\"}"}"#,
        "Bearer ****tok_123",
        "authorization=failed",
        "authorization: failed for token=secret_123",
    ] {
        let raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, raw_secret, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw secret `{raw_secret}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_multiparam_post_stars_nested_single_quotes_and_clean_nested_empty()
 {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9A_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let nest_json = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    // Finding 1 roundtrips
    for (label, raw, expected, canaries) in [
        (
            "digest_post_stars_escaped",
            r#"{"err":"Authorization: Digest ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"][..],
        ),
        (
            "digest_post_stars_three_bs",
            r#"{"err":"Authorization: Digest ***\\\"secret_123\\\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"],
        ),
        (
            "oauth_post_stars_escaped",
            r#"{"err":"Authorization: OAuth ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "OAuth"],
        ),
        (
            "digest_post_stars_eq_quoted",
            r#"{"err":"Authorization: Digest *** = \"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"],
        ),
    ] {
        let pending = PendingReceipt::new(
            raw.to_owned(),
            raw.to_owned(),
            sample_hex(0x46),
            "urn:gap:receipt:pending-multiparam",
            None,
        )
        .unwrap_or_else(|e| panic!("{label}: PendingReceipt failed: {e}"));
        assert_eq!(pending.request_id, expected, "{label}: pending request_id");
        let pjson = pending.to_json_string().expect("pending json");
        for canary in canaries {
            assert!(
                !pjson.contains(canary),
                "{label}: PendingReceipt leaked `{canary}`"
            );
        }

        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label}: sign_execution_receipt failed: {e}"));
        assert_eq!(signed.credential_subject.request_id, expected);
        let json_str = signed.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label}: verify_execution_receipt_json failed: {e}"));
    }

    // Finding 2 + Finding 3 + Nested empty values across d = 1..=4
    for depth in 1..=4 {
        for (label, inner) in [
            (
                "kv_unclosed_squote",
                r#"{"msg":"token='secret_123","pub":"ok"}"#,
            ),
            (
                "kv_unclosed_squote_apostrophe",
                r#"{"msg":"token='secret_123","pub":"don't"}"#,
            ),
            (
                "bearer_unclosed_squote",
                r#"{"msg":"Bearer 'secret_123","pub":"ok"}"#,
            ),
            (
                "bearer_unclosed_squote_apostrophe",
                r#"{"msg":"Bearer 'secret_123","pub":"don't"}"#,
            ),
            (
                "digest_unclosed_squote",
                r#"{"msg":"Authorization: Digest realm='secret_123","pub":"ok"}"#,
            ),
            (
                "kv_unclosed_squote_pretty",
                "{\n  \"pub\": \"ok\",\n  \"msg\": \"token='secret_123\"\n}",
            ),
            ("clean_nested", r#"{"token":"***","pub":"ok"}"#),
            (
                "clean_nested_pretty",
                "{\n  \"pub\": \"ok\",\n  \"token\": \"***\"\n}",
            ),
            ("empty_kv_nested", r#"{"token":"","pub":"ok"}"#),
            ("empty_eq_nested", r#"{"msg":"token=","pub":"ok"}"#),
            (
                "empty_auth_nested",
                r#"{"msg":"Authorization: ","pub":"ok"}"#,
            ),
            ("empty_bearer_nested", r#"{"msg":"Bearer ","pub":"ok"}"#),
        ] {
            let nested = nest_json(inner, depth);
            let pending = PendingReceipt::new(
                nested.clone(),
                nested.clone(),
                sample_hex(0x47),
                "urn:gap:receipt:pending-nested",
                None,
            )
            .unwrap_or_else(|e| panic!("{label} d={depth}: PendingReceipt failed: {e}"));
            assert!(!pending.request_id.contains("secret_123"));
            verify_all_json_layers(label, &pending.request_id, depth);

            let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
            unsigned.credential_subject.request_id = nested;
            let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                .unwrap_or_else(|e| panic!("{label} d={depth}: sign failed: {e}"));
            assert!(!signed.credential_subject.request_id.contains("secret_123"));
            verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

            let json_str = signed.to_json_string().expect("receipt json");
            verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                .unwrap_or_else(|e| panic!("{label} d={depth}: verify failed: {e}"));
        }

        // Verify clean nested `{"token":"***","pub":"ok"}` stays valid even if signed raw as a VC.
        let clean_nested = nest_json(r#"{"token":"***","pub":"ok"}"#, depth);
        let clean_vc =
            sign_raw_vc_json_with_secret_payload(&sk, &clean_nested, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("clean nested VC d={depth} must verify: {e}"));
    }

    // Forged unredacted payloads MUST be rejected by verify_execution_receipt_json.
    let forged_nested_kv = nest_json(r#"{"msg":"token='secret_123","pub":"ok"}"#, 2);
    let forged_nested_bearer = nest_json(r#"{"msg":"Bearer 'secret_123","pub":"don't"}"#, 2);
    let forged_nested_tail = nest_json(r#"{"token":"***""secret_123"}"#, 1);
    for raw_secret in [
        r#"{"err":"Authorization: Digest ***\"secret_123\"","pub":"ok"}"#,
        r#"{"err":"Authorization: Digest ***\\\"secret_123\\\"","pub":"ok"}"#,
        r#"{"err":"Authorization: OAuth ***\"secret_123\"","pub":"ok"}"#,
        r#"{"err":"Authorization: Digest *** = \"secret_123\"","pub":"ok"}"#,
        r#"{"err":"{\"token\":\"***\"\"secret_123\"}"}"#,
        forged_nested_kv.as_str(),
        forged_nested_bearer.as_str(),
        forged_nested_tail.as_str(),
    ] {
        let raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, raw_secret, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!("raw secret `{raw_secret}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_ws_comma_post_stars_and_bearer_parity() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9B_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let mut payloads: Vec<(String, String, &[&str])> = Vec::new();
    for scheme in [
        "Digest",
        "OAuth",
        "AWS4-HMAC-SHA256",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
    ] {
        payloads.push((
            format!("auth_{scheme}_ws_dquote"),
            format!(r#"{{"err":"Authorization: {scheme} *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123"],
        ));
        payloads.push((
            format!("auth_{scheme}_ws_squote"),
            format!(r#"{{"err":"Authorization: {scheme} *** 'secret_123","pub":"don't"}}"#),
            &["secret_123"],
        ));
        payloads.push((
            format!("auth_{scheme}_ws_dquote_realm"),
            format!(
                r#"{{"err":"Authorization: {scheme} *** \"secret_123\", realm=\"api\"","pub":"ok"}}"#
            ),
            &["secret_123", "realm"],
        ));
        payloads.push((
            format!("auth_{scheme}_comma_dquote"),
            format!(r#"{{"err":"Authorization: {scheme} ***, \"secret_123\"","pub":"ok"}}"#),
            &["secret_123"],
        ));
        payloads.push((
            format!("auth_{scheme}_realm_comma_stars_ws_dquote"),
            format!(
                r#"{{"err":"Authorization: {scheme} realm=\"api\", *** \"secret_123\"","pub":"ok"}}"#
            ),
            &["secret_123", "realm"],
        ));
    }
    for hdr in ["Authorization", "Proxy-Authorization"] {
        payloads.push((
            format!("{hdr}_bearer_ws_dquote"),
            format!(r#"{{"err":"{hdr}: Bearer *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123", "Bearer"],
        ));
        payloads.push((
            format!("{hdr}_basic_ws_dquote"),
            format!(r#"{{"err":"{hdr}: Basic *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123", "Basic"],
        ));
        payloads.push((
            format!("{hdr}_bare_ws_dquote"),
            format!(r#"{{"err":"{hdr}: *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123"],
        ));
        payloads.push((
            format!("{hdr}_bare_ws_squote"),
            format!(r#"{{"err":"{hdr}: *** 'secret_123","pub":"don't"}}"#),
            &["secret_123"],
        ));
    }
    payloads.push((
        "standalone_bearer_ws_dquote".to_owned(),
        r#"{"err":"Bearer *** \"secret_123\"","pub":"ok"}"#.to_owned(),
        &["secret_123"],
    ));
    payloads.push((
        "standalone_bearer_ws_squote".to_owned(),
        r#"{"err":"Bearer *** 'secret_123","pub":"don't"}"#.to_owned(),
        &["secret_123"],
    ));
    payloads.push((
        "standalone_bearer_unclosed_stars_tok2".to_owned(),
        r#"{"err":"Bearer '*** tok2","pub":"ok"}"#.to_owned(),
        &["tok2"],
    ));

    for (idx, (label, inner, canaries)) in payloads.iter().enumerate() {
        let max_depth = if idx < 10
            || label.starts_with("Authorization_")
            || label.starts_with("standalone_")
        {
            4
        } else {
            1
        };
        for depth in 0..=max_depth {
            for (fmt_name, raw) in [
                ("compact", nest_compact(inner, depth)),
                ("pretty", nest_pretty(inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x48),
                    "urn:gap:receipt:pending-ws-stars",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                if depth <= 1 {
                    let raw_vc = sign_raw_vc_json_with_secret_payload(
                        &sk,
                        &raw,
                        vec!["agent:planner-1"],
                        None,
                    );
                    let err = verify_execution_receipt_json(
                        &raw_vc,
                        &vk,
                        &ReceiptVerifyOptions::default(),
                    )
                    .expect_err(&format!(
                        "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                    ));
                    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
                }
            }
        }
    }

    // Finding 2 direct parity assertions on `has_unredacted_bearer_token` + `Bearer \\`.
    assert!(receipt::has_unredacted_bearer_token(
        r#"{"err":"Bearer '*** tok2","pub":"ok"}"#
    ));
    assert!(!receipt::has_unredacted_bearer_token(
        r#"{"err":"Bearer \\","pub":"ok"}"#
    ));
    assert!(!receipt::has_unredacted_bearer_token(r#"Bearer \\"#));

    let clean_even_bs = r#"{"err":"Bearer \\","pub":"ok"}"#;
    let pending_bs = PendingReceipt::new(
        clean_even_bs,
        clean_even_bs,
        sample_hex(0x49),
        "urn:gap:receipt:pending-even-bs",
        None,
    )
    .expect("pending even bs");
    assert_eq!(pending_bs.request_id, clean_even_bs);

    let mut unsigned_bs = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_bs.credential_subject.request_id = clean_even_bs.to_owned();
    let signed_bs =
        sign_execution_receipt(unsigned_bs, &sk, "did:web:gw#k1", ts, None).expect("sign even bs");
    assert_eq!(signed_bs.credential_subject.request_id, clean_even_bs);
    let bs_json = signed_bs.to_json_string().expect("json");
    verify_execution_receipt_json(&bs_json, &vk, &ReceiptVerifyOptions::default())
        .expect("clean even-backslash Bearer must verify");

    let raw_bs_vc =
        sign_raw_vc_json_with_secret_payload(&sk, clean_even_bs, vec!["agent:planner-1"], None);
    verify_execution_receipt_json(&raw_bs_vc, &vk, &ReceiptVerifyOptions::default())
        .expect("raw even-backslash Bearer VC matches Redactor parity");
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_escaped_tabs_delim_post_stars_bare_realm_and_multi_digest()
{
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9C_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let mut payloads: Vec<(String, String, &[&str])> = Vec::new();
    let all_schemes = [
        "Digest",
        "OAuth",
        "AWS4-HMAC-SHA256",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
        "Bearer",
        "Basic",
        "",
    ];

    // Finding 1: JSON-escaped \t after *** across all 11 schemes + standalone Bearer + token=
    for scheme in all_schemes {
        let prefix = if scheme.is_empty() {
            "Authorization: ".to_owned()
        } else {
            format!("Authorization: {scheme} ")
        };
        let sname = if scheme.is_empty() { "bare" } else { scheme };
        payloads.push((
            format!("f1_auth_{sname}_tab_dquote"),
            json_err(&format!("{prefix}***\t\"secret_123\""), "ok"),
            &["secret_123"],
        ));
        payloads.push((
            format!("f1_proxy_{sname}_tab_dquote"),
            json_err(
                &format!(
                    "Proxy-Authorization: {}{}***\t\"secret_123\"",
                    scheme,
                    if scheme.is_empty() { "" } else { " " }
                ),
                "ok",
            ),
            &["secret_123"],
        ));
    }
    payloads.push((
        "f1_standalone_bearer_tab_dquote".to_owned(),
        json_err("Bearer ***\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));
    payloads.push((
        "f1_kv_token_tab_dquote".to_owned(),
        json_err("token=***\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));

    // Finding 2: `,`/`;` before quoted credential after `***`
    for scheme in ["Bearer", "Basic", "", "Digest"] {
        for hdr in ["Authorization", "Proxy-Authorization"] {
            let prefix = if scheme.is_empty() {
                format!("{hdr}: ")
            } else {
                format!("{hdr}: {scheme} ")
            };
            let sname = if scheme.is_empty() { "bare" } else { scheme };
            for (dname, delim) in [("comma", ","), ("semi", ";")] {
                payloads.push((
                    format!("f2_{hdr}_{sname}_{dname}_dquote"),
                    json_err(&format!("{prefix}***{delim} \"secret_123\""), "ok"),
                    &["secret_123"],
                ));
            }
        }
    }
    for (dname, delim) in [("comma", ","), ("semi", ";")] {
        payloads.push((
            format!("f2_standalone_bearer_{dname}"),
            json_err(&format!("Bearer ***{delim} \"secret_123\""), "ok"),
            &["secret_123"],
        ));
        payloads.push((
            format!("f2_kv_token_{dname}"),
            json_err(&format!("token=***{delim} \"secret_123\""), "ok"),
            &["secret_123"],
        ));
    }

    // Finding 3: Bare Authorization / Proxy-Authorization with `realm="api", *** "secret_123"`
    for hdr in ["Authorization", "Proxy-Authorization"] {
        payloads.push((
            format!("f3_{hdr}_realm_comma_stars"),
            json_err(&format!("{hdr}: realm=\"api\", *** \"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
        payloads.push((
            format!("f3_{hdr}_realm_semi_stars"),
            json_err(&format!("{hdr}: realm=\"api\"; *** \"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
    }

    // Finding 4: Digest *** "tok1", Basic "tok2" and Digest "tok1" "tok2"
    payloads.push((
        "f4_digest_stars_basic".to_owned(),
        json_err("Authorization: Digest *** \"tok1\", Basic \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));
    payloads.push((
        "f4_digest_two_quoted".to_owned(),
        json_err("Authorization: Digest \"tok1\" \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));

    for (idx, (label, inner, canaries)) in payloads.iter().enumerate() {
        let max_depth = if idx < 8
            || label.starts_with("f3_")
            || label.starts_with("f4_")
            || label.contains("standalone_")
            || label.contains("kv_")
            || label.contains("Bearer")
            || label.contains("Basic")
            || label.contains("bare")
        {
            4
        } else {
            1
        };
        for depth in 0..=max_depth {
            for (fmt_name, raw) in [
                ("compact", nest_compact(inner, depth)),
                ("pretty", nest_pretty(inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x4a),
                    "urn:gap:receipt:pending-r36-fix9",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                if depth <= 1 {
                    let raw_vc = sign_raw_vc_json_with_secret_payload(
                        &sk,
                        &raw,
                        vec!["agent:planner-1"],
                        None,
                    );
                    let err = verify_execution_receipt_json(
                        &raw_vc,
                        &vk,
                        &ReceiptVerifyOptions::default(),
                    )
                    .expect_err(&format!(
                        "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                    ));
                    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
                }
            }
        }
    }

    // Preserved clean contracts roundtrip through verify_execution_receipt_json.
    for clean_payload in [
        r#"{"token":"***","pub":"ok"}"#,
        r#"{"err": "token=***, retrying", "pub": "ok"}"#,
        r#"{"err": "token=*** trailing", "pub": "ok"}"#,
        "Bearer ***",
    ] {
        let clean_vc =
            sign_raw_vc_json_with_secret_payload(&sk, clean_payload, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("preserved clean `{clean_payload}` must verify: {e}"));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_squote_multi_quote_mixed_schemes_tab_eq_and_tab_trailing() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9E_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let raw_cases: &[(&str, &str, &[&str])] = &[
        (
            "f1_bearer_squote_stars_comma",
            "Bearer '***', 'tok2'",
            &["tok2"],
        ),
        (
            "f1_bearer_squote_tok1_comma",
            "Bearer 'tok1', 'tok2'",
            &["tok1", "tok2"],
        ),
        (
            "f1_bearer_dquote_tok1_comma",
            "Bearer \"tok1\", \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f1_auth_squote_stars_comma",
            "Authorization: '***', 'tok2'",
            &["tok2"],
        ),
        (
            "f1_auth_dquote_stars_comma",
            "Authorization: \"***\", \"tok2\"",
            &["tok2"],
        ),
        (
            "f1_auth_dquote_tok1_comma",
            "Authorization: \"tok1\", \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f1_token_squote_stars_comma",
            "token='***', 'tok2'",
            &["tok2"],
        ),
        (
            "f2_bearer_stars_tok1_basic",
            "Authorization: Bearer *** \"tok1\", Basic \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_bearer_stars_basic",
            "Authorization: Bearer ***, Basic \"tok2\"",
            &["tok2"],
        ),
        (
            "f2_basic_stars_tok1_digest",
            "Authorization: Basic *** \"tok1\", Digest \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_basic_tok1_digest",
            "Authorization: Basic \"tok1\", Digest \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_bare_stars_tok1_basic",
            "Authorization: *** \"tok1\", Basic \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f3_token_tab_eq_tab_dquote",
            "token\t=\t\"secret_123\"",
            &["secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in raw_cases {
        // Raw forged VC must be rejected and signing must scrub.
        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_err(raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x4b),
                    "urn:gap:receipt:pending-r36-fix10",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                if depth <= 1 {
                    let raw_vc = sign_raw_vc_json_with_secret_payload(
                        &sk,
                        &raw,
                        vec!["agent:planner-1"],
                        None,
                    );
                    let err = verify_execution_receipt_json(
                        &raw_vc,
                        &vk,
                        &ReceiptVerifyOptions::default(),
                    )
                    .expect_err(&format!(
                        "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                    ));
                    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
                }
            }
        }
    }

    // Finding 4: `{"err":"token=***\ttrailing","pub":"ok"}` preserved & verifies across d=0..4.
    let tab_trail_inner = json_err("token=***\ttrailing", "ok");
    for depth in 0..=4 {
        for clean_payload in [
            nest_compact(&tab_trail_inner, depth),
            nest_pretty(&tab_trail_inner, depth),
        ] {
            let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
            unsigned.credential_subject.request_id = clean_payload.clone();
            let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                .unwrap_or_else(|e| panic!("tab_trailing d={depth} sign failed: {e}"));
            assert_eq!(signed.credential_subject.request_id, clean_payload);
            let clean_vc = sign_raw_vc_json_with_secret_payload(
                &sk,
                &clean_payload,
                vec!["agent:planner-1"],
                None,
            );
            verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
                .unwrap_or_else(|e| panic!("tab_trailing d={depth} verify failed: {e}"));
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_utf8_bearer_double_eq_and_space_mixed_schemes() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xA1_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_740_000_000).expect("ts");

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let raw_cases: &[(&str, &str, &[&str])] = &[
        (
            "f1_utf8_bearer_emoji",
            "Bearer 🔐secret_🔑_token",
            &["🔐", "secret_", "🔑", "token"],
        ),
        (
            "f1_utf8_bearer_cafe",
            "Bearer café_secret",
            &["caf", "é", "secret"],
        ),
        (
            "f1_utf8_bearer_stars_suffix",
            "Bearer ***é_secret",
            &["é_secret", "secret"],
        ),
        (
            "f2_token_sp_eq2_sp_dquote",
            "token == \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_eq2_dquote",
            "token==\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_tab_eq2_tab_dquote",
            "token\t==\t\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_sp_eq2_sp_unquoted",
            "token == secret_123",
            &["secret_123"],
        ),
        (
            "f3_auth_bearer_stars_space_basic",
            "Authorization: Bearer *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bare_stars_space_basic",
            "Authorization: *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bearer_tok1_space_basic_tok2",
            "Authorization: Bearer \"tok1\" Basic \"tok2\"",
            &["tok1", "Basic", "tok2"],
        ),
        (
            "f3_auth_basic_tok1_space_digest_tok2",
            "Authorization: Basic \"tok1\" Digest \"tok2\"",
            &["tok1", "Digest", "tok2"],
        ),
    ];

    for (label, raw_msg, canaries) in raw_cases {
        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_err(raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x5c),
                    "urn:gap:receipt:pending-r36-fix11",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                if depth <= 1 {
                    let raw_vc = sign_raw_vc_json_with_secret_payload(
                        &sk,
                        &raw,
                        vec!["agent:planner-1"],
                        None,
                    );
                    let err = verify_execution_receipt_json(
                        &raw_vc,
                        &vk,
                        &ReceiptVerifyOptions::default(),
                    )
                    .expect_err(&format!(
                        "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                    ));
                    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
                }
            }
        }
    }

    // Direct receipt.rs parity checks on `has_unredacted_*` + clean roundtrips (`token == ***`, `token === secret`)
    assert!(receipt::has_unredacted_bearer_token("Bearer ***é_secret"));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer *** Basic \"tok2\""
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer \"***\" Basic \"tok2\""
    ));
    assert!(receipt::has_unredacted_kv_assignment("token == secret_123"));
    assert!(!receipt::has_unredacted_kv_assignment("token == ***"));
    assert!(!receipt::has_unredacted_kv_assignment("token === secret"));

    for clean_payload in [
        "token == ***",
        "token == \"***\"",
        "token === secret",
        "Authorization: *** X-Safe: \"ok\"",
        "Bearer ***",
        r"Bearer \\",
    ] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = clean_payload.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("clean `{clean_payload}` sign failed: {e}"));
        assert_eq!(signed.credential_subject.request_id, clean_payload);
        let clean_vc =
            sign_raw_vc_json_with_secret_payload(&sk, clean_payload, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("clean `{clean_payload}` verify failed: {e}"));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_json_tab_bearer_bearer_eq_and_escaped_ws_parity() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xB2_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_740_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let raw_cases: &[(&str, &str, &[&str])] = &[
        (
            "f1_bearer_tab_unquoted",
            "Bearer\tsecret_123",
            &["secret_123"],
        ),
        (
            "f1_bearer_tab_utf8",
            "Bearer\t🔐secret_🔑",
            &["🔐", "secret_"],
        ),
        (
            "f2_bearer_eq_dquote",
            "Bearer = \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq_unquoted",
            "Bearer = secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq2_dquote",
            "Bearer == \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq2_unquoted",
            "Bearer == secret_123",
            &["secret_123"],
        ),
        (
            "f2_auth_bearer_eq_stars_basic",
            "Authorization: Bearer = *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
    ];

    for (label, raw_msg, canaries) in raw_cases {
        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x6d),
                    "urn:gap:receipt:pending-r36-fix12",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Finding 4: direct helper parity checks on `has_unredacted_kv_assignment` & `has_unredacted_bearer_token`
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: \"***\" Basic \"tok2\""
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Proxy-Authorization: \"***\" Basic \"tok2\""
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer = *** Basic \"tok2\""
    ));
    assert!(!receipt::has_unredacted_kv_assignment(
        "Authorization: \"***\" realm=foo"
    ));
    assert!(receipt::has_unredacted_bearer_token(
        r#"{"err":"Bearer\tsecret_123","pub":"ok"}"#
    ));
    assert!(!receipt::has_unredacted_bearer_token(
        r#"{"err":"Bearer\t***","pub":"ok"}"#
    ));
    assert!(receipt::has_unredacted_bearer_token(
        "Bearer = \"secret_123\""
    ));
    assert!(receipt::has_unredacted_bearer_token("Bearer = secret_123"));
    assert!(!receipt::has_unredacted_bearer_token("Bearer = \"***\""));
    assert!(!receipt::has_unredacted_bearer_token("Bearer = ***"));
    assert!(!receipt::has_unredacted_bearer_token(r"Bearer \n"));
    assert!(!receipt::has_unredacted_bearer_token(r"Bearer \t"));
    assert!(!receipt::has_unredacted_bearer_token(r"Bearer \r"));
    assert!(!receipt::has_unredacted_bearer_token(r"C:\bearer\test"));

    // Finding 3 + preserved contracts across raw and JSON d=0..4 compact & pretty
    for (label, key, clean_msg) in [
        ("f3_bearer_nl", "err", r"Bearer \n"),
        ("f3_bearer_tab", "err", r"Bearer \t"),
        ("f3_bearer_cr", "err", r"Bearer \r"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
        ("bearer_eq3", "err", "Bearer === secret"),
        ("token_eq3", "err", "token === secret"),
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("token_tab_trailing", "err", "token=***\ttrailing"),
    ] {
        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = clean_msg.to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} raw sign failed: {e}"));
        assert_eq!(signed_raw.credential_subject.request_id, clean_msg);
        let clean_raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, clean_msg, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&clean_raw_vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} raw verify failed: {e}"));

        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for payload in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                let pending = PendingReceipt::new(
                    payload.clone(),
                    payload.clone(),
                    sample_hex(0x6e),
                    "urn:gap:receipt:pending-r36-fix12-clean",
                    None,
                )
                .unwrap_or_else(|e| panic!("{label} d={depth} PendingReceipt failed: {e}"));
                assert_eq!(pending.request_id, payload);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = payload.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} d={depth} sign failed: {e}"));
                assert_eq!(signed.credential_subject.request_id, payload);

                let clean_vc = sign_raw_vc_json_with_secret_payload(
                    &sk,
                    &payload,
                    vec!["agent:planner-1"],
                    None,
                );
                verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| panic!("{label} d={depth} verify failed: {e}"));
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_handle_auth_scheme_eq3_tight_bearer_eq_and_leading_ws_quoted() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xB3_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_740_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1
        (
            "f1_auth_bearer_eq3_unq",
            "Authorization: Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_basic_eq3_unq",
            "Authorization: Basic === secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f1_auth_token_upper_eq3_unq",
            "Authorization: Token === secret_123",
            &["Token", "secret_123"],
        ),
        (
            "f1_auth_token_lower_eq3_unq",
            "Authorization: token === secret_123",
            &["token", "secret_123"],
        ),
        (
            "f1_proxy_bearer_eq3_unq",
            "Proxy-Authorization: Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_eq3_dquote",
            "Authorization: Bearer === \"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_tight_eq3_dquote",
            "Authorization: Bearer===\"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_eq3_stars_basic",
            "Authorization: Bearer === *** Basic \"tok2\"",
            &["Bearer", "Basic", "tok2"],
        ),
        // Finding 2
        (
            "f2_bearer_tight_eq_dquote",
            "Bearer=\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq_unq",
            "Bearer=secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq2_dquote",
            "Bearer==\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq2_unq",
            "Bearer==secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq_tab_unq",
            "Bearer=\tsecret_123",
            &["secret_123"],
        ),
        (
            "f2_auth_bearer_tight_eq_dquote",
            "Authorization: Bearer=\"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        // Finding 3
        (
            "f3_bearer_dquote_leading_ws",
            "Bearer \"  secret_123\"",
            &["secret_123"],
        ),
        (
            "f3_bearer_tight_eq_dquote_leading_ws",
            "Bearer=\"  secret_123\"",
            &["secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x7a),
            "urn:gap:receipt:pending-r36-fix13-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x7b),
                    "urn:gap:receipt:pending-r36-fix13",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}`"
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Direct helper parity checks for Findings 1–3
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer === \"secret_123\""
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer === secret_123"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Proxy-Authorization: Bearer === \"secret_123\""
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Basic === secret_123"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Token === secret_123"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: token === secret_123"
    ));
    assert!(!receipt::has_unredacted_kv_assignment("Bearer === secret"));
    assert!(!receipt::has_unredacted_kv_assignment("token === secret"));
    assert!(receipt::has_unredacted_bearer_token(
        "Bearer=\"secret_123\""
    ));
    assert!(receipt::has_unredacted_bearer_token("Bearer=secret_123"));
    assert!(receipt::has_unredacted_bearer_token(
        "Bearer==\"secret_123\""
    ));
    assert!(receipt::has_unredacted_bearer_token("Bearer==secret_123"));
    assert!(!receipt::has_unredacted_bearer_token("Bearer=\"***\""));
    assert!(!receipt::has_unredacted_bearer_token("Bearer=***"));
    assert!(!receipt::has_unredacted_bearer_token("Bearer==\"***\""));
    assert!(!receipt::has_unredacted_bearer_token("Bearer==***"));
    assert!(!receipt::has_unredacted_bearer_token("Bearer===secret"));
    assert!(!receipt::has_unredacted_bearer_token("Bearer="));
    assert!(receipt::has_unredacted_bearer_token(
        "Bearer \"  secret_123\""
    ));
    assert!(receipt::has_unredacted_bearer_token("Bearer \"  ***\""));
    assert!(!receipt::has_unredacted_bearer_token("Bearer \"   \""));
    assert!(!receipt::has_unredacted_bearer_token("Bearer \"***\""));

    // Preserved clean contracts across raw and JSON d=0..4 compact & pretty
    for (label, key, clean_msg) in [
        ("bearer_eq3", "err", "Bearer === secret"),
        ("bearer_tight_eq3", "err", "Bearer===secret"),
        ("token_eq3", "err", "token === secret"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("token_tab_trailing", "err", "token=***\ttrailing"),
        ("bearer_nl", "err", r"Bearer \n"),
        ("bearer_tab", "err", r"Bearer \t"),
        ("bearer_cr", "err", r"Bearer \r"),
        ("bearer_tight_eq_stars", "err", "Bearer=***"),
        ("bearer_tight_eq2_stars", "err", "Bearer==***"),
        (
            "bearer_tight_eq_stars_tab_trail",
            "err",
            "Bearer=***\ttrailing",
        ),
        ("bearer_tight_eq_empty", "err", "Bearer="),
        ("bearer_dquote_ws_only", "err", "Bearer \"   \""),
    ] {
        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = clean_msg.to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} raw sign failed: {e}"));
        assert_eq!(signed_raw.credential_subject.request_id, clean_msg);
        let clean_raw_vc =
            sign_raw_vc_json_with_secret_payload(&sk, clean_msg, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&clean_raw_vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} raw verify failed: {e}"));

        if label == "bearer_dquote_ws_only" {
            continue;
        }

        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for payload in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                let pending = PendingReceipt::new(
                    payload.clone(),
                    payload.clone(),
                    sample_hex(0x7c),
                    "urn:gap:receipt:pending-r36-fix13-clean",
                    None,
                )
                .unwrap_or_else(|e| panic!("{label} d={depth} PendingReceipt failed: {e}"));
                assert_eq!(pending.request_id, payload);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = payload.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} d={depth} sign failed: {e}"));
                assert_eq!(signed.credential_subject.request_id, payload);

                let clean_vc = sign_raw_vc_json_with_secret_payload(
                    &sk,
                    &payload,
                    vec!["agent:planner-1"],
                    None,
                );
                verify_execution_receipt_json(&clean_vc, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| panic!("{label} d={depth} verify failed: {e}"));
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_chained_auth_scheme_eq3() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xB4_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_740_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        (
            "w13_auth_bearer_eq3_basic",
            "Authorization: Bearer === Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_proxy_bearer_eq3_basic",
            "Proxy-Authorization: Bearer === Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_token",
            "Authorization: Bearer === Token secret_123",
            &["Bearer", "Token", "secret_123"],
        ),
        (
            "w13_auth_basic_eq3_basic",
            "Authorization: Basic === Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_eq3_secret",
            "Authorization: Bearer === === secret_123",
            &["Bearer", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_stars_secret",
            "Authorization: Bearer === *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_secret_eq3_secret",
            "Authorization: Bearer === secret_123 === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "w13_auth_bearer_tight_eq3_basic_eq3_secret",
            "Authorization: Bearer===Basic === secret_123",
            &["Bearer", "Basic", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_basic_quoted",
            "Authorization: Bearer === Basic \"secret_123\"",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_secret_eq3_secret",
            "Authorization: Bearer secret_123 === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "w13_auth_eq3_basic_secret",
            "Authorization: === Basic secret_123",
            &["===", "Basic", "secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x8a),
            "urn:gap:receipt:pending-r36-fix14-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x8b),
                    "urn:gap:receipt:pending-r36-fix14",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Direct helper parity checks for chained === payloads
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer === Basic secret_123"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer *** === secret_456"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: *** === secret_456"
    ));
    assert!(receipt::has_unredacted_kv_assignment(
        "Authorization: Bearer \"***\" === secret_456"
    ));
    assert!(!receipt::has_unredacted_kv_assignment(
        "Authorization: *** realm=foo"
    ));
    assert!(!receipt::has_unredacted_kv_assignment("Bearer === secret"));
    assert!(!receipt::has_unredacted_kv_assignment("token === secret"));
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_autheq_chains_quoted_eq_and_scheme_stars_trailing()
 {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9C_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        (
            "r2f1_autheq_bearer_eq3_qtok1_basic_qtok2",
            "Authorization=Bearer === \"tok1\" Basic \"tok2\"",
            &["Bearer", "tok1", "Basic", "tok2"],
        ),
        (
            "r2f1_proxyeq_bearer_eq3_qtok1_basic_qtok2",
            "Proxy-Authorization=Bearer === \"tok1\" Basic \"tok2\"",
            &["Bearer", "tok1", "Basic", "tok2"],
        ),
        (
            "r2f1_autheq_bearer_eq3_qtok1_eq3_secret",
            "Authorization=Bearer === \"tok1\" === secret_456",
            &["Bearer", "tok1", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_qsecret_eq3_secret",
            "Authorization=Bearer \"secret_123\" === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_secret_eq3_secret",
            "Authorization=Bearer secret_123 === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_stars_eq3_secret",
            "Authorization=Bearer *** === secret_456",
            &["Bearer", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_stars_eq3_secret",
            "Authorization=*** === secret_123",
            &["===", "secret_123"],
        ),
        (
            "r2f1_autheq_bearer_tight_eq3_basic_secret_eq3",
            "Authorization=Bearer===Basic secret_123 === secret_456",
            &["Bearer", "Basic", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_eq3_secret_basic_secret",
            "Authorization=Bearer === secret_123 Basic secret_456",
            &["Bearer", "secret_123", "Basic", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_tight_eq3_secret_basic_secret",
            "Authorization=Bearer===secret_123 Basic secret_456",
            &["Bearer", "secret_123", "Basic", "secret_456"],
        ),
        (
            "r2f2_auth_bearer_qstars_eq_secret",
            "Authorization: Bearer \"***\" = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qstars_eq2_secret",
            "Authorization: Bearer \"***\" == secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_basic_qstars_eq_secret",
            "Authorization: Basic \"***\" = secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qstars_secret",
            "Authorization: Bearer \"***\" secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qsecret_secret",
            "Authorization: Bearer \"secret_123\" secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "r1f1_auth_bearer_stars_secret",
            "Authorization: Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_proxy_bearer_stars_secret",
            "Proxy-Authorization: Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_auth_basic_stars_secret",
            "Authorization: Basic *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r1f1_auth_token_stars_secret",
            "Authorization: Token *** secret_123",
            &["Token", "secret_123"],
        ),
        (
            "r1f1_auth_bearer_eq2_stars_secret",
            "Authorization: Bearer== *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_auth_basic_eq2_stars_secret",
            "Authorization: Basic== *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r1f1_auth_bearer_eq_stars_secret",
            "Authorization: Bearer= *** secret_123",
            &["Bearer", "secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x9a),
            "urn:gap:receipt:pending-r36-fix15-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x9b),
                    "urn:gap:receipt:pending-r36-fix15",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Direct helper parity checks for all 3 Wave #14 findings
    for unredacted in [
        "Authorization=Bearer === \"tok1\" Basic \"tok2\"",
        "Proxy-Authorization=Bearer === \"tok1\" Basic \"tok2\"",
        "Authorization=Bearer \"secret_123\" === secret_456",
        "Authorization=Bearer secret_123 === secret_456",
        "Authorization=Bearer *** === secret_456",
        "Authorization=*** === secret_123",
        "Authorization=Bearer===Basic secret_123 === secret_456",
        "Authorization=Bearer === secret_123 Basic secret_456",
        "Authorization=Bearer===secret_123 Basic secret_456",
        "Authorization: Bearer \"***\" = secret_123",
        "Authorization: Bearer \"***\" == secret_123",
        "Authorization: Basic \"***\" = secret_123",
        "Authorization: Bearer \"***\" secret_123",
        "Authorization: Bearer *** secret_123",
        "Proxy-Authorization: Bearer *** secret_123",
        "Authorization: Basic *** secret_123",
        "Authorization: Token *** secret_123",
        "Authorization: Bearer== *** secret_123",
        "Authorization: Basic== *** secret_123",
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(unredacted),
            "expected unredacted KV detection for `{unredacted}`"
        );
    }
    for clean in [
        "Authorization: *** realm=foo",
        "Authorization: *** X-Safe: \"ok\"",
        "Authorization: *** trailing_word",
        "Authorization: *** token failed",
        "authorization: failed for user",
        "Authorization=***&next=ok",
        "Bearer === secret",
        "token === secret",
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean),
            "expected clean KV check for `{clean}`"
        );
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_non_auth_bearer_kv_autheq_stars_b64_userpass_and_quoted_stars()
 {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9D_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        (
            "f1_token_eq_bearer_tight_eq_qsecret",
            r#"token=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_tight_eq2_qsecret",
            r#"token=Bearer=="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_col_bearer_tight_eq_qsecret",
            r#"token: Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_apikey_eq_bearer_tight_eq_qsecret",
            r#"api_key=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_password_eq_bearer_tight_eq_qsecret",
            r#"password=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_secret_eq_bearer_sp_eq_secret",
            "secret=Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq_secret",
            "token=Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_col_bearer_sp_eq_secret",
            "token: Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq2_secret",
            "token=Bearer == secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq3_secret",
            "token=Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_stars_secret",
            "token=Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f2_autheq_bearer_eq_stars_2sec",
            "Authorization=Bearer=*** secret_123 secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_bearer_eq2_stars_2sec",
            "Authorization=Bearer==*** secret_123 secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_bearer_eq_stars_for_sec",
            "Authorization=Bearer=*** for secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f3a_auth_bearer_stars_b64_1",
            "Authorization: Bearer *** dG9rZW4=",
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_auth_bearer_stars_b64_2",
            "Authorization: Bearer *** c2VjcmV0==",
            &["Bearer", "c2VjcmV0=="],
        ),
        (
            "f3a_auth_bearer_qstars_b64_1",
            r#"Authorization: Bearer "***" dG9rZW4="#,
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_autheq_bearer_stars_b64_1",
            "Authorization=Bearer *** dG9rZW4=",
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_auth_bare_stars_b64_1",
            "Authorization: *** dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "f3b_auth_bearer_stars_userpass",
            "Authorization: Bearer *** user:secret_pass",
            &["Bearer", "user:secret_pass", "secret_pass"],
        ),
        (
            "f3b_auth_basic_stars_userpass",
            "Authorization: Basic *** user:secret_pass",
            &["Basic", "user:secret_pass", "secret_pass"],
        ),
        (
            "f3b_auth_bare_stars_userpass",
            "Authorization: *** user:secret_pass",
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f3c_auth_qstars_secret",
            r#"Authorization: "***" secret_123"#,
            &["secret_123"],
        ),
        (
            "f3c_proxy_qstars_secret",
            r#"Proxy-Authorization: "***" secret_123"#,
            &["secret_123"],
        ),
        (
            "f3c_autheq_qstars_secret",
            r#"Authorization="***" secret_123"#,
            &["secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x9c),
            "urn:gap:receipt:pending-r36-fix16-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x9d),
                    "urn:gap:receipt:pending-r36-fix16",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Direct helper parity checks for Findings 1, 2, 3a, 3b, 3c
    for unredacted in [
        r#"token=Bearer="secret_123""#,
        r#"token=Bearer=="secret_123""#,
        "token=Bearer = secret_123",
        "token=Bearer == secret_123",
        "token=Bearer === secret_123",
        "token=Bearer *** secret_123",
        "Authorization=Bearer=*** secret_123 secret_456",
        "Authorization=Bearer==*** secret_123 secret_456",
        "Authorization=Bearer=*** for secret_123",
        "Authorization: Bearer *** dG9rZW4=",
        "Authorization: Bearer *** c2VjcmV0==",
        r#"Authorization: Bearer "***" dG9rZW4="#,
        "Authorization=Bearer *** dG9rZW4=",
        "Authorization: *** dG9rZW4=",
        "Authorization: Bearer *** user:secret_pass",
        "Authorization: Basic *** user:secret_pass",
        "Authorization: *** user:secret_pass",
        r#"Authorization: "***" secret_123"#,
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(unredacted),
            "expected unredacted KV detection for `{unredacted}`"
        );
    }
    for clean in [
        "Authorization: *** realm=foo",
        "Authorization: *** X-Safe: \"ok\"",
        "Authorization: *** trailing_word",
        "Authorization: *** token failed",
        "authorization: failed for user",
        "Authorization=***&next=ok",
        "Bearer === secret",
        "token === secret",
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean),
            "expected clean KV check for `{clean}`"
        );
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_quoted_stars_bearer_and_non_auth_all_schemes_kv()
{
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9E_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        (
            "f1_bearer_qstars_b64_1",
            r#"Bearer "***" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f1_bearer_qstars_b64_2",
            r#"Bearer "***" c2VjcmV0=="#,
            &["c2VjcmV0=="],
        ),
        (
            "f1_bearer_qstars_userpass",
            r#"Bearer "***" user:secret_pass"#,
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_sqstars_b64_1",
            "Bearer '***' dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "f1_bearer_eq_qstars_b64",
            r#"Bearer="***" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f2_token_eq_basic_q",
            r#"token=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_eq2_q",
            r#"token=Basic=="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_col_basic_q",
            r#"token: Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_apikey_eq_basic_q",
            r#"api_key=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq",
            "token=Basic = secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq2",
            "token=Basic == secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq3",
            "token=Basic === secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_stars_sec",
            "token=Basic *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sec",
            "token=Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_token_q",
            r#"token=Token="secret_123""#,
            &["Token", "secret_123"],
        ),
        (
            "f2_token_eq_token_sec",
            "token=Token secret_123",
            &["Token", "secret_123"],
        ),
        (
            "f2_token_eq_digest_multi",
            r#"token=Digest username="alice", realm="api""#,
            &["Digest", "alice"],
        ),
        (
            "f2_token_eq_dpop_sec",
            "token=DPoP dpop_secret_123",
            &["DPoP", "dpop_secret_123"],
        ),
        (
            "f2_token_eq_apikey_sec",
            "token=ApiKey key_secret_123",
            &["ApiKey", "key_secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x9e),
            "urn:gap:receipt:pending-r36-fix17-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x9f),
                    "urn:gap:receipt:pending-r36-fix17",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Direct helper parity checks
    for unredacted in [
        r#"Bearer "***" dG9rZW4="#,
        r#"Bearer "***" c2VjcmV0=="#,
        r#"Bearer "***" user:secret_pass"#,
        r#"{"err":"Bearer \"***\" dG9rZW4=","pub":"ok"}"#,
    ] {
        assert!(
            receipt::has_unredacted_bearer_token(unredacted),
            "expected unredacted Bearer detection for `{unredacted}`"
        );
    }
    assert!(!receipt::has_unredacted_bearer_token(
        r#"Bearer "***" trailing_word"#
    ));
    for unredacted_kv in [
        r#"token=Basic="secret_123""#,
        r#"token=Basic=="secret_123""#,
        "token=Basic = secret_123",
        "token=Basic === secret_123",
        "token=Basic *** secret_123",
        "token=Basic secret_123",
        r#"token=Token="secret_123""#,
        "token=Token secret_123",
        r#"token=Digest username="alice", realm="api""#,
        "token=DPoP dpop_secret_123",
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(unredacted_kv),
            "expected unredacted KV detection for `{unredacted_kv}`"
        );
    }
    for clean in [
        "token === secret",
        "token=***\ttrailing",
        "token=***",
        "Authorization: *** realm=foo",
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean),
            "expected clean KV check for `{clean}`"
        );
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_quoted_bearer_nbsp_and_non_auth_kv_edges() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0x9F_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Wave #17 Finding 1 + unquoted
        (
            "f1_bearer_q_b64_1",
            r#"Bearer "tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_bearer_q_b64_2",
            r#"Bearer "tok1" c2VjcmV0=="#,
            &["tok1", "c2VjcmV0=="],
        ),
        (
            "f1_bearer_q_userpass",
            r#"Bearer "tok1" user:secret_pass"#,
            &["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_q_b64_userpass",
            r#"Bearer "tok1" dG9rZW4= user:secret_pass"#,
            &["tok1", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_sq_b64",
            "Bearer 'tok1' dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_bearer_eq_q_b64",
            r#"Bearer="tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        // Auditor NBSP & Unicode HWS caveat
        (
            "nbsp_bearer_qstars_b64",
            "Bearer \"***\"\u{00A0}dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "nbsp_bearer_stars_b64",
            "Bearer ***\u{00A0}dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "nbsp_bearer_qtok_userpass",
            "Bearer \"tok1\"\u{00A0}user:secret_pass",
            &["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "thinsp_bearer_qstars_b64",
            "Bearer \"***\"\u{2009}dG9rZW4=",
            &["dG9rZW4="],
        ),
        // Wave #17 Finding 2
        (
            "f2_token_basic_q_b64",
            r#"token=Basic "tok1" dG9rZW4="#,
            &["Basic", "tok1", "dG9rZW4="],
        ),
        (
            "f2_token_basic_q_userpass",
            r#"token=Basic "tok1" user:secret_pass"#,
            &["Basic", "tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_token_basic_q_sec",
            r#"token=Basic "tok1" secret_123"#,
            &["Basic", "tok1", "secret_123"],
        ),
        (
            "f2_token_bearer_q_b64",
            r#"token=Bearer "tok1" dG9rZW4="#,
            &["Bearer", "tok1", "dG9rZW4="],
        ),
        (
            "f2_token_bearer_q_sec",
            r#"token=Bearer "tok1" secret_123"#,
            &["Bearer", "tok1", "secret_123"],
        ),
        (
            "f2_token_basic_b64_userpass",
            "token=Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_token_basic_sec2",
            "token=Basic secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_token_basic_eq_sec2",
            "token=Basic=secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_token_digest_eq_multi",
            r#"token=Digest="tok1", response="secret_123""#,
            &["Digest", "tok1", "secret_123"],
        ),
        (
            "f2_token_digest_eq_stars_multi",
            r#"token=Digest="***", response="secret_123""#,
            &["Digest", "secret_123"],
        ),
        (
            "f2_token_oauth_eq_multi",
            r#"token=OAuth="tok1", oauth_token="secret_123""#,
            &["OAuth", "tok1", "secret_123"],
        ),
        (
            "f2_token_basic_colon_q",
            r#"token=Basic: "secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_basic_colon_unq",
            "token=Basic: secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_token_colon_q",
            r#"token=Token: "secret_123""#,
            &["Token", "secret_123"],
        ),
        (
            "f2_token_stars_basic",
            "token=*** Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_qstars_basic",
            r#"token="***" Basic secret_123"#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_stars_basic_eq",
            r#"token=*** Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_stars_basic_colon",
            r#"token=*** Basic: "secret_123""#,
            &["Basic", "secret_123"],
        ),
        ("f2_token_stars_b64", "token=*** dG9rZW4=", &["dG9rZW4="]),
        (
            "f2_token_stars_userpass",
            "token=*** user:secret_pass",
            &["user:secret_pass", "secret_pass"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0x9a),
            "urn:gap:receipt:pending-r36-fix18-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0x9b),
                    "urn:gap:receipt:pending-r36-fix18",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Half-scrubbed forged VCs MUST be rejected
    for half in [
        "Bearer ***\u{00A0}dG9rZW4=",
        "Bearer \"***\"\u{00A0}dG9rZW4=",
        "token=*** dG9rZW4=",
        "token=*** user:secret_pass",
        "token=*** Basic secret_123",
        r#"token="***" Basic secret_123"#,
        r#"token=*** Basic="secret_123""#,
        r#"token=*** Basic: "secret_123""#,
        r#"token=Digest="***", response="secret_123""#,
    ] {
        let forged_half =
            sign_raw_vc_json_with_secret_payload(&sk, half, vec!["agent:planner-1"], None);
        let err =
            verify_execution_receipt_json(&forged_half, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("half-scrubbed `{half}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }

    // Direct helper parity checks
    for unredacted in [
        "Bearer \"***\"\u{00A0}dG9rZW4=",
        "Bearer ***\u{00A0}dG9rZW4=",
        r#"Bearer "tok1" dG9rZW4="#,
    ] {
        assert!(
            receipt::has_unredacted_bearer_token(unredacted),
            "expected unredacted Bearer detection for `{unredacted}`"
        );
    }
    for clean_bearer in [
        "Bearer \"***\"\u{00A0}trailing_word",
        "Bearer ***\u{00A0}trailing_word",
    ] {
        assert!(
            !receipt::has_unredacted_bearer_token(clean_bearer),
            "expected clean Bearer check for `{clean_bearer}`"
        );
    }
    for unredacted_kv in [
        "token=*** Basic secret_123",
        r#"token="***" Basic secret_123"#,
        r#"token=*** Basic="secret_123""#,
        r#"token=*** Basic: "secret_123""#,
        "token=*** dG9rZW4=",
        "token=*** user:secret_pass",
        "token=***\u{00A0}dG9rZW4=",
        r#"token=Digest="***", response="secret_123""#,
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(unredacted_kv),
            "expected unredacted KV detection for `{unredacted_kv}`"
        );
    }
    for clean_kv in [
        "token === secret",
        "token=***\ttrailing",
        "token=***\u{00A0}trailing",
        r#"token="***" trailing_word"#,
        "Authorization: *** realm=foo",
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean_kv),
            "expected clean KV check for `{clean_kv}`"
        );
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_scrub_and_reject_auth_header_quoted_and_unquoted_trailing_creds() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xA1_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Quoted non-*** (and empty) credentials under Authorization / Proxy-Authorization
        (
            "f1_auth_q_b64",
            r#"Authorization: "tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_q_userpass",
            r#"Authorization: "tok1" user:secret_pass"#,
            &["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_auth_q_sec",
            r#"Authorization: "tok1" secret_123"#,
            &["tok1", "secret_123"],
        ),
        (
            "f1_proxy_q_b64",
            r#"Proxy-Authorization: "tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_sq_b64",
            "Authorization: 'tok1' dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_autheq_q_b64",
            r#"Authorization="tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_proxyeq_q_b64",
            r#"Proxy-Authorization="tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_q_nbsp_b64",
            "Authorization: \"tok1\"\u{00A0}dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_empty_q_b64",
            r#"Authorization: "" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f1_auth_esc_dq_b64",
            r#"Authorization: \"tok1\" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        // Finding 2 (Option B): Unquoted scheme credentials + trailing b64/user:pass/chained schemes/assigns
        (
            "f2_auth_basic_b64_userpass",
            "Authorization: Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_proxy_basic_b64_userpass",
            "Proxy-Authorization: Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_colon_sp_b64_userpass",
            "Authorization: Basic: dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_colon_tight_b64_userpass",
            "Authorization: Basic:dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_dpop_sec_b64",
            "Authorization: DPoP secret_123 dG9rZW4=",
            &["DPoP", "secret_123", "dG9rZW4="],
        ),
        (
            "f2_auth_token_sec_userpass",
            "Authorization: Token secret_123 user:secret_pass",
            &["Token", "secret_123", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_autheq_basic_b64_userpass",
            "Authorization=Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_sp_eq_b64_userpass",
            "Authorization: Basic = dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_eq_sec2",
            "Authorization: Basic=secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_basic_eq_sec2",
            "Authorization=Basic=secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_auth_basic_q_b64",
            r#"Authorization: Basic "tok1" dG9rZW4="#,
            &["Basic", "tok1", "dG9rZW4="],
        ),
        (
            "f2_auth_digest_eq_multi",
            r#"Authorization: Digest="tok1", response="secret_123""#,
            &["Digest", "tok1", "secret_123"],
        ),
        (
            "f2_auth_basic_colon_q",
            r#"Authorization: Basic: "secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_auth_stars_basic_sec",
            "Authorization: *** Basic secret_123",
            &["Basic", "secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let pending_raw = PendingReceipt::new(
            (*raw_msg).to_owned(),
            (*raw_msg).to_owned(),
            sample_hex(0xa1),
            "urn:gap:receipt:pending-r36-fix19-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in *canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = (*raw_msg).to_owned();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in *canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0xa2),
                    "urn:gap:receipt:pending-r36-fix19",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in *canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in *canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Preserved partial-clean contract: Authorization: Basic secret_123 trailing_word -> Authorization: *** trailing_word
    let mut unsigned_trail = sample_unsigned_receipt(1, 2, 1, None);
    unsigned_trail.credential_subject.request_id =
        "Authorization: Basic secret_123 trailing_word".to_owned();
    let signed_trail = sign_execution_receipt(unsigned_trail, &sk, "did:web:gw#k1", ts, None)
        .expect("preserved trailing_word receipt");
    assert_eq!(
        signed_trail.credential_subject.request_id,
        "Authorization: *** trailing_word"
    );
    let trail_json = signed_trail.to_json_string().expect("trail json");
    verify_execution_receipt_json(&trail_json, &vk, &ReceiptVerifyOptions::default())
        .expect("preserved trailing_word receipt must verify");

    // Half-scrubbed forged VCs MUST be rejected
    for half in [
        r#"Authorization: "***" dG9rZW4="#,
        r#"Authorization: "***" user:secret_pass"#,
        r#"Authorization: "***" secret_123"#,
        r#"Authorization: "" dG9rZW4="#,
        r#"Proxy-Authorization: "***" dG9rZW4="#,
        r#"Authorization="***" dG9rZW4="#,
        "Authorization: \"***\"\u{00A0}dG9rZW4=",
        "Authorization: *** dG9rZW4=",
        "Authorization: *** user:secret_pass",
        "Authorization: *** Basic secret_123",
    ] {
        let forged_half =
            sign_raw_vc_json_with_secret_payload(&sk, half, vec!["agent:planner-1"], None);
        let err =
            verify_execution_receipt_json(&forged_half, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("half-scrubbed `{half}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }

    // Direct helper parity checks
    for unredacted_kv in [
        r#"Authorization: "***" dG9rZW4="#,
        r#"Authorization: "***" user:secret_pass"#,
        r#"Authorization: "***" secret_123"#,
        r#"Authorization: "" dG9rZW4="#,
        r#"Proxy-Authorization: "***" dG9rZW4="#,
        r#"Authorization="***" dG9rZW4="#,
        "Authorization: \"***\"\u{00A0}dG9rZW4=",
        "Authorization: Basic dG9rZW4= user:secret_pass",
        "Authorization: Basic: dG9rZW4= user:secret_pass",
        "Authorization: *** Basic secret_123",
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(unredacted_kv),
            "expected unredacted KV detection for `{unredacted_kv}`"
        );
    }
    for clean_kv in [
        "Authorization: *** realm=foo",
        r#"Authorization: *** X-Safe: "ok""#,
        "Authorization: *** token failed",
        "Authorization: *** trailing_word",
        "token === secret",
        "token=***\ttrailing",
        r#"token="***" trailing_word"#,
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean_kv),
            "expected clean KV check for `{clean_kv}`"
        );
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_parity_across_all_schemes_tight_colon_eq3_and_forged_vcs() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xA2_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let non_multi_schemes = [
        "GNAP",
        "DPoP",
        "Token",
        "Private-Token",
        "Concealed",
        "PAT",
        "Basic",
        "Bearer",
        "ApiKey",
        "Api-Key",
        "Api_Key",
        "Negotiate",
        "NTLM",
        "Bot",
    ];
    let mut secret_cases: Vec<(String, String, Vec<&'static str>)> = Vec::new();
    for scheme in non_multi_schemes {
        secret_cases.push((
            format!("{scheme}_colon_param"),
            format!(r#"Authorization: {scheme}:username="alice", response="secret_mp""#),
            vec!["alice", "secret_mp"],
        ));
        secret_cases.push((
            format!("{scheme}_autheq_colon_q_param"),
            format!(r#"Authorization={scheme}:"tok1", response="secret_mp""#),
            vec!["tok1", "secret_mp"],
        ));
        secret_cases.push((
            format!("{scheme}_autheq_eq3_param"),
            format!(r#"Authorization={scheme} === username="alice", response="secret_mp""#),
            vec!["alice", "secret_mp"],
        ));
    }
    secret_cases.extend([
        (
            "digest_autheq_colon_q_param".to_owned(),
            r#"Authorization=Digest:"tok1", response="secret_mp""#.to_owned(),
            vec!["tok1", "secret_mp"],
        ),
        (
            "token_gnap_eq3_param".to_owned(),
            r#"token=GNAP === username="alice", response="secret_mp""#.to_owned(),
            vec!["alice", "secret_mp"],
        ),
        (
            "basic_colon_dpop".to_owned(),
            "Authorization: Basic:DPoP secret_456".to_owned(),
            vec!["DPoP", "secret_456"],
        ),
        (
            "basic_sp_token_colon_param".to_owned(),
            r#"Authorization: Basic Token:username="alice", response="secret_mp""#.to_owned(),
            vec!["Token", "alice", "secret_mp"],
        ),
        (
            "basic_colon_eq3_sec".to_owned(),
            "Authorization: Basic:=== secret_123".to_owned(),
            vec!["secret_123"],
        ),
        (
            "basic_colon_eq_q_b64".to_owned(),
            r#"Authorization: Basic:="tok1" dG9rZW4="#.to_owned(),
            vec!["tok1", "dG9rZW4="],
        ),
        (
            "basic_colon_sp_eq_param".to_owned(),
            r#"Authorization: Basic: = username="alice", response="secret_mp""#.to_owned(),
            vec!["alice", "secret_mp"],
        ),
        (
            "token_basic_colon_sp_eq_param".to_owned(),
            r#"token=Basic: = username="alice", response="secret_mp""#.to_owned(),
            vec!["alice", "secret_mp"],
        ),
    ]);

    for (label, raw_msg, canaries) in &secret_cases {
        let pending_raw = PendingReceipt::new(
            raw_msg.clone(),
            raw_msg.clone(),
            sample_hex(0xb1),
            "urn:gap:receipt:pending-r36-fix20-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        for canary in canaries {
            assert!(
                !pending_raw.request_id.contains(canary),
                "{label} (raw): PendingReceipt leaked `{canary}` in {}",
                pending_raw.request_id
            );
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = raw_msg.clone();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        for canary in canaries {
            assert!(
                !signed_raw.credential_subject.request_id.contains(canary),
                "{label} (raw): signed leaked `{canary}` in {}",
                signed_raw.credential_subject.request_id
            );
        }
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let pending = PendingReceipt::new(
                    raw.clone(),
                    raw.clone(),
                    sample_hex(0xb2),
                    "urn:gap:receipt:pending-r36-fix20",
                    None,
                )
                .unwrap_or_else(|e| {
                    panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                });
                for canary in canaries {
                    assert!(
                        !pending.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): PendingReceipt leaked `{canary}` in {}",
                        pending.request_id
                    );
                }
                verify_all_json_layers(label, &pending.request_id, depth);

                let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                unsigned.credential_subject.request_id = raw.clone();
                let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                    .unwrap_or_else(|e| panic!("{label} ({fmt_name} d={depth}): sign failed: {e}"));
                for canary in canaries {
                    assert!(
                        !signed.credential_subject.request_id.contains(canary),
                        "{label} ({fmt_name} d={depth}): signed leaked `{canary}` in {}",
                        signed.credential_subject.request_id
                    );
                }
                verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                let json_str = signed.to_json_string().expect("receipt json");
                verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                    });

                let forged_vc =
                    sign_raw_vc_json_with_secret_payload(&sk, &raw, vec!["agent:planner-1"], None);
                let err = verify_execution_receipt_json(
                    &forged_vc,
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .expect_err(&format!(
                    "{label} ({fmt_name} d={depth}): forged raw VC must be rejected"
                ));
                assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
            }
        }
    }

    // Half-scrubbed forged VCs MUST be rejected
    for half in [
        r#"Authorization: ***"alice", response="secret_mp""#,
        r#"Authorization=***, response="secret_mp""#,
        r#"Authorization: GNAP:username="***", response="***""#,
        r#"Authorization: DPoP:username="alice", response="***""#,
        r#"Authorization: Token:key="***", secret="secret_mp""#,
        r#"Authorization: Bearer username="alice", response="***""#,
        "Authorization: Basic:*** user:secret_pass",
        "Authorization: Basic:*** trailing_word",
        "Authorization: Bearer *** trailing_word",
    ] {
        let forged_half =
            sign_raw_vc_json_with_secret_payload(&sk, half, vec!["agent:planner-1"], None);
        let err =
            verify_execution_receipt_json(&forged_half, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("half-scrubbed `{half}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }

    // Direct helper edge parity (`receipt.rs:1951`) + preserved Option B & clean contracts
    assert!(
        receipt::has_unredacted_kv_assignment(
            r#"Authorization: Bearer username="alice", response="***""#
        ),
        "direct has_unredacted_kv_assignment must flag Bearer param KV"
    );
    assert!(
        receipt::has_unredacted_kv_assignment(r#"Authorization=***, response="secret_mp""#),
        "direct has_unredacted_kv_assignment must flag comma-chained param after ="
    );

    for (raw, expected) in [
        (
            "Authorization: Bearer secret_tok trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization: Basic dXNlcjpwYXNzMTI= trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization: GNAP secret_tok trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization=Bearer === secret_123; next=ok",
            "Authorization=***; next=ok",
        ),
        (
            r#"Authorization: Basic secret_123, X-Safe: "ok""#,
            r#"Authorization: ***, X-Safe: "ok""#,
        ),
    ] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("preserved `{raw}` sign failed: {e}"));
        assert_eq!(signed.credential_subject.request_id, expected);
        let json_str = signed.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("preserved `{raw}` verify failed: {e}"));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn pending_and_execution_receipt_reject_space_separated_auth_param_kv_and_half_scrubbed_vcs() {
    use std::collections::BTreeMap;

    let sk = Ed25519SigningKey::from_seed([0xA3_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub"
                );
            }
        }
    };

    let mut cases: Vec<(String, String, &'static str, Vec<&'static str>, bool)> = vec![
        (
            "v1_auth_q_sp_param".to_owned(),
            r#"Authorization: "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "v2_auth_stars_sp_param".to_owned(),
            r#"Authorization: *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "v3_auth_qstars_sp_param".to_owned(),
            r#"Authorization: "***" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "v4_auth_bearer_stars_sp_param".to_owned(),
            r#"Authorization: Bearer *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["Bearer", "alice", "secret_mp"],
            true,
        ),
        (
            "v5_auth_gnap_stars_sp_param".to_owned(),
            r#"Authorization: GNAP *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["GNAP", "alice", "secret_mp"],
            true,
        ),
        (
            "v6_auth_gnap_q_sp_param".to_owned(),
            r#"Authorization: GNAP "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["GNAP", "tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "v7_auth_bearer_q_sp_param".to_owned(),
            r#"Authorization: Bearer "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["Bearer", "tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "token_bearer_stars_sp_param".to_owned(),
            r#"token=Bearer *** username="alice", response="secret_mp""#.to_owned(),
            "token=***",
            vec!["Bearer", "alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_stars_sp_param".to_owned(),
            r#"Bearer *** username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_qstars_sp_param".to_owned(),
            r#"Bearer "***" username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["alice", "secret_mp"],
            true,
        ),
    ];

    for scheme in [
        "Basic", "Bearer", "GNAP", "DPoP", "Token", "Digest", "OAuth",
    ] {
        for (hdr_name, prefix, exp) in [
            ("auth", "Authorization: ", "Authorization: ***"),
            ("proxy", "Proxy-Authorization: ", "Proxy-Authorization: ***"),
            ("autheq", "Authorization=", "Authorization=***"),
            ("tokeneq", "token=", "token=***"),
        ] {
            for (sep_name, sep) in [
                ("sp", " "),
                ("nbsp", "\u{00A0}"),
                ("colon", ":"),
                ("eq3", " === "),
            ] {
                cases.push((
                    format!("{hdr_name}_{scheme}_{sep_name}_stars_param"),
                    format!(r#"{prefix}{scheme}{sep}*** username="alice", response="secret_mp""#),
                    exp,
                    vec!["alice", "secret_mp"],
                    scheme == "Bearer" && sep_name == "sp",
                ));
            }
        }
    }

    for (label, raw_msg, expected_raw, canaries, check_deep) in &cases {
        let pending_raw = PendingReceipt::new(
            raw_msg.clone(),
            raw_msg.clone(),
            sample_hex(0xc1),
            "urn:gap:receipt:pending-r36-fix21-raw",
            None,
        )
        .unwrap_or_else(|e| panic!("{label} (raw): PendingReceipt failed: {e}"));
        assert_eq!(pending_raw.request_id, *expected_raw, "{label} (pending)");
        for canary in canaries {
            assert!(!pending_raw.request_id.contains(canary));
        }

        let mut unsigned_raw = sample_unsigned_receipt(1, 2, 1, None);
        unsigned_raw.credential_subject.request_id = raw_msg.clone();
        let signed_raw = sign_execution_receipt(unsigned_raw, &sk, "did:web:gw#k1", ts, None)
            .unwrap_or_else(|e| panic!("{label} (raw): sign failed: {e}"));
        assert_eq!(
            signed_raw.credential_subject.request_id, *expected_raw,
            "{label} (signed)"
        );
        let json_raw = signed_raw.to_json_string().expect("receipt json");
        verify_execution_receipt_json(&json_raw, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("{label} (raw): verify failed: {e}"));

        let forged_raw =
            sign_raw_vc_json_with_secret_payload(&sk, raw_msg, vec!["agent:planner-1"], None);
        let err_raw =
            verify_execution_receipt_json(&forged_raw, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("{label} (raw): forged raw VC must be rejected"));
        assert_eq!(err_raw.kind, ReceiptVerifyErrorKind::VerificationFailed);

        if *check_deep {
            let inner = json_kv("err", raw_msg, "ok");
            for depth in 0..=4 {
                for (fmt_name, raw) in [
                    ("compact", nest_compact(&inner, depth)),
                    ("pretty", nest_pretty(&inner, depth)),
                ] {
                    let pending = PendingReceipt::new(
                        raw.clone(),
                        raw.clone(),
                        sample_hex(0xc2),
                        "urn:gap:receipt:pending-r36-fix21",
                        None,
                    )
                    .unwrap_or_else(|e| {
                        panic!("{label} ({fmt_name} d={depth}): PendingReceipt failed: {e}")
                    });
                    for canary in canaries {
                        assert!(!pending.request_id.contains(canary));
                    }
                    verify_all_json_layers(label, &pending.request_id, depth);

                    let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
                    unsigned.credential_subject.request_id = raw.clone();
                    let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, None)
                        .unwrap_or_else(|e| {
                            panic!("{label} ({fmt_name} d={depth}): sign failed: {e}")
                        });
                    for canary in canaries {
                        assert!(!signed.credential_subject.request_id.contains(canary));
                    }
                    verify_all_json_layers(label, &signed.credential_subject.request_id, depth);

                    let json_str = signed.to_json_string().expect("receipt json");
                    verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
                        .unwrap_or_else(|e| {
                            panic!("{label} ({fmt_name} d={depth}): verify failed: {e}")
                        });

                    let forged_vc = sign_raw_vc_json_with_secret_payload(
                        &sk,
                        &raw,
                        vec!["agent:planner-1"],
                        None,
                    );
                    let err = verify_execution_receipt_json(
                        &forged_vc,
                        &vk,
                        &ReceiptVerifyOptions::default(),
                    )
                    .expect_err(&format!(
                        "{label} ({fmt_name} d={depth}): forged VC must be rejected"
                    ));
                    assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
                }
            }
        }
    }

    // Half-scrubbed forged VCs and direct helper parity (`has_unredacted_kv_assignment` / `has_unredacted_bearer_token`)
    for half in [
        r#"Authorization: *** username="alice", response="secret_mp""#,
        r#"Authorization: "***" username="alice", response="secret_mp""#,
        r#"Authorization: *** username="***", response="***""#,
        r#"Authorization: *** username="alice""#,
        r#"Authorization: *** realm=foo, response="secret_mp""#,
        r#"Authorization: *** realm="secret_realm""#,
        r#"Authorization: *** username = "alice""#,
        r#"Authorization: *** username=="alice""#,
        r#"Proxy-Authorization: *** username="alice", response="secret_mp""#,
        r#"Authorization=*** username="alice", response="secret_mp""#,
        r#"token=*** username="alice", response="secret_mp""#,
        r#"token="***" username="alice", response="secret_mp""#,
        r#"token=Bearer *** username="alice", response="secret_mp""#,
        r#"Authorization: Bearer *** username="alice", response="secret_mp""#,
        r#"Authorization: GNAP *** username="alice", response="secret_mp""#,
    ] {
        assert!(
            receipt::has_unredacted_kv_assignment(half),
            "has_unredacted_kv_assignment must flag `{half}`"
        );
        let forged_half =
            sign_raw_vc_json_with_secret_payload(&sk, half, vec!["agent:planner-1"], None);
        let err =
            verify_execution_receipt_json(&forged_half, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("half-scrubbed `{half}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }

    for standalone_half in [
        r#"Bearer *** username="alice", response="secret_mp""#,
        r#"Bearer "***" username="alice", response="secret_mp""#,
        "Bearer ***\u{00A0}username=\"alice\", response=\"secret_mp\"",
    ] {
        assert!(
            receipt::has_unredacted_bearer_token(standalone_half),
            "has_unredacted_bearer_token must flag `{standalone_half}`"
        );
        let forged_half = sign_raw_vc_json_with_secret_payload(
            &sk,
            standalone_half,
            vec!["agent:planner-1"],
            None,
        );
        let err =
            verify_execution_receipt_json(&forged_half, &vk, &ReceiptVerifyOptions::default())
                .expect_err(&format!("standalone `{standalone_half}` must be rejected"));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);
    }

    // Preserved clean & Option B contracts
    for clean in [
        "Authorization: *** realm=foo",
        r#"Authorization: "***" realm=foo"#,
        r#"Authorization: *** X-Safe: "ok""#,
        "Authorization: *** trailing_word",
        "Authorization: *** token failed",
        "token=***\ttrailing",
        "Bearer ***\u{00A0}trailing_word",
        r#"Bearer "***" trailing_word"#,
    ] {
        assert!(
            !receipt::has_unredacted_kv_assignment(clean),
            "clean `{clean}` flagged by has_unredacted_kv_assignment"
        );
        assert!(
            !receipt::has_unredacted_bearer_token(clean),
            "clean `{clean}` flagged by has_unredacted_bearer_token"
        );
        let vc = sign_raw_vc_json_with_secret_payload(&sk, clean, vec!["agent:planner-1"], None);
        verify_execution_receipt_json(&vc, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("clean `{clean}` verify failed: {e}"));
    }
}
