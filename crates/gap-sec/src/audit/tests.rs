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

// spec: REC-005, REC-007, SEC-041, SEC-042, INV-15, TM-18
// ADR-034
#[test]
fn receipt_sign_and_verify_agree_by_fixed_point_across_all_adr_034_patterns() {
    let sk = Ed25519SigningKey::from_seed([0x97_u8; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let ts = Timestamp::from_unix_millis(1_763_730_000_000).expect("ts");
    let redactor = crate::vault::Redactor::new();

    let adr_034_cases = [
        (
            "pem_private_key",
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEISECRETBODY\n-----END EC PRIVATE KEY-----",
            "MHcCAQEEISECRETBODY",
        ),
        (
            "authorization_basic",
            "Authorization: Basic dXNlcjpzZWNyZXQ=",
            "dXNlcjpzZWNyZXQ=",
        ),
        (
            "proxy_authorization_digest",
            "Proxy-Authorization: Digest username=\"u\", response=\"deadbeef99\"",
            "deadbeef99",
        ),
        (
            "standalone_bearer",
            "Bearer token68_secret_abc.def-123==",
            "token68_secret_abc",
        ),
        (
            "compact_jws",
            "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyIn0.sig_secret_999",
            "sig_secret_999",
        ),
        (
            "compact_jwe_dir",
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv_sec.ct_sec.tag_sec",
            "ct_sec",
        ),
        (
            "known_prefix_asia",
            "ASIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
        ),
        (
            "known_prefix_github_pat",
            "github_pat_11AAAAAA00000000000000_BBBB",
            "github_pat_11AAAAAA",
        ),
        (
            "url_userinfo",
            "https://svc:s3cr3t@db.internal:5432/app",
            "s3cr3t",
        ),
        (
            "cookie_header",
            "Cookie: sid=cookie_secret_1; csrf=cookie_secret_2",
            "cookie_secret_2",
        ),
        (
            "set_cookie_header",
            "Set-Cookie: sid=set_cookie_secret; Path=/; HttpOnly",
            "set_cookie_secret",
        ),
        (
            "query_string_secret",
            "https://api.example.com/v1?access_token=qs_secret_77&page=1",
            "qs_secret_77",
        ),
        (
            "json_kv_secret",
            "{\"client_secret\":\"json_secret_88\",\"ok\":true}",
            "json_secret_88",
        ),
        (
            "partial_redacted_bearer",
            "Bearer ***leaked_suffix_44",
            "leaked_suffix_44",
        ),
        (
            "partial_redacted_kv",
            "api_key=***leaked_kv_55",
            "leaked_kv_55",
        ),
    ];

    for (label, raw, canary) in adr_034_cases {
        // 1. Fixed-point sign -> verify roundtrip.
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = raw.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("sign failed for `{label}`: {e}"));
        let scrubbed_field = &signed.credential_subject.request_id;
        assert_eq!(
            redactor.redact_text(scrubbed_field),
            *scrubbed_field,
            "{label}: signed field is not a fixed point of Redactor::redact_text"
        );
        let json_str = signed.to_json_string().expect("json");
        assert!(
            !json_str.contains(canary),
            "{label}: canary `{canary}` leaked in signed receipt: {json_str}"
        );
        verify_execution_receipt_json(&json_str, &vk, &ReceiptVerifyOptions::default())
            .unwrap_or_else(|e| panic!("fixed-point signed `{label}` failed verify: {e}"));

        // 2. Forged raw VC carrying the non-fixed-point string is rejected by verify.
        let raw_vc = sign_raw_vc_json_with_secret_payload(&sk, raw, vec!["agent:planner-1"], None);
        let err = verify_execution_receipt_json(&raw_vc, &vk, &ReceiptVerifyOptions::default())
            .expect_err(&format!(
                "forged non-fixed-point `{label}` must be rejected"
            ));
        assert_eq!(err.kind, ReceiptVerifyErrorKind::VerificationFailed);

        // 3. PendingReceipt scrubs the same patterns cleanly.
        let pending = PendingReceipt::new(
            format!("rcp-{raw}"),
            raw,
            sample_hex(0x22),
            format!("urn:gap:receipt:{raw}"),
            Some(raw.to_owned()),
        )
        .unwrap_or_else(|e| panic!("PendingReceipt::new failed for `{label}`: {e}"));
        let pjson = pending.to_json_string().expect("pending json");
        assert!(
            !pjson.contains(canary),
            "{label}: PendingReceipt leaked `{canary}`: {pjson}"
        );
    }

    // Benign already-redacted fixed points verify cleanly.
    for clean in [
        "Authorization: ***",
        "Proxy-Authorization: ***",
        "Cookie: ***",
        "Set-Cookie: ***",
        "Bearer ***",
        "Bearer \"***\"",
        "api_key=***",
        "https://***@db.internal/app",
        "***@***",
    ] {
        let mut unsigned = sample_unsigned_receipt(1, 2, 1, None);
        unsigned.credential_subject.request_id = clean.to_owned();
        let signed = sign_execution_receipt(unsigned, &sk, "did:web:gw#k1", ts, Some(&redactor))
            .unwrap_or_else(|e| panic!("clean `{clean}` sign failed: {e}"));
        assert_eq!(signed.credential_subject.request_id, clean);
        verify_execution_receipt_json(
            &signed.to_json_string().expect("json"),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("clean `{clean}` verify failed: {e}"));
    }

    // Cross-pattern email + KV edge case (`"authorization": "a"@b`) must also reach fixed point.
    let mut tricky = sample_unsigned_receipt(1, 2, 1, None);
    tricky.credential_subject.request_id = "\"authorization\": \"a\"@example.com".to_owned();
    let signed_tricky = sign_execution_receipt(tricky, &sk, "did:web:gw#k1", ts, Some(&redactor))
        .expect("sign tricky email+kv");
    verify_execution_receipt_json(
        &signed_tricky.to_json_string().expect("json"),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("tricky email+kv fixed point must verify");
}
