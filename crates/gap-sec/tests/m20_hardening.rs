//! Regression tests for M20 Batch 1B security hardening in `gap-sec`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gap_core::clock::{Clock, Timestamp};
use gap_core::context::{ActorRef, AttrValue, Principal, PrincipalKind};
use gap_core::error::ErrorCode;
use gap_core::ids::TenantId;
use gap_core::secret::Secret;
use gap_core::snapshot::{OpKind, SideEffectLevel, TrustTier};
use gap_sec::audit::{
    AnchorSink, AuditAnchor, InMemorySyslogTransport, PqcReceiptVerifyOptions,
    ReceiptBranchBinding, ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyOptions,
    SyslogAnchorSink, UnsignedExecutionReceipt, sign_execution_receipt_mldsa65,
    verify_execution_receipt_pqc_json,
};
#[allow(deprecated)]
use gap_sec::authn::crypto::rsa_rs256_verify;
use gap_sec::authn::crypto::{
    Argon2Params, Blake3Hasher, Ed25519SigningKey, Ed25519VerifyingKey, MlDsa65SigningKey,
    argon2id_hash, base64url_decode, base64url_encode, blake3_hash, hex_encode, sha256,
};
use gap_sec::authn::exchange::{
    ExchangedToken, TokenExchangeClient, TokenExchangeRequest, TokenExchangeTransport,
};
use gap_sec::authn::jwt::{
    AllowedJwtAlg, Jwk, JwksCache, JwksCacheConfig, JwtValidationConfig, JwtValidator,
};
use gap_sec::authn::principal::extract_safe_attrs;
use gap_sec::authn::prm::{IpAuthRateLimitConfig, IpAuthRateLimiter};
use gap_sec::authz::engine::{AuthzContext, CompiledPolicySet, DecisionKind, ResourceAttributes};
use gap_sec::authz::layer::{
    FieldClassification, FieldDecisionOutcome, QueryDenyPolicy, TouchedFieldRef,
    TouchedPlanSurface, authorize_plan_surface,
};
use gap_sec::authz::parser::parse_and_validate_policies;
use gap_sec::authz::schema::{AuthzAction, CedarSchema, DEFAULT_CEDAR_SCHEMA, ResourceKind};
use gap_sec::egress::{AllowRule, EgressError, EgressGuard, EgressPolicy, SequenceResolver};
use gap_sec::json::JsonValue;
use gap_sec::manifest::{
    BranchManifest, ExecAllowList, HybridBranchManifest, ManifestVerificationPolicy,
    TrustedKeyRing, verify_hybrid_branch_manifest,
};
use gap_sec::pairing::{
    HybridPeerKeypair, LanTrustStore, SasConfirmation, SasPairingRequest, derive_sas,
};
use gap_sec::sandbox::{
    SandboxBackendOverride, SandboxLauncher, SandboxProfile, render_linux_bwrap_args,
    render_macos_seatbelt_profile,
};
use gap_sec::session_risk::{
    ActionRiskContribution, SessionRiskConfig, SessionRiskKey, SessionRiskTracker,
};
use gap_sec::vault::{Redactor, SecretString};

#[derive(Debug)]
struct FixedClock {
    instant: Instant,
    millis: i64,
}

impl Clock for FixedClock {
    fn now_instant(&self) -> Instant {
        self.instant
    }

    fn now_system(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_millis(u64::try_from(self.millis.max(0)).unwrap_or(0))
    }
}

struct StubExchange;

impl TokenExchangeTransport for StubExchange {
    fn exchange(&self, req: &TokenExchangeRequest) -> gap_core::error::GapResult<ExchangedToken> {
        let scopes = req
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        Ok(ExchangedToken {
            access_token: Secret::new(format!("tok-{}", req.resource)),
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_at_unix_secs: 9_999,
            scopes,
        })
    }
}

// spec: SEC-075, SEC-076
#[test]
fn egress_host_rule_cannot_bypass_blocked_ips_and_cidr_rejects_wildcard_or_imds() {
    for bad in [
        "0.0.0.0/0",
        "::/0",
        "169.254.169.254/32",
        "169.254.170.2/32",
        "100.100.100.200/32",
        "fd00:ec2::254/128",
        "100.100.100.192/26",
        "100.64.0.0/10",
        "fc00::/7",
    ] {
        assert!(
            matches!(AllowRule::parse(bad), Err(EgressError::InvalidPolicy(_))),
            "AllowRule::parse must reject {bad}"
        );
    }

    let policy =
        EgressPolicy::for_branch("https://evil.com", false, ["evil.com"]).expect("host allow rule");
    for blocked in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V6("fe80::1".parse().expect("v6")),
        IpAddr::V6("::ffff:169.254.169.254".parse().expect("v6")),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ] {
        let resolver = SequenceResolver::new(vec![vec![SocketAddr::new(blocked, 443)]]);
        let guard = EgressGuard::with_resolver(policy.clone(), resolver);
        assert!(
            matches!(
                guard.check_and_pin("https://evil.com/path"),
                Err(EgressError::BlockedIp { .. })
            ),
            "AllowRule::Host must never bypass blocked IP {blocked}"
        );
    }
}

// spec: SEC-070, SEC-071
#[test]
fn sandbox_bwrap_keeps_unshare_net_seatbelt_denies_reads_and_launcher_bounds_leaked_pipes() {
    let mut profile = SandboxProfile::restricted(TrustTier::T2, Path::new("/tmp/gap-ws").into());
    profile.allow_network_via_egress_proxy =
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080));

    let bwrap = render_linux_bwrap_args(
        &profile,
        Path::new("/usr/bin/env"),
        Path::new("/tmp/gap-ws"),
        &[],
    );
    assert!(
        bwrap.iter().any(|a| a == "--unshare-net"),
        "bwrap must always emit --unshare-net even with egress proxy"
    );
    assert!(
        !bwrap.windows(3).any(|w| w == ["--ro-bind", "/", "/"]),
        "bwrap must not expose --ro-bind / /: {bwrap:?}"
    );

    let sb = render_macos_seatbelt_profile(
        &profile,
        Path::new("/usr/bin/env"),
        Path::new("/tmp/gap-ws"),
    );
    assert!(sb.contains("(deny file-read*)"));
    assert!(sb.contains("[::1]:8080"));
    assert!(!sb.contains("(allow file-read* (subpath \"/Users\"))"));

    let mut unspec_profile = profile.clone();
    unspec_profile.allow_network_via_egress_proxy =
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080));
    let sb_unspec = render_macos_seatbelt_profile(
        &unspec_profile,
        Path::new("/usr/bin/env"),
        Path::new("/tmp/gap-ws"),
    );
    assert!(sb_unspec.contains("(deny network*)"));

    #[cfg(unix)]
    {
        let sh = Path::new("/bin/sh");
        if sh.exists() {
            let dir = std::env::temp_dir().join(format!("gap-m20-pipe-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let mut allow = ExecAllowList::new();
            let sha = {
                let bytes = std::fs::read(sh).expect("read sh");
                hex_encode(&sha256(&bytes))
            };
            allow.register(sh, Some(&sha)).expect("register sh");
            let launcher = SandboxLauncher::new(allow)
                .with_backend_override(SandboxBackendOverride::ForceUnavailable("test".to_owned()));
            let mut run_profile = SandboxProfile::restricted(TrustTier::T1, dir.clone());
            run_profile.allow_unsandboxed_t1 = true;
            run_profile.timeout = Duration::from_millis(200);
            let start = Instant::now();
            let res = launcher.launch(
                sh,
                &["-c".to_owned(), "sleep 5 & sleep 5".to_owned()],
                &run_profile,
                &BTreeMap::new(),
            );
            let elapsed = start.elapsed();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                matches!(res, Err(gap_sec::sandbox::SandboxError::TimedOut { .. })),
                "expected timeout, got {res:?}"
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "launcher blocked on leaked pipe for {elapsed:?}"
            );
        }
    }
}

// spec: SEC-010, SEC-012, SEC-020, SEC-021, SEC-023, INV-04
#[test]
fn authn_reserved_claims_and_authz_layer_engine_parser_schema_hardening() {
    let claims = JsonValue::Object(BTreeMap::from([
        (
            "delegated_scopes".to_owned(),
            JsonValue::String("admin".to_owned()),
        ),
        (
            "transport_origin".to_owned(),
            JsonValue::String("uds".to_owned()),
        ),
        ("transport_uid".to_owned(), JsonValue::Int(0)),
        (
            "transport_fingerprint".to_owned(),
            JsonValue::String("fp".to_owned()),
        ),
        (
            "delegator:root:groups".to_owned(),
            JsonValue::String("admins".to_owned()),
        ),
        ("safe_attr".to_owned(), JsonValue::String("ok".to_owned())),
    ]));
    let safe = extract_safe_attrs(&claims);
    assert_eq!(safe.len(), 1);
    assert!(safe.contains_key("safe_attr"));

    let schema_with_strings = r#"
entity Principal;
entity Group;
entity Branch { id: String };
entity Field { branch: String, op: String };
action Execute appliesTo {
  principal: [Principal],
  resource: [Field, Branch],
  ignored: "}; context { bogus: String",
  context: { label: String }
};
"#;
    assert!(CedarSchema::parse(schema_with_strings).is_ok());
    let unclosed_schema = r#"entity Principal { a: "unclosed };"#;
    assert!(CedarSchema::parse(unclosed_schema).is_err());

    let schema = CedarSchema::parse(DEFAULT_CEDAR_SCHEMA).expect("schema");
    let deep_expr = format!(
        "permit(principal, action, resource) when {{ {}true{} }};",
        "(".repeat(70),
        ")".repeat(70)
    );
    assert!(parse_and_validate_policies(&deep_expr, &schema).is_err());

    let t1 = TenantId::new("t1").expect("t1");
    let branch_policy = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[
            r#"permit(principal, action == Action::"Execute", resource in Branch::"b1");"#,
            r#"permit(principal, action == Action::"SubmitTask", resource == Operation::"task_op");"#,
            r#"forbid(principal, action == Action::"Execute", resource == Operation::"denied_field");"#,
        ],
    )
    .expect("compile");
    let mut principal = Principal::new("alice", PrincipalKind::Human, t1.clone());
    principal.scopes.insert("read".to_owned());
    let ctx = AuthzContext::minimal(t1.clone());

    let mut branch_res = ResourceAttributes::operation(
        "b1",
        t1.clone(),
        "other",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    branch_res.kind = ResourceKind::Branch;
    assert_eq!(
        branch_policy
            .evaluate_single(&principal, AuthzAction::Execute, &branch_res, &ctx)
            .decision,
        DecisionKind::Allow
    );

    // Embedded delegation evaluated even when delegators slice is empty, and delegated_scopes intersected.
    let mut del_principal = principal.clone();
    del_principal.delegation.push(ActorRef {
        id: "bot".to_owned(),
        kind: PrincipalKind::Service,
    });
    del_principal.attrs.insert(
        "delegated_scopes".to_owned(),
        AttrValue::Text("admin read".to_owned()),
    );
    let scope_policy = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[r#"permit(principal, action == Action::"Execute", resource == Operation::"f1") when { principal.scopes.contains("admin") };"#],
    )
    .expect("scope policy");
    let f1_res =
        ResourceAttributes::operation("f1", t1.clone(), "b1", TrustTier::T0, SideEffectLevel::None);
    assert_eq!(
        scope_policy
            .evaluate_with_delegators(&del_principal, &[], AuthzAction::Execute, &f1_res, &ctx)
            .decision,
        DecisionKind::Deny
    );

    // Policy version mismatch fails closed; duplicate path redaction_map merges monotonically.
    let stale_surface = TouchedPlanSurface {
        request_id: "r1".to_owned(),
        operation_kind: OpKind::Query,
        plan_policy_version: branch_policy.policy_version_u64().wrapping_add(1),
        fields: vec![TouchedFieldRef {
            path: "a.b".to_owned(),
            type_name: "A".to_owned(),
            field_name: "b".to_owned(),
            nullable: true,
            joined_rhs: false,
            classification: FieldClassification::Normal,
            resource: f1_res,
        }],
    };
    let stale_report = authorize_plan_surface(
        &branch_policy,
        &principal,
        &[],
        &stale_surface,
        &ctx,
        QueryDenyPolicy::NullWithError,
        None,
    );
    assert!(!stale_report.allowed_execution);
    assert_eq!(
        stale_report.redaction_map.get("A.b").copied(),
        Some(FieldDecisionOutcome::FailWhole)
    );

    let task_res = ResourceAttributes::operation(
        "task_op",
        t1.clone(),
        "b1",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let denied_res = ResourceAttributes::operation(
        "denied_field",
        t1,
        "b1",
        TrustTier::T0,
        SideEffectLevel::None,
    );
    let merge_surface = TouchedPlanSurface {
        request_id: "r2".to_owned(),
        operation_kind: OpKind::Task,
        plan_policy_version: branch_policy.policy_version_u64(),
        fields: vec![
            TouchedFieldRef {
                path: "x".to_owned(),
                type_name: "T".to_owned(),
                field_name: "x".to_owned(),
                nullable: false,
                joined_rhs: false,
                classification: FieldClassification::Normal,
                resource: task_res.clone(),
            },
            TouchedFieldRef {
                path: "x".to_owned(),
                type_name: "T".to_owned(),
                field_name: "x".to_owned(),
                nullable: false,
                joined_rhs: true,
                classification: FieldClassification::Normal,
                resource: denied_res,
            },
        ],
    };
    let merge_report = authorize_plan_surface(
        &branch_policy,
        &principal,
        &[],
        &merge_surface,
        &ctx,
        QueryDenyPolicy::FailDocument,
        None,
    );
    assert!(!merge_report.allowed_execution);
    assert_eq!(
        merge_report.redaction_map.get("T.x").copied(),
        Some(FieldDecisionOutcome::FailWhole)
    );

    // Single allowed Task op maps to SubmitTask and succeeds.
    let ok_task = TouchedPlanSurface {
        request_id: "r3".to_owned(),
        operation_kind: OpKind::Task,
        plan_policy_version: branch_policy.policy_version_u64(),
        fields: vec![TouchedFieldRef {
            path: "t".to_owned(),
            type_name: "Mutation".to_owned(),
            field_name: "t".to_owned(),
            nullable: true,
            joined_rhs: false,
            classification: FieldClassification::Normal,
            resource: task_res,
        }],
    };
    assert!(
        authorize_plan_surface(
            &branch_policy,
            &principal,
            &[],
            &ok_task,
            &ctx,
            QueryDenyPolicy::FailDocument,
            None,
        )
        .allowed_execution
    );
}

// spec: SEC-011, SEC-113
#[test]
fn jwt_malformed_dates_whitespace_sub_jwks_expiry_and_crypto_bounds() {
    let sk = Ed25519SigningKey::from_seed([0x42; 32]).expect("sk");
    let vk = sk.verifying_key().expect("vk");
    let cache = JwksCache::new(
        JwksCacheConfig {
            cache_ttl_secs: 60,
            min_refresh_interval_secs: 30,
            rotation_grace_secs: 0,
        },
        vec![Jwk::ed25519("k1", *vk.as_bytes())],
        100,
    );
    let mut cfg = JwtValidationConfig::new(["https://iss.example".to_owned()], "gap");
    cfg.allowed_algs = BTreeSet::from([AllowedJwtAlg::EdDsa]);
    cfg.max_clock_skew_secs = 0;
    let validator = JwtValidator::new(cfg, &cache);
    let sign = |payload_json: &str| {
        let h = base64url_encode(br#"{"alg":"EdDSA","kid":"k1"}"#);
        let p = base64url_encode(payload_json.as_bytes());
        let signing_input = format!("{h}.{p}");
        let sig = sk.sign(signing_input.as_bytes()).expect("sign");
        format!("{signing_input}.{}", base64url_encode(&sig))
    };

    // Whitespace sub and malformed exp/nbf rejected.
    let ws_sub =
        sign(r#"{"iss":"https://iss.example","aud":"gap","sub":"   ","tenant":"t1","exp":150}"#);
    assert!(validator.validate(&ws_sub, None, None, 120).is_err());
    let bad_exp = sign(
        r#"{"iss":"https://iss.example","aud":"gap","sub":"alice","tenant":"t1","exp":"soon"}"#,
    );
    assert!(validator.validate(&bad_exp, None, None, 120).is_err());
    let bad_nbf = sign(
        r#"{"iss":"https://iss.example","aud":"gap","sub":"alice","tenant":"t1","exp":150,"nbf":"x"}"#,
    );
    assert!(validator.validate(&bad_nbf, None, None, 120).is_err());

    // Valid float NumericDate accepted inside TTL, then cache fails closed past cache_ttl_secs.
    let float_ok = sign(
        r#"{"iss":"https://iss.example","aud":"gap","sub":"alice","tenant":"t1","exp":150.9,"nbf":110.1}"#,
    );
    assert!(validator.validate(&float_ok, None, None, 120).is_ok());
    assert!(validator.validate(&float_ok, None, None, 200).is_err());

    // Small-order Ed25519 torsion points rejected.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(Ed25519VerifyingKey::from_bytes(&identity).is_err());
    let mut order2 = [0xffu8; 32];
    order2[0] = 0xec;
    order2[31] = 0x7f;
    assert!(Ed25519VerifyingKey::from_bytes(&order2).is_err());

    // Argon2 caps oversized params before allocation.
    assert!(
        argon2id_hash(
            b"pw",
            b"saltsalt",
            Argon2Params {
                m_cost_kib: 300_000,
                t_cost: 1,
                p_cost: 1,
                tag_len: 32,
            }
        )
        .is_err()
    );
    // RSA caps oversized modulus and exponent.
    #[allow(deprecated)]
    {
        assert!(rsa_rs256_verify(&[0x80; 2049], &[1, 0, 1], b"m", &[]).is_err());
        assert!(rsa_rs256_verify(&[0x80; 384], &[0x80; 9], b"m", &[]).is_err());
    }
    // Base64url rejects padding and non-zero trailing unused bits.
    assert!(base64url_decode("YQ==").is_err());
    assert!(base64url_decode("YR").is_err());

    // Streaming Blake3Hasher matches one-shot blake3_hash across chunk boundaries.
    for len in [0usize, 1, 64, 1024, 1025, 2500] {
        let data: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let mut hasher = Blake3Hasher::new();
        for chunk in data.chunks(17) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), blake3_hash(&data));
    }
}

// spec: SEC-060, SEC-113, FED-027
#[test]
fn hybrid_manifest_rejects_stripped_ed25519_and_promote_checks_branch_id() {
    let ed_sk = Ed25519SigningKey::from_seed([0x12; 32]).expect("ed sk");
    let ed_vk = ed_sk.verifying_key().expect("ed vk");
    let pq_sk = MlDsa65SigningKey::from_seed(&[0x34; 32]);
    let pq_vk = pq_sk.verifying_key();
    let mut keyring = TrustedKeyRing::new();
    keyring.add_key("k1", ed_vk);
    let mut pq_keys = BTreeMap::new();
    pq_keys.insert("k1".to_owned(), pq_vk);
    let hex_digest = "a".repeat(64);
    let policy = ManifestVerificationPolicy {
        actual_artifact_sha256: hex_digest.clone(),
        expected_t1_pinned_sha256: None,
        allow_unsigned_t1_with_digest_pin: false,
    };

    let manifest = BranchManifest {
        branch_id: "branch-a".to_owned(),
        version: "1.0.0".to_owned(),
        trust_tier: TrustTier::T0,
        artifact_sha256: hex_digest.clone(),
        key_id: "k1".to_owned(),
        signature_b64: String::new(),
        egress_hosts: Vec::new(),
        exec_binaries: Vec::new(),
    };
    let mut hyb = HybridBranchManifest::sign_hybrid(manifest, "k1", &ed_sk, &pq_sk).expect("sign");
    hyb.manifest.signature_b64.clear();
    assert!(verify_hybrid_branch_manifest(&hyb, &keyring, &pq_keys, &policy).is_err());

    let valid_hyb = HybridBranchManifest::sign_hybrid(
        BranchManifest {
            branch_id: "branch-a".to_owned(),
            version: "1.0.0".to_owned(),
            trust_tier: TrustTier::T0,
            artifact_sha256: hex_digest,
            key_id: "k1".to_owned(),
            signature_b64: String::new(),
            egress_hosts: Vec::new(),
            exec_binaries: Vec::new(),
        },
        "k1",
        &ed_sk,
        &pq_sk,
    )
    .expect("sign");
    let store_path = std::env::temp_dir().join(format!("gap-m20-pair-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&store_path);
    let mut store = LanTrustStore::open(&store_path).expect("open");
    let local_pk = HybridPeerKeypair::from_seed([0x55; 32])
        .expect("lsk")
        .public_key()
        .expect("lpk");
    let remote_pk = HybridPeerKeypair::from_seed([0x66; 32])
        .expect("rsk")
        .public_key()
        .expect("rpk");
    let nonce = [7u8; 32];
    let sas = derive_sas(&local_pk, &remote_pk, &nonce).expect("sas");
    store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "branch-b",
                endpoint: "lan+pqc://192.168.1.42:9444",
                local_pk: &local_pk,
                remote_pk: &remote_pk,
                pinned_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))),
                nonce: &nonce,
                confirmation: SasConfirmation::Digits(sas.digits),
            },
            Timestamp::from_unix_millis(1_000).expect("ts"),
        )
        .expect("pair");
    let err = store.promote_with_verified_t0(
        "branch-b",
        &valid_hyb,
        &keyring,
        &pq_keys,
        &policy,
        Timestamp::from_unix_millis(2_000).expect("ts"),
    );
    let _ = std::fs::remove_file(&store_path);
    assert!(err.is_err(), "mismatched branch_id must fail promotion");
}

// spec: SEC-041, SEC-091, SEC-084, REC-011, SEC-003, SEC-011
#[test]
fn redactor_pqc_receipt_syslog_risk_exchange_and_prm_hardening() {
    let redactor = Redactor::new();
    let secret = SecretString::new("s3cr3t/value+with\"quote".to_owned());
    redactor.register_secret(&secret);
    let scrubbed = redactor.redact_text(
        r#"x-goog-api-key: AIzaTest123 db_password=hunter2 my-api-key: abc {\"api_key\":\"xyz\"} s3cr3t%2Fvalue%2Bwith%22quote s3cr3t/value+with\"quote"#,
    );
    assert!(!scrubbed.contains("AIzaTest123"), "{scrubbed}");
    assert!(!scrubbed.contains("hunter2"), "{scrubbed}");
    assert!(!scrubbed.contains("xyz"), "{scrubbed}");
    assert!(!scrubbed.contains("s3cr3t%2Fvalue"), "{scrubbed}");
    assert!(
        !scrubbed.contains("s3cr3t/value+with\\\"quote"),
        "{scrubbed}"
    );

    // Bound registered secret table at 4096.
    for idx in 0..4100u32 {
        redactor.register_secret(&SecretString::new(format!("ephemeral-secret-{idx:05}")));
    }
    assert!(
        redactor
            .redact_registered_secrets("ephemeral-secret-00000")
            .contains("ephemeral-secret-00000")
    );
    assert!(
        !redactor
            .redact_registered_secrets("ephemeral-secret-04099")
            .contains("ephemeral-secret-04099")
    );

    // PQC-only receipt enforces spec_hash/policy_version/require_anchor even without Ed25519 key.
    let ts = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");
    let hex64 = "a".repeat(64);
    let pqc_sk = MlDsa65SigningKey::from_seed(&[0x77; 32]);
    let pqc_vk = pqc_sk.verifying_key();
    let unsigned = UnsignedExecutionReceipt {
        id: Some("urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb".to_owned()),
        issuer: "did:web:gateway.example.com".to_owned(),
        valid_from: ts,
        credential_subject: ReceiptCredentialSubject {
            id: "urn:gap:exec:req-1".to_owned(),
            audit_chain_commitment: hex64.clone(),
            request_id: "req-1".to_owned(),
            snapshot_generation: 1,
            branch_set_hash: hex64.clone(),
            plan_hash: hex64.clone(),
            policy_version_u64: 7,
            policy_version_hex: hex64.clone(),
            decision: ReceiptDecision::Allow,
            actor_chain: vec!["agent:t".to_owned()],
            approval_proof_ref: None,
            branches: vec![ReceiptBranchBinding {
                branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                branch_id: "shop".to_owned(),
                trust_tier: "T0".to_owned(),
                spec_hash: hex64.clone(),
                pinned_desc_hash: hex64.clone(),
                operation_id: "shop.get".to_owned(),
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
    };
    let signed = sign_execution_receipt_mldsa65(unsigned, &pqc_sk, "did:web:g#pq", ts, None)
        .expect("sign pqc");
    let json = signed.to_json_string().expect("json");
    assert!(
        verify_execution_receipt_pqc_json(
            &json,
            None,
            &PqcReceiptVerifyOptions {
                base: ReceiptVerifyOptions {
                    expected_policy_version: Some("99".to_owned()),
                    ..ReceiptVerifyOptions::default()
                },
                pqc_pubkey: Some(pqc_vk.clone()),
                require_pqc: true,
            },
        )
        .is_err()
    );
    assert!(
        verify_execution_receipt_pqc_json(
            &json,
            None,
            &PqcReceiptVerifyOptions {
                base: ReceiptVerifyOptions {
                    require_anchor: true,
                    ..ReceiptVerifyOptions::default()
                },
                pqc_pubkey: Some(pqc_vk),
                require_pqc: true,
            },
        )
        .is_err()
    );

    // Syslog RFC 5424 escaping & CRLF stripping.
    let sink = SyslogAnchorSink::new("gw\r\nfake", InMemorySyslogTransport::new());
    let ed_sk = Ed25519SigningKey::from_seed([0x88; 32]).expect("ed sk");
    let anchor = AuditAnchor::sign("ch\"1]\r\n", 1, [0xaa; 32], ts, "k\\1\"\n", &ed_sk).expect("a");
    sink.emit_anchor(&anchor).expect("emit");
    let line = sink.transport().lines().pop().expect("line");
    assert!(!line.contains('\r') && !line.contains('\n') && !line.contains('\0'));
    assert!(line.contains(r#"chain="ch\"1\]""#));
    assert!(line.contains(r#"key_id="k\\1\"""#));

    // Tenant-fair SessionRiskTracker eviction preserves another tenant's latched high risk.
    let tracker = SessionRiskTracker::with_clock(
        SessionRiskConfig {
            ttl: Duration::from_secs(3600),
            max_sessions: 2,
        },
        Arc::new(FixedClock {
            instant: Instant::now(),
            millis: 1_000,
        }),
    );
    let t1 = TenantId::new("t1").expect("t1");
    let t2 = TenantId::new("t2").expect("t2");
    let k1 = SessionRiskKey::new(t1.clone(), "alice", "c1");
    let _ = tracker.evaluate_and_update(
        &k1,
        ActionRiskContribution {
            ingests_untrusted: true,
            accesses_sensitive: true,
            side_effect: SideEffectLevel::Irreversible,
        },
        true,
    );
    let _ = tracker.evaluate_and_update(
        &SessionRiskKey::new(t2.clone(), "bob", "c1"),
        ActionRiskContribution::default(),
        true,
    );
    let _ = tracker.evaluate_and_update(
        &SessionRiskKey::new(t2, "carol", "c1"),
        ActionRiskContribution::default(),
        true,
    );
    assert_eq!(tracker.peek(&k1).map(|(_, score)| score), Some(100));

    // RFC 8693 exchange rejects scope widening.
    let client = TokenExchangeClient::new(&StubExchange);
    let mut p = Principal::new("alice", PrincipalKind::Human, t1);
    p.scopes.insert("read".to_owned());
    let wide = BTreeSet::from(["read".to_owned(), "admin".to_owned()]);
    assert_eq!(
        client
            .exchange_for_target(&p, &Secret::new("subj".to_owned()), "svc-a", &wide, 100)
            .expect_err("must reject scope widening")
            .code(),
        ErrorCode::Forbidden
    );

    // PRM limiter avoids evicting an active ban while unblocked entries exist.
    let prm = IpAuthRateLimiter::new(IpAuthRateLimitConfig {
        max_failures_per_window: 1,
        window_secs: 60,
        cooldown_secs: 60,
        max_tracked_ips: 2,
    });
    let banned = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let other1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let other2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
    assert!(prm.record_failure(banned, 10).expect("r1").is_some());
    let _ = prm.check_blocked(other1, 11).expect("c1");
    let _ = prm.check_blocked(other2, 12).expect("c2");
    assert!(
        prm.check_blocked(banned, 20)
            .expect("still banned")
            .is_some()
    );
}
