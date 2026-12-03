// Canary-secret leakage tests across logs, traces, errors, metrics, and Enricher inputs (`WP-M6-07`).
// spec: INV-15, SEC-040, SEC-041, SEC-042
// TM-18

use std::collections::BTreeMap;
use std::sync::Arc;

use gap_core::error::{ErrorCode, GapError, NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::Protocol;
use gap_ingest::cisg::{
    Cisg, DocBlob, ExtractorInfo, FieldDef, SourceRef, TypeDef, TypeRef, UntrustedText,
};
use gap_ingest::enrich::{EnrichmentConfig, build_isolated_enrichment_prompt};
use gap_sec::vault::{EnvVault, RedactingVault, Redactor, SecretString, Vault};

const CANARIES: &[(&str, &str)] = &[
    (
        "vault_branch_secret",
        "GAP_CANARY_VAULT_SECRET_A9F1C2D3E4B5",
    ),
    (
        "bearer_jwt",
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJjYW5hcnkifQ.SignatureCanary998877",
    ),
    (
        "pem_private_key",
        "-----BEGIN PRIVATE KEY-----\nMIIBCANARYSECRETKEYDATA0123456789\n-----END PRIVATE KEY-----",
    ),
    ("aws_access_key", "AKIAIOSFODNN7CANARY0"),
    ("github_pat", "ghp_CanarySecretToken1234567890abcdef"),
    ("url_userinfo", "canaryuser:CanaryPass1234"),
    ("openai_key", "sk-canarySecretKey9876543210abcd"),
];

fn assert_no_canaries(sink_name: &str, text: &str) {
    for (label, canary) in CANARIES {
        assert!(
            !text.contains(canary),
            "canary `{label}` leaked into {sink_name}: {text}"
        );
    }
    assert!(
        !text.contains("MIIBCANARYSECRETKEYDATA0123456789"),
        "PEM body leaked into {sink_name}: {text}"
    );
}

// spec: INV-15, SEC-041, SEC-042
// TM-18
#[test]
fn secret_canary_never_appears_in_logs_traces_errors_metrics_or_enricher_inputs() {
    let redactor = Redactor::new();
    let vault_secret = SecretString::from_slice(CANARIES[0].1);
    redactor.register_secret(&vault_secret);

    let hostile_payload = format!(
        "request auth=Bearer {jwt} custom={vault} aws={aws} gh={gh} oai={oai} endpoint=https://{ui}@upstream.internal:8443/v1 key={pem} password=\"CanaryPass1234\"",
        vault = vault_secret.expose_secret(),
        jwt = CANARIES[1].1,
        pem = CANARIES[2].1,
        aws = CANARIES[3].1,
        gh = CANARIES[4].1,
        ui = CANARIES[5].1,
        oai = CANARIES[6].1,
    );

    // 1. SecretString Debug/Display never reveals secret bytes
    assert_no_canaries("SecretString::Debug", &format!("{vault_secret:?}"));
    assert_no_canaries("SecretString::Display", &format!("{vault_secret}"));

    // 2. Log sink
    let log_out = redactor.redact_log(&hostile_payload);
    assert_no_canaries("log_sink", &log_out);

    // 3. OpenTelemetry span attribute sink
    let span_in = BTreeMap::from([
        (
            "http.request.header.authorization".to_owned(),
            format!("Bearer {}", CANARIES[1].1),
        ),
        (
            "authorization".to_owned(),
            vault_secret.expose_secret().to_owned(),
        ),
        (
            "branch.endpoint".to_owned(),
            format!("https://{}@db.corp:5432", CANARIES[5].1),
        ),
        ("upstream.detail".to_owned(), hostile_payload.clone()),
    ]);
    let span_out = redactor.redact_trace_attributes(&span_in);
    for (k, v) in &span_out {
        assert_no_canaries(&format!("trace_attr[{k}]"), v);
    }

    // 4. Error formatting sinks (GapError & NgcErrorInfo)
    let gap_err = GapError::new(
        ErrorCode::BranchError,
        redactor.redact_error_message(&hostile_payload),
    );
    assert_no_canaries("GapError", &gap_err.to_string());

    let ngc_err = NgcErrorInfo::new(
        NgcErrorCode::Unavailable,
        redactor.redact_error_message(&hostile_payload),
    );
    assert_no_canaries("NgcErrorInfo", ngc_err.message());

    // 5. Metric label sink
    let metrics_in = BTreeMap::from([
        ("branch".to_owned(), "billing".to_owned()),
        ("token".to_owned(), CANARIES[4].1.to_owned()),
        (
            "error.kind".to_owned(),
            format!("failed for {}", CANARIES[3].1),
        ),
    ]);
    let metrics_out = redactor.redact_metric_labels(&metrics_in);
    for (k, v) in &metrics_out {
        assert_no_canaries(&format!("metric_label[{k}]"), v);
    }

    // 6. Enricher / model prompt input sink (SEC-042 + gap-ingest build_isolated_enrichment_prompt)
    let enricher_text = redactor.sanitize_enricher_input(&hostile_payload, 32_768);
    assert_no_canaries("Redactor::sanitize_enricher_input", &enricher_text);

    let cisg = Cisg {
        source: SourceRef {
            kind: Protocol::Rest,
            location_canonical: format!("https://{}@internal.corp/spec.json", CANARIES[5].1),
            source_hash: "a".repeat(64),
        },
        extractor: ExtractorInfo {
            id: "gap-ingest-openapi".to_owned(),
            version: "0.1.0".to_owned(),
        },
        types: vec![TypeDef {
            name: "Invoice".to_owned(),
            kind: "OBJECT".to_owned(),
            fields: vec![FieldDef {
                name: "owner".to_owned(),
                field_type: TypeRef::Named("String".to_owned()),
                is_pii: true,
                description: UntrustedText::from_raw(format!("api_key={}", CANARIES[4].1)),
            }],
            enum_values: Vec::new(),
            json_schema: None,
            description: UntrustedText::from_raw(hostile_payload),
        }],
        operations: Vec::new(),
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        keys: Vec::new(),
        candidate_joins: Vec::new(),
        docs: vec![DocBlob {
            id: "doc-api-guide".to_owned(),
            source: "README.md".to_owned(),
            content: UntrustedText::from_raw(format!(
                "Use sk-canarySecretKey9876543210abcd or {} and ghp_CanarySecretToken1234567890abcdef",
                CANARIES[1].1
            )),
        }],
    };

    let raw_prompt = build_isolated_enrichment_prompt(&cisg, &EnrichmentConfig::default());
    let final_prompt = redactor.sanitize_enricher_input(&raw_prompt, 32_768);
    assert_no_canaries("Enricher prompt", &final_prompt);

    // 7. ADR-034: vault-loaded secrets auto-register via `RedactingVault`, headers/cookies/JWE scrub
    //    completely, and redaction is strictly idempotent across sinks.
    let shared_redactor = Arc::new(Redactor::new());
    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "GAP_SECRET_BRANCH_CRED".to_owned(),
        "GAP_VAULT_LOADED_OPAQUE_CANARY_7766".to_owned(),
    );
    let vault = RedactingVault::new(
        Arc::new(EnvVault::from_map("GAP_SECRET_", env_vars)),
        shared_redactor.clone(),
    );
    let loaded = vault.get_secret("branch.cred").expect("load vault secret");
    assert_eq!(format!("{loaded}"), "***");

    let adr_payload = concat!(
        "Authorization: Digest username=\"u\", response=\"canary_digest_resp\"\n",
        "Proxy-Authorization: Basic Y2FuYXJ5OnBhc3M=\n",
        "Cookie: sid=canary_cookie_sid; csrf=canary_cookie_csrf\n",
        "Set-Cookie: sid=canary_set_cookie; Path=/; HttpOnly\n",
        "jwe=eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv_canary.ct_canary.tag_canary ",
        "vault=GAP_VAULT_LOADED_OPAQUE_CANARY_7766"
    );
    let once = shared_redactor.redact_log(adr_payload);
    for needle in [
        "canary_digest_resp",
        "Y2FuYXJ5OnBhc3M=",
        "canary_cookie_sid",
        "canary_cookie_csrf",
        "canary_set_cookie",
        "ct_canary",
        "GAP_VAULT_LOADED_OPAQUE_CANARY_7766",
    ] {
        assert!(!once.contains(needle), "ADR-034 canary `{needle}` leaked: {once}");
    }
    assert_eq!(
        shared_redactor.redact_log(&once),
        once,
        "redactor must be idempotent across ADR-034 sinks"
    );
}

#[derive(Clone, Default)]
struct CaptureMakeWriter {
    buf: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl CaptureMakeWriter {
    fn captured_string(&self) -> String {
        let guard = self.buf.lock().expect("capture lock");
        String::from_utf8_lossy(&guard).into_owned()
    }
}

struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CaptureWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.buf_lock();
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CaptureWriter {
    fn buf_lock(&self) -> std::sync::MutexGuard<'_, Vec<u8>> {
        self.0.lock().expect("capture writer lock")
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureMakeWriter {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriter(Arc::clone(&self.buf))
    }
}

struct CapturingEnricherBackend {
    is_cloud: bool,
    captured_prompts: Arc<std::sync::Mutex<Vec<String>>>,
}

impl gap_ingest::enrich::LlmBackend for CapturingEnricherBackend {
    fn is_cloud(&self) -> bool {
        self.is_cloud
    }

    fn complete_json(&self, prompt: &str, _attempt: usize) -> Result<String, String> {
        self.captured_prompts
            .lock()
            .expect("prompts lock")
            .push(prompt.to_owned());
        Ok(r#"{"synopses":{}}"#.to_owned())
    }
}

#[derive(Debug)]
struct FailingGraphqlEngine {
    err_msg: String,
}

impl gap_core::traits::GraphqlEngine for FailingGraphqlEngine {
    fn execute<'a>(
        &'a self,
        _ctx: &'a gap_core::context::RequestContext,
        _req: gap_core::traits::GraphqlRequest,
    ) -> gap_core::traits::BoxFuture<'a, gap_core::traits::GraphqlResponse> {
        let msg = self.err_msg.clone();
        Box::pin(async move {
            gap_core::traits::GraphqlResponse {
                data: None,
                errors: vec![GapError::new(ErrorCode::BranchError, msg)],
                extensions: serde_json::Map::new(),
            }
        })
    }
}

struct DummyBranchClient;

impl gap_exec::BranchClient for DummyBranchClient {
    fn query(
        &self,
        _request: gap_proto::ngc::v1::QueryRequest,
        _scope: gap_ngc_sdk::connector::CallScope,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = gap_ngc_sdk::connector::NgcResult<
                        gap_ngc_sdk::connector::BoxStream<gap_proto::ngc::v1::QueryResponse>,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "dummy client",
            ))
        })
    }
}

// spec: INV-15, SEC-040, SEC-041, SEC-042
// ADR-034, TM-18
#[tokio::test]
async fn inv_15_sec_041_production_sinks_never_leak_pattern_or_vault_canaries() {
    use gap_agui::AgUiFacade;
    use gap_core::clock::Timestamp;
    use gap_core::config::{SecretRef, TelemetryConfig};
    use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
    use gap_core::ids::{BranchUid, TenantId};
    use gap_core::snapshot::Snapshot;
    use gap_core::telemetry::build_subscriber_with_redacting_writer;
    use gap_core::traits::{HttpExchangeRequest, HttpModule as _};
    use gap_exec::connector_layer::ReplicaSpec;
    use gap_exec::exec::{
        CostSummary, GapExtensions, GraphqlError, map_ngc_error_with_redactor,
        sanitize_connector_message_with_redactor,
    };
    use gap_exec::{ConnectorRegistry, ExecResponse};
    use gap_ingest::enrich::{Enricher as _, EnrichmentCache, LlmEnricher};
    use gap_sec::audit::receipt::{
        PendingReceipt, ReceiptBranchBinding, ReceiptCredentialSubject, ReceiptDecision,
        UnsignedExecutionReceipt, sign_execution_receipt,
    };
    use gap_sec::crypto::Ed25519SigningKey;
    use gap_server::assemble::ServerFile;
    use gap_server::run::make_tracing_dispatch_with_redactor;
    use gap_transport::TransportMetrics;
    use gap_transport::operation::{
        serialize_errors_envelope_with_redactor, serialize_exec_response_envelope_with_redactor,
    };
    use std::time::{Duration, Instant};
    use tempfile::TempDir;
    use uuid::Uuid;

    // 0. Load an opaque non-pattern canary secret from a 0600 file via `ServerFile::resolve_secret`
    //    so it auto-registers in the gateway's shared `Arc<Redactor>`.
    let tmp = TempDir::new().expect("tempdir");
    let opaque_canary = "xQ9mZ4pL8vR2wK7nT5bY3cF6hJ1dM0sA";
    let secret_path = tmp.path().join("opaque.secret");
    std::fs::write(&secret_path, format!("{opaque_canary}\n")).expect("write secret file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    let toml_path = tmp.path().join("gap.toml");
    std::fs::write(&toml_path, "profile = \"dev\"\n").expect("write gap.toml");
    let server_file = ServerFile::load(&toml_path).expect("load ServerFile");
    let file_ref: SecretRef = format!("file://{}", secret_path.display())
        .parse()
        .expect("parse file SecretRef");
    let resolved = server_file
        .resolve_secret(&file_ref, "branches[0].openapi.auth.secret")
        .expect("0600 file secret resolves");
    assert_eq!(resolved.expose_secret(), opaque_canary);

    let shared_redactor = Arc::clone(server_file.secret_redactor());
    let assert_clean = |sink: &str, text: &str| {
        assert_no_canaries(sink, text);
        assert!(
            !text.contains(opaque_canary),
            "opaque vault-loaded canary leaked into {sink}: {text}"
        );
    };

    let hostile = format!(
        "auth=Bearer {jwt} opaque={opaque_canary} aws={aws} gh={gh} oai={oai} url=https://{ui}@upstream.internal:8443/v1?a=1&api_key=query_secret_9988 body={{\"code\":500,\"password\":\"json_pass_7766\"}} key={pem}",
        jwt = CANARIES[1].1,
        aws = CANARIES[3].1,
        gh = CANARIES[4].1,
        oai = CANARIES[6].1,
        ui = CANARIES[5].1,
        pem = CANARIES[2].1,
    );

    // 1. Production tracing log sinks (`make_tracing_dispatch_with_redactor` JSON + compact AND
    //    `build_subscriber_with_redacting_writer`) including span fields + event fields.
    for log_json in [true, false] {
        let capture = CaptureMakeWriter::default();
        let telem = TelemetryConfig {
            log_level: "info".to_owned(),
            log_json,
            ..TelemetryConfig::default()
        };
        let dispatch = make_tracing_dispatch_with_redactor(
            &telem,
            capture.clone(),
            Arc::clone(&shared_redactor) as Arc<dyn gap_core::telemetry::TextRedactor>,
        );
        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!("canary_span", leaked_span_field = %hostile);
            let _enter = span.enter();
            tracing::error!(detail = %hostile, "upstream request failed");
        });
        let logs = capture.captured_string();
        assert!(!logs.is_empty(), "tracing sink must emit log lines");
        assert_clean(&format!("make_tracing_dispatch(json={log_json})"), &logs);
        assert!(!logs.contains("query_secret_9988"), "query secret leaked in logs: {logs}");
        assert!(!logs.contains("json_pass_7766"), "json password leaked in logs: {logs}");
    }

    {
        let capture = CaptureMakeWriter::default();
        let telem = TelemetryConfig {
            log_level: "info".to_owned(),
            log_json: true,
            ..TelemetryConfig::default()
        };
        let (sub, _guard) = build_subscriber_with_redacting_writer(
            &telem,
            capture.clone(),
            Arc::clone(&shared_redactor) as Arc<dyn gap_core::telemetry::TextRedactor>,
        )
        .expect("build_subscriber_with_redacting_writer");
        let dispatch = tracing::Dispatch::new(sub);
        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!("core_telemetry_span", secret_attr = %opaque_canary);
            let _enter = span.enter();
            tracing::warn!(payload = %hostile, "core telemetry event");
        });
        let logs = capture.captured_string();
        assert!(!logs.is_empty());
        assert_clean("build_subscriber_with_redacting_writer", &logs);
    }

    // 2. Production `LlmEnricher::enrich` sink for BOTH `redact_before_cloud: true` and `false` (`SEC-042`).
    let cisg = Cisg {
        source: SourceRef {
            kind: Protocol::Rest,
            location_canonical: format!("https://{}@internal.corp/spec.json", CANARIES[5].1),
            source_hash: "b".repeat(64),
        },
        extractor: ExtractorInfo {
            id: "gap-ingest-openapi".to_owned(),
            version: "0.1.0".to_owned(),
        },
        types: vec![TypeDef {
            name: "Account".to_owned(),
            kind: "OBJECT".to_owned(),
            fields: vec![FieldDef {
                name: "token".to_owned(),
                field_type: TypeRef::Named("String".to_owned()),
                is_pii: true,
                description: UntrustedText::from_raw(hostile.clone()),
            }],
            enum_values: Vec::new(),
            json_schema: None,
            description: UntrustedText::from_raw(format!("Vault key: {opaque_canary}")),
        }],
        operations: Vec::new(),
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        keys: Vec::new(),
        candidate_joins: Vec::new(),
        docs: vec![DocBlob {
            id: "doc-1".to_owned(),
            source: "guide.md".to_owned(),
            content: UntrustedText::from_raw(hostile.clone()),
        }],
    };

    for (redact_before_cloud, is_cloud) in [(true, true), (false, false)] {
        let prompts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let backend = CapturingEnricherBackend {
            is_cloud,
            captured_prompts: Arc::clone(&prompts),
        };
        let enricher = LlmEnricher::new(backend, Arc::new(EnrichmentCache::new()))
            .with_redactor(Arc::clone(&shared_redactor));
        let cfg = EnrichmentConfig {
            allow_cloud_enrichment: is_cloud,
            redact_before_cloud,
            ..EnrichmentConfig::default()
        };
        let _ = enricher
            .enrich(&cisg, &cfg)
            .expect("LlmEnricher::enrich succeeds");
        let captured = prompts.lock().expect("prompts lock");
        assert_eq!(captured.len(), 1);
        assert_clean(
            &format!("LlmEnricher::enrich(redact_before_cloud={redact_before_cloud})"),
            &captured[0],
        );
        assert!(!captured[0].contains("query_secret_9988"));
        assert!(!captured[0].contains("json_pass_7766"));
    }

    // 3. Production connector error & gateway wire envelope sinks (`gap-exec`, `gap-transport`, `gap-agui`).
    let ngc_err = NgcErrorInfo::new(NgcErrorCode::UpstreamError, hostile.clone());
    let mapped_err = map_ngc_error_with_redactor(&ngc_err, None, &[], Some(shared_redactor.as_ref()));
    assert_clean("map_ngc_error_with_redactor", &mapped_err.message);
    assert!(!mapped_err.message.contains("query_secret_9988"));
    assert!(!mapped_err.message.contains("json_pass_7766"));

    let sanitized_msg =
        sanitize_connector_message_with_redactor(&hostile, &[], Some(shared_redactor.as_ref()));
    assert_clean("sanitize_connector_message_with_redactor", &sanitized_msg);
    assert!(!sanitized_msg.contains("query_secret_9988"));
    assert!(!sanitized_msg.contains("json_pass_7766"));

    let err_env = serialize_errors_envelope_with_redactor(
        vec![GapError::new(ErrorCode::BranchError, hostile.clone())],
        "req-canary-1",
        Some(shared_redactor.as_ref()),
    );
    let err_env_str = String::from_utf8_lossy(&err_env);
    assert_clean("serialize_errors_envelope_with_redactor", &err_env_str);
    assert!(!err_env_str.contains("query_secret_9988"));
    assert!(!err_env_str.contains("json_pass_7766"));

    let exec_resp = ExecResponse {
        data: None,
        errors: vec![GraphqlError::new(ErrorCode::BranchError, hostile.clone())],
        extensions: GapExtensions {
            generation: 1,
            cost: CostSummary {
                planned: 1,
                actual: 1,
            },
            partial: false,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    let exec_env = serialize_exec_response_envelope_with_redactor(
        &exec_resp,
        "req-canary-2",
        false,
        Some(shared_redactor.as_ref()),
    );
    let exec_env_str = String::from_utf8_lossy(&exec_env);
    assert_clean("serialize_exec_response_envelope_with_redactor", &exec_env_str);

    let agui = AgUiFacade::new(Arc::new(FailingGraphqlEngine {
        err_msg: hostile.clone(),
    }))
    .with_secret_redactor(Arc::clone(&shared_redactor));
    let snap = Arc::new(Snapshot::empty_for_tenant(1, TenantId::default_tenant()));
    let ctx = RequestContext::try_new(
        Uuid::now_v7(),
        TenantId::default_tenant(),
        Principal::new("tester", PrincipalKind::Service, TenantId::default_tenant()),
        Instant::now() + Duration::from_secs(5),
        Budget::new(100),
        TraceCtx::generate_root(true),
        0,
        None,
        snap,
    )
    .expect("RequestContext");
    let agui_req = HttpExchangeRequest {
        method: "POST".to_owned(),
        path: "/ag-ui".to_owned(),
        query: None,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&serde_json::json!({
            "threadId": "thr-1",
            "runId": "run-1",
            "forwardedProps": { "gapql": { "query": "{ ping }" } }
        }))
        .expect("serialize agui req"),
    };
    let agui_resp = agui.handle(&ctx, agui_req).await.expect("agui handle");
    let agui_body = String::from_utf8_lossy(&agui_resp.body);
    assert_clean("AgUiFacade::handle", &agui_body);
    assert!(!agui_body.contains("query_secret_9988"));
    assert!(!agui_body.contains("json_pass_7766"));

    // 4. Production execution receipt & pending receipt sinks with shared `Redactor`.
    let sk = Ed25519SigningKey::from_seed([0x42_u8; 32]).expect("ed25519 key");
    let hex64 = "a".repeat(64);
    let pending = PendingReceipt::new_with_redactor(
        format!("urn:uuid:{opaque_canary}"),
        format!("req-{opaque_canary}-{}", CANARIES[3].1),
        hex64.clone(),
        format!("gap://receipts/{opaque_canary}"),
        Some(format!("task-{opaque_canary}")),
        shared_redactor.as_ref(),
    )
    .expect("PendingReceipt::new_with_redactor");
    let pending_json = pending
        .to_json_string_with_redactor(shared_redactor.as_ref())
        .expect("pending jcs");
    assert_clean("PendingReceipt", &pending_json);

    let ts = Timestamp::from_unix_millis(1_700_000_000_000).expect("timestamp");
    let signed = sign_execution_receipt(
        UnsignedExecutionReceipt {
            id: None,
            issuer: format!("did:web:gw.local/{opaque_canary}"),
            valid_from: ts,
            credential_subject: ReceiptCredentialSubject {
                id: format!("urn:gap:exec:{opaque_canary}"),
                audit_chain_commitment: hex64.clone(),
                request_id: format!("req-{opaque_canary}-{}", CANARIES[4].1),
                snapshot_generation: 1,
                branch_set_hash: hex64.clone(),
                plan_hash: hex64.clone(),
                policy_version_u64: 1,
                policy_version_hex: hex64.clone(),
                decision: ReceiptDecision::Allow,
                actor_chain: vec![format!("svc:{opaque_canary}")],
                approval_proof_ref: None,
                branches: vec![ReceiptBranchBinding {
                    branch_uid: "018bcfe5-6c01-7010-8101-010101010101".to_owned(),
                    branch_id: format!("shop-{opaque_canary}"),
                    trust_tier: "T0".to_owned(),
                    spec_hash: hex64.clone(),
                    pinned_desc_hash: hex64.clone(),
                    operation_id: format!("shop.ping-{opaque_canary}"),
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
        },
        &sk,
        "did:web:gw.local#key-1",
        ts,
        Some(shared_redactor.as_ref()),
    )
    .expect("sign_execution_receipt");
    let receipt_json = signed.to_json_string().expect("signed receipt jcs");
    assert_clean("sign_execution_receipt", &receipt_json);

    // 5. Production metrics & ConnectorRegistry label sanitization sinks.
    let prom_metrics = TransportMetrics::new();
    let rendered_prom = prom_metrics.render_prometheus(1);
    assert_clean("TransportMetrics::render_prometheus", &rendered_prom);

    let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
    let tainted_label = format!("shop-{opaque_canary}");
    let reg = ConnectorRegistry::builder()
        .with_secret_redactor(Arc::clone(&shared_redactor))
        .register_replicas(
            uid,
            &tainted_label,
            1_000,
            4,
            vec![ReplicaSpec {
                client: Arc::new(DummyBranchClient),
                metadata: BTreeMap::new(),
            }],
        )
        .build();
    for stat in reg.branch_stats() {
        assert_clean("ConnectorRegistry::branch_stats.label", &stat.label);
    }
}

// spec: SEC-040, INV-15
// TM-18
#[cfg(unix)]
#[test]
fn inv_15_sec_040_strict_secret_file_rejects_0644_and_symlinks() {
    use gap_core::config::SecretRef;
    use gap_sec::vault::{VaultError, read_secret_file_strict};
    use gap_server::assemble::ServerFile;
    use gap_server::runtime_m8::load_or_create_signing_key;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");
    let secret_val = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. 0644 file must be rejected by `read_secret_file_strict`, `ServerFile::resolve_secret`, and `load_or_create_signing_key`.
    let world_readable = tmp.path().join("loose.secret");
    std::fs::write(&world_readable, format!("{secret_val}\n")).expect("write 0644 file");
    std::fs::set_permissions(&world_readable, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");

    assert!(
        matches!(
            read_secret_file_strict(&world_readable),
            Err(VaultError::InsecurePermissions { mode: 0o644, .. })
        ),
        "read_secret_file_strict must reject 0644 file"
    );

    let toml_path = tmp.path().join("gap.toml");
    std::fs::write(&toml_path, "profile = \"dev\"\n").expect("write gap.toml");
    let sf = ServerFile::load(&toml_path).expect("load ServerFile");
    let loose_ref: SecretRef = format!("file://{}", world_readable.display())
        .parse()
        .expect("parse SecretRef");
    let err = sf
        .resolve_secret(&loose_ref, "branches[0].openapi.auth.secret")
        .expect_err("ServerFile::resolve_secret must reject 0644 file");
    assert!(
        !err.to_string().contains(secret_val),
        "error must never echo secret value"
    );
    assert!(
        err.to_string().contains("0644") || err.to_string().contains("0600"),
        "error should explain 0600 requirement: {err}"
    );

    let state_dir = tmp.path().join("state-loose");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");
    let loose_key = state_dir.join("receipt-signing.key");
    std::fs::write(&loose_key, format!("{secret_val}\n")).expect("write loose key");
    std::fs::set_permissions(&loose_key, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");
    let key_err = load_or_create_signing_key(&sf, &state_dir)
        .expect_err("load_or_create_signing_key must reject 0644 receipt-signing.key");
    assert!(
        !key_err.to_string().contains(secret_val),
        "signing key error must never leak key material"
    );

    // 2. Symlink to even a 0600 file must be rejected fail-closed.
    let tight_file = tmp.path().join("tight.secret");
    std::fs::write(&tight_file, format!("{secret_val}\n")).expect("write 0600 file");
    std::fs::set_permissions(&tight_file, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600");
    let sym_path = tmp.path().join("sym.secret");
    symlink(&tight_file, &sym_path).expect("create symlink");

    assert!(
        matches!(
            read_secret_file_strict(&sym_path),
            Err(VaultError::InvalidKey { .. })
        ),
        "read_secret_file_strict must reject symlinks"
    );
    let sym_ref: SecretRef = format!("file://{}", sym_path.display())
        .parse()
        .expect("parse symlink SecretRef");
    assert!(
        sf.resolve_secret(&sym_ref, "branches[0].openapi.auth.secret")
            .is_err(),
        "ServerFile::resolve_secret must reject symlinks"
    );

    let sym_state = tmp.path().join("state-sym");
    std::fs::create_dir_all(&sym_state).expect("mkdir state-sym");
    symlink(&tight_file, sym_state.join("receipt-signing.key")).expect("symlink signing key");
    assert!(
        load_or_create_signing_key(&sf, &sym_state).is_err(),
        "load_or_create_signing_key must reject symlink receipt-signing.key"
    );

    // 3. Regular 0600 file succeeds cleanly.
    let tight_ref: SecretRef = format!("file://{}", tight_file.display())
        .parse()
        .expect("parse tight SecretRef");
    let ok = sf
        .resolve_secret(&tight_ref, "branches[0].openapi.auth.secret")
        .expect("0600 file must succeed");
    assert_eq!(ok.expose_secret(), secret_val);
}
