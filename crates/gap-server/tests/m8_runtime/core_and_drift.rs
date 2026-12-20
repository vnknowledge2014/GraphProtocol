//! Integration tests for `m8_runtime` (`core_and_drift`).

use crate::helpers::*;

// spec: OPS-001, SEC-040
#[cfg(unix)]
#[test]
fn m8_state_dir_signing_key_atomic_creation_symlink_refusal_and_vault_resolution() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let toml_str = build_server_toml(dir.path(), None, true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let state_dir = resolve_state_dir(&sf);
    assert_eq!(state_dir, dir.path().join("state"));

    let (sk1, salt1) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let key_path = state_dir.join("receipt-signing.key");
    let meta = fs::symlink_metadata(&key_path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let raw = fs::read_to_string(&key_path).unwrap();
    assert_eq!(raw.len(), 65);
    assert!(raw.ends_with('\n'));
    assert!(
        raw[..64]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );

    // Reloading returns the exact same signing key and tenant salt.
    let (sk2, salt2) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    assert_eq!(sk1.verifying_key().unwrap(), sk2.verifying_key().unwrap());
    assert_eq!(salt1, salt2);

    // Replacing key file with a symlink must be refused fail-closed.
    let target = state_dir.join("real.key");
    fs::write(&target, &raw).unwrap();
    fs::remove_file(&key_path).unwrap();
    symlink(&target, &key_path).unwrap();
    assert!(load_or_create_signing_key(&sf, &state_dir).is_err());

    // Vault adapter resolves secret stored under <state_dir>/vault/<key> with 0o600 permissions.
    let vault_dir = state_dir.join("vault");
    fs::create_dir_all(&vault_dir).unwrap();
    let secret_file = vault_dir.join("qdrant-token");
    fs::write(&secret_file, "vault-secret-xyz\n").unwrap();
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();

    let resolved = resolve_vault_reference(
        &sf,
        "local",
        "qdrant-token",
        None,
        "branches[0].vector.auth.token_secret",
        "secret://vault/local/qdrant-token",
    )
    .unwrap();
    assert_eq!(resolved.expose_secret(), "vault-secret-xyz");
}

// spec: SEC-021, SEC-023, INV-04
#[tokio::test]
async fn m8_policy_store_compiles_in_dev_and_enforces_cedar_without_leaks() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    assert!(
        load_policy_store(&sf).unwrap().is_some(),
        "PolicyStore must compile in Dev when security.policy_dir/schema.cedarschema exists"
    );

    // Readonly agent can query.
    let (q_status, q_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "{ orders(first: 1) { id sku } }" }),
    )
    .await;
    assert_eq!(q_status, StatusCode::OK, "readonly query body: {q_body}");
    assert_eq!(q_body["data"]["orders"][0]["id"], "ord-101");

    // Readonly agent is denied direct mutation with uniform 403 GAP_FORBIDDEN and zero policy ID leak.
    let (m_status, m_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "mutation { createOrder(sku: \"s1\") { id } }" }),
    )
    .await;
    assert_eq!(
        m_status,
        StatusCode::FORBIDDEN,
        "readonly mutate body: {m_body}"
    );
    let serialized = serde_json::to_string(&m_body).unwrap();
    assert!(serialized.contains("GAP_FORBIDDEN"), "body: {serialized}");
    assert!(
        !serialized.contains("policy") && !serialized.contains("forbid-"),
        "SEC-023 forbids leaking Cedar determining_policy_ids: {serialized}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Operator with `mutate:run` executes reversible mutation cleanly.
    let (op_status, op_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": "mutation { createOrder(sku: \"s2\") { id sku } }" }),
    )
    .await;
    assert_eq!(op_status, StatusCode::OK, "operator mutate body: {op_body}");
    assert_eq!(op_body["data"]["createOrder"]["id"], "ord-999");
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);
}

// spec: REC-006, REC-007
#[tokio::test]
async fn m8_execution_receipts_signing_pending_and_unsatisfied_requires_fail_closed() {
    let dir_sync = TempDir::new().unwrap();
    let (_assembled, app_sync, _mutated, sf_sync) =
        assemble_mock_shop(&dir_sync, true, true, false, false, "T0", true).await;
    let state_dir = resolve_state_dir(&sf_sync);
    let (sk, _) = load_or_create_signing_key(&sf_sync, &state_dir).unwrap();
    let vk = sk.verifying_key().unwrap();

    // Sync read receipt with requires: ["executionReceipt"] -> signed W3C VC v2.0 + anchorProof.
    let (s1, b1) = post_json(
        &app_sync,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "features": ["executionReceipt"], "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "sync receipt body: {b1}");
    let receipt_val = &b1["extensions"]["gap"]["receipt"];
    assert!(receipt_val.is_object(), "expected receipt object in {b1}");
    let receipt_json = serde_json::to_string(receipt_val).unwrap();
    let verified =
        verify_execution_receipt_json(&receipt_json, &vk, &ReceiptVerifyOptions::default())
            .expect("signed ExecutionReceipt must verify against persisted state_dir key");
    assert!(
        verified.receipt.credential_subject.anchor_proof.is_some(),
        "anchor_v2_enabled must attach Merkle inclusion anchorProof"
    );

    // Unsatisfied unknown `requires` capability -> fail-closed GAP_UNSUPPORTED_FEATURE.
    let (s_req, b_req) = post_json(
        &app_sync,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "requires": ["nonexistentFutureCapability"] } }
        }),
    )
    .await;
    assert_ne!(
        s_req,
        StatusCode::OK,
        "unsatisfied requires must fail closed: {b_req}"
    );
    assert!(
        serde_json::to_string(&b_req)
            .unwrap()
            .contains("GAP_UNSUPPORTED_FEATURE"),
        "body: {b_req}"
    );

    // When `sync_read_receipts = false`, read receipt emits PendingReceipt (`pending: true`).
    let dir_async = TempDir::new().unwrap();
    let (_assembled2, app_async, _mutated2, _) =
        assemble_mock_shop(&dir_async, true, false, false, false, "T0", true).await;
    let (s2, b2) = post_json(
        &app_async,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "pending receipt body: {b2}");
    let receipt2 = &b2["extensions"]["gap"]["receipt"];
    assert_eq!(receipt2["receiptStatus"], "PENDING", "got: {receipt2}");
}

// spec: FLOW-007, FLOW-012, RUN-086, CMP-025, CMP-026, CMP-027, CMP-028
#[tokio::test]
async fn m8_pipeline_approval_resume_and_mcp_agui_facades() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T1", true).await;

    // 1. Irreversible mutation pipeline suspends at INPUT_REQUIRED without executing upstream mutation.
    let (p_status, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { deleteOrder(id: \"1\") { id ok } }" }] }) { taskId state pendingApproval { id action } steps { id status } } } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(p_status, StatusCode::OK, "pipeline suspend body: {p_body}");
    let run_pipe = &p_body["data"]["gap"]["runPipeline"];
    assert_eq!(run_pipe["state"], "INPUT_REQUIRED", "body: {p_body}");
    assert!(
        mutated.lock().unwrap().is_empty(),
        "upstream must NOT run before approval"
    );

    let task_id = run_pipe["taskId"].as_str().unwrap().to_owned();
    let approval_id = run_pipe["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Distinct approver (`admin` != `operator`, four-eyes) resumes the suspended pipeline cleanly.
    let (a_status, a_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE, note: "approved in m8 test") {{ id state }} }} }}"#
            ),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(a_status, StatusCode::OK, "decideApproval body: {a_body}");
    assert_eq!(
        a_body["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "body: {a_body}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.deleteOrder"]);
    assert!(
        a_body["extensions"]["gap"]["receipt"].is_object(),
        "resumed pipeline must emit signed executionReceipt: {a_body}"
    );
    assert!(
        a_body["extensions"]["gap"]["receipt"]["credentialSubject"]["approvalProofRef"].is_object(),
        "resumed pipeline receipt must carry approvalProofRef: {a_body}"
    );

    // 3. AG-UI facade (`POST /ag-ui`) streams SSE lifecycle events including `gap:executionReceipt`.
    let (agui_status, agui_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-readonly",
        json!({
            "threadId": "th-1",
            "runId": "run-1",
            "messages": [{ "id": "m1", "role": "user", "content": "{ orders(first: 1) { id } }" }],
            "forwardedProps": {
                "gapql": {
                    "query": "{ orders(first: 1) { id } }",
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }
            }
        }),
    )
    .await;
    assert_eq!(agui_status, StatusCode::OK);
    let sse = String::from_utf8_lossy(&agui_bytes);
    assert!(
        sse.contains("RUN_STARTED"),
        "expected RUN_STARTED in SSE: {sse}"
    );
    assert!(
        sse.contains("\"name\":\"executionReceipt\""),
        "expected executionReceipt custom event in SSE: {sse}"
    );
    assert!(
        sse.contains("RUN_FINISHED"),
        "expected RUN_FINISHED in SSE: {sse}"
    );

    // 4. MCP facade (`POST /mcp`) on a T2 branch applies `<gap:untrusted>` spotlighting (`CMP-028`),
    //    strips receipts from text `content`, and preserves `structuredContent._meta.gap.receipt`.
    let dir_t2 = TempDir::new().unwrap();
    let (_assembled_t2, app_t2, _, _) =
        assemble_mock_shop(&dir_t2, false, true, false, false, "T2", true).await;
    let (init_status, init_body) = post_mcp_json(
        &app_t2,
        "key-readonly",
        "server/discover",
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(init_status, StatusCode::OK, "mcp discover: {init_body}");

    let (call_status, call_body) = post_mcp_json(
        &app_t2,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": { "query": "{ orders(first: 1) { id sku } }" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "gap": { "features": ["executionReceipt"] }
                }
            }
        }),
    )
    .await;
    assert_eq!(call_status, StatusCode::OK, "mcp call: {call_body}");
    let result = &call_body["result"];
    let text_part = result["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text_part.contains("<gap:untrusted"),
        "T2 branch output in MCP facade must be spotlighted (`CMP-028`): {text_part}"
    );
    assert!(
        !text_part.contains("GapExecutionReceipt"),
        "receipt must be stripped from LLM text content: {text_part}"
    );
    assert!(
        result["structuredContent"]["extensions"]["gap"]["receipt"].is_object(),
        "receipt must be preserved in structuredContent.extensions.gap.receipt: {result}"
    );
}

// spec: FED-002, FED-008, FED-009, VEC-011
#[tokio::test]
async fn m8_peer_inbound_fail_closed_and_default_branch_factory_vector_peer() {
    // 1. Inbound `/gap/ngc/v1/Describe` fails closed (403) when `federation.inbound_enabled = false`.
    let dir_off = TempDir::new().unwrap();
    let (_assembled_off, app_off, _, _) =
        assemble_mock_shop(&dir_off, true, true, false, false, "T0", true).await;
    let (s_off, b_off) =
        post_json(&app_off, "/gap/ngc/v1/Describe", "key-readonly", json!({})).await;
    assert_eq!(
        s_off,
        StatusCode::FORBIDDEN,
        "inbound disabled must return 403: {b_off}"
    );

    // 2. When `federation.inbound_enabled = true` and `require_client_cert = true`, missing client cert fails closed (401).
    let dir_mtls = TempDir::new().unwrap();
    let (_assembled_mtls, app_mtls, _, _) =
        assemble_mock_shop(&dir_mtls, true, true, true, true, "T0", true).await;
    let (s_mtls, b_mtls) =
        post_json(&app_mtls, "/gap/ngc/v1/Describe", "key-readonly", json!({})).await;
    assert_eq!(
        s_mtls,
        StatusCode::UNAUTHORIZED,
        "mTLS required without cert must return 401: {b_mtls}"
    );

    // 3. When `federation.inbound_enabled = true` and `require_client_cert = false` (Dev bearer), `/gap/ngc/v1/Describe` serves live snapshot schema/ops.
    let dir_on = TempDir::new().unwrap();
    let (_assembled_on, app_on, _, _) =
        assemble_mock_shop(&dir_on, true, true, true, false, "T0", true).await;
    let (s_on, b_on) = post_json(&app_on, "/gap/ngc/v1/Describe", "key-readonly", json!({})).await;
    assert_eq!(
        s_on,
        StatusCode::OK,
        "inbound enabled must return 200: {b_on}"
    );
    assert!(
        b_on["description"]["operations"]
            .as_array()
            .is_some_and(|ops| ops.iter().any(|o| o["name"] == "shop.orders")),
        "expected composed shop.orders operation in peer describe response: {b_on}"
    );

    // 3. `DefaultBranchFactory` supports `BranchProtocol::Vector` and `BranchProtocol::Peer`
    //    (exercising real config validation and connector initialization instead of M1 stub error).
    let dir_vec = TempDir::new().unwrap();
    let vec_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[[branches]]
id = "docs"
protocol = "vector"
trust = "T1"

[branches.vector]
backend = "qdrant"
endpoint = "http://127.0.0.1:1"
allow_insecure = true
"#,
        dir_vec.path().join("state/gap.db").display()
    );
    let sf_vec = load_server_file(dir_vec.path(), &vec_toml);
    let vec_branch: &BranchSpec = &sf_vec.config().branches[0];
    assert_eq!(vec_branch.protocol, BranchProtocol::Vector);
    let factory = DefaultBranchFactory;
    let vec_uid = derive_branch_uid(&vec_branch.id);
    let vec_res = factory.build_branch(&sf_vec, 0, vec_branch, vec_uid).await;
    // Qdrant vector branch builds connector lazily and fails at Describe/network (NOT "not implemented").
    let err_msg = match vec_res {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    };
    assert!(
        !err_msg.contains("not yet implemented") && !err_msg.contains("M1"),
        "Vector branch factory must use real connector builder, got: {err_msg}"
    );

    let dir_peer = TempDir::new().unwrap();
    let peer_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[federation]
node_id = "local-node"

[[branches]]
id = "remote"
protocol = "peer"
trust = "T2"

[branches.peer]
endpoint = "http://127.0.0.1:1"
transport = "http"
allow_insecure = true
"#,
        dir_peer.path().join("state/gap.db").display()
    );
    let sf_peer = load_server_file(dir_peer.path(), &peer_toml);
    let peer_branch: &BranchSpec = &sf_peer.config().branches[0];
    assert_eq!(peer_branch.protocol, BranchProtocol::Peer);
    let peer_uid = derive_branch_uid(&peer_branch.id);
    let peer_err = factory
        .build_branch(&sf_peer, 0, peer_branch, peer_uid)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !peer_err.contains("not yet implemented") && !peer_err.contains("M1"),
        "Peer branch factory must use real PeerConnector builder, got: {peer_err}"
    );
}

// spec: FED-010, NGC-032
#[tokio::test]
async fn inbound_peer_mutate_rejects_forged_approval_proof_without_poisoning_replay_guard() {
    use gap_exec::mutate::{canonical_args_hash, sign_approval_proof_v2};

    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, sf) =
        assemble_mock_shop(&dir, true, true, true, false, "T0", true).await;

    let idempotency_key = "idem-peer-mutate-4eyes-1";
    let approval_id = "appr-peer-4eyes-1";

    // 1. Forged signature string ("forged") MUST be rejected and MUST NOT execute mutation.
    let (forged_status, forged_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-forged-1",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": idempotency_key
            },
            "operation": "shop.deleteOrder",
            "arguments": { "id": "ord-101" },
            "approval": {
                "approvalId": approval_id,
                "decidedBy": "admin",
                "decidedAt": "2025-01-01T00:00:00Z",
                "signature": "forged-not-valid-ed25519"
            }
        }),
    )
    .await;
    assert_eq!(
        forged_status,
        StatusCode::FORBIDDEN,
        "forged ApprovalProof must fail closed with 403: {forged_body}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "forged proof must never reach downstream Mutate"
    );

    // 2. Missing decidedAt MUST fail closed too.
    let (no_ts_status, no_ts_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-nots-1",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": idempotency_key
            },
            "operation": "shop.deleteOrder",
            "arguments": { "id": "ord-101" },
            "approval": {
                "approvalId": approval_id,
                "decidedBy": "admin",
                "signature": "also-forged"
            }
        }),
    )
    .await;
    assert_eq!(
        no_ts_status,
        StatusCode::FORBIDDEN,
        "missing decidedAt must fail closed: {no_ts_body}"
    );

    // 3. Real Ed25519 proof signed by the server's key for the SAME (approvalId, idempotencyKey)
    //    must STILL succeed because failed verifications did not poison the replay guard.
    let state_dir = resolve_state_dir(&sf);
    let sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let args_hash = canonical_args_hash("shop.deleteOrder", &json!({ "id": "ord-101" }));
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();
    let real_proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        approval_id,
        "admin",
        decided_at,
        "shop.deleteOrder",
        args_hash,
        idempotency_key,
    )
    .unwrap();
    let (ok_status, ok_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-ok-1",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": idempotency_key
            },
            "operation": "shop.deleteOrder",
            "arguments": { "id": "ord-101" },
            "approval": {
                "approvalId": real_proof.approval_id,
                "decidedBy": real_proof.decided_by,
                "decidedAt": decided_at_str,
                "signature": real_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(
        ok_status,
        StatusCode::OK,
        "genuine Ed25519 ApprovalProof must succeed cleanly: {ok_body}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["deleteOrder"]);
}

// spec: REC-006, REC-007
#[tokio::test]
async fn audit_receipts_disabled_returns_422_and_skips_receipt_generation() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[audit]
receipts_enabled = false
sync_read_receipts = false

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-readonly"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let factory = MockShopFactory {
        mutated: Arc::clone(&mutated),
    };
    let assembled = assemble(&sf, &factory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Requesting `requires: ["executionReceipt"]` when `receipts_enabled = false` returns 422 GAP_UNSUPPORTED_FEATURE.
    let (err_st, err_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        err_st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "receipts_enabled=false must reject required executionReceipt with 422: {err_body}"
    );
    assert!(
        err_body["errors"][0]["extensions"]["code"] == "GAP_UNSUPPORTED_FEATURE"
            || serde_json::to_string(&err_body)
                .unwrap()
                .contains("GAP_UNSUPPORTED_FEATURE"),
        "expected GAP_UNSUPPORTED_FEATURE: {err_body}"
    );

    // Optional `features: ["executionReceipt"]` succeeds with 200 and emits no receipt when `receipts_enabled = false`.
    let (ok_st, ok_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "plain read body: {ok_body}");
    assert!(
        ok_body["extensions"]["gap"]["receipt"].is_null(),
        "receipts_enabled=false must emit no receipt: {ok_body}"
    );
}

// spec: FED-006, NGC-050
#[tokio::test]
async fn inbound_peer_sketch_computes_salted_bottom_k_and_rejects_empty_salt() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, true, true, true, false, "T0", true).await;

    // Empty salt fails closed with 400 InvalidArgument.
    let (bad_st, bad_body) = post_json(
        &app,
        "/gap/ngc/v1/Sketch",
        "key-readonly",
        json!({
            "ctx": {
                "requestId": "req-sketch-bad",
                "tenantId": "default",
                "remainingCostUnits": 100
            },
            "operation": "shop.orders",
            "fieldPath": "id",
            "salt": "",
            "bottomK": 4,
            "sampleSize": 10
        }),
    )
    .await;
    assert_eq!(
        bad_st,
        StatusCode::BAD_REQUEST,
        "empty salt must 400: {bad_body}"
    );

    // Valid salted request returns deterministic non-empty bottom-k hashes (never empty mock).
    let salt_b64 = gap_sec::crypto::base64_encode(b"tenant-salt-12345");
    let (ok_st, ok_body) = post_json(
        &app,
        "/gap/ngc/v1/Sketch",
        "key-readonly",
        json!({
            "ctx": {
                "requestId": "req-sketch-ok",
                "tenantId": "default",
                "remainingCostUnits": 100
            },
            "operation": "shop.orders",
            "fieldPath": "id",
            "salt": salt_b64,
            "bottomK": 4,
            "sampleSize": 10
        }),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "sketch response: {ok_body}");
    let hashes = ok_body
        .get("bottom_k_hashes")
        .or_else(|| ok_body.get("bottomKHashes"))
        .and_then(Value::as_array)
        .expect("bottom_k_hashes array");
    assert!(
        !hashes.is_empty(),
        "inbound Sketch must sample real rows from mock connector: {ok_body}"
    );
    let sample_count = ok_body
        .get("sample_count")
        .or_else(|| ok_body.get("sampleCount"))
        .and_then(Value::as_u64);
    assert_eq!(sample_count, Some(1), "sketch body: {ok_body}");
}

// spec: FED-008, SEC-001, INV-04
#[tokio::test]
async fn inbound_peer_fails_closed_when_mtls_missing_or_prod_policy_missing() {
    // Missing client cert when `require_client_cert = true` returns 401 on Describe AND Mutate.
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, true, true, "T0", true).await;
    let (st, body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({ "operation": "shop.createOrder", "arguments": { "sku": "x" } }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "mTLS required must reject: {body}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // `ServerFile::load_with_env` must NOT trust forged `GAP_PEER_SUBJECT_ASSERTION` when mTLS required.
    let mut env = HashMap::new();
    env.insert(
        "GAP_PEER_SUBJECT_ASSERTION",
        "spiffe://cluster.local/ns/gap/sa/peer",
    );
    let sf = ServerFile::load_with_env(
        {
            let cfg_p = dir.path().join("gap-assert.toml");
            fs::write(
                &cfg_p,
                fs::read_to_string(dir.path().join("gap.toml")).unwrap(),
            )
            .unwrap();
            cfg_p
        },
        env,
    )
    .expect("GAP_PEER_SUBJECT_ASSERTION must be accepted as helper env");
    let assembled = assemble(
        &sf,
        &MockShopFactory {
            mutated: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .await
    .unwrap();
    let app2 = router(Arc::clone(&assembled.app_state));
    let (st2, body2) = post_json(&app2, "/gap/ngc/v1/Describe", "key-readonly", json!({})).await;
    assert_eq!(
        st2,
        StatusCode::UNAUTHORIZED,
        "unverified TLS evidence must still reject even with GAP_PEER_SUBJECT_ASSERTION: {body2}"
    );
}

// spec: INV-15, OPS-001
#[tokio::test]
async fn runtime_helper_gap_env_accepted_while_unknown_gap_env_and_missing_vector_vault_fail() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let cfg_path = dir.path().join("gap.toml");
    let raw_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display()
    );
    fs::write(&cfg_path, &raw_toml).unwrap();

    // Known runtime helper GAP_* env vars load cleanly.
    let mut ok_env = HashMap::new();
    ok_env.insert("GAP_CONFIG", cfg_path.display().to_string());
    ok_env.insert("GAP_DRIFT_POLL_INTERVAL_MS", "5000".to_owned());
    ok_env.insert("GAP_WORKER_NO_NETWORK", "1".to_owned());
    ok_env.insert("GAP_VAULT_TEST_KEY", "secret-val".to_owned());
    assert!(
        ServerFile::load_with_env(&cfg_path, ok_env).is_ok(),
        "known GAP_* helper env vars must be allowed"
    );

    // Unknown GAP_* env var must fail closed.
    let mut bad_env = HashMap::new();
    bad_env.insert("GAP_COMPLETELY_UNKNOWN_KEY_XYZ", "1");
    assert!(
        ServerFile::load_with_env(&cfg_path, bad_env).is_err(),
        "unknown GAP_* env var must still fail closed"
    );

    // Vector branch referencing missing `secret://vault/...` must fail eagerly at startup.
    let vec_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[[branches]]
id = "docs"
protocol = "vector"
trust = "T1"

[branches.vector]
backend = "qdrant"
endpoint = "http://127.0.0.1:1"
allow_insecure = true

[branches.vector.auth]
kind = "bearer"
secret = "secret://vault/local/does-not-exist"
"#,
        dir.path().join("vec-state/gap.db").display()
    );
    let sf_vec = load_server_file(dir.path(), &vec_toml);
    let factory = DefaultBranchFactory;
    let vb = &sf_vec.config().branches[0];
    let err = factory
        .build_branch(&sf_vec, 0, vb, derive_branch_uid(&vb.id))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("vault") || err.contains("does-not-exist") || err.contains("secret"),
        "missing Vector vault secret must fail eagerly at branch construction: {err}"
    );
}

// spec: SEC-084, FLOW-008
#[tokio::test]
async fn t1_direct_mutation_requires_approval_when_t2_context_tainted_and_context_rotates() {
    // 1. Reversible direct mutation on an untainted T1 branch executes cleanly (no false T2 taint).
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T1", true).await;

    let (st_clean, body_clean) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": "mutation { createOrder(sku: \"t1-clean\") { id } }",
            "extensions": { "gap": { "contextId": "ctx-t1-clean-1" } }
        }),
    )
    .await;
    assert_eq!(
        st_clean,
        StatusCode::OK,
        "untainted T1 reversible direct mutation must succeed: {body_clean}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);

    // 2. Context-ID taint tracking across HTTP requests taints subsequent direct mutations
    //    when a T2 branch operation/pipeline runs under `contextId`, and rotating to a clean
    //    contextId recovers cleanly (`SEC-084`).
    let dir2 = TempDir::new().unwrap();
    let policies2 = setup_policies_dir(dir2.path());
    fs::write(
        policies2.join("03_t2_read.cedar"),
        r#"
@id("permit-t2-read-for-taint-test")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    principal.scopes.contains("read:all")
        && principal.tenant == resource.tenant
        && (resource.sideEffect == "NONE" || resource.sideEffect == "UNKNOWN")
        && resource.trust == "T2"
};
"#,
    )
    .unwrap();
    let (_assembled2, app2, mutated2, _sf2) =
        assemble_mock_shop(&dir2, true, true, false, false, "T2", true).await;
    let ctx_id = "ctx-taint-rotation-1";
    let (q_st, q_body) = post_json(
        &app2,
        "/graphql",
        "key-operator",
        json!({
            "query": "mutation { gap { runPipeline(input: { contextId: \"ctx-taint-rotation-1\", steps: [{ id: \"s1\", gapql: \"{ orders(first: 1) { id } }\" }] }) { taskId state } } }"
        }),
    )
    .await;
    assert_eq!(q_st, StatusCode::OK, "T2 pipeline query: {q_body}");
    // Subsequent direct mutation reusing the T2-tainted contextId without approval must require approval.
    let (m_st, m_body) = post_json(
        &app2,
        "/graphql",
        "key-operator",
        json!({
            "query": "mutation { createOrder(sku: \"reuse\") { id } }",
            "extensions": { "gap": { "contextId": ctx_id } }
        }),
    )
    .await;
    assert_eq!(
        m_st,
        StatusCode::FORBIDDEN,
        "mutating under T2-tainted contextId without approval must fail closed: {m_body}"
    );
    assert!(
        serde_json::to_string(&m_body)
            .unwrap()
            .contains("GAP_FORBIDDEN"),
        "expected GAP_FORBIDDEN (`forbid-mutate-tainted-dataflow`) for tainted contextId mutation: {m_body}"
    );
    assert!(mutated2.lock().unwrap().is_empty());

    // Anti-evasion (`SEC-084`): rotating to a new `contextId` for the same principal still denies.
    let (rot_st, rot_body) = post_json(
        &app2,
        "/graphql",
        "key-operator",
        json!({
            "query": "mutation { createOrder(sku: \"rotate-evade\") { id } }",
            "extensions": { "gap": { "contextId": "ctx-taint-rotation-2" } }
        }),
    )
    .await;
    assert_eq!(
        rot_st,
        StatusCode::FORBIDDEN,
        "rotating contextId after T2 ingestion must remain fail-closed: {rot_body}"
    );
    assert!(mutated2.lock().unwrap().is_empty());
}

// spec: FLOW-008, FLOW-012, RUN-085, REC-003
#[tokio::test]
async fn decide_approval_reject_emits_deny_receipt_cleans_up_and_blocks_double_decision() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // Submit irreversible pipeline -> INPUT_REQUIRED.
    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"ord-101\") { id ok } }" }] }) { taskId state pendingApproval { id } } } }"#
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "runPipeline body: {p_body}");
    let task_id = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let approval_id = p_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("approvalId")
        .to_owned();

    // `gap.task(id)` must be queryable cleanly (`PendingApprovalView` timestamp valid).
    let (t_st, t_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"query {{ gap {{ task(id: "{task_id}") {{ id state pendingApproval {{ id expiresAt }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(t_st, StatusCode::OK, "gap.task query: {t_body}");
    assert_eq!(t_body["data"]["gap"]["task"]["state"], "INPUT_REQUIRED");

    // Direct irreversible mutation denied at MutationPipeline (null field data + error) must emit ReceiptDecision=Deny (not PartialAllow).
    let dir_deny = TempDir::new().unwrap();
    let (_assembled_deny, app_deny, mutated_deny, _sf_deny) =
        assemble_mock_shop(&dir_deny, false, true, false, false, "T0", true).await;
    let (deny_st, deny_body) = post_json(
        &app_deny,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { deleteOrder(id: "ord-101") { id ok } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        deny_st,
        StatusCode::OK,
        "direct deny mutation body: {deny_body}"
    );
    assert!(mutated_deny.lock().unwrap().is_empty());
    assert_eq!(
        deny_body["extensions"]["gap"]["receipt"]["credentialSubject"]["decision"], "DENY",
        "denied direct mutation with null data + error must record decision=DENY: {deny_body}"
    );

    // Admin rejects via `ApprovalDecision::DENY` -> transitions to REJECTED & cleans up suspended_pipelines.
    let (r_st, r_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: DENY, note: "denied") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(r_st, StatusCode::OK, "reject decideApproval: {r_body}");
    let next_state = r_body["data"]["gap"]["decideApproval"]["state"]
        .as_str()
        .unwrap();
    assert!(
        matches!(next_state, "REJECTED" | "CANCELED" | "FAILED"),
        "expected terminal rejected state, got {next_state}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Repeating decideApproval on already-decided task fails cleanly (no stale suspended entry).
    let (dup_st, dup_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert!(
        dup_st != StatusCode::OK || !dup_body["errors"].as_array().unwrap_or(&vec![]).is_empty(),
        "second decideApproval after REJECT must fail: {dup_body}"
    );
}

// spec: SEC-021, INV-04
#[test]
fn load_policy_store_fails_closed_on_explicit_missing_dir_or_prod_empty_default() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let sqlite = dir.path().join("state/gap.db");

    // 1. Explicit `policy_dir` pointing to nonexistent directory MUST error in BOTH Dev and Prod.
    for profile in ["dev", "prod"] {
        let toml_text = format!(
            r#"
profile = "{profile}"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
            sqlite.display(),
            dir.path().join("missing-policies").display(),
        );
        let sf = load_server_file(dir.path(), &toml_text);
        assert!(
            load_policy_store(&sf).is_err(),
            "explicit missing policy_dir must fail closed in {profile}"
        );
    }

    // 2. Omitted `policy_dir` (default `"policies"`, absent on disk):
    //    - Prod returns `Ok(Some(default_deny_policy_store))` (fail-closed Cedar evaluation).
    //    - Dev returns `Ok(None)`.
    let dev_toml = format!(
        r#"
profile = "dev"
[storage]
sqlite_path = "{}"
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite.display(),
    );
    let sf_dev = load_server_file(dir.path(), &dev_toml);
    assert!(load_policy_store(&sf_dev).unwrap().is_none());

    let prod_toml = format!(
        r#"
profile = "prod"
[storage]
sqlite_path = "{}"
[auth]
allow_anonymous = false
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite.display(),
    );
    let sf_prod = load_server_file(dir.path(), &prod_toml);
    let prod_store = load_policy_store(&sf_prod)
        .expect("prod omitted policy_dir must compile empty default-deny PolicyStore")
        .expect("prod PolicyStore must be Some");
    assert_eq!(prod_store.pin().policy_count(), 0);
}

// spec: FLOW-008, RUN-086, CMP-027
#[tokio::test]
async fn agui_facade_resume_enforces_four_eyes_over_http() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // 1. Operator starts irreversible pipeline over `POST /ag-ui` -> RUN_FINISHED interrupt with task UUID.
    let req1 = Request::builder()
        .method("POST")
        .uri("/ag-ui")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "text/event-stream")
        .header(AUTHORIZATION, "Bearer key-operator")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "threadId": "th-http-agui",
                "runId": "r-start",
                "forwardedProps": {
                    "gapql": r#"mutation { gap { runPipeline(input: { steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"ord-101\") { id ok } }" }] }) { taskId state pendingApproval { id action summary sideEffect expiresAt } } } }"#
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let bytes1 = axum::body::to_bytes(resp1.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text1 = std::str::from_utf8(&bytes1).unwrap();
    let ev1: Vec<Value> = text1
        .lines()
        .filter_map(|l| l.trim().strip_prefix("data:"))
        .map(|s| serde_json::from_str::<Value>(s.trim()).unwrap())
        .collect();
    let fin1 = ev1.last().expect("RUN_FINISHED");
    assert_eq!(fin1["outcome"]["type"], "interrupt", "events: {ev1:?}");
    let task_id = fin1["outcome"]["interrupts"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let approval_id = fin1["outcome"]["interrupts"][0]["payload"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Same operator tries to resume (`approve`) -> must be rejected (RUN_ERROR) by four-eyes!
    let req_self = Request::builder()
        .method("POST")
        .uri("/ag-ui")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "text/event-stream")
        .header(AUTHORIZATION, "Bearer key-operator")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "threadId": "th-http-agui",
                "runId": "r-self",
                "resume": [{
                    "interruptId": task_id,
                    "status": "approve",
                    "payload": { "approvalId": approval_id }
                }]
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_self = app.clone().oneshot(req_self).await.unwrap();
    let bytes_self = axum::body::to_bytes(resp_self.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text_self = std::str::from_utf8(&bytes_self).unwrap();
    assert!(
        text_self.contains("RUN_ERROR"),
        "operator self-approval over AG-UI must emit RUN_ERROR: {text_self}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // 3. Independent admin approves via AG-UI resume -> executes `shop.deleteOrder` cleanly!
    let req_adm = Request::builder()
        .method("POST")
        .uri("/ag-ui")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "text/event-stream")
        .header(AUTHORIZATION, "Bearer key-admin")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "threadId": "th-http-agui",
                "runId": "r-admin",
                "resume": [{
                    "interruptId": task_id,
                    "status": "approve",
                    "payload": { "approvalId": approval_id, "note": "approved via agui" }
                }]
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_adm = app.clone().oneshot(req_adm).await.unwrap();
    assert_eq!(resp_adm.status(), StatusCode::OK);
    let bytes_adm = axum::body::to_bytes(resp_adm.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text_adm = std::str::from_utf8(&bytes_adm).unwrap();
    assert!(
        text_adm.contains("COMPLETED"),
        "admin AG-UI resume must complete pipeline: {text_adm}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.deleteOrder"]);
}

// spec: FED-011
#[tokio::test]
async fn inbound_peer_query_attaches_x_gap_peer_receipt_header_when_requested() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, true, true, true, false, "T0", true).await;

    let req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header("x-gap-execution-receipt", "true")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "ctx": {
                    "requestId": "req-peer-receipt-1",
                    "tenantId": "default",
                    "remainingCostUnits": 100
                },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let peer_hdr = resp
        .headers()
        .get("x-gap-peer-receipt")
        .expect("x-gap-peer-receipt header must be attached when x-gap-execution-receipt=true")
        .to_str()
        .unwrap();
    let parsed: Value = serde_json::from_str(peer_hdr).expect("valid GapPeerReceipt JSON");
    assert_eq!(parsed["peerNodeId"], "local-node", "receipt: {parsed}");
    assert_eq!(parsed["peerSpecHash"].as_str().unwrap().len(), 64);
    assert_eq!(parsed["peerResultHash"].as_str().unwrap().len(), 64);
    assert!(!parsed["signature"].as_str().unwrap().is_empty());
}

// spec: REC-004, REC-008, REC-009, FLOW-012
#[tokio::test]
async fn pipeline_and_run_pipeline_anchor_v2_receipts_verify_and_match_tenant_chain_commitment() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro1 = hex_encode(&blake3_hash(b"key-ro-std"));
    let hash_ro2 = hex_encode(&blake3_hash(b"key-ro-pipe"));
    let hash_op3 = hex_encode(&blake3_hash(b"key-op-run"));
    let hash_op4 = hex_encode(&blake3_hash(b"key-op-dec"));
    let hash_ad4 = hex_encode(&blake3_hash(b"key-ad-dec"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"
four_eyes_approval = true

[audit]
receipts_enabled = true
sync_read_receipts = true
anchor_v2_enabled = true
anchor_interval_secs = 10

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-ro-std"
key_hash = "{hash_ro1}"
tenant = "tenant-std"
scopes = ["read:all"]

[[api_keys]]
id = "agent-ro-pipe"
key_hash = "{hash_ro2}"
tenant = "tenant-pipe"
scopes = ["read:all"]

[[api_keys]]
id = "agent-op-run"
key_hash = "{hash_op3}"
tenant = "tenant-run"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "agent-op-dec"
key_hash = "{hash_op4}"
tenant = "tenant-dec"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "admin-dec"
key_hash = "{hash_ad4}"
tenant = "tenant-dec"
scopes = ["admin:approve", "admin:schema", "admin:ingest", "admin:policy", "admin", "read:all", "mutate:run"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display()
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &MockShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));
    let state_dir = resolve_state_dir(&sf);
    let (sk, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let vk = sk.verifying_key().unwrap();
    let seq = assembled.app_state.audit_sequencer.as_ref().unwrap();
    let comm_std = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("tenant-std").unwrap())
        .unwrap();
    let comm_pipe = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("tenant-pipe").unwrap())
        .unwrap();
    let comm_run = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("tenant-run").unwrap())
        .unwrap();
    let comm_dec = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("tenant-dec").unwrap())
        .unwrap();

    // 1. Standard query with anchor_v2 receipt.
    let (q_st, q_body) = post_json(
        &app,
        "/graphql",
        "key-ro-std",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(q_st, StatusCode::OK, "standard query: {q_body}");
    verify_receipt_with_anchor_and_commitment(
        &q_body["extensions"]["gap"]["receipt"],
        &vk,
        &comm_std,
    );

    // 2. GapQuery.pipeline with anchor_v2 receipt.
    let (gp_st, gp_body) = post_json(
        &app,
        "/graphql",
        "key-ro-pipe",
        json!({
            "query": "{ gap { pipeline(input: { steps: [{ id: \"s1\", gapql: \"{ orders(first: 1) { id } }\" }] }) { taskId state steps { id status data } } } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(gp_st, StatusCode::OK, "GapQuery.pipeline: {gp_body}");
    assert_eq!(gp_body["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    verify_receipt_with_anchor_and_commitment(
        &gp_body["extensions"]["gap"]["receipt"],
        &vk,
        &comm_pipe,
    );

    // 3. GapMutation.runPipeline (read-only immediate completion) with anchor_v2 receipt.
    let (rp_st, rp_body) = post_json(
        &app,
        "/graphql",
        "key-op-run",
        json!({
            "query": "mutation { gap { runPipeline(input: { steps: [{ id: \"s1\", gapql: \"{ orders(first: 1) { id } }\" }] }) { taskId state steps { id status data } } } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(rp_st, StatusCode::OK, "runPipeline: {rp_body}");
    assert_eq!(rp_body["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    verify_receipt_with_anchor_and_commitment(
        &rp_body["extensions"]["gap"]["receipt"],
        &vk,
        &comm_run,
    );

    // 4. Irreversible pipeline -> InputRequired -> mismatched approvalId fails -> matching approvalId completes with full Task! + verified anchor_v2 receipt.
    let (irr_st, irr_body) = post_json(
        &app,
        "/graphql",
        "key-op-dec",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"ord-101\") { id ok } }" }] }) { taskId state pendingApproval { id } } } }"#
        }),
    )
    .await;
    assert_eq!(
        irr_st,
        StatusCode::OK,
        "irreversible runPipeline: {irr_body}"
    );
    assert_eq!(
        irr_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let task_id = irr_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let approval_id = irr_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Wrong approvalId fails closed and does not mutate.
    let (bad_ap_st, bad_ap_body) = post_json(
        &app,
        "/graphql",
        "key-ad-dec",
        json!({
            "query": "mutation($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { id state } } }",
            "variables": { "tid": task_id, "aid": "wrong-approval-id" }
        }),
    )
    .await;
    assert!(
        bad_ap_st != StatusCode::OK
            || bad_ap_body
                .get("errors")
                .is_some_and(|e| e.as_array().is_some_and(|a| !a.is_empty())),
        "mismatched approvalId must fail closed: status={bad_ap_st} body={bad_ap_body}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Valid approvalId with four-eyes admin (`key-ad-dec` != `key-op-dec`) emits full `Task!` schema + verified anchor_v2 receipt.
    let (ok_ap_st, ok_ap_body) = post_json(
        &app,
        "/graphql",
        "key-ad-dec",
        json!({
            "query": "mutation($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { id state strategy steps { id state } artifacts { name } pendingApproval { id } createdAt updatedAt lastSeq error { code message retryable } } } }",
            "variables": { "tid": task_id, "aid": approval_id },
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(ok_ap_st, StatusCode::OK, "decideApproval: {ok_ap_body}");
    let task_obj = &ok_ap_body["data"]["gap"]["decideApproval"];
    assert_eq!(task_obj["id"], task_id);
    assert_eq!(task_obj["state"], "COMPLETED");
    assert_eq!(task_obj["strategy"], "DAG");
    assert!(
        task_obj["steps"].as_array().is_some_and(|s| !s.is_empty()),
        "Task!.steps must be populated: {task_obj}"
    );
    assert!(
        task_obj["createdAt"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        task_obj["updatedAt"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(task_obj["lastSeq"].is_number() || task_obj["lastSeq"].is_string());
    assert!(task_obj["error"].is_null());
    assert!(
        !mutated.lock().unwrap().is_empty(),
        "deleteOrder must execute"
    );
    verify_receipt_with_anchor_and_commitment(
        &ok_ap_body["extensions"]["gap"]["receipt"],
        &vk,
        &comm_dec,
    );
}

// spec: INV-09, REC-004, REC-007, REC-008
#[tokio::test]
async fn pipeline_anchor_v2_non_default_tenant_and_async_pending_read_receipt() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_acme = hex_encode(&blake3_hash(b"key-acme-ro"));
    let hash_def = hex_encode(&blake3_hash(b"key-def-ro"));
    let toml_sync = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[audit]
receipts_enabled = true
sync_read_receipts = true
anchor_v2_enabled = true
anchor_interval_secs = 10

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-acme"
key_hash = "{hash_acme}"
tenant = "acme"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "agent-def"
key_hash = "{hash_def}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display()
    );
    let sf = load_server_file(dir.path(), &toml_sync);
    let assembled = assemble(
        &sf,
        &MockShopFactory {
            mutated: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));
    let state_dir = resolve_state_dir(&sf);
    let (sk, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let vk = sk.verifying_key().unwrap();

    let seq = assembled.app_state.audit_sequencer.as_ref().unwrap();
    let acme_comm = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("acme").unwrap())
        .unwrap();
    let def_comm = seq
        .ensure_chain_commitment(&gap_core::ids::TenantId::default_tenant())
        .unwrap();
    assert_ne!(
        acme_comm, def_comm,
        "acme tenant commitment must be cryptographically distinct from default tenant"
    );

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-acme-ro",
        json!({
            "query": "{ gap { pipeline(input: { steps: [{ id: \"s1\", gapql: \"{ orders(first: 1) { id } }\" }] }) { taskId state } } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "non-default tenant pipeline: {body}");
    verify_receipt_with_anchor_and_commitment(
        &body["extensions"]["gap"]["receipt"],
        &vk,
        &acme_comm,
    );

    // Also test async PendingReceipt pass-through when sync_read_receipts = false.
    let dir_async = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir_async.path());
    let policies_async = setup_policies_dir(dir_async.path());
    let sqlite_async = dir_async.path().join("state/gap.db");
    let toml_async = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[audit]
receipts_enabled = true
sync_read_receipts = false
anchor_v2_enabled = true
anchor_interval_secs = 10

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-readonly"
key_hash = "{}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_async.display(),
        policies_async.display(),
        hex_encode(&blake3_hash(b"key-readonly"))
    );
    let sf_async = load_server_file(dir_async.path(), &toml_async);
    let assembled_async = assemble(
        &sf_async,
        &MockShopFactory {
            mutated: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .await
    .unwrap();
    let app_async = router(Arc::clone(&assembled_async.app_state));
    let (pa_st, pa_body) = post_json(
        &app_async,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ gap { pipeline(input: { steps: [{ id: \"s1\", gapql: \"{ orders(first: 1) { id } }\" }] }) { taskId state } } }",
            "extensions": { "gap": { "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        pa_st,
        StatusCode::OK,
        "async PendingReceipt pipeline: {pa_body}"
    );
    assert_eq!(
        pa_body["extensions"]["gap"]["receipt"]["receiptStatus"], "PENDING",
        "PendingReceipt must pass through finalize_pipeline_receipt cleanly: {pa_body}"
    );
}

// spec: ING-052, FED-005
#[tokio::test]
async fn drift_monitor_unmodified_peer_never_triggers_false_drift_or_quarantine() {
    let dir = TempDir::new().unwrap();
    let peer_desc = gap_proto::ngc::v1::ConnectorDescription {
        connector_id: "peer-crm".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
        protocol: gap_proto::ngc::v1::Protocol::Custom as i32,
        spec_hash: "aa".repeat(32),
        capabilities: Some(gap_proto::ngc::v1::Capabilities::default()),
        limits: None,
        schema_sdl: "type Query { crm_users: [CrmUser!]! } type CrmUser { id: ID! }".to_owned(),
        operations: vec![gap_proto::ngc::v1::OperationDescriptor {
            name: "crm_users".to_owned(),
            kind: gap_proto::ngc::v1::OpKind::Query as i32,
            description: "List CRM users cleanly".to_owned(),
            input_schema: None,
            output_schema: None,
            side_effect_hint: gap_proto::ngc::v1::SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: Vec::new(),
            annotations: HashMap::new(),
        }],
        meta: None,
        auth: None,
    };
    let peer_state = DynamicPeerState {
        describe_resp: Arc::new(std::sync::RwLock::new(
            gap_proto::ngc::v1::DescribeResponse {
                not_modified: true,
                description: Some(peer_desc),
            },
        )),
        rows: Arc::new(std::sync::RwLock::new(vec![json!({ "id": "u-1" })])),
        sketch_exact: true,
        sketch_keys: vec!["u-1".to_owned()],
    };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (peer_url, peer_srv) = spawn_http_ngc_peer(DynamicPeerConnector {
        state: peer_state,
        op_name: "crm_users".to_owned(),
        calls,
    })
    .await;

    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all", "admin:ingest", "admin:schema"]

[[branches]]
id = "peer_crm"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "{peer_url}"
transport = "http"
allow_insecure = true
"#,
        sqlite_path.display()
    );
    let cfg_path = dir.path().join("gap.toml");
    fs::write(&cfg_path, &toml_text).unwrap();
    let sf = ServerFile::load_with_env(&cfg_path, [("GAP_DRIFT_POLL_INTERVAL_MS", "50")]).unwrap();
    let assembled = assemble(&sf, &DefaultBranchFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Wait >3 poll cycles; branch must stay ACTIVE with 0 proposals.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let snap = assembled.app_state.snapshot.pin();
    let branch = snap
        .branches
        .values()
        .find(|b| b.id.as_str() == "peer_crm")
        .unwrap();
    assert_eq!(branch.status, gap_core::snapshot::BranchStatus::Active);

    let (q_st, q_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "{ crm_users { id } }" }),
    )
    .await;
    assert_eq!(q_st, StatusCode::OK, "unmodified peer query: {q_body}");
    assert_eq!(q_body["data"]["crm_users"][0]["id"], "u-1");

    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "{ gap { proposals { nodes { id } } } }" }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK);
    assert!(
        p_body["data"]["gap"]["proposals"]["nodes"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "unmodified peer must emit 0 drift proposals: {p_body}"
    );
    peer_srv.abort();
}

// spec: ING-052, FED-005
#[tokio::test]
async fn drift_monitor_mixed_openapi_vector_and_peer_quarantines_drifted_peer_in_both_orders() {
    for peer_first in [true, false] {
        let dir = TempDir::new().unwrap();
        let _ = minimal_openapi_doc(dir.path());
        let captured_chroma = Arc::new(Mutex::new(Vec::new()));
        let (chroma_url, chroma_srv) = spawn_mock_chroma_v2(captured_chroma).await;

        let base_desc = gap_proto::ngc::v1::ConnectorDescription {
            connector_id: "peer-crm".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Custom as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(gap_proto::ngc::v1::Capabilities::default()),
            limits: None,
            schema_sdl: "type Query { crm_users: [CrmUser!]! } type CrmUser { id: ID! }".to_owned(),
            operations: vec![gap_proto::ngc::v1::OperationDescriptor {
                name: "crm_users".to_owned(),
                kind: gap_proto::ngc::v1::OpKind::Query as i32,
                description: "List CRM users".to_owned(),
                input_schema: None,
                output_schema: None,
                side_effect_hint: gap_proto::ngc::v1::SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 1,
                pagination: 0,
                key_fields: Vec::new(),
                annotations: HashMap::new(),
            }],
            meta: None,
            auth: None,
        };
        let mut breaking_desc = base_desc.clone();
        breaking_desc.spec_hash = "22".repeat(32);
        breaking_desc.schema_sdl =
            "type Query { crm_users: [CrmUserV2!]! } type CrmUserV2 { code: Int! }".to_owned();

        let peer_state = DynamicPeerState {
            describe_resp: Arc::new(std::sync::RwLock::new(
                gap_proto::ngc::v1::DescribeResponse {
                    not_modified: false,
                    description: Some(base_desc),
                },
            )),
            rows: Arc::new(std::sync::RwLock::new(vec![json!({ "id": "u-1" })])),
            sketch_exact: true,
            sketch_keys: vec!["u-1".to_owned()],
        };
        let (peer_url, peer_srv) = spawn_http_ngc_peer(DynamicPeerConnector {
            state: peer_state.clone(),
            op_name: "crm_users".to_owned(),
            calls: Arc::new(Mutex::new(Vec::new())),
        })
        .await;

        let peer_toml = format!(
            r#"
[[branches]]
id = "peer_crm"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "{peer_url}"
transport = "http"
allow_insecure = true
"#
        );
        let non_peer_toml = format!(
            r#"
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"

[[branches]]
id = "vec_docs"
protocol = "vector"
trust = "T1"

[branches.vector]
backend = "chroma"
endpoint = "{chroma_url}"
allow_insecure = true
"#
        );
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
        let branches_block = if peer_first {
            format!("{peer_toml}\n{non_peer_toml}")
        } else {
            format!("{non_peer_toml}\n{peer_toml}")
        };
        let toml_text = format!(
            r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all", "admin:ingest", "admin:schema"]

{branches_block}
"#,
            sqlite_path.display()
        );
        let cfg_path = dir.path().join("gap.toml");
        fs::write(&cfg_path, &toml_text).unwrap();
        let sf =
            ServerFile::load_with_env(&cfg_path, [("GAP_DRIFT_POLL_INTERVAL_MS", "50")]).unwrap();
        let factory = MockShopWithDefaultFallbackFactory;
        let assembled = assemble(&sf, &factory).await.unwrap();
        let app = router(Arc::clone(&assembled.app_state));

        // Trigger breaking schema drift on peer_crm; openapi & vector must remain ACTIVE!
        *peer_state.describe_resp.write().unwrap() = gap_proto::ngc::v1::DescribeResponse {
            not_modified: false,
            description: Some(breaking_desc),
        };
        let mut quarantined = false;
        for _ in 0..60 {
            let snap = assembled.app_state.snapshot.pin();
            if snap
                .branches
                .values()
                .find(|b| b.id.as_str() == "peer_crm")
                .is_some_and(|b| b.status == gap_core::snapshot::BranchStatus::Quarantined)
            {
                quarantined = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            quarantined,
            "peer_crm must transition to QUARANTINED (peer_first={peer_first})"
        );
        let snap = assembled.app_state.snapshot.pin();
        assert_eq!(
            snap.branches
                .values()
                .find(|b| b.id.as_str() == "shop")
                .unwrap()
                .status,
            gap_core::snapshot::BranchStatus::Active,
            "openapi branch must stay ACTIVE"
        );
        assert_eq!(
            snap.branches
                .values()
                .find(|b| b.id.as_str() == "vec_docs")
                .unwrap()
                .status,
            gap_core::snapshot::BranchStatus::Active,
            "vector branch must stay ACTIVE"
        );

        let (shop_st, shop_body) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ orders(first: 1) { id } }" }),
        )
        .await;
        assert_eq!(shop_st, StatusCode::OK, "openapi still works: {shop_body}");
        peer_srv.abort();
        chroma_srv.abort();
    }
}
