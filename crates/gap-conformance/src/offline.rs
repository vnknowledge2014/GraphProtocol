//! In-process offline test server behind `--offline <DIR>` (`VER-011`, `GQL-003`).
//!
//! A fixture's optional `schema` field names a branch SDL file (relative to the fixtures directory). Each
//! distinct SDL becomes one test server: a single branch composed with `gap_snapshot::compose`, one
//! read (or mutation) operation per root `Query` (or `Mutation`) field, served through the real
//! `gap_transport` router over an in-memory NGC connection. The branch connector answers every
//! operation with a completed, empty row set, so request errors, limits and cost never reach it and an
//! executed field resolves to `null` / `[]`. Fixtures without `schema` use [`DEFAULT_SCHEMA_SDL`].
//!
//! Principals named by fixtures get a generated API key (`offline-<name>`) so the runner's
//! principal-to-token mapping works without a `--principals` file.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use apollo_compiler::executable::Selection;
use apollo_compiler::schema::ExtendedType;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, header};
use futures_util::stream;
use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::context::RequestContext;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{BranchId, BranchUid, TaskId, TenantId};
use gap_core::secret::SecretString;
use gap_core::snapshot::{BranchStatus, Endpoint, Protocol, Snapshot, TrustTier};
use gap_core::traits::{BoxFuture, GraphqlRequest};
use gap_exec::exec::{CostSummary, GapExtensions, GraphqlError};
use gap_exec::mutate::{ApprovalDecisionOutcome, ApprovalGate, ApprovalReplayGuard};
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::tasks::{
    GapqlStepRunner, SubmitTaskInput, TaskEngine, TaskEngineConfig, TaskFuture, TaskListFilter,
    TaskStepSpec, TaskStrategy,
};
use gap_exec::{ConnectorRegistry, ExecResponse};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::testing::{InMemoryGrpcHandle, in_memory_grpc};
use gap_plan::PlanCache;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, Limits as ProtoLimits,
    MutateResponse, MutationOutcome, OpKind as ProtoOpKind, OperationDescriptor as ProtoOp,
    QueryResponse, RowSetChunk, SideEffectHint, query_response,
};
use gap_sec::audit::anchor::{ANCHOR_V2_FORMAT, AnchorProof, AnchorScheduler, AuditAnchorV2};
use gap_sec::audit::merkle::MerkleInclusionProof;
use gap_sec::audit::receipt::{
    PendingReceipt, ReceiptVerifyOptions, UnsignedExecutionReceipt, sign_execution_receipt,
    verify_execution_receipt_json,
};
use gap_sec::authz::{
    CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA, PolicyStore,
};
use gap_sec::crypto::{Ed25519SigningKey, base64_encode, hex_encode};
use gap_sec::session_risk::{SessionRiskConfig, SessionRiskTracker};
use gap_snapshot::{
    BranchInput, ElementIndexBuildConfig, SnapshotBuilder, SnapshotHandle, compose,
};
use gap_store::audit::sequencer::{AuditSequencerConfig, NonBlockingAuditSequencer};
use gap_store::audit::{AuditChain, AuditEntry, StoredAnchorV2};
use gap_store::idempotency::SqliteIdempotencyStore;
use gap_store::tasks::SqliteTaskStore;
use gap_transport::config::ReceiptRuntimeConfig;
use gap_transport::{
    ApiKeyRecord, AppState, AuditRecordMeta, AuditSequencerHook, BuiltinDispatcherHook,
    BuiltinExecRequest, Profile, TransportConfig, TransportEngine, TransportMetrics, router,
};
use http_body_util::BodyExt as _;
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

use crate::driver::{ConformanceDriver, DriverError, decode_http_response};
use crate::fixture::{ConformanceClass, FixtureRequest, LoadedFixture};
use crate::matcher::ObservedResponse;
use gap_agui::AgUiFacade;

const ADMIN_SCOPE_CEDAR: &str = r#"
@id("permit-offline-admin-actions")
permit (
    principal,
    action in [
        Action::"DecideApproval",
        Action::"ProposeSource",
        Action::"DecideProposal",
        Action::"AdminIngest",
        Action::"AdminSchema"
    ],
    resource
) when {
    principal.tenant == resource.tenant && (
        principal.scopes.contains("admin:ingest")
        || principal.scopes.contains("tasks:decide")
        || principal.scopes.contains("admin:schema")
    )
};
"#;

const OFFLINE_SIGNING_SEED: [u8; 32] = [0x5A; 32];
const OFFLINE_TENANT_SALT: [u8; 32] = [0x11; 32];

fn scopes_for_principal(name: &str) -> BTreeSet<String> {
    if name.eq_ignore_ascii_case("admin") {
        BTreeSet::from([
            "read:all".to_owned(),
            "mutate:run".to_owned(),
            "tasks:decide".to_owned(),
            "admin:ingest".to_owned(),
            "admin:schema".to_owned(),
        ])
    } else if name.eq_ignore_ascii_case("operator") {
        BTreeSet::from(["read:all".to_owned(), "mutate:run".to_owned()])
    } else if name.starts_with("denied") || name.eq_ignore_ascii_case("unprivileged") {
        BTreeSet::new()
    } else {
        BTreeSet::from(["read:all".to_owned()])
    }
}

struct OfflineAnchorState {
    scheduler: AnchorScheduler,
    last_anchored_seq: BTreeMap<String, u64>,
}

struct OfflineAuditHook {
    sequencer: Arc<NonBlockingAuditSequencer>,
    clock: Arc<dyn Clock>,
    anchor_state: Mutex<OfflineAnchorState>,
}

impl std::fmt::Debug for OfflineAuditHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineAuditHook").finish_non_exhaustive()
    }
}

impl OfflineAuditHook {
    fn new(sequencer: Arc<NonBlockingAuditSequencer>, clock: Arc<dyn Clock>) -> Self {
        Self {
            sequencer,
            clock,
            anchor_state: Mutex::new(OfflineAnchorState {
                scheduler: AnchorScheduler::new(60),
                last_anchored_seq: BTreeMap::new(),
            }),
        }
    }
}

impl AuditSequencerHook for OfflineAuditHook {
    fn ensure_chain_commitment(&self, tenant: &TenantId) -> GapResult<String> {
        let raw = self
            .sequencer
            .ensure_chain_commitment(&AuditChain::Tenant(tenant.scope()))
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(hex_encode(&raw))
    }

    fn append_privileged(
        &self,
        tenant: &TenantId,
        actors: Vec<String>,
        op_id: &str,
        resource: &str,
        decision: &str,
        details: &str,
    ) -> GapResult<AuditRecordMeta> {
        let chain = AuditChain::Tenant(tenant.scope());
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain: actors,
            action: op_id.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details.to_owned(),
        };
        let rec = self
            .sequencer
            .append_privileged(&chain, &entry)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        let comm = self
            .sequencer
            .ensure_chain_commitment(&chain)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(AuditRecordMeta {
            seq: rec.seq,
            prev_hash_hex: hex_encode(&rec.prev_hash),
            record_hash_hex: hex_encode(&rec.hash),
            chain_commitment_hex: hex_encode(&comm),
        })
    }

    fn append_sync_read_receipt(
        &self,
        tenant: &TenantId,
        actors: Vec<String>,
        op_id: &str,
        resource: &str,
        decision: &str,
        details: &str,
    ) -> GapResult<AuditRecordMeta> {
        let chain = AuditChain::Tenant(tenant.scope());
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain: actors,
            action: op_id.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details.to_owned(),
        };
        let rec = self
            .sequencer
            .append_sync_read_receipt_blocking(&chain, &entry)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        let comm = self
            .sequencer
            .ensure_chain_commitment(&chain)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(AuditRecordMeta {
            seq: rec.seq,
            prev_hash_hex: hex_encode(&rec.prev_hash),
            record_hash_hex: hex_encode(&rec.hash),
            chain_commitment_hex: hex_encode(&comm),
        })
    }

    fn append_standard_async(
        &self,
        tenant: &TenantId,
        actors: Vec<String>,
        op_id: &str,
        resource: &str,
        decision: &str,
        details: &str,
        request_id: &str,
        plan_hash: &str,
        pending_uri: &str,
        task_id: Option<String>,
    ) -> GapResult<PendingReceipt> {
        let chain = AuditChain::Tenant(tenant.scope());
        let entry = AuditEntry {
            ts: self.clock.now_timestamp(),
            actor_chain: actors,
            action: op_id.to_owned(),
            resource: resource.to_owned(),
            decision: decision.to_owned(),
            details_json: details.to_owned(),
        };
        let outcome = self
            .sequencer
            .append_standard_async(
                &chain,
                &entry,
                request_id,
                plan_hash,
                pending_uri,
                task_id.clone(),
            )
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
        PendingReceipt::new(
            outcome.pending.receipt_id,
            outcome.pending.request_id,
            outcome.pending.plan_hash,
            outcome.pending.pending_anchor_uri,
            task_id,
        )
    }

    fn maybe_anchor_and_inclusion_proof(
        &self,
        tenant: &TenantId,
        seq: u64,
        signing_key: &Ed25519SigningKey,
        key_id: &str,
        pseudonymous_chain_id: bool,
    ) -> GapResult<Option<AnchorProof>> {
        let chain = AuditChain::Tenant(tenant.scope());
        let chain_key = format!("tenant:{}", tenant.as_str());
        let now = self.clock.now_timestamp();
        let should_anchor = self.anchor_state.lock().map_or(true, |guard| {
            let last = guard
                .last_anchored_seq
                .get(&chain_key)
                .copied()
                .unwrap_or(0);
            guard.scheduler.is_due(&chain_key, now) || seq.saturating_sub(last) >= 2
        });
        if should_anchor
            && let Some(prep) = self
                .sequencer
                .prepare_epoch_checkpoint(&chain, pseudonymous_chain_id)
                .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
        {
            let anchor = AuditAnchorV2::sign(
                now,
                prep.chain_commitment,
                prep.chain_id,
                prep.epoch_merkle_root,
                prep.epoch_start_seq,
                prep.head_hash,
                prep.head_seq,
                key_id,
                signing_key,
            )?;
            let stored = StoredAnchorV2 {
                chain_key: prep.chain_key.clone(),
                chain_commitment: prep.chain_commitment,
                chain_id: anchor.chain_id.clone(),
                epoch_start_seq: prep.epoch_start_seq,
                head_seq: prep.head_seq,
                head_hash: prep.head_hash,
                epoch_merkle_root: prep.epoch_merkle_root,
                anchored_at: anchor.anchored_at,
                key_id: anchor.key_id.clone(),
                anchor_signature_b64: base64_encode(&anchor.signature),
            };
            self.sequencer
                .commit_signed_anchor_v2(&stored)
                .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?;
            if let Ok(mut g) = self.anchor_state.lock() {
                g.scheduler.record_anchored(chain_key.clone(), now);
                g.last_anchored_seq.insert(chain_key, prep.head_seq);
            }
        }
        let Some(inc) = self
            .sequencer
            .inclusion_proof_for_seq(&chain, seq)
            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))?
        else {
            return Ok(None);
        };
        let decoded = gap_sec::crypto::base64_decode(&inc.anchor.anchor_signature_b64)?;
        if decoded.len() != 64 {
            return Ok(None);
        }
        let mut sig = [0_u8; 64];
        sig.copy_from_slice(&decoded);
        Ok(Some(AnchorProof {
            anchor_format: ANCHOR_V2_FORMAT.to_owned(),
            anchor: AuditAnchorV2 {
                anchored_at: inc.anchor.anchored_at,
                chain_commitment: inc.anchor.chain_commitment,
                chain_id: inc.anchor.chain_id,
                epoch_merkle_root: inc.anchor.epoch_merkle_root,
                epoch_start_seq: inc.anchor.epoch_start_seq,
                head_hash: inc.anchor.head_hash,
                head_seq: inc.anchor.head_seq,
                key_id: inc.anchor.key_id,
                signature: sig,
            },
            inclusion: MerkleInclusionProof {
                leaf_index: inc.leaf_index,
                sibling_hashes: inc.sibling_hashes.iter().map(|h| hex_encode(h)).collect(),
            },
        }))
    }
}

struct OfflineGapqlRunner {
    engine_slot: Arc<OnceCell<Arc<TransportEngine>>>,
    snapshot_handle: Arc<SnapshotHandle>,
}

impl std::fmt::Debug for OfflineGapqlRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineGapqlRunner").finish_non_exhaustive()
    }
}

impl GapqlStepRunner for OfflineGapqlRunner {
    fn run_gapql<'a>(
        &'a self,
        ctx: &'a RequestContext,
        document: &'a str,
        variables: &'a Value,
        cancel: CancellationToken,
    ) -> TaskFuture<'a, Value> {
        let engine_opt = self.engine_slot.get().cloned();
        let snap = self.snapshot_handle.pin();
        let vars = variables.as_object().cloned().unwrap_or_default();
        let step_ctx = RequestContext::try_new(
            uuid::Uuid::now_v7(),
            ctx.tenant.clone(),
            ctx.principal.clone(),
            ctx.deadline,
            ctx.budget,
            ctx.trace.clone(),
            ctx.hop,
            ctx.idempotency_key.clone(),
            snap,
        )
        .unwrap_or_else(|_| ctx.clone());
        let doc = document.to_owned();
        Box::pin(async move {
            let Some(engine) = engine_opt else {
                return Err(GapError::new(ErrorCode::Internal, "offline engine not set"));
            };
            let req = GraphqlRequest {
                query: Some(doc),
                operation_name: None,
                variables: vars,
                extensions: Map::new(),
            };
            let resp = tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(GapError::new(ErrorCode::Cancelled, "task step cancelled"));
                }
                r = gap_core::traits::GraphqlEngine::execute(engine.as_ref(), &step_ctx, req) => r,
            };
            if !resp.errors.is_empty() && resp.data.is_none() {
                return Err(resp
                    .errors
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| GapError::new(ErrorCode::Internal, "step failed")));
            }
            Ok(resp.data.unwrap_or(Value::Null))
        })
    }
}

type SuspendedPipelineMap =
    BTreeMap<(TenantId, String), (String, Option<String>, PipelineExecContext, String)>;

struct OfflineBuiltinDispatcher {
    task_engine: Arc<TaskEngine>,
    approval_gate: Arc<ApprovalGate>,
    pipeline_deps: PipelineRuntimeDeps,
    receipt_config: ReceiptRuntimeConfig,
    audit_sequencer: Arc<dyn AuditSequencerHook>,
    clock: Arc<dyn Clock>,
    suspended: Mutex<SuspendedPipelineMap>,
}

impl OfflineBuiltinDispatcher {
    fn take_suspended(
        &self,
        tenant: &TenantId,
        raw_id: &str,
    ) -> Option<(String, Option<String>, PipelineExecContext)> {
        let mut g = self.suspended.lock().ok()?;
        let (step_id, proof_key, pctx, companion_id) =
            g.remove(&(tenant.clone(), raw_id.to_owned()))?;
        let _ = g.remove(&(tenant.clone(), companion_id));
        Some((step_id, proof_key, pctx))
    }
}

impl std::fmt::Debug for OfflineBuiltinDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineBuiltinDispatcher")
            .finish_non_exhaustive()
    }
}

impl BuiltinDispatcherHook for OfflineBuiltinDispatcher {
    fn register_suspended_pipeline(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        approval_id: &str,
        pctx: PipelineExecContext,
    ) {
        self.register_suspended_pipeline_with_proof_key(
            tenant,
            task_id,
            step_id,
            None,
            approval_id,
            pctx,
        );
    }

    fn register_suspended_pipeline_with_proof_key(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        proof_key: Option<&str>,
        approval_id: &str,
        pctx: PipelineExecContext,
    ) {
        if let Ok(mut g) = self.suspended.lock() {
            let pk = proof_key.map(str::to_owned);
            g.insert(
                (tenant.clone(), task_id.to_owned()),
                (
                    step_id.to_owned(),
                    pk.clone(),
                    pctx.clone(),
                    approval_id.to_owned(),
                ),
            );
            g.insert(
                (tenant.clone(), approval_id.to_owned()),
                (step_id.to_owned(), pk, pctx, task_id.to_owned()),
            );
        }
    }

    fn execute_builtin<'a>(
        &'a self,
        req: BuiltinExecRequest<'a>,
    ) -> BoxFuture<'a, Option<ExecResponse>> {
        Box::pin(async move {
            let op = req.validated.operation()?;
            let mut gap_field = None;
            for sel in &op.selection_set.selections {
                if let Selection::Field(f) = sel
                    && f.name.as_str() == "gap"
                {
                    gap_field = Some(f);
                    break;
                }
            }
            let gf = gap_field?;
            let sub = gf.selection_set.selections.iter().find_map(|s| match s {
                Selection::Field(f) => Some(f),
                _ => None,
            })?;
            let sub_name = sub.name.as_str();
            if !matches!(
                sub_name,
                "metaGraph" | "submitTask" | "decideApproval" | "cancelTask" | "task" | "tasks"
            ) {
                return None;
            }
            let sub_key = sub
                .alias
                .as_ref()
                .map_or_else(|| sub_name.to_owned(), |a| a.as_str().to_owned());
            let gap_key = gf
                .alias
                .as_ref()
                .map_or_else(|| "gap".to_owned(), |a| a.as_str().to_owned());

            let mut args = Map::new();
            for a in &sub.arguments {
                if let Some(jv) = ast_val_to_json(&a.value, req.raw_variables) {
                    args.insert(a.name.as_str().to_owned(), jv);
                }
            }
            let Ok(ctx) = RequestContext::try_new(
                uuid::Uuid::now_v7(),
                req.principal.tenant.clone(),
                req.principal.clone(),
                std::time::Instant::now() + Duration::from_secs(30),
                gap_core::context::Budget::new(100_000),
                gap_core::context::TraceCtx::generate_root(false),
                0,
                None,
                Arc::clone(req.snapshot),
            ) else {
                return None;
            };

            let mut receipt_override: Option<Value> = None;
            let result = match sub_name {
                "metaGraph" => {
                    let branches: Vec<Value> = req
                        .snapshot
                        .branches
                        .values()
                        .map(|bd| {
                            let ro = bd
                                .operations
                                .iter()
                                .filter(|o| o.kind == gap_core::snapshot::OpKind::Query)
                                .count();
                            let mu = bd.operations.len().saturating_sub(ro);
                            json!({
                                "id": bd.id.as_str(),
                                "protocol": "GRPC",
                                "trust": match bd.trust {
                                    TrustTier::T0 => "T0",
                                    TrustTier::T1 => "T1",
                                    TrustTier::T2 => "T2",
                                },
                                "status": "ACTIVE",
                                "synopsis": bd.synopsis,
                                "nodeCategories": [],
                                "edgePredicates": [],
                                "operationCount": bd.operations.len(),
                                "readOnlyCount": ro,
                                "mutatingCount": mu,
                            })
                        })
                        .collect();
                    Ok(json!({
                        "generation": req.snapshot.generation,
                        "branches": branches,
                        "groupCount": req.snapshot.groups.len(),
                        "tokensEstimate": req.snapshot.branches.len().saturating_mul(24).max(16),
                    }))
                }
                "submitTask" => {
                    let input_val = args
                        .get("input")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(args.clone()));
                    let steps = input_val
                        .get("steps")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .enumerate()
                                .map(|(i, s)| {
                                    let sid = s
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .map_or_else(|| format!("step-{i}"), str::to_owned);
                                    let doc = s
                                        .get("gapql")
                                        .or_else(|| s.get("query"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("{ __typename }");
                                    let vars = s.get("variables").cloned().unwrap_or(Value::Null);
                                    TaskStepSpec::gapql(sid, doc, vars)
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    self.task_engine
                        .gap_submit_task(
                            &ctx,
                            SubmitTaskInput {
                                context_id: None,
                                goal: None,
                                strategy: TaskStrategy::Sequential,
                                steps,
                                deadline_ms: None,
                                idempotency_key: None,
                                saga: false,
                            },
                        )
                        .and_then(|v| {
                            serde_json::to_value(v)
                                .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
                        })
                }
                "task" => args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing id"))
                    .and_then(|raw| {
                        raw.parse::<TaskId>()
                            .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid id"))
                    })
                    .and_then(|tid| {
                        self.task_engine
                            .gap_task(&ctx, tid)?
                            .ok_or_else(|| GapError::new(ErrorCode::TaskNotFound, "task not found"))
                    })
                    .and_then(|v| {
                        serde_json::to_value(v)
                            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
                    }),
                "tasks" => self
                    .task_engine
                    .gap_tasks(&ctx, &TaskListFilter::default())
                    .and_then(|v| {
                        serde_json::to_value(v)
                            .map_err(|e| GapError::new(ErrorCode::Internal, e.to_string()))
                    }),
                "cancelTask" => {
                    let parsed = args
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "missing id"))
                        .and_then(|raw| {
                            raw.parse::<TaskId>().map_err(|_| {
                                GapError::new(ErrorCode::ValidationError, "invalid id")
                            })
                        });
                    match parsed {
                        Ok(tid) => {
                            let res = self
                                .task_engine
                                .gap_cancel_task(&ctx, tid, None)
                                .await
                                .and_then(|v| {
                                    serde_json::to_value(v).map_err(|e| {
                                        GapError::new(ErrorCode::Internal, e.to_string())
                                    })
                                });
                            if res.is_ok() {
                                let _ =
                                    self.take_suspended(&req.principal.tenant, &tid.to_string());
                            }
                            res
                        }
                        Err(e) => Err(e),
                    }
                }
                "decideApproval" => {
                    let raw_id = args
                        .get("taskId")
                        .or_else(|| args.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let approved = args
                        .get("decision")
                        .and_then(Value::as_str)
                        .map(|d| d.eq_ignore_ascii_case("APPROVE"))
                        .or_else(|| args.get("approved").and_then(Value::as_bool))
                        .unwrap_or(true);
                    let reason = args
                        .get("note")
                        .or_else(|| args.get("reason"))
                        .and_then(Value::as_str);
                    match raw_id
                        .parse::<TaskId>()
                        .map_err(|_| GapError::new(ErrorCode::ValidationError, "invalid taskId"))
                        .and_then(|tid| {
                            self.approval_gate.decide_approval(
                                &ctx.tenant_scope(),
                                tid,
                                &req.principal.id,
                                approved,
                                reason,
                            )
                        }) {
                        Ok(ApprovalDecisionOutcome::Approved { task, proof }) => {
                            let mut out = json!({
                                "taskId": task.task_id.to_string(),
                                "state": task.status.as_wire_str(),
                                "approved": true,
                                "approvalProof": {
                                    "approvalId": proof.approval_id,
                                    "decidedBy": proof.decided_by,
                                    "signature": proof.signature,
                                }
                            });
                            let suspended_opt = self.take_suspended(&req.principal.tenant, raw_id);
                            let mut grants_err = None;
                            if let Some((step_id, proof_key, mut pctx)) = suspended_opt {
                                match self
                                    .approval_gate
                                    .bound_step_grants_for_approval(&task, &proof)
                                {
                                    Ok(grants) => {
                                        let insert_key = proof_key.unwrap_or(step_id);
                                        pctx.approval_proofs.insert(insert_key, proof.clone());
                                        for grant in grants {
                                            pctx.bound_step_grants.insert(
                                                (
                                                    grant.step_id.clone(),
                                                    grant.operation.clone(),
                                                    grant.idempotency_key.clone(),
                                                ),
                                                grant,
                                            );
                                        }
                                        pctx.request_receipt =
                                            req.request_receipt || pctx.request_receipt;
                                        let mut pres =
                                            PipelineExecutor::new(self.pipeline_deps.clone())
                                                .execute(&pctx)
                                                .await;
                                        if self.receipt_config.anchor_v2_enabled
                                            && let (Some(rv), Some(sk)) =
                                                (&pres.receipt, &self.receipt_config.signing_key)
                                            && let Some(seq_u64) = rv
                                                .get("credentialSubject")
                                                .and_then(|cs| cs.get("auditSeq"))
                                                .and_then(Value::as_str)
                                                .and_then(|s| s.parse::<u64>().ok())
                                            && let Ok(Some(anchor_proof)) = self
                                                .audit_sequencer
                                                .maybe_anchor_and_inclusion_proof(
                                                    &req.principal.tenant,
                                                    seq_u64,
                                                    sk,
                                                    &self.receipt_config.key_id,
                                                    self.receipt_config.pseudonymous_chain_id,
                                                )
                                            && let Ok(vk) = sk.verifying_key()
                                            && let Ok(raw_json) = serde_json::to_string(rv)
                                            && let Ok(info) = verify_execution_receipt_json(
                                                &raw_json,
                                                &vk,
                                                &ReceiptVerifyOptions::default(),
                                            )
                                        {
                                            let mut cs = info.receipt.credential_subject;
                                            cs.anchor_proof = Some(anchor_proof);
                                            if let Ok(rs) = sign_execution_receipt(
                                                UnsignedExecutionReceipt {
                                                    id: Some(info.receipt.id),
                                                    issuer: info.receipt.issuer,
                                                    valid_from: self.clock.now_timestamp(),
                                                    credential_subject: cs,
                                                },
                                                sk,
                                                &self.receipt_config.verification_method,
                                                self.clock.now_timestamp(),
                                                None,
                                            ) && let Ok(jcs) = rs.to_json_string()
                                                && let Ok(val) = serde_json::from_str::<Value>(&jcs)
                                            {
                                                pres.receipt = Some(val);
                                            }
                                        }
                                        receipt_override = pres.receipt.take();
                                        if let Value::Object(ref mut m) = out {
                                            m.insert(
                                                "state".to_owned(),
                                                Value::String(pres.state.as_wire_str().to_owned()),
                                            );
                                            if let Ok(mut pv) = serde_json::to_value(&pres) {
                                                gap_transport::m8_runtime::normalize_pipeline_step_errors(
                                                    &mut pv,
                                                    &pres.steps,
                                                );
                                                m.insert("pipelineResult".to_owned(), pv);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        grants_err = Some(err);
                                    }
                                }
                            }
                            if let Some(err) = grants_err {
                                Err(err)
                            } else {
                                Ok(out)
                            }
                        }
                        Ok(ApprovalDecisionOutcome::Rejected { task, reason }) => {
                            if let Some((_, _, pctx)) =
                                self.take_suspended(&req.principal.tenant, raw_id)
                                && pctx.pipeline.saga
                                && !pctx.prior_completed_mutations.is_empty()
                            {
                                let _ = PipelineExecutor::new(self.pipeline_deps.clone())
                                    .rollback_suspended_saga(&pctx)
                                    .await;
                            }
                            Ok(json!({
                                "taskId": task.task_id.to_string(),
                                "state": task.status.as_wire_str(),
                                "approved": false,
                                "reason": reason,
                            }))
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => return None,
            };

            let mut gap_obj = Map::new();
            let mut errors = Vec::new();
            match result {
                Ok(v) => {
                    gap_obj.insert(sub_key, v);
                }
                Err(e) => {
                    gap_obj.insert(sub_key, Value::Null);
                    errors.push(GraphqlError::from(e));
                }
            }
            let mut root = Map::new();
            root.insert(gap_key, Value::Object(gap_obj));
            Some(ExecResponse {
                data: Some(Value::Object(root)),
                errors,
                extensions: GapExtensions {
                    generation: req.snapshot.generation,
                    cost: CostSummary {
                        planned: 1,
                        actual: 1,
                    },
                    partial: false,
                    receipt: receipt_override,
                    provenance: Vec::new(),
                },
            })
        })
    }
}

fn ast_val_to_json(val: &apollo_compiler::ast::Value, vars: &Map<String, Value>) -> Option<Value> {
    use apollo_compiler::ast::Value as AstValue;
    match val {
        AstValue::Null => Some(Value::Null),
        AstValue::Boolean(b) => Some(Value::Bool(*b)),
        AstValue::Int(i) => i.as_str().parse::<i64>().ok().map(Value::from),
        AstValue::Float(f) => f
            .try_to_f64()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        AstValue::String(s) => Some(Value::String(s.to_string())),
        AstValue::Enum(e) => Some(Value::String(e.as_str().to_owned())),
        AstValue::Variable(v) => vars.get(v.as_str()).cloned(),
        AstValue::List(items) => Some(Value::Array(
            items
                .iter()
                .filter_map(|it| ast_val_to_json(it, vars))
                .collect(),
        )),
        AstValue::Object(fields) => {
            let mut obj = Map::new();
            for (k, v) in fields {
                if let Some(jv) = ast_val_to_json(v, vars) {
                    obj.insert(k.as_str().to_owned(), jv);
                }
            }
            Some(Value::Object(obj))
        }
    }
}

/// Branch SDL used by fixtures that name no `schema`.
pub const DEFAULT_SCHEMA_SDL: &str = r#"
type Order {
    id: ID!
    sku: String!
    totalCents: Int!
}

type Query {
    shopVersion: String!
    order(id: ID!): Order
    orders(first: Int): [Order!]!
}

type Mutation {
    createOrder(sku: String!): Order!
}
"#;

/// Fixed build timestamp so the offline snapshot is reproducible.
const BUILT_AT_UNIX_MS: i64 = 1_761_900_000_000;

/// Failure to build the offline test server.
#[derive(Debug, Error)]
pub enum OfflineError {
    /// A `schema` file could not be read.
    #[error("cannot read schema `{path}`: {source}")]
    SchemaRead {
        /// Path that was read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The SDL could not be parsed or composed.
    #[error("schema `{name}` is not usable: {message}")]
    SchemaInvalid {
        /// Schema file name (or `<default>`).
        name: String,
        /// Human-readable reason.
        message: String,
    },
}

/// One in-process test server over one branch SDL, driven through `tower::ServiceExt::oneshot`.
pub struct OfflineDriver {
    target: String,
    app: Router,
    tokens: BTreeMap<String, SecretString>,
    _engine: Arc<TransportEngine>,
    _grpc: InMemoryGrpcHandle,
}

#[derive(Debug)]
struct SlotGraphqlEngine(Arc<OnceCell<std::sync::Weak<TransportEngine>>>);

impl gap_core::traits::GraphqlEngine for SlotGraphqlEngine {
    fn execute<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: GraphqlRequest,
    ) -> BoxFuture<'a, gap_core::traits::GraphqlResponse> {
        Box::pin(async move {
            match self.0.get().and_then(std::sync::Weak::upgrade) {
                Some(engine) => engine.execute(ctx, req).await,
                None => {
                    let mut resp = gap_core::traits::GraphqlResponse::default();
                    resp.errors.push(GapError::new(
                        ErrorCode::Internal,
                        "offline TransportEngine not initialized",
                    ));
                    resp
                }
            }
        })
    }
}

impl std::fmt::Debug for OfflineDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineDriver")
            .field("target", &self.target)
            .field("principals", &self.tokens.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl OfflineDriver {
    /// Builds a test server for `sdl` (named `schema_name` in reports) with one API key per entry of
    /// `principals`.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineError::SchemaInvalid`] if the SDL has no root `Query`/`Mutation` field or does
    /// not compose.
    pub fn new(
        schema_name: &str,
        sdl: &str,
        principals: &BTreeSet<String>,
    ) -> Result<Self, OfflineError> {
        let invalid = |message: String| OfflineError::SchemaInvalid {
            name: schema_name.to_owned(),
            message,
        };
        let (queries, mutations) = root_fields(sdl).map_err(&invalid)?;
        if queries.is_empty() && mutations.is_empty() {
            return Err(invalid("no root Query or Mutation fields".to_owned()));
        }

        let branch_slug = branch_slug(schema_name);
        let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101")
            .map_err(|e| invalid(e.to_string()))?;
        let branch_id = BranchId::new(branch_slug.as_str()).map_err(|e| invalid(e.to_string()))?;
        let input = BranchInput {
            id: branch_id,
            uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: "https://offline.conformance.test:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: branch_slug,
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
                spec_hash: "11".repeat(32),
                capabilities: Some(ProtoCapabilities {
                    foreach_batch: true,
                    idempotency: true,
                    ..ProtoCapabilities::default()
                }),
                limits: Some(ProtoLimits {
                    max_batch_size: 64,
                    max_in_flight: 64,
                    max_page_size: 200,
                    default_timeout_ms: 30_000,
                    max_response_bytes: 4_194_304,
                }),
                schema_sdl: sdl.to_owned(),
                operations: queries
                    .iter()
                    .map(|name| operation(name, ProtoOpKind::Query))
                    .chain(
                        mutations
                            .iter()
                            .map(|name| operation(name, ProtoOpKind::Mutation)),
                    )
                    .collect(),
                meta: None,
                auth: None,
            },
            status: BranchStatus::Active,
        };
        let composition = compose(&[input]).map_err(|e| invalid(format!("{e:?}")))?;
        let built_at =
            Timestamp::from_unix_millis(BUILT_AT_UNIX_MS).map_err(|e| invalid(e.to_string()))?;
        let tenant = TenantId::default_tenant();
        let base = Snapshot::empty_for_tenant(0, tenant.clone());
        let index_cfg = ElementIndexBuildConfig {
            tenant: tenant.clone(),
            ..Default::default()
        };
        let mut snapshot = SnapshotBuilder::new(&base, composition)
            .built_at(built_at)
            .builder("gap-conformance-offline")
            .with_auto_index_and_origins(index_cfg, BTreeMap::new())
            .build();

        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let core = Arc::new(ServerCore::new(
            offline_connector(),
            ServerConfig::default()
                .with_clock(Arc::clone(&clock))
                .with_max_in_flight(256),
        ));
        let (client, grpc) = in_memory_grpc(core);
        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(uid, Arc::new(client), 64)
                .build(),
        );

        let signing_key = Ed25519SigningKey::from_seed(OFFLINE_SIGNING_SEED)
            .map_err(|e| invalid(e.to_string()))?;
        let audit_seq_raw = Arc::new(
            NonBlockingAuditSequencer::open_with_clock(
                AuditSequencerConfig::in_memory(),
                Arc::clone(&clock),
            )
            .map_err(|e| invalid(e.to_string()))?,
        );
        let audit_hook: Arc<dyn AuditSequencerHook> = Arc::new(OfflineAuditHook::new(
            Arc::clone(&audit_seq_raw),
            Arc::clone(&clock),
        ));
        let task_store: Arc<dyn gap_store::tasks::TaskStore> =
            Arc::new(SqliteTaskStore::open_in_memory().map_err(|e| invalid(e.to_string()))?);
        let idempotency_store: Arc<dyn gap_store::idempotency::IdempotencyStore> = Arc::new(
            SqliteIdempotencyStore::open_in_memory_with_clock(Arc::clone(&clock))
                .map_err(|e| invalid(e.to_string()))?,
        );
        let approval_gate = Arc::new(ApprovalGate::new(
            Arc::clone(&task_store),
            Arc::clone(&clock),
            signing_key.clone(),
        ));
        let approval_replay_guard = Arc::new(ApprovalReplayGuard::new());
        let session_risk = Arc::new(SessionRiskTracker::with_clock(
            SessionRiskConfig::default(),
            Arc::clone(&clock),
        ));
        let policy_store = if principals
            .iter()
            .any(|p| p != "agent-readonly" || schema_name != "shop.graphql")
        {
            let compiled = CompiledPolicySet::compile(
                DEFAULT_CEDAR_SCHEMA,
                &[DEFAULT_CEDAR_POLICIES, ADMIN_SCOPE_CEDAR],
            )
            .map_err(|e| invalid(e.to_string()))?;
            Some(Arc::new(PolicyStore::new(compiled)))
        } else {
            None
        };

        if let Some(ref ps) = policy_store {
            snapshot.policy_version = ps.pin().policy_version_u64();
        }
        let snapshot_handle = Arc::new(SnapshotHandle::new(snapshot));
        let engine_slot = Arc::new(OnceCell::new());
        let gapql_runner = Arc::new(OfflineGapqlRunner {
            engine_slot: Arc::clone(&engine_slot),
            snapshot_handle: Arc::clone(&snapshot_handle),
        });
        let task_engine = Arc::new(
            TaskEngine::new(Arc::clone(&task_store), TaskEngineConfig::default())
                .with_clock(Arc::clone(&clock))
                .with_gapql_runner(gapql_runner)
                .with_idempotency_store(Arc::clone(&idempotency_store)),
        );

        let mut pipeline_deps = PipelineRuntimeDeps::new(Arc::clone(&registry));
        pipeline_deps.clock = Arc::clone(&clock);
        pipeline_deps.policy = policy_store.as_ref().map(|p| p.pin());
        pipeline_deps.session_risk = Some(Arc::clone(&session_risk));
        pipeline_deps.idempotency = Some(idempotency_store);
        pipeline_deps.audit = Some(audit_seq_raw);
        pipeline_deps.approval_gate = Some(Arc::clone(&approval_gate));
        pipeline_deps.approval_replay_guard = approval_replay_guard;
        pipeline_deps.receipt_signing_key = Some(signing_key.clone());

        let receipt_config = ReceiptRuntimeConfig {
            receipts_enabled: true,
            signing_key: Some(signing_key),
            key_id: "offline-k1".to_owned(),
            issuer: "did:web:offline.gap.local".to_owned(),
            verification_method: "did:web:offline.gap.local#offline-k1".to_owned(),
            sync_read_receipts: true,
            anchor_v2_enabled: true,
            anchor_interval_secs: 60,
            pseudonymous_chain_id: true,
            tenant_salt: OFFLINE_TENANT_SALT,
            four_eyes_mutations: false,
            allow_per_key_fallback: false,
        };

        let dispatcher: Arc<dyn BuiltinDispatcherHook> = Arc::new(OfflineBuiltinDispatcher {
            task_engine,
            approval_gate,
            pipeline_deps: pipeline_deps.clone(),
            receipt_config: receipt_config.clone(),
            audit_sequencer: Arc::clone(&audit_hook),
            clock: Arc::clone(&clock),
            suspended: Mutex::new(BTreeMap::new()),
        });

        let mut tokens = BTreeMap::new();
        let mut config = TransportConfig::for_profile(Profile::Dev);
        for name in principals {
            let raw = format!("offline-{name}");
            config.api_keys.push(ApiKeyRecord::from_raw_key(
                name.clone(),
                &raw,
                tenant.clone(),
                scopes_for_principal(name),
            ));
            tokens.insert(name.clone(), SecretString::new(raw));
        }
        let agui_engine_slot: Arc<OnceCell<std::sync::Weak<TransportEngine>>> =
            Arc::new(OnceCell::new());
        let agui_facade: Arc<dyn gap_core::traits::HttpModule> = Arc::new(AgUiFacade::new(
            Arc::new(SlotGraphqlEngine(Arc::clone(&agui_engine_slot))),
        ));
        let mut state = AppState::try_new(
            Arc::clone(&snapshot_handle),
            registry,
            Arc::new(PlanCache::default()),
            config,
            Arc::new(TransportMetrics::new()),
        )
        .map_err(|e| invalid(e.to_string()))?
        .with_session_risk(session_risk)
        .with_pipeline_deps(pipeline_deps)
        .with_receipt_config(receipt_config)
        .with_audit_sequencer(audit_hook)
        .with_builtin_dispatcher(dispatcher)
        .with_http_module(agui_facade);
        if let Some(ps) = policy_store {
            state = state.with_policy_store(ps);
        }
        let shared_state = Arc::new(state);
        let engine = Arc::new(TransportEngine::new(Arc::clone(&shared_state)));
        let _ = agui_engine_slot.set(Arc::downgrade(&engine));
        let _ = engine_slot.set(Arc::clone(&engine));

        Ok(Self {
            target: format!("offline:{schema_name}"),
            app: router(shared_state),
            tokens,
            _engine: engine,
            _grpc: grpc,
        })
    }

    /// Bearer tokens generated for the fixture principals (`name -> token`).
    #[must_use]
    pub fn principal_tokens(&self) -> &BTreeMap<String, SecretString> {
        &self.tokens
    }

    async fn execute_agui(
        &self,
        request: &FixtureRequest,
        bearer_token: Option<&SecretString>,
    ) -> Result<ObservedResponse, DriverError> {
        let transport_error = |reason: String| DriverError::Transport {
            target: self.target.clone(),
            reason,
        };
        let mut forwarded = Map::new();
        forwarded.insert("gapql".to_owned(), Value::String(request.query.clone()));
        if let Some(vars) = &request.variables {
            forwarded.insert("variables".to_owned(), vars.clone());
        }
        if let Some(op) = &request.operation_name {
            forwarded.insert("operationName".to_owned(), Value::String(op.clone()));
        }
        if let Some(exts) = &request.extensions {
            forwarded.insert("extensions".to_owned(), exts.clone());
        }
        let agui_payload = json!({
            "threadId": "offline-conformance-agui",
            "runId": "offline-conformance-run",
            "forwardedProps": Value::Object(forwarded),
        });
        let body = serde_json::to_vec(&agui_payload)
            .map_err(|e| transport_error(format!("cannot encode AG-UI request: {e}")))?;
        let mut builder = Request::builder()
            .method("POST")
            .uri("/ag-ui")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "text/event-stream");
        if let Some(token) = bearer_token {
            builder = builder.header(
                header::AUTHORIZATION,
                format!("Bearer {}", token.expose_secret()),
            );
        }
        let http_request = builder
            .body(Body::from(body))
            .map_err(|e| transport_error(format!("cannot build AG-UI request: {e}")))?;
        let response = self
            .app
            .clone()
            .oneshot(http_request)
            .await
            .map_err(|e| match e {})?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| transport_error(format!("cannot read AG-UI response body: {e}")))?
            .to_bytes();

        let is_sse = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-type")
                && v.to_ascii_lowercase().contains("text/event-stream")
        });
        if !is_sse {
            return decode_http_response(&self.target, status, &headers, &bytes);
        }

        let text = std::str::from_utf8(&bytes).map_err(|e| DriverError::InvalidResponseBody {
            target: self.target.clone(),
            status,
            reason: format!("AG-UI SSE stream was not valid UTF-8: {e}"),
        })?;
        let mut events: Vec<Value> = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(payload) = trimmed.strip_prefix("data:") {
                let json_str = payload.trim();
                if json_str.is_empty() {
                    continue;
                }
                let ev: Value = serde_json::from_str(json_str).map_err(|e| {
                    DriverError::InvalidResponseBody {
                        target: self.target.clone(),
                        status,
                        reason: format!("malformed AG-UI SSE event JSON: {e}"),
                    }
                })?;
                events.push(ev);
            }
        }
        let saw_started = events
            .iter()
            .any(|ev| ev.get("type").and_then(Value::as_str) == Some("RUN_STARTED"));
        let finished_ev = events
            .iter()
            .rfind(|ev| ev.get("type").and_then(Value::as_str) == Some("RUN_FINISHED"));
        let error_ev = events
            .iter()
            .rfind(|ev| ev.get("type").and_then(Value::as_str) == Some("RUN_ERROR"));
        if !saw_started || (finished_ev.is_none() && error_ev.is_none()) {
            return Err(DriverError::InvalidResponseBody {
                target: self.target.clone(),
                status,
                reason: "AG-UI SSE stream missing RUN_STARTED or terminal RUN_FINISHED/RUN_ERROR"
                    .to_owned(),
            });
        }

        let last_snapshot = events
            .iter()
            .rfind(|ev| ev.get("type").and_then(Value::as_str) == Some("STATE_SNAPSHOT"))
            .and_then(|ev| ev.get("snapshot"));
        let data = finished_ev
            .and_then(|ev| ev.get("result"))
            .cloned()
            .or_else(|| last_snapshot.and_then(|s| s.get("lastData")).cloned())
            .unwrap_or(Value::Null);
        let errors = if let Some(errs) = last_snapshot
            .and_then(|s| s.get("errors"))
            .filter(|v| v.is_array())
            .cloned()
        {
            errs
        } else if let Some(err_ev) = error_ev {
            let msg = err_ev
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("AG-UI run error");
            let code = err_ev
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("INTERNAL");
            Value::Array(vec![json!({
                "message": msg,
                "extensions": { "code": code },
            })])
        } else {
            Value::Array(Vec::new())
        };
        let mut extensions = Map::new();
        if let Some(meta) = finished_ev
            .and_then(|ev| ev.get("metadata"))
            .and_then(Value::as_object)
            && let Some(receipt) = meta.get("executionReceipt").or_else(|| meta.get("receipt"))
        {
            let mut gap_ext = Map::new();
            gap_ext.insert("receipt".to_owned(), receipt.clone());
            extensions.insert("gap".to_owned(), Value::Object(gap_ext));
        }

        let mut body_obj = Map::new();
        body_obj.insert("data".to_owned(), data);
        body_obj.insert("errors".to_owned(), errors);
        body_obj.insert("extensions".to_owned(), Value::Object(extensions));
        Ok(ObservedResponse::from_parts(
            status,
            headers,
            Some(&body_obj),
        ))
    }
}

impl ConformanceDriver for OfflineDriver {
    fn target(&self) -> &str {
        &self.target
    }

    fn execute_for_fixture<'a>(
        &'a self,
        fixture: &'a LoadedFixture,
        request: &'a FixtureRequest,
        bearer_token: Option<&'a SecretString>,
    ) -> Pin<Box<dyn Future<Output = Result<ObservedResponse, DriverError>> + Send + 'a>> {
        if fixture.class.contains(&ConformanceClass::FacadeAgui) {
            return Box::pin(self.execute_agui(request, bearer_token));
        }
        self.execute(request, bearer_token)
    }

    fn execute<'a>(
        &'a self,
        request: &'a FixtureRequest,
        bearer_token: Option<&'a SecretString>,
    ) -> Pin<Box<dyn Future<Output = Result<ObservedResponse, DriverError>> + Send + 'a>> {
        Box::pin(async move {
            let transport_error = |reason: String| DriverError::Transport {
                target: self.target.clone(),
                reason,
            };
            let body = serde_json::to_vec(request)
                .map_err(|e| transport_error(format!("cannot encode request: {e}")))?;
            let mut builder = Request::builder()
                .method("POST")
                .uri("/graphql")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/graphql-response+json");
            if let Some(token) = bearer_token {
                builder = builder.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", token.expose_secret()),
                );
            }
            let http_request = builder
                .body(Body::from(body))
                .map_err(|e| transport_error(format!("cannot build request: {e}")))?;
            let response = self
                .app
                .clone()
                .oneshot(http_request)
                .await
                .map_err(|e| match e {})?;
            let status = response.status().as_u16();
            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                .collect();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| transport_error(format!("cannot read response body: {e}")))?
                .to_bytes();
            decode_http_response(&self.target, status, &headers, &bytes)
        })
    }
}

/// Groups `fixtures` by their `schema` path (`None` = the default SDL) and reads each schema file once.
///
/// # Errors
///
/// Returns [`OfflineError::SchemaRead`] if a named schema file cannot be read.
pub fn group_by_schema<'f>(
    fixtures_dir: &Path,
    fixtures: &'f [LoadedFixture],
) -> Result<BTreeMap<Option<String>, SchemaGroup<'f>>, OfflineError> {
    let mut groups: BTreeMap<Option<String>, SchemaGroup<'f>> = BTreeMap::new();
    for fixture in fixtures {
        if !groups.contains_key(&fixture.schema) {
            let sdl = match &fixture.schema {
                None => DEFAULT_SCHEMA_SDL.to_owned(),
                Some(rel) => {
                    let path = fixtures_dir.join(rel);
                    std::fs::read_to_string(&path).map_err(|source| OfflineError::SchemaRead {
                        path: path.display().to_string(),
                        source,
                    })?
                }
            };
            groups.insert(
                fixture.schema.clone(),
                SchemaGroup {
                    name: fixture
                        .schema
                        .clone()
                        .unwrap_or_else(|| "<default>".to_owned()),
                    sdl,
                    fixtures: Vec::new(),
                },
            );
        }
        if let Some(group) = groups.get_mut(&fixture.schema) {
            group.fixtures.push(fixture);
        }
    }
    Ok(groups)
}

/// Fixtures sharing one branch SDL.
#[derive(Debug)]
pub struct SchemaGroup<'f> {
    /// Schema path as written in the fixtures (`<default>` when absent).
    pub name: String,
    /// Branch SDL text.
    pub sdl: String,
    /// Fixtures to run against the server built from `sdl`, in load order.
    pub fixtures: Vec<&'f LoadedFixture>,
}

fn root_fields(sdl: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let schema =
        apollo_compiler::Schema::parse(sdl, "branch.graphql").map_err(|e| e.errors.to_string())?;
    let fields = |type_name: &str| -> Vec<String> {
        match schema.types.get(type_name) {
            Some(ExtendedType::Object(object)) => object
                .fields
                .keys()
                .map(|n| n.as_str().to_owned())
                .collect(),
            _ => Vec::new(),
        }
    };
    Ok((fields("Query"), fields("Mutation")))
}

fn operation(name: &str, kind: ProtoOpKind) -> ProtoOp {
    let irreversible =
        name.contains("delete") || name.contains("irreversible") || name.contains("charge");
    ProtoOp {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("offline {name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: if kind == ProtoOpKind::Query {
            SideEffectHint::SeNone as i32
        } else if irreversible {
            SideEffectHint::SeIrreversible as i32
        } else {
            SideEffectHint::SeNone as i32
        },
        idempotent_hint: kind == ProtoOpKind::Query || !irreversible,
        supports_dry_run: kind == ProtoOpKind::Mutation,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    }
}

fn offline_connector() -> MockConnector {
    MockConnector::new()
        .on_query(|req, _scope| {
            let op = req.operation.as_str();
            let make_rows = || -> Vec<prost_types::Struct> {
                if op.contains("searchVectors") || op.contains("searchByText") {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("vec-1".to_owned()));
                    m.insert("score".to_owned(), json!(0.95));
                    m.insert("payload".to_owned(), json!({"title": "doc-1"}));
                    m.insert("provenance".to_owned(), json!({"source": "vector"}));
                    vec![json_map_to_prost_struct(&m)]
                } else if op.contains("getPoints") {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("pt-1".to_owned()));
                    m.insert("payload".to_owned(), json!({"title": "pt-1"}));
                    m.insert("provenance".to_owned(), json!({"source": "vector"}));
                    vec![json_map_to_prost_struct(&m)]
                } else if op.starts_with("step")
                    || op.starts_with("lookup")
                    || op.starts_with("enrich")
                {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("step-1".to_owned()));
                    m.insert("status".to_owned(), Value::String("ok".to_owned()));
                    vec![json_map_to_prost_struct(&m)]
                } else {
                    Vec::new()
                }
            };
            let mut chunks = Vec::new();
            if req.foreach.is_empty() {
                chunks.push(Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: make_rows(),
                        last_for_index: true,
                        error: None,
                    })),
                }));
            } else {
                for vs in &req.foreach {
                    chunks.push(Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                            foreach_index: vs.index,
                            rows: make_rows(),
                            last_for_index: true,
                            error: None,
                        })),
                    }));
                }
            }
            chunks.push(Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            }));
            Ok(Box::pin(stream::iter(chunks)))
        })
        .on_mutate(|req, _scope| {
            let mut result_map = Map::new();
            result_map.insert("id".to_owned(), Value::String("mut-1".to_owned()));
            result_map.insert("ok".to_owned(), Value::Bool(true));
            result_map.insert("upserted".to_owned(), json!(1));
            result_map.insert("deleted".to_owned(), json!(1));
            let s = json_map_to_prost_struct(&result_map);
            Ok(MutateResponse {
                outcome: if req.dry_run {
                    MutationOutcome::OutcomeDryRun as i32
                } else {
                    MutationOutcome::OutcomeApplied as i32
                },
                was_replayed: false,
                result: if req.dry_run { None } else { Some(s.clone()) },
                dry_run_report: if req.dry_run { Some(s) } else { None },
                compensation_token: String::new(),
                error: None,
            })
        })
}

/// Derives a valid `BranchId` slug (`[a-z][a-z0-9_-]{1,62}`) from a schema file name.
fn branch_slug(schema_name: &str) -> String {
    let stem = Path::new(schema_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("shop");
    let mut slug: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if !slug.starts_with(|c: char| c.is_ascii_lowercase()) {
        slug.insert(0, 'b');
    }
    while slug.len() < 2 {
        slug.push('x');
    }
    slug.truncate(63);
    slug
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(query: &str) -> FixtureRequest {
        FixtureRequest {
            query: query.to_owned(),
            variables: None,
            operation_name: None,
            extensions: None,
        }
    }

    // spec: GQL-003, SEC-010
    #[tokio::test]
    async fn generated_principal_keys_authenticate_and_unknown_keys_are_refused() {
        let principals = BTreeSet::from(["agent-readonly".to_owned()]);
        let driver = OfflineDriver::new("shop.graphql", DEFAULT_SCHEMA_SDL, &principals).unwrap();
        let token = driver.principal_tokens().get("agent-readonly").unwrap();
        let ok = driver
            .execute(&request("{ shopVersion }"), Some(token))
            .await
            .unwrap();
        assert_eq!(ok.status, 200, "{ok:?}");
        let bogus = SecretString::new("offline-not-a-key".to_owned());
        let refused = driver
            .execute(&request("{ shopVersion }"), Some(&bogus))
            .await
            .unwrap();
        assert_eq!(refused.status, 401, "{refused:?}");
        let anonymous = driver
            .execute(&request("{ shopVersion }"), None)
            .await
            .unwrap();
        assert_eq!(
            anonymous.status, 200,
            "dev profile allows anonymous: {anonymous:?}"
        );
    }

    // spec: GQL-003
    #[test]
    fn a_schema_without_root_fields_or_with_broken_sdl_is_refused() {
        let none = BTreeSet::new();
        for (name, sdl) in [
            ("empty.graphql", "type Foo { id: ID }"),
            ("broken.graphql", "type Query {"),
        ] {
            let err = OfflineDriver::new(name, sdl, &none).unwrap_err();
            assert!(
                matches!(err, OfflineError::SchemaInvalid { .. }),
                "{name}: {err}"
            );
        }
    }

    // spec: GQL-003
    #[tokio::test]
    async fn each_schema_gets_its_own_server() {
        let none = BTreeSet::new();
        let a = OfflineDriver::new("a.graphql", "type Query { alpha: String }", &none).unwrap();
        let b = OfflineDriver::new("b.graphql", "type Query { beta: String }", &none).unwrap();
        for (driver, own, other) in [(&a, "alpha", "beta"), (&b, "beta", "alpha")] {
            let ok = driver
                .execute(&request(&format!("{{ {own} }}")), None)
                .await
                .unwrap();
            assert_eq!(ok.status, 200, "{own}: {ok:?}");
            let unknown = driver
                .execute(&request(&format!("{{ {other} }}")), None)
                .await
                .unwrap();
            assert_eq!(unknown.status, 422, "{other}: {unknown:?}");
        }
        assert_ne!(a.target(), b.target());
    }

    // spec: GQL-003
    #[test]
    fn group_by_schema_reads_each_schema_once_and_reports_unreadable_files() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.graphql"), "type Query { alpha: String }").unwrap();
        let mk = |name: &str, schema: Option<&str>| {
            let doc = serde_json::json!({
                "name": name, "class": ["Core"], "spec": ["GQL-003"],
                "request": {"query": "{ alpha }"}, "expect": {"status": 200}
            });
            let mut doc = doc;
            if let Some(schema) = schema {
                doc["schema"] = serde_json::json!(schema);
            }
            std::fs::write(dir.path().join(format!("{name}.json")), doc.to_string()).unwrap();
        };
        mk("01_with", Some("a.graphql"));
        mk("02_with_again", Some("a.graphql"));
        mk("03_default", None);
        let fixtures = crate::fixture::load_fixtures_dir(dir.path()).unwrap();
        let groups = group_by_schema(dir.path(), &fixtures).unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[&Some("a.graphql".to_owned())].fixtures.len(), 2);
        assert_eq!(groups[&None].fixtures.len(), 1);
        assert_eq!(groups[&None].sdl, DEFAULT_SCHEMA_SDL);

        mk("04_missing", Some("missing.graphql"));
        let fixtures = crate::fixture::load_fixtures_dir(dir.path()).unwrap();
        let err = group_by_schema(dir.path(), &fixtures).unwrap_err();
        assert!(matches!(err, OfflineError::SchemaRead { .. }), "{err}");
    }

    // spec: GQL-003
    #[test]
    fn branch_slug_is_always_a_valid_branch_id() {
        for name in [
            "billing.graphql",
            "9lives.graphql",
            "A.graphql",
            "x",
            "",
            "a b/c.d.graphql",
        ] {
            let slug = branch_slug(name);
            assert!(BranchId::new(slug.as_str()).is_ok(), "{name:?} -> {slug:?}");
        }
    }

    // spec: CMP-025 (VER-011)
    #[tokio::test]
    async fn offline_driver_executes_facade_agui_fixtures_through_agui_sse_endpoint() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/agui");
        let fixtures = crate::fixture::load_fixtures_dir(&dir).unwrap();
        assert!(!fixtures.is_empty(), "expected conformance/agui fixtures");
        let groups = group_by_schema(&dir, &fixtures).unwrap();
        for group in groups.values() {
            let principals = BTreeSet::new();
            let driver = OfflineDriver::new(&group.name, &group.sdl, &principals).unwrap();
            for fixture in &group.fixtures {
                let crate::fixture::FixtureExecution::Single { request, expect } =
                    &fixture.execution
                else {
                    panic!(
                        "expected Single fixture execution for {}",
                        fixture.relative_path
                    );
                };
                let observed = driver
                    .execute_for_fixture(fixture, request, None)
                    .await
                    .expect("AG-UI offline execution must succeed");
                assert!(
                    observed.matches(expect).is_ok(),
                    "AG-UI fixture {} mismatch: {:?}",
                    fixture.relative_path,
                    observed.matches(expect).err()
                );
            }
        }
    }

    // spec: FLOW-008, RUN-085
    #[tokio::test]
    async fn offline_dispatcher_prunes_both_suspended_keys_on_approve_reject_and_cancel() {
        use gap_core::context::{Principal, PrincipalKind};
        use gap_core::snapshot::SideEffectLevel;
        use gap_exec::exec::ExecLimits;
        use gap_exec::mutate::ApprovalGate;
        use gap_exec::tasks::{TaskEngine, TaskEngineConfig};
        use gap_plan::{DataflowPipelineNode, Plan, PlanCost, PlanNode};
        use gap_store::tasks::InMemoryTaskStore;

        let clock: Arc<dyn Clock> = Arc::new(gap_core::clock::SystemClock);
        let task_store: Arc<dyn gap_store::tasks::TaskStore> = Arc::new(InMemoryTaskStore::new());
        let signing_key = Ed25519SigningKey::from_seed([0x5A; 32]).unwrap();
        let approval_gate = Arc::new(ApprovalGate::new(
            Arc::clone(&task_store),
            Arc::clone(&clock),
            signing_key,
        ));
        let registry = Arc::new(gap_exec::ConnectorRegistry::empty());
        let task_engine = Arc::new(
            TaskEngine::new(Arc::clone(&task_store), TaskEngineConfig::default())
                .with_clock(Arc::clone(&clock)),
        );
        let pipeline_deps = PipelineRuntimeDeps::new(registry);
        let audit_seq_raw = Arc::new(
            NonBlockingAuditSequencer::open_with_clock(
                AuditSequencerConfig::in_memory(),
                Arc::clone(&clock),
            )
            .unwrap(),
        );
        let audit_sequencer: Arc<dyn AuditSequencerHook> =
            Arc::new(OfflineAuditHook::new(audit_seq_raw, Arc::clone(&clock)));
        let dispatcher = OfflineBuiltinDispatcher {
            task_engine: Arc::clone(&task_engine),
            approval_gate: Arc::clone(&approval_gate),
            pipeline_deps,
            receipt_config: ReceiptRuntimeConfig::default(),
            audit_sequencer,
            clock: Arc::clone(&clock),
            suspended: Mutex::new(BTreeMap::new()),
        };

        let tenant = TenantId::default_tenant();
        let snap = Arc::new(Snapshot::empty_for_tenant(1, tenant.clone()));
        let principal = Principal::new("agent-req", PrincipalKind::Agent, tenant.clone());
        let dummy_plan = Arc::new(Plan {
            root: PlanNode::Parallel { nodes: Vec::new() },
            operation_name: None,
            cost: PlanCost::default(),
            branches: Vec::new(),
            policy_version: 0,
        });
        let dummy_pipe = DataflowPipelineNode {
            response_key: "runPipeline".to_owned(),
            context_id: None,
            fail_fast: false,
            saga: false,
            is_mutation: true,
            idempotency_key: None,
            outer_cost: 0,
            max_effective_fanout: 1,
            total_cost: 0,
            waves: Vec::new(),
        };
        let pctx = PipelineExecContext::new(
            Arc::clone(&snap),
            dummy_plan,
            dummy_pipe,
            principal.clone(),
            tokio::time::Instant::now() + Duration::from_secs(30),
        );

        let pending_a = approval_gate
            .request_approval(
                &tenant.scope(),
                "agent-req",
                "shop",
                "shop.opA",
                SideEffectLevel::Irreversible,
                &json!({ "id": "a" }),
                "idem-a",
                false,
            )
            .unwrap();
        let pending_b = approval_gate
            .request_approval(
                &tenant.scope(),
                "agent-req",
                "shop",
                "shop.opB",
                SideEffectLevel::Irreversible,
                &json!({ "id": "b" }),
                "idem-b",
                false,
            )
            .unwrap();
        let pending_c = approval_gate
            .request_approval(
                &tenant.scope(),
                "agent-req",
                "shop",
                "shop.opC",
                SideEffectLevel::Irreversible,
                &json!({ "id": "c" }),
                "idem-c",
                false,
            )
            .unwrap();

        dispatcher.register_suspended_pipeline(
            &tenant,
            &pending_a.task_id.to_string(),
            "s1",
            &pending_a.approval_id.to_string(),
            pctx.clone(),
        );
        dispatcher.register_suspended_pipeline(
            &tenant,
            &pending_b.task_id.to_string(),
            "s1",
            &pending_b.approval_id.to_string(),
            pctx.clone(),
        );
        dispatcher.register_suspended_pipeline(
            &tenant,
            &pending_c.task_id.to_string(),
            "s1",
            &pending_c.approval_id.to_string(),
            pctx,
        );
        assert_eq!(dispatcher.suspended.lock().unwrap().len(), 6);

        let schema = gap_ql::builtin_schema().unwrap();
        let approver = Principal::new("human-approver", PrincipalKind::Human, tenant.clone());
        let dummy_store = gap_ql::EmptyPersistedStore;
        let vis = gap_ql::AllowAllVisibility::default();

        // 1. Approve task A via `decideApproval` -> prunes BOTH `(tenant, task_id)` and `(tenant, approval_id)`.
        let q_approve = format!(
            "mutation {{ gap {{ decideApproval(taskId: \"{}\", approvalId: \"{}\", decision: APPROVE) {{ id state }} }} }}",
            pending_a.task_id, pending_a.approval_id
        );
        let p_approve = gap_ql::prepare_request(
            &schema,
            &gap_ql::GraphQlRequest {
                query: Some(&q_approve),
                ..Default::default()
            },
            &gap_ql::FrontendConfig::default(),
            &vis,
            &dummy_store,
        )
        .unwrap();
        let r_approve = dispatcher
            .execute_builtin(BuiltinExecRequest {
                request_id: "req-approve",
                principal: &approver,
                snapshot: &snap,
                validated: &p_approve.validated,
                raw_variables: &Map::new(),
                persisted_store: &dummy_store,
                request_receipt: false,
                sync_read_receipts: false,
                deadline: tokio::time::Instant::now() + Duration::from_secs(10),
                cancel: CancellationToken::new(),
                limits: ExecLimits::default(),
                approval_proofs: BTreeMap::new(),
                idempotency_key: None,
                context_id: None,
            })
            .await
            .expect("approve response");
        assert!(r_approve.errors.is_empty(), "{:?}", r_approve.errors);
        assert_eq!(dispatcher.suspended.lock().unwrap().len(), 4);

        // 2. Deny task B via `decideApproval` -> prunes BOTH keys.
        let q_deny = format!(
            "mutation {{ gap {{ decideApproval(taskId: \"{}\", approvalId: \"{}\", decision: DENY, note: \"nope\") {{ id state }} }} }}",
            pending_b.task_id, pending_b.approval_id
        );
        let p_deny = gap_ql::prepare_request(
            &schema,
            &gap_ql::GraphQlRequest {
                query: Some(&q_deny),
                ..Default::default()
            },
            &gap_ql::FrontendConfig::default(),
            &vis,
            &dummy_store,
        )
        .unwrap();
        let r_deny = dispatcher
            .execute_builtin(BuiltinExecRequest {
                request_id: "req-deny",
                principal: &approver,
                snapshot: &snap,
                validated: &p_deny.validated,
                raw_variables: &Map::new(),
                persisted_store: &dummy_store,
                request_receipt: false,
                sync_read_receipts: false,
                deadline: tokio::time::Instant::now() + Duration::from_secs(10),
                cancel: CancellationToken::new(),
                limits: ExecLimits::default(),
                approval_proofs: BTreeMap::new(),
                idempotency_key: None,
                context_id: None,
            })
            .await
            .expect("deny response");
        assert!(r_deny.errors.is_empty(), "{:?}", r_deny.errors);
        assert_eq!(dispatcher.suspended.lock().unwrap().len(), 2);

        // 3. Cancel task C via `cancelTask` -> prunes BOTH keys.
        let q_cancel = format!(
            "mutation {{ gap {{ cancelTask(id: \"{}\", reason: \"abort\") {{ id state }} }} }}",
            pending_c.task_id
        );
        let p_cancel = gap_ql::prepare_request(
            &schema,
            &gap_ql::GraphQlRequest {
                query: Some(&q_cancel),
                ..Default::default()
            },
            &gap_ql::FrontendConfig::default(),
            &vis,
            &dummy_store,
        )
        .unwrap();
        let r_cancel = dispatcher
            .execute_builtin(BuiltinExecRequest {
                request_id: "req-cancel",
                principal: &approver,
                snapshot: &snap,
                validated: &p_cancel.validated,
                raw_variables: &Map::new(),
                persisted_store: &dummy_store,
                request_receipt: false,
                sync_read_receipts: false,
                deadline: tokio::time::Instant::now() + Duration::from_secs(10),
                cancel: CancellationToken::new(),
                limits: ExecLimits::default(),
                approval_proofs: BTreeMap::new(),
                idempotency_key: None,
                context_id: None,
            })
            .await
            .expect("cancel response");
        assert!(r_cancel.errors.is_empty(), "{:?}", r_cancel.errors);
        assert!(
            dispatcher.suspended.lock().unwrap().is_empty(),
            "suspended map must be completely empty after approve/reject/cancel"
        );
    }
}
