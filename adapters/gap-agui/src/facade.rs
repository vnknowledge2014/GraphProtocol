//! Inbound [`AgUiFacade`] implementing `gap_core::traits::HttpModule` (`L4`, `CMP-025`..`CMP-028`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use apollo_compiler::ast::{self, Definition, OperationType, Selection};
use apollo_compiler::schema::ExtendedType;
use gap_core::context::RequestContext;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::snapshot::{FieldCoordinate, Snapshot, TrustTier};
use gap_core::traits::{
    BoxFuture, DiscoveryRequest, DiscoveryService, GraphqlEngine, GraphqlRequest, GraphqlResponse,
    HttpExchangeRequest, HttpExchangeResponse, HttpModule,
};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::events::{
    AG_UI_PROTOCOL_VERSION, AgUiEvent, AgUiInterrupt, EventType, RunOutcome, encode_sse_stream,
};
use crate::input::{InterruptResume, RunAgentInput, extract_gapql, extract_user_intent};

/// Default maximum inbound `POST /ag-ui` JSON body size (`512 KiB`).
pub const MAX_AGUI_REQUEST_BYTES: usize = 512 * 1024;

const CAPABILITIES_PATH: &str = "/ag-ui/capabilities";

/// Runtime configuration for [`AgUiFacade`] (`CMP-025`..`CMP-028`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgUiConfig {
    /// Maximum accepted JSON request body in bytes.
    pub max_request_bytes: usize,
    /// Wrap outputs derived from `T2` branches inside escaped `<gap:untrusted>` envelopes (`CMP-028`).
    pub spotlight: bool,
    /// Also spotlight `T1` branches when `spotlight` is `true`.
    pub spotlight_t1: bool,
}

impl Default for AgUiConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: MAX_AGUI_REQUEST_BYTES,
            spotlight: true,
            spotlight_t1: false,
        }
    }
}

/// Optional caller-supplied branch visibility predicate (`INV-05`, `GQL-062`).
pub type BranchVisibilityPredicate =
    dyn Fn(&RequestContext, &gap_core::snapshot::BranchDescriptor) -> bool + Send + Sync;

/// Inbound AG-UI v1.0 `HttpModule` mounted by `gap-server` at `/ag-ui` (`ADR-027`).
#[derive(Clone)]
pub struct AgUiFacade {
    engine: Arc<dyn GraphqlEngine>,
    discovery: Option<Arc<dyn DiscoveryService>>,
    config: AgUiConfig,
    limits: gap_core::config::LimitsConfig,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
    branch_visibility: Option<Arc<BranchVisibilityPredicate>>,
}

impl std::fmt::Debug for AgUiFacade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgUiFacade")
            .field("config", &self.config)
            .field("has_discovery", &self.discovery.is_some())
            .field("has_branch_visibility", &self.branch_visibility.is_some())
            .finish_non_exhaustive()
    }
}

impl AgUiFacade {
    /// Constructs a new [`AgUiFacade`] over GAP's deterministic [`GraphqlEngine`].
    #[must_use]
    pub fn new(engine: Arc<dyn GraphqlEngine>) -> Self {
        Self {
            engine,
            discovery: None,
            config: AgUiConfig::default(),
            limits: gap_core::config::LimitsConfig::default(),
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
            branch_visibility: None,
        }
    }

    /// Overrides the [`gap_core::config::LimitsConfig`] enforced by pre-validation guards.
    #[must_use]
    pub fn with_limits(mut self, limits: gap_core::config::LimitsConfig) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches an optional branch visibility predicate filtering overview responses (`INV-05`).
    #[must_use]
    pub fn with_branch_visibility(mut self, predicate: Arc<BranchVisibilityPredicate>) -> Self {
        self.branch_visibility = Some(predicate);
        self
    }

    /// Attaches optional calibrated [`DiscoveryService`] for intent-only runs (`ARC-002`).
    #[must_use]
    pub fn with_discovery(mut self, discovery: Arc<dyn DiscoveryService>) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Overrides facade configuration.
    #[must_use]
    pub const fn with_config(mut self, config: AgUiConfig) -> Self {
        self.config = config;
        self
    }

    /// Attaches the shared gateway [`gap_sec::vault::Redactor`] for final defense-in-depth
    /// scrubbing of emitted AG-UI error messages (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub fn with_secret_redactor(mut self, redactor: Arc<gap_sec::vault::Redactor>) -> Self {
        self.secret_redactor = redactor;
        self
    }

    fn redact_gap_error(&self, err: &GapError) -> GapError {
        let scrubbed = self.secret_redactor.redact_error_message(err.message());
        if scrubbed == err.message() {
            return err.clone();
        }
        let mut out = GapError::new(err.extensions.code, scrubbed);
        out.locations.clone_from(&err.locations);
        out.path.clone_from(&err.path);
        out.extensions = err.extensions.clone();
        out
    }

    fn scrub_response_errors(&self, resp: &mut GraphqlResponse) {
        for err in &mut resp.errors {
            *err = self.redact_gap_error(err);
        }
    }

    fn capabilities_response(&self) -> GapResult<HttpExchangeResponse> {
        let body = serde_json::to_vec(&json!({
            "protocol": "ag-ui",
            "version": AG_UI_PROTOCOL_VERSION,
            "mountPath": "/ag-ui",
            "transport": "sse",
            "interrupts": true,
            "streamCompaction": true,
            "spotlighting": self.config.spotlight,
            "supportedEvents": [
                EventType::RunStarted,
                EventType::StepStarted,
                EventType::ToolCallStart,
                EventType::ToolCallArgs,
                EventType::ToolCallEnd,
                EventType::ToolCallResult,
                EventType::StateSnapshot,
                EventType::StateDelta,
                EventType::TextMessageStart,
                EventType::TextMessageContent,
                EventType::TextMessageEnd,
                EventType::StepFinished,
                EventType::RunFinished,
                EventType::RunError,
            ],
            "protocolAxes": ["MCP 2026-07-28", "A2A 1.0", "AG-UI 1.0"]
        }))
        .map_err(|err| GapError::new(ErrorCode::Internal, err.to_string()))?;

        Ok(HttpExchangeResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body,
        })
    }

    async fn handle_post(
        &self,
        ctx: &RequestContext,
        req: &HttpExchangeRequest,
    ) -> HttpExchangeResponse {
        if req.body.len() > self.config.max_request_bytes {
            return plain_json_error(
                413,
                "GAP_RESPONSE_TOO_LARGE",
                "AG-UI request body exceeds maximum allowed size",
            );
        }

        let input: RunAgentInput = match serde_json::from_slice(&req.body) {
            Ok(parsed) => parsed,
            Err(err) => {
                let scrubbed = self
                    .secret_redactor
                    .redact_error_message(&format!("invalid AG-UI RunAgentInput JSON: {err}"));
                return plain_json_error(400, "GAP_PARSE_ERROR", &scrubbed);
            }
        };

        let thread_id = if input.thread_id.trim().is_empty() {
            Uuid::now_v7().to_string()
        } else {
            input.thread_id.clone()
        };
        let run_id = if input.run_id.trim().is_empty() {
            Uuid::now_v7().to_string()
        } else {
            input.run_id.clone()
        };
        let now_ms = ctx.request_id.get_timestamp().map(|ts| {
            let (secs, subsec_nanos) = ts.to_unix();
            secs.saturating_mul(1000)
                .saturating_add(u64::from(subsec_nanos) / 1_000_000)
        });
        let message_id = format!("msg_{run_id}");
        let generation = ctx.snapshot.generation;

        let mut events: Vec<AgUiEvent> = Vec::with_capacity(12);
        let mut start_ev =
            AgUiEvent::run_started(&thread_id, &run_id, input.parent_run_id.clone(), now_ms);
        let mut base_meta = Map::new();
        base_meta.insert("generation".to_owned(), json!(generation));
        base_meta.insert("tenant".to_owned(), json!(ctx.tenant.as_str()));
        start_ev.metadata = Some(base_meta.clone());
        events.push(start_ev);

        // If client explicitly denied an approval interrupt, enforce server decision when interruptId
        // names a real GAP task UUID (`CMP-027`, `FLOW-008`), otherwise safely cancel without executing.
        if let Some(denied) = input.resume.iter().find(|r| {
            r.status.eq_ignore_ascii_case("deny") || r.status.eq_ignore_ascii_case("denied")
        }) {
            if Uuid::parse_str(&denied.interrupt_id).is_ok() {
                return self
                    .execute_task_approval_resume(
                        ctx,
                        &input,
                        denied,
                        false,
                        &thread_id,
                        &run_id,
                        &message_id,
                        now_ms,
                        &base_meta,
                        events,
                    )
                    .await;
            }
            events.push(AgUiEvent::step_started("gap.interrupt_resume", now_ms));
            events.push(AgUiEvent::state_snapshot(
                json!({
                    "generation": generation,
                    "resumedInterruptId": denied.interrupt_id,
                    "decision": "denied",
                    "executed": false
                }),
                now_ms,
            ));
            let deny_msg = format!(
                "Interrupt `{}` was denied; GAP did not execute any backend mutation.",
                denied.interrupt_id
            );
            push_text_message(&mut events, &message_id, &deny_msg, now_ms);
            events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
            events.push(AgUiEvent::run_finished(
                &thread_id,
                &run_id,
                RunOutcome::Success,
                Some(json!({ "status": "cancelled_by_user" })),
                now_ms,
            ));
            return sse_ok_response(&events);
        }

        // If client resumed a GAP task UUID without an inline ApprovalProof, invoke `gap.decideApproval`
        // as the caller so four-eyes separation and proof verification run server-side (`CMP-027`).
        if let Some(approved) = input.resume.iter().find(|r| {
            r.status.eq_ignore_ascii_case("approve") || r.status.eq_ignore_ascii_case("approved")
        }) {
            let has_inline_proof = approved.payload.as_object().is_some_and(|m| {
                m.contains_key("approvalProof") || m.contains_key("approvalProofs")
            });
            if Uuid::parse_str(&approved.interrupt_id).is_ok() && !has_inline_proof {
                return self
                    .execute_task_approval_resume(
                        ctx,
                        &input,
                        approved,
                        true,
                        &thread_id,
                        &run_id,
                        &message_id,
                        now_ms,
                        &base_meta,
                        events,
                    )
                    .await;
            }
        }

        // Handle explicit GAP-QL query/mutation execution (including approved interrupt resume).
        if let Some(mut gql_req) = extract_gapql(&input) {
            if let Some(approved) = input.resume.iter().find(|r| {
                r.status.eq_ignore_ascii_case("approve")
                    || r.status.eq_ignore_ascii_case("approved")
            }) {
                inject_approval_extension(&mut gql_req, approved);
            }
            return self
                .execute_gapql_run(
                    ctx,
                    &input,
                    &gql_req,
                    &thread_id,
                    &run_id,
                    &message_id,
                    now_ms,
                    &base_meta,
                    events,
                )
                .await;
        }

        // Fail closed when `resume[]` was supplied (e.g. inline-proof `approvalProof` or
        // unrecognized resume status) without a GAP-QL operation to resume (`CMP-027`).
        if !input.resume.is_empty() {
            events.push(AgUiEvent::step_started("gap.interrupt_resume", now_ms));
            events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
            events.push(AgUiEvent::run_error(
                "AG-UI resume requires `forwardedProps.gapql` when inline approvalProof or non-task interruptId is supplied",
                "ValidationError",
                now_ms,
            ));
            return sse_ok_response(&events);
        }

        // Advisory discovery when only natural language messages exist (ARC-002: never mutates).
        if let (Some(discovery), Some(intent)) =
            (self.discovery.as_ref(), extract_user_intent(&input))
        {
            return self
                .execute_discovery_run(
                    ctx,
                    discovery,
                    &intent,
                    &thread_id,
                    &run_id,
                    &message_id,
                    now_ms,
                    &base_meta,
                    events,
                )
                .await;
        }

        // Guidance fallback returning pinned L0 branch summaries.
        events.push(AgUiEvent::step_started("gap.overview", now_ms));
        let branch_names: Vec<&str> = ctx
            .snapshot
            .branches
            .iter()
            .filter(|(_, b)| self.config.spotlight || b.trust != TrustTier::T2)
            .filter(|(_, b)| {
                self.branch_visibility
                    .as_ref()
                    .is_none_or(|pred| pred(ctx, b))
            })
            .map(|(_, b)| b.id.as_str())
            .collect();
        events.push(AgUiEvent::state_snapshot(
            json!({
                "generation": generation,
                "protocol": "GAP-QL over AG-UI 1.0",
                "branches": branch_names,
            }),
            now_ms,
        ));
        let help = format!(
            "GAP gateway ready (generation {generation}, {} visible branches). Supply `forwardedProps.gapql` for deterministic execution or send a natural-language user intent.",
            branch_names.len()
        );
        push_text_message(&mut events, &message_id, &help, now_ms);
        events.push(AgUiEvent::step_finished("gap.overview", now_ms));
        events.push(AgUiEvent::run_finished(
            &thread_id,
            &run_id,
            RunOutcome::Success,
            Some(json!({ "generation": generation })),
            now_ms,
        ));
        sse_ok_response(&events)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_gapql_run(
        &self,
        ctx: &RequestContext,
        input: &RunAgentInput,
        gql_req: &GraphqlRequest,
        thread_id: &str,
        run_id: &str,
        message_id: &str,
        now_ms: Option<u64>,
        base_meta: &Map<String, Value>,
        mut events: Vec<AgUiEvent>,
    ) -> HttpExchangeResponse {
        events.push(AgUiEvent::step_started("gap.execute", now_ms));
        let pre_res = if let Some(q) = gql_req.query.as_deref() {
            gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                q,
                Some(&gql_req.variables),
                &self.limits,
                1,
            )
        } else {
            gap_ql::check_variable_map_size(gql_req.variables.len(), &self.limits).and_then(|()| {
                gap_ql::scan_json_vars_for_embedded_gapql(
                    &Value::Object(gql_req.variables.clone()),
                    &self.limits,
                    0,
                    1,
                )
            })
        };
        if let Err(err) = pre_res {
            events.push(AgUiEvent::step_finished("gap.execute", now_ms));
            events.push(AgUiEvent::run_error(
                err.message(),
                format!("{:?}", err.code()),
                now_ms,
            ));
            return sse_ok_response(&events);
        }
        let tool_call_id = format!("tc_{run_id}");
        let (root_ty, _) = extract_root_type_and_aliases(Some(gql_req), &self.limits);
        let tool_name = if root_ty == "Mutation" {
            "gap_mutate"
        } else {
            "gap_query"
        };
        events.push(AgUiEvent::tool_call_start(
            &tool_call_id,
            tool_name,
            Some(message_id.to_owned()),
            now_ms,
        ));
        if let Ok(args_str) = serde_json::to_string(gql_req) {
            events.push(AgUiEvent::tool_call_args(&tool_call_id, args_str, now_ms));
        }
        events.push(AgUiEvent::tool_call_end(&tool_call_id, now_ms));

        let mut resp = self.engine.execute(ctx, gql_req.clone()).await;
        self.scrub_response_errors(&mut resp);

        let receipt_opt = resp
            .extensions
            .get("gap")
            .and_then(|g| g.get("receipt"))
            .cloned();

        // Check whether deterministic Cedar / side-effect gate paused for human approval (`CMP-027`).
        if let Some(interrupt) = detect_approval_interrupt(&resp, run_id) {
            events.push(AgUiEvent::state_snapshot(
                json!({
                    "generation": ctx.snapshot.generation,
                    "status": "input_required",
                    "pendingInterrupt": interrupt,
                    "threadId": thread_id,
                }),
                now_ms,
            ));
            if let Some(ref r) = receipt_opt {
                events.push(AgUiEvent::custom("executionReceipt", r.clone(), now_ms));
            }
            events.push(AgUiEvent::step_finished("gap.execute", now_ms));
            let mut fin = AgUiEvent::run_finished(
                thread_id,
                run_id,
                RunOutcome::Interrupt {
                    interrupts: vec![interrupt],
                },
                None,
                now_ms,
            );
            let mut fin_meta = base_meta.clone();
            if let Some(r) = receipt_opt {
                fin_meta.insert("executionReceipt".to_owned(), r.clone());
                fin_meta.insert("receipt".to_owned(), r);
            }
            fin.metadata = Some(fin_meta);
            events.push(fin);
            return sse_ok_response(&events);
        }

        let spotlight_text = render_response_text(
            ctx,
            Some(gql_req),
            &resp,
            self.config.spotlight,
            self.config.spotlight_t1,
            &self.limits,
        );
        let mut tcr = AgUiEvent::tool_call_result(
            format!("tmsg_{run_id}"),
            &tool_call_id,
            spotlight_text.clone(),
            now_ms,
        );
        if let Some(ref r) = receipt_opt {
            let mut tcr_meta = Map::new();
            tcr_meta.insert("executionReceipt".to_owned(), r.clone());
            tcr_meta.insert("receipt".to_owned(), r.clone());
            tcr.metadata = Some(tcr_meta);
        }
        events.push(tcr);
        if let Some(ref r) = receipt_opt {
            events.push(AgUiEvent::custom("executionReceipt", r.clone(), now_ms));
        }

        let mut next_state = match &input.state {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        next_state.insert("generation".to_owned(), json!(ctx.snapshot.generation));
        if let Some(data) = &resp.data {
            next_state.insert("lastData".to_owned(), data.clone());
        }
        if !resp.errors.is_empty() {
            next_state.insert("errors".to_owned(), json!(resp.errors));
        }
        events.push(AgUiEvent::state_snapshot(Value::Object(next_state), now_ms));
        push_text_message(&mut events, message_id, &spotlight_text, now_ms);
        events.push(AgUiEvent::step_finished("gap.execute", now_ms));

        let mut fin = AgUiEvent::run_finished(
            thread_id,
            run_id,
            RunOutcome::Success,
            resp.data.clone(),
            now_ms,
        );
        let mut fin_meta = base_meta.clone();
        fin_meta.insert("errorCount".to_owned(), json!(resp.errors.len()));
        if let Some(r) = receipt_opt {
            fin_meta.insert("executionReceipt".to_owned(), r.clone());
            fin_meta.insert("receipt".to_owned(), r);
        }
        fin.metadata = Some(fin_meta);
        events.push(fin);

        sse_ok_response(&events)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_task_approval_resume(
        &self,
        ctx: &RequestContext,
        input: &RunAgentInput,
        resume: &InterruptResume,
        approve: bool,
        thread_id: &str,
        run_id: &str,
        message_id: &str,
        now_ms: Option<u64>,
        base_meta: &Map<String, Value>,
        mut events: Vec<AgUiEvent>,
    ) -> HttpExchangeResponse {
        events.push(AgUiEvent::step_started("gap.interrupt_resume", now_ms));
        let task_id = resume.interrupt_id.clone();
        let mut approval_id = resume
            .payload
            .as_object()
            .and_then(|m| {
                m.get("approvalId")
                    .or_else(|| m.get("approval_id"))
                    .or_else(|| {
                        m.get("pendingApproval")
                            .and_then(|p| p.get("id").or_else(|| p.get("approvalId")))
                    })
            })
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                input
                    .state
                    .pointer("/pendingInterrupt/payload/pendingApproval/id")
                    .or_else(|| {
                        input
                            .state
                            .pointer("/pendingInterrupt/payload/pendingApproval/approvalId")
                    })
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });

        if approval_id.is_none() {
            let mut vars = Map::new();
            vars.insert("id".to_owned(), json!(task_id));
            let lookup_req = GraphqlRequest {
                query: Some(
                    "query($id: ID!) { gap { task(id: $id) { pendingApproval { id } } } }"
                        .to_owned(),
                ),
                operation_name: None,
                variables: vars,
                extensions: Map::new(),
            };
            let mut lookup_resp = self.engine.execute(ctx, lookup_req.clone()).await;
            self.scrub_response_errors(&mut lookup_resp);
            if let Some(first_err) = lookup_resp.errors.first() {
                events.push(AgUiEvent::state_snapshot(
                    json!({
                        "generation": ctx.snapshot.generation,
                        "resumedInterruptId": task_id,
                        "errors": lookup_resp.errors,
                    }),
                    now_ms,
                ));
                events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
                let run_err_msg = render_run_error_message(
                    ctx,
                    Some(&lookup_req),
                    &lookup_resp,
                    first_err,
                    self.config.spotlight,
                    self.config.spotlight_t1,
                    &self.limits,
                );
                events.push(AgUiEvent::run_error(
                    run_err_msg,
                    format!("{:?}", first_err.code()),
                    now_ms,
                ));
                return sse_ok_response(&events);
            }
            approval_id = lookup_resp
                .data
                .as_ref()
                .and_then(|d| d.pointer("/gap/task/pendingApproval/id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }

        let Some(approval_id) = approval_id.filter(|s| !s.trim().is_empty()) else {
            events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
            events.push(AgUiEvent::run_error(
                "task interrupt has no pending approvalId to decide",
                "ValidationError",
                now_ms,
            ));
            return sse_ok_response(&events);
        };

        let decision = if approve { "APPROVE" } else { "DENY" };
        let note = resume
            .payload
            .as_object()
            .and_then(|m| m.get("note").or_else(|| m.get("reason")))
            .and_then(Value::as_str);
        let mut vars = Map::new();
        vars.insert("taskId".to_owned(), json!(task_id));
        vars.insert("approvalId".to_owned(), json!(approval_id));
        vars.insert("decision".to_owned(), json!(decision));
        if let Some(n) = note {
            vars.insert("note".to_owned(), json!(n));
        }
        let mut extensions = Map::new();
        if let Some(exts) = input
            .forwarded_props
            .as_object()
            .and_then(|p| p.get("extensions"))
            .and_then(Value::as_object)
        {
            extensions = exts.clone();
        }
        let decide_req = GraphqlRequest {
            query: Some(
                "mutation($taskId: ID!, $approvalId: ID!, $decision: ApprovalDecision!, $note: String) { gap { decideApproval(taskId: $taskId, approvalId: $approvalId, decision: $decision, note: $note) { id state pendingApproval { id action summary sideEffect expiresAt } steps { id state result error { code message retryable } } error { code message retryable } } } }"
                    .to_owned(),
            ),
            operation_name: None,
            variables: vars,
            extensions,
        };

        let tool_call_id = format!("tc_{run_id}");
        events.push(AgUiEvent::tool_call_start(
            &tool_call_id,
            "gap_mutate",
            Some(message_id.to_owned()),
            now_ms,
        ));
        if let Ok(args_str) = serde_json::to_string(&decide_req) {
            events.push(AgUiEvent::tool_call_args(&tool_call_id, args_str, now_ms));
        }
        events.push(AgUiEvent::tool_call_end(&tool_call_id, now_ms));

        let mut resp = self.engine.execute(ctx, decide_req.clone()).await;
        self.scrub_response_errors(&mut resp);
        let receipt_opt = resp
            .extensions
            .get("gap")
            .and_then(|g| g.get("receipt"))
            .cloned();
        if let Some(interrupt) = detect_approval_interrupt(&resp, run_id) {
            let mut next_state = match &input.state {
                Value::Object(m) => m.clone(),
                _ => Map::new(),
            };
            next_state.insert("generation".to_owned(), json!(ctx.snapshot.generation));
            next_state.insert("status".to_owned(), json!("input_required"));
            next_state.insert("pendingInterrupt".to_owned(), json!(interrupt));
            next_state.insert("threadId".to_owned(), json!(thread_id));
            next_state.insert("resumedInterruptId".to_owned(), json!(task_id));
            next_state.insert(
                "decision".to_owned(),
                json!(if approve { "approved" } else { "denied" }),
            );
            events.push(AgUiEvent::state_snapshot(Value::Object(next_state), now_ms));
            if let Some(ref r) = receipt_opt {
                events.push(AgUiEvent::custom("executionReceipt", r.clone(), now_ms));
            }
            events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
            let mut fin = AgUiEvent::run_finished(
                thread_id,
                run_id,
                RunOutcome::Interrupt {
                    interrupts: vec![interrupt],
                },
                None,
                now_ms,
            );
            let mut fin_meta = base_meta.clone();
            if let Some(r) = receipt_opt {
                fin_meta.insert("executionReceipt".to_owned(), r.clone());
                fin_meta.insert("receipt".to_owned(), r);
            }
            fin.metadata = Some(fin_meta);
            events.push(fin);
            return sse_ok_response(&events);
        }
        if let Some(first_err) = resp.errors.first() {
            events.push(AgUiEvent::state_snapshot(
                json!({
                    "generation": ctx.snapshot.generation,
                    "resumedInterruptId": task_id,
                    "decision": if approve { "approve" } else { "deny" },
                    "errors": resp.errors,
                }),
                now_ms,
            ));
            events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));
            let run_err_msg = render_run_error_message(
                ctx,
                Some(&decide_req),
                &resp,
                first_err,
                self.config.spotlight,
                self.config.spotlight_t1,
                &self.limits,
            );
            events.push(AgUiEvent::run_error(
                run_err_msg,
                format!("{:?}", first_err.code()),
                now_ms,
            ));
            return sse_ok_response(&events);
        }
        let spotlight_text = render_response_text(
            ctx,
            Some(&decide_req),
            &resp,
            self.config.spotlight,
            self.config.spotlight_t1,
            &self.limits,
        );
        let mut tcr = AgUiEvent::tool_call_result(
            format!("tmsg_{run_id}"),
            &tool_call_id,
            spotlight_text.clone(),
            now_ms,
        );
        if let Some(ref r) = receipt_opt {
            let mut tcr_meta = Map::new();
            tcr_meta.insert("executionReceipt".to_owned(), r.clone());
            tcr_meta.insert("receipt".to_owned(), r.clone());
            tcr.metadata = Some(tcr_meta);
        }
        events.push(tcr);
        if let Some(ref r) = receipt_opt {
            events.push(AgUiEvent::custom("executionReceipt", r.clone(), now_ms));
        }

        let mut next_state = match &input.state {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        next_state.insert("generation".to_owned(), json!(ctx.snapshot.generation));
        next_state.insert("resumedInterruptId".to_owned(), json!(task_id));
        next_state.insert(
            "decision".to_owned(),
            json!(if approve { "approved" } else { "denied" }),
        );
        if !approve {
            next_state.insert("executed".to_owned(), json!(false));
        }
        if let Some(data) = &resp.data {
            next_state.insert("lastData".to_owned(), data.clone());
        }
        events.push(AgUiEvent::state_snapshot(Value::Object(next_state), now_ms));
        push_text_message(&mut events, message_id, &spotlight_text, now_ms);
        events.push(AgUiEvent::step_finished("gap.interrupt_resume", now_ms));

        let result_val = if approve {
            resp.data.clone()
        } else {
            Some(json!({ "status": "cancelled_by_user", "data": resp.data }))
        };
        let mut fin =
            AgUiEvent::run_finished(thread_id, run_id, RunOutcome::Success, result_val, now_ms);
        let mut fin_meta = base_meta.clone();
        fin_meta.insert("errorCount".to_owned(), json!(resp.errors.len()));
        if let Some(r) = receipt_opt {
            fin_meta.insert("executionReceipt".to_owned(), r.clone());
            fin_meta.insert("receipt".to_owned(), r);
        }
        fin.metadata = Some(fin_meta);
        events.push(fin);
        sse_ok_response(&events)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_discovery_run(
        &self,
        ctx: &RequestContext,
        discovery: &Arc<dyn DiscoveryService>,
        intent: &str,
        thread_id: &str,
        run_id: &str,
        message_id: &str,
        now_ms: Option<u64>,
        base_meta: &Map<String, Value>,
        mut events: Vec<AgUiEvent>,
    ) -> HttpExchangeResponse {
        events.push(AgUiEvent::step_started("gap.discover", now_ms));
        let tool_call_id = format!("tc_{run_id}");
        events.push(AgUiEvent::tool_call_start(
            &tool_call_id,
            "gap_search",
            Some(message_id.to_owned()),
            now_ms,
        ));
        events.push(AgUiEvent::tool_call_args(
            &tool_call_id,
            json!({ "query": intent, "limit": 5 }).to_string(),
            now_ms,
        ));
        events.push(AgUiEvent::tool_call_end(&tool_call_id, now_ms));

        let dreq = DiscoveryRequest {
            intent: intent.to_owned(),
            top_k: 5,
            scopes: ctx.principal.scopes.iter().cloned().collect(),
        };
        match discovery.resolve(ctx, dreq).await {
            Ok(res) => {
                let rendered = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned());
                let safe_rendered = if self.config.spotlight {
                    format!(
                        "<gap:untrusted source=\"discovery/{}\">{}</gap:untrusted>",
                        escape_spotlight_source_attr(&res.router),
                        escape_untrusted_tags(&rendered)
                    )
                } else {
                    rendered
                };
                events.push(AgUiEvent::tool_call_result(
                    format!("tmsg_{run_id}"),
                    &tool_call_id,
                    safe_rendered.clone(),
                    now_ms,
                ));
                events.push(AgUiEvent::state_snapshot(
                    json!({
                        "generation": ctx.snapshot.generation,
                        "router": res.router,
                        "outcome": res.outcome,
                        "candidates": res.candidates,
                    }),
                    now_ms,
                ));
                push_text_message(&mut events, message_id, &safe_rendered, now_ms);
                events.push(AgUiEvent::step_finished("gap.discover", now_ms));
                let mut fin = AgUiEvent::run_finished(
                    thread_id,
                    run_id,
                    RunOutcome::Success,
                    serde_json::to_value(&res).ok(),
                    now_ms,
                );
                fin.metadata = Some(base_meta.clone());
                events.push(fin);
                sse_ok_response(&events)
            }
            Err(err) => {
                let scrubbed_err = self.redact_gap_error(&err);
                let run_err_msg = render_single_run_error_message(
                    ctx,
                    &scrubbed_err,
                    self.config.spotlight,
                    self.config.spotlight_t1,
                );
                events.push(AgUiEvent::run_error(
                    run_err_msg,
                    format!("{:?}", scrubbed_err.code()),
                    now_ms,
                ));
                events.push(AgUiEvent::step_finished("gap.discover", now_ms));
                sse_ok_response(&events)
            }
        }
    }
}

impl HttpModule for AgUiFacade {
    fn module_name(&self) -> &'static str {
        "ag-ui"
    }

    fn mount_prefixes(&self) -> &'static [&'static str] {
        &["/ag-ui"]
    }

    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: HttpExchangeRequest,
    ) -> BoxFuture<'a, GapResult<HttpExchangeResponse>> {
        Box::pin(async move {
            let method = req.method.to_ascii_uppercase();
            if method == "GET" && req.path == CAPABILITIES_PATH {
                return self.capabilities_response();
            }
            if method == "POST" && (req.path == "/ag-ui" || req.path == "/ag-ui/run") {
                return Ok(self.handle_post(ctx, &req).await);
            }
            Ok(HttpExchangeResponse {
                status: 405,
                headers: vec![("allow".to_owned(), "GET, POST".to_owned())],
                body: b"method not allowed for AG-UI endpoint".to_vec(),
            })
        })
    }
}

fn push_text_message(
    events: &mut Vec<AgUiEvent>,
    message_id: &str,
    content: &str,
    timestamp: Option<u64>,
) {
    events.push(AgUiEvent::text_message_start(
        message_id,
        "assistant",
        timestamp,
    ));
    events.push(AgUiEvent::text_message_content(
        message_id, content, timestamp,
    ));
    events.push(AgUiEvent::text_message_end(message_id, timestamp));
}

fn inject_approval_extension(req: &mut GraphqlRequest, resume: &InterruptResume) {
    let mut approval = Map::new();
    approval.insert("interruptId".to_owned(), json!(resume.interrupt_id));
    approval.insert("approved".to_owned(), json!(true));
    if let Value::Object(payload_map) = &resume.payload {
        for key in [
            "approvalProof",
            "approvalProofs",
            "approvalId",
            "decidedBy",
            "decidedAt",
            "decided_at",
            "signature",
            "idempotencyKey",
            "idempotency_key",
        ] {
            if let Some(val) = payload_map.get(key) {
                approval.insert(key.to_owned(), val.clone());
            }
        }
    }
    if !resume.payload.is_null() {
        approval.insert("payload".to_owned(), resume.payload.clone());
    }
    let gap_ext = req
        .extensions
        .entry("gap".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(map) = gap_ext {
        map.insert("approval".to_owned(), Value::Object(approval));
    }
}

fn detect_approval_interrupt(resp: &GraphqlResponse, run_id: &str) -> Option<AgUiInterrupt> {
    if let Some(err) = resp
        .errors
        .iter()
        .find(|e| e.code() == ErrorCode::ApprovalRequired || e.code() == ErrorCode::AuthRequired)
    {
        return Some(AgUiInterrupt {
            id: format!("int_{run_id}"),
            reason: if err.code() == ErrorCode::ApprovalRequired {
                "approval_required".to_owned()
            } else {
                "auth_required".to_owned()
            },
            payload: json!({
                "message": err.message(),
                "code": err.code(),
                "extensions": err.extensions,
            }),
        });
    }
    if let Some(gap_data) = resp
        .data
        .as_ref()
        .and_then(|d| d.get("gap"))
        .and_then(Value::as_object)
    {
        for field_key in ["runPipeline", "submitTask", "decideApproval"] {
            if let Some(node) = gap_data.get(field_key).and_then(Value::as_object)
                && node.get("state").and_then(Value::as_str) == Some("INPUT_REQUIRED")
            {
                let int_id = node
                    .get("taskId")
                    .or_else(|| node.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("int_{run_id}"));
                return Some(AgUiInterrupt {
                    id: int_id,
                    reason: "input_required".to_owned(),
                    payload: Value::Object(node.clone()),
                });
            }
        }
    }
    if let Some(status) = resp
        .extensions
        .get("gap")
        .and_then(|g| g.get("taskState"))
        .and_then(Value::as_str)
        && status == "INPUT_REQUIRED"
    {
        return Some(AgUiInterrupt {
            id: format!("int_{run_id}"),
            reason: "input_required".to_owned(),
            payload: resp.extensions.get("gap").cloned().unwrap_or(Value::Null),
        });
    }
    None
}

fn should_spotlight(trust: TrustTier, spotlight: bool, spotlight_t1: bool) -> bool {
    if !spotlight {
        return false;
    }
    match trust {
        TrustTier::T2 => true,
        TrustTier::T1 => spotlight_t1,
        TrustTier::T0 => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AliasCandidate {
    type_conditions: Vec<String>,
    field_name: String,
}

type AliasMap = HashMap<String, Vec<AliasCandidate>>;

fn collect_agui_aliases<'a>(
    selections: &'a [Selection],
    prefix: &str,
    active_type_conds: &[String],
    fragments: &HashMap<&'a str, &'a ast::FragmentDefinition>,
    visiting: &mut HashSet<&'a str>,
    visited: &mut HashSet<(String, Vec<String>, &'a str)>,
    out: &mut AliasMap,
) {
    for sel in selections {
        match sel {
            Selection::Field(field) => {
                let response_key = field
                    .alias
                    .as_ref()
                    .map_or(field.name.as_str(), |a| a.as_str());
                let path = if prefix.is_empty() {
                    response_key.to_owned()
                } else {
                    format!("{prefix}.{response_key}")
                };
                let cand = AliasCandidate {
                    type_conditions: active_type_conds.to_vec(),
                    field_name: field.name.as_str().to_owned(),
                };
                let entry = out.entry(path.clone()).or_default();
                if !entry.contains(&cand) {
                    entry.push(cand);
                }
                if !field.selection_set.is_empty() {
                    collect_agui_aliases(
                        &field.selection_set,
                        &path,
                        &[],
                        fragments,
                        visiting,
                        visited,
                        out,
                    );
                }
            }
            Selection::InlineFragment(inline) => {
                let mut next_conds = active_type_conds.to_vec();
                if let Some(cond) = &inline.type_condition {
                    let cond_str = cond.as_str().to_owned();
                    if !next_conds.contains(&cond_str) {
                        next_conds.push(cond_str);
                    }
                }
                collect_agui_aliases(
                    &inline.selection_set,
                    prefix,
                    &next_conds,
                    fragments,
                    visiting,
                    visited,
                    out,
                );
            }
            Selection::FragmentSpread(spread) => {
                let fname = spread.fragment_name.as_str();
                if visiting.insert(fname) {
                    if visited.insert((prefix.to_owned(), active_type_conds.to_vec(), fname))
                        && let Some(frag) = fragments.get(fname)
                    {
                        let mut next_conds = active_type_conds.to_vec();
                        let cond_str = frag.type_condition.as_str().to_owned();
                        if !next_conds.contains(&cond_str) {
                            next_conds.push(cond_str);
                        }
                        collect_agui_aliases(
                            &frag.selection_set,
                            prefix,
                            &next_conds,
                            fragments,
                            visiting,
                            visited,
                            out,
                        );
                    }
                    visiting.remove(fname);
                }
            }
        }
    }
}

fn extract_root_type_and_aliases(
    gql_req: Option<&GraphqlRequest>,
    limits: &gap_core::config::LimitsConfig,
) -> (&'static str, AliasMap) {
    let Some(req) = gql_req else {
        return ("Query", HashMap::new());
    };
    let Some(query_str) = req.query.as_deref() else {
        return ("Query", HashMap::new());
    };
    let Ok(doc) = gap_ql::parse_executable_ast(query_str, "agui") else {
        return ("Query", HashMap::new());
    };
    if gap_ql::check_ast_with_vars_pre_validation_limits_at_depth(
        &doc,
        Some(&req.variables),
        limits,
        1,
    )
    .is_err()
    {
        return ("Query", HashMap::new());
    }
    let mut fragments: HashMap<&str, &ast::FragmentDefinition> = HashMap::new();
    let mut ops: Vec<&ast::OperationDefinition> = Vec::new();
    for def in &doc.definitions {
        match def {
            Definition::FragmentDefinition(f) => {
                fragments.insert(f.name.as_str(), f);
            }
            Definition::OperationDefinition(op) => {
                ops.push(op);
            }
            _ => {}
        }
    }
    let selected = if let Some(target) = req.operation_name.as_deref() {
        ops.into_iter()
            .find(|op| op.name.as_ref().map(|n| n.as_str()) == Some(target))
    } else if ops.len() == 1 {
        ops.into_iter().next()
    } else {
        None
    };
    let Some(op) = selected else {
        return ("Query", HashMap::new());
    };
    let root_ty = match op.operation_type {
        OperationType::Query => "Query",
        OperationType::Mutation => "Mutation",
        OperationType::Subscription => "Subscription",
    };
    let mut aliases = HashMap::new();
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    collect_agui_aliases(
        &op.selection_set,
        "",
        &[],
        &fragments,
        &mut visiting,
        &mut visited,
        &mut aliases,
    );
    (root_ty, aliases)
}

fn type_matches_runtime(snapshot: &Snapshot, runtime_ty: &str, type_cond: &str) -> bool {
    if runtime_ty == type_cond {
        return true;
    }
    match snapshot.schema.types.get(type_cond) {
        Some(ExtendedType::Interface(_)) => {
            let mut queue: Vec<&str> = match snapshot.schema.types.get(runtime_ty) {
                Some(ExtendedType::Object(obj)) => obj
                    .implements_interfaces
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                Some(ExtendedType::Interface(iface)) => iface
                    .implements_interfaces
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                _ => return false,
            };
            let mut seen = HashSet::new();
            while let Some(iface_name) = queue.pop() {
                if iface_name == type_cond {
                    return true;
                }
                if seen.insert(iface_name)
                    && let Some(ExtendedType::Interface(iface)) =
                        snapshot.schema.types.get(iface_name)
                {
                    for parent_iface in &iface.implements_interfaces {
                        queue.push(parent_iface.name.as_str());
                    }
                }
            }
            false
        }
        Some(ExtendedType::Union(u)) => u.members.iter().any(|m| m.name.as_str() == runtime_ty),
        _ => false,
    }
}

fn matching_schema_fields_for_type(
    snapshot: &Snapshot,
    runtime_ty: &str,
    alias_to_field: &AliasMap,
    alias_path: &str,
    response_key: &str,
) -> Vec<String> {
    let Some(cands) = alias_to_field.get(alias_path) else {
        return vec![response_key.to_owned()];
    };
    if cands.is_empty() {
        return vec![response_key.to_owned()];
    }
    let mut out = Vec::new();
    for cand in cands {
        if cand
            .type_conditions
            .iter()
            .all(|tc| type_matches_runtime(snapshot, runtime_ty, tc))
            && !out.contains(&cand.field_name)
        {
            out.push(cand.field_name.clone());
        }
    }
    out
}

fn schema_field_child_types(
    snapshot: &Snapshot,
    parent_type: &str,
    field_name: &str,
) -> Vec<String> {
    let Some(ty) = snapshot.schema.types.get(parent_type) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push_unique = |name: String| {
        if !out.contains(&name) {
            out.push(name);
        }
    };
    match ty {
        ExtendedType::Object(obj) => {
            if let Some(c) = obj.fields.get(field_name) {
                push_unique(c.ty.inner_named_type().as_str().to_owned());
            }
        }
        ExtendedType::Interface(iface) => {
            if let Some(fd) = iface.fields.get(field_name) {
                push_unique(fd.ty.inner_named_type().as_str().to_owned());
            }
            for ext in snapshot.schema.types.values() {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| i.name.as_str() == parent_type)
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    push_unique(fd.ty.inner_named_type().as_str().to_owned());
                }
            }
        }
        ExtendedType::Union(u) => {
            for member in &u.members {
                if let Some(ExtendedType::Object(obj)) =
                    snapshot.schema.types.get(member.name.as_str())
                    && let Some(fd) = obj.fields.get(field_name)
                {
                    push_unique(fd.ty.inner_named_type().as_str().to_owned());
                }
            }
        }
        _ => {}
    }
    out
}

fn expand_abstract_types(snapshot: &Snapshot, ty_name: &str) -> Vec<String> {
    match snapshot.schema.types.get(ty_name) {
        Some(ExtendedType::Union(u)) => {
            let mut out = Vec::with_capacity(u.members.len());
            for member in &u.members {
                let name = member.name.as_str().to_owned();
                if !out.contains(&name) {
                    out.push(name);
                }
            }
            out
        }
        Some(ExtendedType::Interface(_)) => {
            let mut out = vec![ty_name.to_owned()];
            let mut matching_ifaces = vec![ty_name.to_owned()];
            let mut idx = 0_usize;
            while idx < matching_ifaces.len() {
                let cur_iface = matching_ifaces[idx].clone();
                idx += 1;
                for (name, ext) in &snapshot.schema.types {
                    if let ExtendedType::Interface(sub_iface) = ext
                        && sub_iface
                            .implements_interfaces
                            .iter()
                            .any(|i| i.name.as_str() == cur_iface)
                    {
                        let s = name.as_str().to_owned();
                        if !matching_ifaces.contains(&s) {
                            matching_ifaces.push(s.clone());
                            if !out.contains(&s) {
                                out.push(s);
                            }
                        }
                    }
                }
            }
            for (name, ext) in &snapshot.schema.types {
                if let ExtendedType::Object(obj) = ext
                    && obj
                        .implements_interfaces
                        .iter()
                        .any(|i| matching_ifaces.iter().any(|mi| mi == i.name.as_str()))
                {
                    let s = name.as_str().to_owned();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            out
        }
        _ => vec![ty_name.to_owned()],
    }
}

fn candidate_object_types(
    snapshot: &Snapshot,
    parent_type: &str,
    obj: &Map<String, Value>,
    alias_prefix: &str,
    alias_to_field: &AliasMap,
) -> Vec<String> {
    if let Some(tn) = find_all_aliased_fields(obj, alias_prefix, alias_to_field, "__typename")
        .into_iter()
        .find_map(|(_, tn_val)| tn_val.as_str())
        && snapshot.schema.types.contains_key(tn)
        && type_matches_runtime(snapshot, tn, parent_type)
    {
        return vec![tn.to_owned()];
    }
    match snapshot.schema.types.get(parent_type) {
        Some(ExtendedType::Union(u)) => u
            .members
            .iter()
            .map(|m| m.name.as_str().to_owned())
            .collect(),
        Some(ExtendedType::Interface(_)) => {
            let mut out = vec![parent_type.to_owned()];
            for (ty_name, ext) in &snapshot.schema.types {
                if let ExtendedType::Object(o) = ext
                    && o.implements_interfaces
                        .iter()
                        .any(|i| i.name.as_str() == parent_type)
                {
                    out.push(ty_name.as_str().to_owned());
                }
            }
            out
        }
        _ => vec![parent_type.to_owned()],
    }
}

struct AgUiSpotlightCtx<'a> {
    snapshot: &'a Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    alias_to_field: &'a AliasMap,
}

fn resolve_field_branch_trust(
    snapshot: &Snapshot,
    parent_type: &str,
    schema_field: &str,
) -> Option<(String, String, TrustTier)> {
    if let Some(edge) = snapshot.joins.lookup(parent_type, schema_field) {
        let rhs_branch_id = edge.target_operation.branch();
        if let Some(bd) = snapshot.branches.values().find(|bd| bd.id == rhs_branch_id) {
            return Some((
                bd.id.as_str().to_owned(),
                edge.target_operation.name().to_owned(),
                bd.trust,
            ));
        }
        return Some((
            rhs_branch_id.as_str().to_owned(),
            edge.target_operation.name().to_owned(),
            TrustTier::T2,
        ));
    }
    let coord = FieldCoordinate::new(parent_type, schema_field);
    if let Some(uid) = snapshot.ownership.owner(&coord)
        && let Some(branch) = snapshot.branches.get(&uid)
    {
        return Some((
            branch.id.as_str().to_owned(),
            schema_field.to_owned(),
            branch.trust,
        ));
    }
    if let Some(ExtendedType::Object(obj)) = snapshot.schema.types.get(parent_type) {
        let mut queue: Vec<&str> = obj
            .implements_interfaces
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        let mut seen = HashSet::new();
        while let Some(iface_name) = queue.pop() {
            if !seen.insert(iface_name) {
                continue;
            }
            if let Some(uid) = snapshot
                .ownership
                .owner(&FieldCoordinate::new(iface_name, schema_field))
                && let Some(branch) = snapshot.branches.get(&uid)
            {
                return Some((
                    branch.id.as_str().to_owned(),
                    schema_field.to_owned(),
                    branch.trust,
                ));
            }
            if let Some(ExtendedType::Interface(iface)) = snapshot.schema.types.get(iface_name) {
                for parent_iface in &iface.implements_interfaces {
                    queue.push(parent_iface.name.as_str());
                }
            }
        }
    }
    None
}

fn collect_wrapped_paths(
    sctx: &AgUiSpotlightCtx<'_>,
    parent_type: &str,
    alias_prefix: &str,
    render_prefix: &str,
    val: &Value,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    match val {
        Value::Object(map) => {
            let candidates = candidate_object_types(
                sctx.snapshot,
                parent_type,
                map,
                alias_prefix,
                sctx.alias_to_field,
            );
            for (k, v) in map {
                let alias_path = join_path(alias_prefix, k);
                let render_path = join_path(render_prefix, k);
                let mut best_trust: Option<(String, String, TrustTier)> = None;
                let mut child_types: Vec<String> = Vec::new();
                for ty in &candidates {
                    for schema_field in matching_schema_fields_for_type(
                        sctx.snapshot,
                        ty,
                        sctx.alias_to_field,
                        &alias_path,
                        k,
                    ) {
                        if schema_field == "__typename" {
                            continue;
                        }
                        if let Some(cand) =
                            resolve_field_branch_trust(sctx.snapshot, ty, &schema_field)
                            && best_trust
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                        {
                            best_trust = Some(cand);
                        }
                        for child_ty in schema_field_child_types(sctx.snapshot, ty, &schema_field) {
                            if !child_types.contains(&child_ty) {
                                child_types.push(child_ty);
                            }
                        }
                    }
                }
                if let Some((branch_id, op_name, trust)) = best_trust
                    && should_spotlight(trust, sctx.spotlight, sctx.spotlight_t1)
                {
                    let should_update = wrapped_paths
                        .get(&render_path)
                        .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
                    if should_update {
                        wrapped_paths.insert(render_path, (branch_id, op_name, trust));
                    }
                    continue;
                }
                for child_ty in child_types {
                    collect_wrapped_paths(
                        sctx,
                        &child_ty,
                        &alias_path,
                        &render_path,
                        v,
                        wrapped_paths,
                    );
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let item_render = format!("{render_prefix}[{idx}]");
                collect_wrapped_paths(
                    sctx,
                    parent_type,
                    alias_prefix,
                    &item_render,
                    item,
                    wrapped_paths,
                );
            }
        }
        _ => {}
    }
}

fn render_spotlight_value(
    val: &Value,
    path: &str,
    wrapped_paths: &HashMap<String, (String, String, TrustTier)>,
) -> String {
    if let Some((branch_id, schema_field, _)) = wrapped_paths.get(path) {
        let val_json = serde_json::to_string(val).unwrap_or_else(|_| "null".to_owned());
        let escaped = escape_untrusted_tags(&val_json);
        let source = if schema_field.is_empty() {
            branch_id.clone()
        } else {
            format!("{branch_id}/{schema_field}")
        };
        return format!(
            "<gap:untrusted source=\"{}\">{escaped}</gap:untrusted>",
            escape_spotlight_source_attr(&source)
        );
    }
    match val {
        Value::Object(map) => {
            let mut parts = Vec::with_capacity(map.len());
            for (k, v) in map {
                let key_json = escape_untrusted_tags(
                    &serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned()),
                );
                let next_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let rendered = render_spotlight_value(v, &next_path, wrapped_paths);
                parts.push(format!("{key_json}:{rendered}"));
            }
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let rendered: Vec<String> = items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let indexed = format!("{path}[{idx}]");
                    let dot_prefix = format!("{indexed}.");
                    let bracket_prefix = format!("{indexed}[");
                    let use_indexed = wrapped_paths.contains_key(&indexed)
                        || wrapped_paths
                            .keys()
                            .any(|k| k.starts_with(&dot_prefix) || k.starts_with(&bracket_prefix));
                    let child_path = if use_indexed { indexed.as_str() } else { path };
                    render_spotlight_value(item, child_path, wrapped_paths)
                })
                .collect();
            format!("[{}]", rendered.join(","))
        }
        other => escape_untrusted_tags(
            &serde_json::to_string(other).unwrap_or_else(|_| "null".to_owned()),
        ),
    }
}

fn trust_rank(trust: TrustTier) -> u8 {
    match trust {
        TrustTier::T0 => 0,
        TrustTier::T1 => 1,
        TrustTier::T2 => 2,
    }
}

fn parse_trust_str(raw: &str) -> TrustTier {
    match raw {
        "T2" => TrustTier::T2,
        "T1" => TrustTier::T1,
        _ => TrustTier::T0,
    }
}

struct StepProvenanceIndex {
    by_id: HashMap<String, (String, String, TrustTier)>,
    ordered: Vec<(String, String, TrustTier)>,
}

fn join_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

fn extract_step_provenance(extensions: &Map<String, Value>) -> StepProvenanceIndex {
    let mut by_id: HashMap<String, (String, String, TrustTier)> = HashMap::new();
    let mut ordered_ids: Vec<String> = Vec::new();
    let prov_val = extensions.get("gap").and_then(|g| g.get("provenance"));
    let Some(items) = prov_val.and_then(Value::as_array).or_else(|| {
        prov_val
            .and_then(|p| p.get("steps"))
            .and_then(Value::as_array)
    }) else {
        return StepProvenanceIndex {
            by_id,
            ordered: Vec::new(),
        };
    };
    for item in items {
        let Some(step_id) = item.get("stepId").and_then(Value::as_str) else {
            continue;
        };
        let Some(branch) = item.get("branch").and_then(Value::as_str) else {
            continue;
        };
        let operation = item
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or(branch);
        let trust = item
            .get("trust")
            .and_then(Value::as_str)
            .map_or(TrustTier::T0, parse_trust_str);
        if !by_id.contains_key(step_id) {
            ordered_ids.push(step_id.to_owned());
        }
        let replace = by_id
            .get(step_id)
            .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
        if replace {
            by_id.insert(
                step_id.to_owned(),
                (branch.to_owned(), operation.to_owned(), trust),
            );
        }
    }
    let ordered = ordered_ids
        .into_iter()
        .filter_map(|id| by_id.get(&id).cloned())
        .collect();
    StepProvenanceIndex { by_id, ordered }
}

fn infer_payload_provenance_from_snapshot(
    snapshot: &Snapshot,
    payload: &Value,
) -> Option<(String, String, TrustTier)> {
    match payload {
        Value::Object(map) => {
            let mut best: Option<(String, String, TrustTier)> = None;
            for k in map.keys() {
                for parent_ty in ["Query", "Mutation"] {
                    let coord = FieldCoordinate::new(parent_ty, k.as_str());
                    if let Some(uid) = snapshot.ownership.owner(&coord)
                        && let Some(branch) = snapshot.branches.get(&uid)
                        && best
                            .as_ref()
                            .is_none_or(|(_, _, prev)| trust_rank(branch.trust) > trust_rank(*prev))
                    {
                        best = Some((branch.id.as_str().to_owned(), k.clone(), branch.trust));
                    }
                }
            }
            best
        }
        Value::Array(items) => {
            let mut best: Option<(String, String, TrustTier)> = None;
            for item in items {
                if let Some(cand) = infer_payload_provenance_from_snapshot(snapshot, item)
                    && best
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                {
                    best = Some(cand);
                }
            }
            best
        }
        _ => None,
    }
}

fn find_all_aliased_fields<'a>(
    obj: &'a Map<String, Value>,
    alias_prefix: &str,
    alias_to_field: &AliasMap,
    target: &str,
) -> Vec<(&'a str, &'a Value)> {
    let mut matches = Vec::new();
    for (k, v) in obj {
        let path = join_path(alias_prefix, k);
        let matched = match alias_to_field.get(&path) {
            Some(cands) if !cands.is_empty() => {
                if target == "__typename" {
                    cands.iter().all(|c| c.field_name == "__typename")
                } else {
                    cands.iter().any(|c| c.field_name == target)
                }
            }
            _ => k == target,
        };
        if matched {
            matches.push((k.as_str(), v));
        }
    }
    matches
}

fn highest_untrusted_step_provenance(
    spotlight: bool,
    spotlight_t1: bool,
    step_prov_by_id: &HashMap<String, (String, String, TrustTier)>,
) -> Option<(String, String, TrustTier)> {
    let mut best: Option<(String, String, TrustTier)> = None;
    for entry in step_prov_by_id.values() {
        if should_spotlight(entry.2, spotlight, spotlight_t1)
            && best
                .as_ref()
                .is_none_or(|(_, _, prev)| trust_rank(entry.2) > trust_rank(*prev))
        {
            best = Some(entry.clone());
        }
    }
    best
}

fn error_obj_possibly_from_branch(obj: &Map<String, Value>) -> bool {
    let code = obj.get("code").and_then(Value::as_str).or_else(|| {
        obj.get("extensions")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
    });
    is_error_possibly_from_branch(code)
}

fn payload_has_branch_error_code(payload: &Value) -> bool {
    match payload {
        Value::Object(obj) => error_obj_possibly_from_branch(obj),
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_object().is_some_and(error_obj_possibly_from_branch)),
        _ => false,
    }
}

fn step_error_item_matches_top(eo: &Map<String, Value>, top_err: &Value) -> bool {
    let Some(item_msg) = eo.get("message").and_then(Value::as_str) else {
        return false;
    };
    let Some(top_msg) = top_err.get("message").and_then(Value::as_str) else {
        return false;
    };
    if item_msg != top_msg {
        return false;
    }
    let item_code = eo.get("code").and_then(Value::as_str).or_else(|| {
        eo.get("extensions")
            .and_then(|ex| ex.get("code"))
            .and_then(Value::as_str)
    });
    let top_code = top_err.pointer("/extensions/code").and_then(Value::as_str);
    item_code.is_none() || top_code.is_none() || item_code == top_code
}

fn step_status_omission(
    step_obj: &Map<String, Value>,
    steps_alias_path: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool) {
    let mut has_status_or_state = false;
    let mut is_omitted = false;
    for field in ["status", "state"] {
        for (_, sv) in find_all_aliased_fields(step_obj, steps_alias_path, alias_to_field, field) {
            if let Some(s) = sv.as_str() {
                has_status_or_state = true;
                if matches!(s, "SKIPPED" | "CANCELED" | "CANCELLED" | "REJECTED") {
                    is_omitted = true;
                }
            }
        }
    }
    (has_status_or_state, is_omitted)
}

fn build_non_skipped_step_index_map(
    steps: &[Value],
    steps_alias_path: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool, Vec<Option<usize>>, usize) {
    let mut all_have_status_or_state = !steps.is_empty();
    let mut any_omitted = false;
    let mut non_skipped_indices: Vec<Option<usize>> = Vec::with_capacity(steps.len());
    let mut non_skipped_count = 0usize;
    for step in steps {
        let Some(step_obj) = step.as_object() else {
            all_have_status_or_state = false;
            non_skipped_indices.push(Some(non_skipped_count));
            non_skipped_count += 1;
            continue;
        };
        let (has_status, is_omitted) =
            step_status_omission(step_obj, steps_alias_path, alias_to_field);
        if !has_status {
            all_have_status_or_state = false;
        }
        if is_omitted {
            any_omitted = true;
            non_skipped_indices.push(None);
        } else {
            non_skipped_indices.push(Some(non_skipped_count));
            non_skipped_count += 1;
        }
    }
    (
        all_have_status_or_state,
        any_omitted,
        non_skipped_indices,
        non_skipped_count,
    )
}

fn lookup_steps_array_at_path<'a>(
    data_val: Option<&'a Value>,
    path_arr: &[Value],
    steps_seg_idx: usize,
) -> Option<(&'a [Value], String, bool)> {
    let mut cur = data_val?;
    let mut alias_path = String::new();
    let mut multi_node_array = false;
    for item in path_arr.iter().take(steps_seg_idx + 1) {
        match item {
            Value::String(seg) => {
                alias_path = join_path(&alias_path, seg);
                cur = cur.as_object()?.get(seg.as_str())?;
            }
            Value::Number(n) => {
                let idx = usize::try_from(n.as_u64()?).ok()?;
                let arr = cur.as_array()?;
                if arr.len() > 1 {
                    multi_node_array = true;
                }
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    cur.as_array()
        .map(|steps| (steps.as_slice(), alias_path, multi_node_array))
}

fn resolve_gap_step_provenance_at_index(
    data_val: Option<&Value>,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    path_arr: &[Value],
    steps_seg_idx: usize,
    step_idx: usize,
) -> Option<(String, String, TrustTier)> {
    let (steps, steps_alias_path, multi_node_array) =
        lookup_steps_array_at_path(data_val, path_arr, steps_seg_idx)?;
    let step_obj = steps.get(step_idx).and_then(Value::as_object)?;
    let step_id = find_all_aliased_fields(step_obj, &steps_alias_path, alias_to_field, "id")
        .into_iter()
        .find_map(|(_, v)| v.as_str());
    if let Some(id) = step_id {
        return step_prov.by_id.get(id).cloned();
    }
    if multi_node_array {
        return None;
    }
    let (all_have_status_or_state, any_omitted, non_skipped_indices, non_skipped_count) =
        build_non_skipped_step_index_map(steps, &steps_alias_path, alias_to_field);
    if !any_omitted && step_prov.ordered.len() == steps.len() {
        return step_prov.ordered.get(step_idx).cloned();
    }
    if all_have_status_or_state && non_skipped_count == step_prov.ordered.len() {
        return non_skipped_indices
            .get(step_idx)
            .copied()
            .flatten()
            .and_then(|ord_idx| step_prov.ordered.get(ord_idx).cloned());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_step_error_payload_provenance(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    has_query: bool,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    payload: &Value,
) -> Option<(String, String, TrustTier)> {
    let items: Vec<&Map<String, Value>> = match payload {
        Value::Object(obj) => vec![obj],
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        _ => return None,
    };
    if items.is_empty() {
        return None;
    }
    let mut best: Option<(String, String, TrustTier)> = None;
    let mut resolved_any = false;
    let mut all_resolved = true;
    for eo in items {
        let mut item_resolved = false;
        if let Some(errs) = top_errors {
            for top_err in errs {
                if !step_error_item_matches_top(eo, top_err) {
                    continue;
                }
                let Some(path_arr) = top_err.get("path").and_then(Value::as_array) else {
                    continue;
                };
                if path_arr.is_empty() {
                    continue;
                }
                let mut top_resolved = false;
                for candidate_root in ["Query", "Mutation"] {
                    match resolve_error_path_trust(
                        snapshot,
                        spotlight,
                        spotlight_t1,
                        has_query,
                        candidate_root,
                        alias_to_field,
                        step_prov,
                        data_val,
                        path_arr,
                    ) {
                        PathTrustOutcome::Untrusted(b, op, t) => {
                            top_resolved = true;
                            item_resolved = true;
                            resolved_any = true;
                            if best
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(t) > trust_rank(*prev))
                            {
                                best = Some((b, op, t));
                            }
                            break;
                        }
                        PathTrustOutcome::Safe => {
                            top_resolved = true;
                            item_resolved = true;
                        }
                        PathTrustOutcome::Unresolved => {}
                    }
                }
                if top_resolved && best.is_none() {
                    resolved_any = true;
                    let safe_info = path_arr
                        .first()
                        .and_then(Value::as_str)
                        .and_then(|seg| step_prov.by_id.get(seg).cloned())
                        .unwrap_or_else(|| (String::new(), String::new(), TrustTier::T0));
                    best = Some(safe_info);
                }
            }
        }
        if !item_resolved {
            let eo_code = eo.get("code").and_then(Value::as_str).or_else(|| {
                eo.get("extensions")
                    .and_then(|ex| ex.get("code"))
                    .and_then(Value::as_str)
            });
            if eo_code.is_some_and(|c| !is_error_possibly_from_branch(Some(c)))
                && let Some(msg) = eo.get("message").and_then(Value::as_str)
            {
                let mut matched_id: Option<(String, String, TrustTier)> = None;
                let mut multi = false;
                for (sid, info) in &step_prov.by_id {
                    let needle = format!("step `{sid}`");
                    if msg.contains(&needle) {
                        if matched_id.is_some() {
                            multi = true;
                            break;
                        }
                        matched_id = Some(info.clone());
                    }
                }
                if !multi && let Some(info) = matched_id {
                    item_resolved = true;
                    resolved_any = true;
                    if best
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(info.2) > trust_rank(*prev))
                    {
                        best = Some(info);
                    }
                }
            }
        }
        if !item_resolved {
            all_resolved = false;
        }
    }
    if best
        .as_ref()
        .is_some_and(|(_, _, t)| should_spotlight(*t, spotlight, spotlight_t1))
    {
        return best;
    }
    if resolved_any && all_resolved {
        best
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_steps_wrapped_paths(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    has_query: bool,
    alias_to_field: &AliasMap,
    steps_alias_path: &str,
    steps_render_path: &str,
    steps: &[Value],
    payload_keys: &[&str],
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    use_ordinal: bool,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    let (all_have_status_or_state, any_omitted, non_skipped_indices, non_skipped_count) =
        build_non_skipped_step_index_map(steps, steps_alias_path, alias_to_field);
    for (idx, step) in steps.iter().enumerate() {
        let Some(step_obj) = step.as_object() else {
            continue;
        };
        let step_id = find_all_aliased_fields(step_obj, steps_alias_path, alias_to_field, "id")
            .into_iter()
            .find_map(|(_, v)| v.as_str());
        for (k, payload) in step_obj {
            let field_alias_path = join_path(steps_alias_path, k);
            let matched_fields: Vec<&str> = match alias_to_field.get(&field_alias_path) {
                Some(cands) if !cands.is_empty() => cands
                    .iter()
                    .filter(|c| payload_keys.contains(&c.field_name.as_str()))
                    .map(|c| c.field_name.as_str())
                    .collect(),
                _ if payload_keys.contains(&k.as_str()) => vec![k.as_str()],
                _ => Vec::new(),
            };
            if matched_fields.is_empty() || payload.is_null() {
                continue;
            }
            let is_error_field = matched_fields
                .iter()
                .any(|f| matches!(*f, "error" | "errors"));
            if is_error_field && payload.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            let resolved = step_id
                .and_then(|id| step_prov.by_id.get(id).cloned())
                .or_else(|| infer_payload_provenance_from_snapshot(snapshot, payload))
                .or_else(|| {
                    if step_id.is_none() && is_error_field {
                        resolve_step_error_payload_provenance(
                            snapshot,
                            spotlight,
                            spotlight_t1,
                            has_query,
                            alias_to_field,
                            step_prov,
                            data_val,
                            top_errors,
                            payload,
                        )
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if step_id.is_none() {
                        if step_prov.by_id.len() == 1 {
                            step_prov.by_id.values().next().cloned()
                        } else if use_ordinal
                            && !any_omitted
                            && step_prov.ordered.len() == steps.len()
                        {
                            step_prov.ordered.get(idx).cloned()
                        } else if use_ordinal
                            && all_have_status_or_state
                            && non_skipped_count == step_prov.ordered.len()
                        {
                            non_skipped_indices
                                .get(idx)
                                .copied()
                                .flatten()
                                .and_then(|ord_idx| step_prov.ordered.get(ord_idx).cloned())
                        } else {
                            highest_untrusted_step_provenance(
                                spotlight,
                                spotlight_t1,
                                &step_prov.by_id,
                            )
                        }
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if is_error_field && payload_has_branch_error_code(payload) {
                        snapshot_untrusted_source(snapshot, spotlight, spotlight_t1)
                    } else {
                        None
                    }
                });
            let Some((branch, operation, trust)) = resolved else {
                continue;
            };
            if should_spotlight(trust, spotlight, spotlight_t1) {
                let path = format!("{steps_render_path}[{idx}].{k}");
                let should_update = wrapped_paths
                    .get(&path)
                    .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
                if should_update {
                    wrapped_paths.insert(path, (branch, operation, trust));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_artifacts_wrapped_paths(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    alias_to_field: &AliasMap,
    artifacts_alias_path: &str,
    artifacts_render_path: &str,
    artifacts: &[Value],
    step_prov_by_id: &HashMap<String, (String, String, TrustTier)>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    for (idx, art) in artifacts.iter().enumerate() {
        let Some(art_obj) = art.as_object() else {
            continue;
        };
        let is_vc_media =
            find_all_aliased_fields(art_obj, artifacts_alias_path, alias_to_field, "mediaType")
                .into_iter()
                .any(|(_, v)| v.as_str().is_some_and(is_vc_media_type));
        if is_vc_media {
            continue;
        }
        for (data_key, payload) in
            find_all_aliased_fields(art_obj, artifacts_alias_path, alias_to_field, "data")
        {
            if payload.is_null() || is_vc_artifact_payload(payload) {
                continue;
            }
            let resolved = infer_payload_provenance_from_snapshot(snapshot, payload)
                .filter(|(_, _, t)| should_spotlight(*t, spotlight, spotlight_t1))
                .or_else(|| {
                    highest_untrusted_step_provenance(spotlight, spotlight_t1, step_prov_by_id)
                });
            let Some((branch, operation, trust)) = resolved else {
                continue;
            };
            if should_spotlight(trust, spotlight, spotlight_t1) {
                let path = format!("{artifacts_render_path}[{idx}].{data_key}");
                let should_update = wrapped_paths
                    .get(&path)
                    .is_none_or(|(_, _, prev)| trust_rank(trust) > trust_rank(*prev));
                if should_update {
                    wrapped_paths.insert(path, (branch, operation, trust));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_task_object_wrapped_paths(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    has_query: bool,
    alias_to_field: &AliasMap,
    task_alias_path: &str,
    task_render_path: &str,
    task_obj: &Map<String, Value>,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    use_ordinal: bool,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    for (steps_key, steps_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "steps")
    {
        if let Some(steps) = steps_val.as_array() {
            collect_steps_wrapped_paths(
                snapshot,
                spotlight,
                spotlight_t1,
                has_query,
                alias_to_field,
                &join_path(task_alias_path, steps_key),
                &join_path(task_render_path, steps_key),
                steps,
                &["result", "data", "error", "errors"],
                step_prov,
                data_val,
                top_errors,
                use_ordinal,
                wrapped_paths,
            );
        }
    }
    for err_field in ["error", "errors"] {
        for (err_key, err_val) in
            find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, err_field)
        {
            if !err_val.is_null()
                && let Some((branch, operation, trust)) =
                    highest_untrusted_step_provenance(spotlight, spotlight_t1, &step_prov.by_id)
                        .or_else(|| {
                            if step_prov.by_id.is_empty() && payload_has_branch_error_code(err_val)
                            {
                                snapshot_untrusted_source(snapshot, spotlight, spotlight_t1)
                            } else {
                                None
                            }
                        })
                && should_spotlight(trust, spotlight, spotlight_t1)
            {
                let path = join_path(task_render_path, err_key);
                wrapped_paths.insert(path, (branch, operation, trust));
            }
        }
    }
    for (art_key, art_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "artifacts")
    {
        if let Some(artifacts) = art_val.as_array() {
            collect_artifacts_wrapped_paths(
                snapshot,
                spotlight,
                spotlight_t1,
                alias_to_field,
                &join_path(task_alias_path, art_key),
                &join_path(task_render_path, art_key),
                artifacts,
                &step_prov.by_id,
                wrapped_paths,
            );
        }
    }
    for (pr_key, pr_val) in
        find_all_aliased_fields(task_obj, task_alias_path, alias_to_field, "pipelineResult")
    {
        if let Some(pr_obj) = pr_val.as_object() {
            let pr_alias_path = join_path(task_alias_path, pr_key);
            let pr_render_path = join_path(task_render_path, pr_key);
            for (steps_key, steps_val) in
                find_all_aliased_fields(pr_obj, &pr_alias_path, alias_to_field, "steps")
            {
                if let Some(steps) = steps_val.as_array() {
                    collect_steps_wrapped_paths(
                        snapshot,
                        spotlight,
                        spotlight_t1,
                        has_query,
                        alias_to_field,
                        &join_path(&pr_alias_path, steps_key),
                        &join_path(&pr_render_path, steps_key),
                        steps,
                        &["data", "error", "errors"],
                        step_prov,
                        data_val,
                        top_errors,
                        use_ordinal,
                        wrapped_paths,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_gap_builtin_wrapped_paths(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    has_query: bool,
    alias_to_field: &AliasMap,
    gap_key: &str,
    gap_val: &Value,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    top_errors: Option<&[Value]>,
    wrapped_paths: &mut HashMap<String, (String, String, TrustTier)>,
) {
    let Some(gap_map) = gap_val.as_object() else {
        return;
    };
    for (sub_key, sub_val) in gap_map {
        let alias_path = join_path(gap_key, sub_key);
        let sub_fields: Vec<&str> = match alias_to_field.get(&alias_path) {
            Some(cands) if !cands.is_empty() => {
                cands.iter().map(|c| c.field_name.as_str()).collect()
            }
            _ => vec![sub_key.as_str()],
        };
        for sub_field in sub_fields {
            match sub_field {
                "pipeline" | "runPipeline" => {
                    if let Some(sub_obj) = sub_val.as_object() {
                        for (steps_key, steps_val) in
                            find_all_aliased_fields(sub_obj, &alias_path, alias_to_field, "steps")
                        {
                            if let Some(steps) = steps_val.as_array() {
                                let steps_path = format!("{alias_path}.{steps_key}");
                                collect_steps_wrapped_paths(
                                    snapshot,
                                    spotlight,
                                    spotlight_t1,
                                    has_query,
                                    alias_to_field,
                                    &steps_path,
                                    &steps_path,
                                    steps,
                                    &["data", "error", "errors"],
                                    step_prov,
                                    data_val,
                                    top_errors,
                                    true,
                                    wrapped_paths,
                                );
                            }
                        }
                    }
                }
                "submitTask" | "task" | "cancelTask" | "decideApproval" => {
                    if let Some(task_obj) = sub_val.as_object() {
                        collect_task_object_wrapped_paths(
                            snapshot,
                            spotlight,
                            spotlight_t1,
                            has_query,
                            alias_to_field,
                            &alias_path,
                            &alias_path,
                            task_obj,
                            step_prov,
                            data_val,
                            top_errors,
                            true,
                            wrapped_paths,
                        );
                    }
                }
                "tasks" => {
                    if let Some(conn_obj) = sub_val.as_object() {
                        for (nodes_key, nodes_val) in
                            find_all_aliased_fields(conn_obj, &alias_path, alias_to_field, "nodes")
                        {
                            if let Some(nodes) = nodes_val.as_array() {
                                let nodes_alias_path = format!("{alias_path}.{nodes_key}");
                                let single_node = nodes.len() == 1;
                                for (idx, node) in nodes.iter().enumerate() {
                                    if let Some(task_obj) = node.as_object() {
                                        collect_task_object_wrapped_paths(
                                            snapshot,
                                            spotlight,
                                            spotlight_t1,
                                            has_query,
                                            alias_to_field,
                                            &nodes_alias_path,
                                            &format!("{nodes_alias_path}[{idx}]"),
                                            task_obj,
                                            step_prov,
                                            data_val,
                                            top_errors,
                                            single_node,
                                            wrapped_paths,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_vc_media_type(mt: &str) -> bool {
    let lower = mt.trim().to_ascii_lowercase();
    let base = lower.split(';').next().unwrap_or("").trim();
    matches!(
        base,
        "application/vc+ld+json"
            | "application/vc+jwt"
            | "application/vc+sd-jwt"
            | "application/vc"
    )
}

fn decode_base64url_bytes(seg: &str) -> Option<Vec<u8>> {
    if seg.is_empty() {
        return None;
    }
    let unpadded = seg.trim_end_matches('=');
    let pad_len = seg.len() - unpadded.len();
    if pad_len > 2 || unpadded.is_empty() || (pad_len > 0 && !seg.len().is_multiple_of(4)) {
        return None;
    }
    if unpadded.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in unpadded.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn is_valid_b64url_sig(seg: &str) -> bool {
    let unpadded = seg.trim_end_matches('=');
    let pad_len = seg.len() - unpadded.len();
    if pad_len > 2 || (pad_len > 0 && !seg.len().is_multiple_of(4)) {
        return false;
    }
    unpadded
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn json_has_vc_markers(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if looks_like_vc_object(val) {
        return true;
    }
    let has_vc_type = match obj.get("type") {
        Some(Value::Array(arr)) => arr.iter().any(|v| {
            matches!(
                v.as_str(),
                Some("VerifiableCredential" | "GapExecutionReceipt")
            )
        }),
        Some(Value::String(s)) => {
            matches!(s.as_str(), "VerifiableCredential" | "GapExecutionReceipt")
        }
        _ => false,
    };
    if has_vc_type || obj.contains_key("verifiableCredential") || obj.contains_key("receiptVersion")
    {
        return true;
    }
    if let Some(vc) = obj.get("vc") {
        return json_has_vc_markers(vc);
    }
    false
}

fn looks_like_compact_jws_vc(val: &Value) -> bool {
    let Some(raw) = val.as_str() else {
        return false;
    };
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !is_valid_b64url_sig(sig_b64) {
        return false;
    }
    let Some(hdr_bytes) = decode_base64url_bytes(hdr_b64) else {
        return false;
    };
    let Ok(Value::Object(hdr_obj)) = serde_json::from_slice::<Value>(&hdr_bytes) else {
        return false;
    };
    if let Some(typ) = hdr_obj.get("typ").and_then(Value::as_str) {
        let lower = typ.trim().to_ascii_lowercase();
        let norm = lower.strip_prefix("application/").unwrap_or(&lower);
        if matches!(norm, "vc+jwt" | "vc+ld+json+jwt" | "vc+sd-jwt") {
            return true;
        }
    }
    let Some(pay_bytes) = decode_base64url_bytes(pay_b64) else {
        return false;
    };
    let Ok(pay_val) = serde_json::from_slice::<Value>(&pay_bytes) else {
        return false;
    };
    json_has_vc_markers(&pay_val)
}

const MAX_VC_SCAN_DEPTH: usize = 32;

fn is_vc_artifact_payload(val: &Value) -> bool {
    enum Node<'a> {
        Borrowed(&'a Value),
        Owned(Value),
    }

    let mut stack: Vec<(Node<'_>, usize)> = vec![(Node::Borrowed(val), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_VC_SCAN_DEPTH {
            // Fail closed on deeply nested wrappers so depth > MAX_VC_SCAN_DEPTH cannot evade VC stripping.
            return true;
        }
        match node {
            Node::Borrowed(cur) => {
                if looks_like_vc_object(cur) || looks_like_compact_jws_vc(cur) {
                    return true;
                }
                match cur {
                    Value::String(raw) => {
                        let trimmed = raw.trim();
                        if (trimmed.starts_with('{')
                            || trimmed.starts_with('[')
                            || trimmed.starts_with('"'))
                            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                        {
                            stack.push((Node::Owned(parsed), depth + 1));
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            stack.push((Node::Borrowed(item), depth + 1));
                        }
                    }
                    Value::Object(map) => {
                        for v in map.values() {
                            stack.push((Node::Borrowed(v), depth + 1));
                        }
                    }
                    _ => {}
                }
            }
            Node::Owned(cur) => {
                if looks_like_vc_object(&cur) || looks_like_compact_jws_vc(&cur) {
                    return true;
                }
                match cur {
                    Value::String(raw) => {
                        let trimmed = raw.trim();
                        if (trimmed.starts_with('{')
                            || trimmed.starts_with('[')
                            || trimmed.starts_with('"'))
                            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                        {
                            stack.push((Node::Owned(parsed), depth + 1));
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            stack.push((Node::Owned(item), depth + 1));
                        }
                    }
                    Value::Object(map) => {
                        for (_, v) in map {
                            stack.push((Node::Owned(v), depth + 1));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

fn looks_like_vc_object(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.contains_key("verifiableCredential") || obj.contains_key("receiptVersion") {
        return true;
    }
    let has_type = |target: &str| match obj.get("type") {
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(target)),
        Some(Value::String(s)) => s == target,
        _ => false,
    };
    let has_vc_type = has_type("VerifiableCredential");
    let has_receipt_type = has_type("GapExecutionReceipt");
    let has_vc_context = match obj.get("@context") {
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some("https://www.w3.org/ns/credentials/v2")),
        Some(Value::String(s)) => s == "https://www.w3.org/ns/credentials/v2",
        _ => false,
    };
    (has_vc_type
        && (has_receipt_type || obj.contains_key("credentialSubject") || obj.contains_key("proof")))
        || (has_receipt_type
            && (obj.contains_key("credentialSubject") || obj.contains_key("proof")))
        || (has_vc_context && obj.contains_key("proof"))
}

fn path_matches_field(
    alias_to_field: &AliasMap,
    path: &str,
    response_key: &str,
    target: &str,
) -> bool {
    match alias_to_field.get(path) {
        Some(cands) if !cands.is_empty() => cands.iter().any(|c| c.field_name == target),
        _ => response_key == target,
    }
}

fn strip_vc_artifact_data_in_value(val: &mut Value, alias_prefix: &str, alias_to_field: &AliasMap) {
    let mut stack: Vec<(&mut Value, String)> = vec![(val, alias_prefix.to_owned())];
    while let Some((cur, prefix)) = stack.pop() {
        match cur {
            Value::Object(map) => {
                let mut artifact_keys = Vec::new();
                for k in map.keys() {
                    let path = join_path(&prefix, k);
                    if path_matches_field(alias_to_field, &path, k, "artifacts") {
                        artifact_keys.push((k.clone(), path));
                    }
                }
                for (art_key, art_path) in artifact_keys {
                    if let Some(Value::Array(artifacts)) = map.get_mut(&art_key) {
                        for art in artifacts {
                            if let Some(art_obj) = art.as_object_mut() {
                                let mut has_vc_media_type = false;
                                let mut data_keys: Vec<String> = Vec::new();
                                let mut vc_payload_keys: Vec<String> = Vec::new();
                                for (ak, av) in art_obj.iter() {
                                    let ak_path = format!("{art_path}.{ak}");
                                    let is_media_type = path_matches_field(
                                        alias_to_field,
                                        &ak_path,
                                        ak,
                                        "mediaType",
                                    );
                                    let is_data =
                                        path_matches_field(alias_to_field, &ak_path, ak, "data");
                                    if (is_media_type || av.as_str().is_some())
                                        && av.as_str().is_some_and(is_vc_media_type)
                                    {
                                        has_vc_media_type = true;
                                    }
                                    if is_data {
                                        data_keys.push(ak.clone());
                                    }
                                    if is_vc_artifact_payload(av) {
                                        vc_payload_keys.push(ak.clone());
                                    }
                                }
                                if has_vc_media_type {
                                    for dk in data_keys {
                                        art_obj.insert(dk, Value::Null);
                                    }
                                }
                                for vk in vc_payload_keys {
                                    art_obj.insert(vk, Value::Null);
                                }
                            }
                        }
                    }
                }
                for (k, v) in map.iter_mut() {
                    if v.is_object() || v.is_array() {
                        let next_prefix = join_path(&prefix, k);
                        stack.push((v, next_prefix));
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    if item.is_object() || item.is_array() {
                        stack.push((item, prefix.clone()));
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_branch_originated_error_code(code: Option<&str>) -> bool {
    matches!(
        code,
        Some(
            "GAP_BRANCH_ERROR"
                | "GAP_BRANCH_TIMEOUT"
                | "GAP_BRANCH_UNAVAILABLE"
                | "GAP_BRANCH_QUARANTINED"
                | "GAP_BRANCH_DRIFT"
                | "GAP_PARTIAL_RESULT"
        )
    )
}

fn is_error_possibly_from_branch(code: Option<&str>) -> bool {
    is_branch_originated_error_code(code)
        || matches!(
            code,
            Some(
                "GAP_VALIDATION_ERROR"
                    | "GAP_FORBIDDEN"
                    | "GAP_UNAUTHENTICATED"
                    | "GAP_RATE_LIMITED"
                    | "GAP_CANCELLED"
                    | "GAP_UNSUPPORTED_FEATURE"
                    | "GAP_DRY_RUN_UNSUPPORTED"
                    | "GAP_IDEMPOTENCY_CONFLICT"
                    | "GAP_INTERNAL"
            )
        )
}

fn snapshot_untrusted_source(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
) -> Option<(String, String, TrustTier)> {
    let mut best_trust: Option<TrustTier> = None;
    let mut branches: Vec<String> = Vec::new();
    for branch in snapshot.branches.values() {
        if should_spotlight(branch.trust, spotlight, spotlight_t1) {
            branches.push(branch.id.as_str().to_owned());
            if best_trust.is_none_or(|prev| trust_rank(branch.trust) > trust_rank(prev)) {
                best_trust = Some(branch.trust);
            }
        }
    }
    let trust = best_trust?;
    Some((branches.join(","), String::new(), trust))
}

fn scan_selected_field_branches(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    root_type_name: &str,
    alias_to_field: &AliasMap,
) -> (bool, bool, bool, Option<(String, String, TrustTier)>) {
    let mut touches_gap = false;
    let mut touches_gap_exec = false;
    let mut resolved_any = false;
    let mut best_untrusted: Option<(String, String, TrustTier)> = None;

    for alias_path in alias_to_field.keys() {
        let mut cur_types = expand_abstract_types(snapshot, root_type_name);
        let mut prefix = String::new();
        let mut under_gap = matches!(root_type_name, "GapQuery" | "GapMutation");
        for (idx, seg) in alias_path.split('.').enumerate() {
            prefix = join_path(&prefix, seg);
            let mut next_types: Vec<String> = Vec::new();
            let mut step_enters_gap = false;
            for ty in &cur_types {
                for sf in
                    matching_schema_fields_for_type(snapshot, ty, alias_to_field, &prefix, seg)
                {
                    if sf == "__typename" {
                        continue;
                    }
                    if idx == 0 && sf == "gap" {
                        touches_gap = true;
                        step_enters_gap = true;
                    }
                    if ((idx == 1 && under_gap)
                        || (idx == 0 && matches!(root_type_name, "GapQuery" | "GapMutation")))
                        && matches!(sf.as_str(), "pipeline" | "runPipeline" | "submitTask")
                    {
                        touches_gap_exec = true;
                    }
                    if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                        resolved_any = true;
                        if should_spotlight(cand.2, spotlight, spotlight_t1)
                            && best_untrusted
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                        {
                            best_untrusted = Some(cand);
                        }
                    }
                    for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                        for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                            if !next_types.contains(&expanded_ty) {
                                next_types.push(expanded_ty);
                            }
                        }
                    }
                }
            }
            if step_enters_gap {
                under_gap = true;
            }
            cur_types = next_types;
        }
    }

    (touches_gap, touches_gap_exec, resolved_any, best_untrusted)
}

enum PathTrustOutcome {
    Untrusted(String, String, TrustTier),
    Safe,
    Unresolved,
}

#[allow(clippy::too_many_arguments)]
fn resolve_error_path_trust(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    has_query: bool,
    root_type_name: &str,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    path_arr: &[Value],
) -> PathTrustOutcome {
    let field_segs: Vec<&str> = path_arr.iter().filter_map(Value::as_str).collect();
    let Some(&first_seg) = field_segs.first() else {
        return PathTrustOutcome::Unresolved;
    };

    let first_fields = matching_schema_fields_for_type(
        snapshot,
        root_type_name,
        alias_to_field,
        first_seg,
        first_seg,
    );
    if first_fields.iter().any(|f| f == "gap")
        || matches!(root_type_name, "GapQuery" | "GapMutation")
    {
        let mut steps_seg_idx: Option<usize> = None;
        let mut step_idx: Option<usize> = None;
        let mut gap_alias_prefix = String::new();
        for (i, item) in path_arr.iter().enumerate() {
            if let Some(seg) = item.as_str() {
                gap_alias_prefix = join_path(&gap_alias_prefix, seg);
                let is_steps = match alias_to_field.get(&gap_alias_prefix) {
                    Some(cands) if !cands.is_empty() => {
                        cands.iter().any(|c| c.field_name == "steps")
                    }
                    _ => seg == "steps",
                };
                if is_steps && let Some(idx_u64) = path_arr.get(i + 1).and_then(Value::as_u64) {
                    steps_seg_idx = Some(i);
                    step_idx = usize::try_from(idx_u64).ok();
                    break;
                }
            }
        }
        if let (Some(seg_idx), Some(idx)) = (steps_seg_idx, step_idx)
            && let Some((b, op, t)) = resolve_gap_step_provenance_at_index(
                data_val,
                alias_to_field,
                step_prov,
                path_arr,
                seg_idx,
                idx,
            )
        {
            if should_spotlight(t, spotlight, spotlight_t1) {
                return PathTrustOutcome::Untrusted(b, op, t);
            }
            return PathTrustOutcome::Safe;
        }
        if let Some((b, op, t)) =
            highest_untrusted_step_provenance(spotlight, spotlight_t1, &step_prov.by_id)
        {
            return PathTrustOutcome::Untrusted(b, op, t);
        }
        return PathTrustOutcome::Unresolved;
    }

    if has_query
        && !alias_to_field.is_empty()
        && !step_prov.by_id.is_empty()
        && path_arr.len() == 1
        && !alias_to_field.contains_key(first_seg)
        && let Some((b, op, t)) = step_prov.by_id.get(first_seg)
    {
        if should_spotlight(*t, spotlight, spotlight_t1) {
            return PathTrustOutcome::Untrusted(b.clone(), op.clone(), *t);
        }
        return PathTrustOutcome::Safe;
    }

    let mut cur_types = expand_abstract_types(snapshot, root_type_name);
    let mut alias_prefix = String::new();
    let mut any_resolved = false;
    let mut best_trust: Option<(String, String, TrustTier)> = None;
    let mut traversed_abstract = false;

    for seg in &field_segs {
        alias_prefix = join_path(&alias_prefix, seg);
        let mut next_types: Vec<String> = Vec::new();
        for ty in &cur_types {
            for sf in
                matching_schema_fields_for_type(snapshot, ty, alias_to_field, &alias_prefix, seg)
            {
                if sf == "__typename" {
                    continue;
                }
                if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                    any_resolved = true;
                    if best_trust
                        .as_ref()
                        .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                    {
                        best_trust = Some(cand);
                    }
                }
                for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                    if matches!(
                        snapshot.schema.types.get(child_ty.as_str()),
                        Some(ExtendedType::Union(_) | ExtendedType::Interface(_))
                    ) {
                        traversed_abstract = true;
                    }
                    for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                        if !next_types.contains(&expanded_ty) {
                            next_types.push(expanded_ty);
                        }
                    }
                }
            }
        }
        cur_types = next_types;
    }

    if traversed_abstract
        && best_trust
            .as_ref()
            .is_none_or(|(_, _, t)| !should_spotlight(*t, spotlight, spotlight_t1))
    {
        let desc_prefix = format!("{alias_prefix}.");
        for sub_alias_path in alias_to_field.keys() {
            let Some(rel_path) = sub_alias_path.strip_prefix(&desc_prefix) else {
                continue;
            };
            let mut sub_types = cur_types.clone();
            let mut sub_prefix = alias_prefix.clone();
            for sub_seg in rel_path.split('.') {
                sub_prefix = join_path(&sub_prefix, sub_seg);
                let mut sub_next: Vec<String> = Vec::new();
                for ty in &sub_types {
                    for sf in matching_schema_fields_for_type(
                        snapshot,
                        ty,
                        alias_to_field,
                        &sub_prefix,
                        sub_seg,
                    ) {
                        if sf == "__typename" {
                            continue;
                        }
                        if let Some(cand) = resolve_field_branch_trust(snapshot, ty, &sf) {
                            any_resolved = true;
                            if best_trust
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                            {
                                best_trust = Some(cand);
                            }
                        }
                        for child_ty in schema_field_child_types(snapshot, ty, &sf) {
                            for expanded_ty in expand_abstract_types(snapshot, &child_ty) {
                                if !sub_next.contains(&expanded_ty) {
                                    sub_next.push(expanded_ty);
                                }
                            }
                        }
                    }
                }
                sub_types = sub_next;
            }
        }
    }

    if path_arr.len() == 1
        && let Some((sb, sop, st)) = step_prov.by_id.get(first_seg)
        && best_trust
            .as_ref()
            .is_none_or(|(_, _, prev)| trust_rank(*st) > trust_rank(*prev))
    {
        best_trust = Some((sb.clone(), sop.clone(), *st));
    }
    if let Some((b, op, t)) = best_trust {
        if should_spotlight(t, spotlight, spotlight_t1) {
            return PathTrustOutcome::Untrusted(b, op, t);
        }
        return PathTrustOutcome::Safe;
    }
    if any_resolved {
        return PathTrustOutcome::Safe;
    }
    PathTrustOutcome::Unresolved
}

fn find_matching_step_error_provenance(
    spotlight: bool,
    spotlight_t1: bool,
    alias_to_field: &AliasMap,
    data_val: Option<&Value>,
    step_prov: &StepProvenanceIndex,
    err_val: &Value,
) -> Option<Option<(String, String, TrustTier)>> {
    let err_msg = err_val.get("message").and_then(Value::as_str);
    let err_code = err_val.pointer("/extensions/code").and_then(Value::as_str);

    if let Some(data_obj) = data_val.and_then(Value::as_object) {
        let mut stack: Vec<(&Map<String, Value>, String)> = vec![(data_obj, String::new())];
        while let Some((obj, prefix)) = stack.pop() {
            for (k, v) in obj {
                let next_prefix = join_path(&prefix, k);
                if path_matches_field(alias_to_field, &next_prefix, k, "steps")
                    && let Some(steps) = v.as_array()
                {
                    let (
                        all_have_status_or_state,
                        any_omitted,
                        non_skipped_indices,
                        non_skipped_count,
                    ) = build_non_skipped_step_index_map(steps, &next_prefix, alias_to_field);
                    let mut matched_trust: Option<(String, String, TrustTier)> = None;
                    let mut matched_safe = false;
                    for (idx, step_val) in steps.iter().enumerate() {
                        let Some(step_obj) = step_val.as_object() else {
                            continue;
                        };
                        let step_matches_err = step_obj.values().any(|sv| match sv {
                            Value::Array(arr) => arr.iter().any(|item| {
                                item.as_object().is_some_and(|eo| {
                                    let item_code =
                                        eo.get("code").and_then(Value::as_str).or_else(|| {
                                            eo.get("extensions")
                                                .and_then(|ex| ex.get("code"))
                                                .and_then(Value::as_str)
                                        });
                                    err_msg.is_some()
                                        && eo.get("message").and_then(Value::as_str) == err_msg
                                        && (err_code.is_none() || item_code == err_code)
                                })
                            }),
                            Value::Object(eo) => {
                                let item_code =
                                    eo.get("code").and_then(Value::as_str).or_else(|| {
                                        eo.get("extensions")
                                            .and_then(|ex| ex.get("code"))
                                            .and_then(Value::as_str)
                                    });
                                err_msg.is_some()
                                    && eo.get("message").and_then(Value::as_str) == err_msg
                                    && (err_code.is_none() || item_code == err_code)
                            }
                            _ => false,
                        });
                        if !step_matches_err {
                            continue;
                        }
                        let step_id =
                            find_all_aliased_fields(step_obj, &next_prefix, alias_to_field, "id")
                                .into_iter()
                                .find_map(|(_, sv)| sv.as_str());
                        let prov_opt = step_id
                            .and_then(|id| step_prov.by_id.get(id).cloned())
                            .or_else(|| {
                                if step_id.is_none() {
                                    if step_prov.by_id.len() == 1 {
                                        step_prov.by_id.values().next().cloned()
                                    } else if !any_omitted && step_prov.ordered.len() == steps.len()
                                    {
                                        step_prov.ordered.get(idx).cloned()
                                    } else if all_have_status_or_state
                                        && non_skipped_count == step_prov.ordered.len()
                                    {
                                        non_skipped_indices.get(idx).copied().flatten().and_then(
                                            |ord_idx| step_prov.ordered.get(ord_idx).cloned(),
                                        )
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            });
                        if let Some((b, op, t)) = prov_opt {
                            if should_spotlight(t, spotlight, spotlight_t1) {
                                if matched_trust
                                    .as_ref()
                                    .is_none_or(|(_, _, prev)| trust_rank(t) > trust_rank(*prev))
                                {
                                    matched_trust = Some((b, op, t));
                                }
                            } else {
                                matched_safe = true;
                            }
                        }
                    }
                    if let Some(hit) = matched_trust {
                        return Some(Some(hit));
                    }
                    if matched_safe {
                        return Some(None);
                    }
                } else if let Value::Object(child) = v {
                    stack.push((child, next_prefix));
                }
            }
        }
    }

    if err_code.is_some_and(|c| !is_error_possibly_from_branch(Some(c)))
        && let Some(msg) = err_msg
    {
        let mut matched: Option<(String, String, TrustTier)> = None;
        let mut multi = false;
        for (step_id, info) in &step_prov.by_id {
            let needle = format!("step `{step_id}`");
            if msg.contains(&needle) {
                if matched.is_some() {
                    multi = true;
                    break;
                }
                matched = Some(info.clone());
            }
        }
        if !multi && let Some((b, op, t)) = matched {
            return if should_spotlight(t, spotlight, spotlight_t1) {
                Some(Some((b, op, t)))
            } else {
                Some(None)
            };
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_error_spotlight_source(
    snapshot: &Snapshot,
    spotlight: bool,
    spotlight_t1: bool,
    root_type_name: Option<&str>,
    has_query: bool,
    alias_to_field: &AliasMap,
    step_prov: &StepProvenanceIndex,
    data_val: Option<&Value>,
    err_val: &Value,
) -> Option<(String, String, TrustTier)> {
    if !spotlight {
        return None;
    }
    let err_code = err_val.pointer("/extensions/code").and_then(Value::as_str);
    let Some(rt) = root_type_name else {
        return if is_branch_originated_error_code(err_code) {
            snapshot_untrusted_source(snapshot, spotlight, spotlight_t1)
        } else {
            None
        };
    };

    if !has_query {
        if let Some(path_arr) = err_val.get("path").and_then(Value::as_array)
            && !path_arr.is_empty()
        {
            let mut saw_safe = false;
            for candidate_root in ["Query", "Mutation"] {
                match resolve_error_path_trust(
                    snapshot,
                    spotlight,
                    spotlight_t1,
                    false,
                    candidate_root,
                    alias_to_field,
                    step_prov,
                    data_val,
                    path_arr,
                ) {
                    PathTrustOutcome::Untrusted(b, op, t) => return Some((b, op, t)),
                    PathTrustOutcome::Safe => saw_safe = true,
                    PathTrustOutcome::Unresolved => {}
                }
            }
            if saw_safe {
                return None;
            }
        }
        if is_error_possibly_from_branch(err_code) {
            if let Some(specific) = find_matching_step_error_provenance(
                spotlight,
                spotlight_t1,
                alias_to_field,
                data_val,
                step_prov,
                err_val,
            ) {
                return specific;
            }
            if let Some(step_hit) =
                highest_untrusted_step_provenance(spotlight, spotlight_t1, &step_prov.by_id)
            {
                return Some(step_hit);
            }
            return snapshot_untrusted_source(snapshot, spotlight, spotlight_t1);
        }
        return None;
    }

    if let Some(path_arr) = err_val.get("path").and_then(Value::as_array)
        && !path_arr.is_empty()
    {
        match resolve_error_path_trust(
            snapshot,
            spotlight,
            spotlight_t1,
            has_query,
            rt,
            alias_to_field,
            step_prov,
            data_val,
            path_arr,
        ) {
            PathTrustOutcome::Untrusted(b, op, t) => return Some((b, op, t)),
            PathTrustOutcome::Safe => return None,
            PathTrustOutcome::Unresolved => {}
        }
    }

    if is_error_possibly_from_branch(err_code) {
        if let Some(specific) = find_matching_step_error_provenance(
            spotlight,
            spotlight_t1,
            alias_to_field,
            data_val,
            step_prov,
            err_val,
        ) {
            return specific;
        }
        if let Some(step_hit) =
            highest_untrusted_step_provenance(spotlight, spotlight_t1, &step_prov.by_id)
        {
            return Some(step_hit);
        }
    }

    let (touches_gap, touches_gap_exec, resolved_any, best_untrusted) =
        scan_selected_field_branches(snapshot, spotlight, spotlight_t1, rt, alias_to_field);
    if is_error_possibly_from_branch(err_code)
        && let Some(hit) = best_untrusted
    {
        return Some(hit);
    }
    if touches_gap_exec {
        return if is_error_possibly_from_branch(err_code) {
            snapshot_untrusted_source(snapshot, spotlight, spotlight_t1)
        } else {
            None
        };
    }
    if touches_gap {
        return if is_branch_originated_error_code(err_code) {
            snapshot_untrusted_source(snapshot, spotlight, spotlight_t1)
        } else {
            None
        };
    }
    if resolved_any {
        return None;
    }

    if is_branch_originated_error_code(err_code)
        || (snapshot.ownership.is_empty()
            && snapshot.joins.active_edge_count() == 0
            && is_error_possibly_from_branch(err_code))
    {
        return snapshot_untrusted_source(snapshot, spotlight, spotlight_t1);
    }
    None
}

fn format_spotlight_source(branch_id: &str, op_name: &str) -> String {
    if op_name.is_empty() {
        branch_id.to_owned()
    } else {
        format!("{branch_id}/{op_name}")
    }
}

fn render_run_error_message(
    ctx: &RequestContext,
    gql_req: Option<&GraphqlRequest>,
    resp: &GraphqlResponse,
    err: &GapError,
    spotlight: bool,
    spotlight_t1: bool,
    limits: &gap_core::config::LimitsConfig,
) -> String {
    if !spotlight {
        return err.message().to_owned();
    }
    let (root_ty, alias_to_field) = extract_root_type_and_aliases(gql_req, limits);
    let step_prov = extract_step_provenance(&resp.extensions);
    let err_val = serde_json::to_value(err)
        .unwrap_or_else(|_| json!({ "extensions": { "code": err.code().as_str() } }));
    if let Some((branch_id, op_name, _)) = resolve_error_spotlight_source(
        &ctx.snapshot,
        spotlight,
        spotlight_t1,
        gql_req.map(|_| root_ty),
        gql_req.and_then(|r| r.query.as_deref()).is_some(),
        &alias_to_field,
        &step_prov,
        resp.data.as_ref(),
        &err_val,
    ) {
        let source = format_spotlight_source(&branch_id, &op_name);
        return format!(
            "<gap:untrusted source=\"{}\">{}</gap:untrusted>",
            escape_spotlight_source_attr(&source),
            escape_untrusted_tags(err.message())
        );
    }
    escape_untrusted_tags(err.message())
}

fn render_single_run_error_message(
    ctx: &RequestContext,
    err: &GapError,
    spotlight: bool,
    spotlight_t1: bool,
) -> String {
    if !spotlight {
        return err.message().to_owned();
    }
    let empty_aliases = HashMap::new();
    let empty_prov = StepProvenanceIndex {
        by_id: HashMap::new(),
        ordered: Vec::new(),
    };
    let err_val = serde_json::to_value(err)
        .unwrap_or_else(|_| json!({ "extensions": { "code": err.code().as_str() } }));
    if let Some((branch_id, op_name, _)) = resolve_error_spotlight_source(
        &ctx.snapshot,
        spotlight,
        spotlight_t1,
        None,
        false,
        &empty_aliases,
        &empty_prov,
        None,
        &err_val,
    ) {
        let source = format_spotlight_source(&branch_id, &op_name);
        return format!(
            "<gap:untrusted source=\"{}\">{}</gap:untrusted>",
            escape_spotlight_source_attr(&source),
            escape_untrusted_tags(err.message())
        );
    }
    escape_untrusted_tags(err.message())
}

fn render_response_text(
    ctx: &RequestContext,
    gql_req: Option<&GraphqlRequest>,
    resp: &GraphqlResponse,
    spotlight: bool,
    spotlight_t1: bool,
    limits: &gap_core::config::LimitsConfig,
) -> String {
    let (root_ty, alias_to_field) = extract_root_type_and_aliases(gql_req, limits);
    let mut resp_for_text = resp.clone();
    if let Some(Value::Object(gap_map)) = resp_for_text.extensions.get_mut("gap") {
        gap_map.remove("receipt");
    }
    if let Some(data_val) = resp_for_text.data.as_mut() {
        strip_vc_artifact_data_in_value(data_val, "", &alias_to_field);
    }
    let raw = serde_json::to_string(&resp_for_text).unwrap_or_else(|_| "{}".to_owned());
    if !spotlight {
        return raw;
    }

    let has_query = gql_req.and_then(|r| r.query.as_deref()).is_some();
    let candidate_roots: &[&str] = if has_query {
        &[root_ty]
    } else {
        &["Query", "Mutation"]
    };
    let step_prov = extract_step_provenance(&resp_for_text.extensions);
    let has_gap_data = resp_for_text
        .data
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|m| {
            m.keys().any(|k| {
                candidate_roots.iter().any(|rt| {
                    matching_schema_fields_for_type(&ctx.snapshot, rt, &alias_to_field, k, k)
                        .iter()
                        .any(|f| f == "gap")
                })
            })
        });

    // Real composed snapshots carry field ownership; spotlight ONLY untrusted (`T2`, or `T1` when
    // `spotlight_t1` is enabled) field subtrees, builtin pipeline/task step payloads, and branch
    // error messages (`CMP-028`).
    if !ctx.snapshot.ownership.is_empty()
        || ctx.snapshot.joins.active_edge_count() > 0
        || (!step_prov.by_id.is_empty() && (has_gap_data || !resp_for_text.errors.is_empty()))
    {
        let Ok(Value::Object(resp_map)) = serde_json::to_value(&resp_for_text) else {
            return escape_untrusted_tags(&raw);
        };
        let top_errors = resp_map.get("errors").and_then(Value::as_array);
        let data_snapshot = resp_map.get("data");
        let mut wrapped_paths: HashMap<String, (String, String, TrustTier)> = HashMap::new();
        if let Some(Value::Object(data_map)) = resp_for_text.data.as_ref() {
            let sctx = AgUiSpotlightCtx {
                snapshot: &ctx.snapshot,
                spotlight,
                spotlight_t1,
                alias_to_field: &alias_to_field,
            };
            for (response_key, val) in data_map {
                let mut matching_fields_per_root: Vec<(&str, Vec<String>)> =
                    Vec::with_capacity(candidate_roots.len());
                let mut is_gap_builtin = false;
                for &rt in candidate_roots {
                    let mf = matching_schema_fields_for_type(
                        &ctx.snapshot,
                        rt,
                        &alias_to_field,
                        response_key,
                        response_key,
                    );
                    if mf.iter().any(|f| f == "gap") {
                        is_gap_builtin = true;
                    }
                    matching_fields_per_root.push((rt, mf));
                }
                if is_gap_builtin {
                    collect_gap_builtin_wrapped_paths(
                        &ctx.snapshot,
                        spotlight,
                        spotlight_t1,
                        has_query,
                        &alias_to_field,
                        response_key,
                        val,
                        &step_prov,
                        data_snapshot,
                        top_errors.map(Vec::as_slice),
                        &mut wrapped_paths,
                    );
                    continue;
                }
                let mut best_trust: Option<(String, String, TrustTier)> = None;
                let mut child_types: Vec<String> = Vec::new();
                for (rt, matching_fields) in matching_fields_per_root {
                    for schema_field in &matching_fields {
                        if schema_field == "__typename" {
                            continue;
                        }
                        if let Some(cand) =
                            resolve_field_branch_trust(&ctx.snapshot, rt, schema_field)
                            && best_trust
                                .as_ref()
                                .is_none_or(|(_, _, prev)| trust_rank(cand.2) > trust_rank(*prev))
                        {
                            best_trust = Some(cand);
                        }
                        for child_ty in schema_field_child_types(&ctx.snapshot, rt, schema_field) {
                            if !child_types.contains(&child_ty) {
                                child_types.push(child_ty);
                            }
                        }
                    }
                }
                if let Some((branch_id, op_name, trust)) = best_trust
                    && should_spotlight(trust, spotlight, spotlight_t1)
                {
                    wrapped_paths.insert(response_key.clone(), (branch_id, op_name, trust));
                    continue;
                }
                for child_ty in child_types {
                    collect_wrapped_paths(
                        &sctx,
                        &child_ty,
                        response_key,
                        response_key,
                        val,
                        &mut wrapped_paths,
                    );
                }
            }
        }

        let mut error_wrapped_paths: HashMap<String, (String, String, TrustTier)> = HashMap::new();
        if let Some(errs) = top_errors {
            for (idx, err_val) in errs.iter().enumerate() {
                if let Some((branch_id, op_name, trust)) = resolve_error_spotlight_source(
                    &ctx.snapshot,
                    spotlight,
                    spotlight_t1,
                    Some(root_ty),
                    has_query,
                    &alias_to_field,
                    &step_prov,
                    data_snapshot,
                    err_val,
                ) {
                    let target_path = if err_val.get("message").is_some() {
                        format!("errors[{idx}].message")
                    } else {
                        format!("errors[{idx}]")
                    };
                    error_wrapped_paths.insert(target_path, (branch_id, op_name, trust));
                }
            }
        }

        if wrapped_paths.is_empty() && error_wrapped_paths.is_empty() {
            return escape_untrusted_tags(&raw);
        }

        let data_rendered = if let Some(Value::Object(data_map)) = resp_for_text.data.as_ref() {
            Some(render_spotlight_value(
                &Value::Object(data_map.clone()),
                "",
                &wrapped_paths,
            ))
        } else {
            None
        };
        let errors_rendered = if !error_wrapped_paths.is_empty()
            && let Some(errors_val) = resp_map.get("errors")
        {
            Some(render_spotlight_value(
                errors_val,
                "errors",
                &error_wrapped_paths,
            ))
        } else {
            None
        };

        let mut top_parts: Vec<String> = Vec::with_capacity(resp_map.len());
        for (top_k, top_v) in &resp_map {
            let key_json = escape_untrusted_tags(
                &serde_json::to_string(top_k).unwrap_or_else(|_| "\"\"".to_owned()),
            );
            if top_k == "data"
                && let Some(ref dr) = data_rendered
            {
                top_parts.push(format!("{key_json}:{dr}"));
            } else if top_k == "errors"
                && let Some(ref er) = errors_rendered
            {
                top_parts.push(format!("{key_json}:{er}"));
            } else {
                let encoded = escape_untrusted_tags(
                    &serde_json::to_string(top_v).unwrap_or_else(|_| "null".to_owned()),
                );
                top_parts.push(format!("{key_json}:{encoded}"));
            }
        }
        return format!("{{{}}}", top_parts.join(","));
    }

    // Synthetic unit-test snapshots without composed field ownership fall back to branch-level wrapping.
    let mut untrusted_sources: Vec<String> = Vec::new();
    for (_, branch) in ctx.snapshot.branches.iter() {
        if should_spotlight(branch.trust, spotlight, spotlight_t1) {
            untrusted_sources.push(branch.id.as_str().to_owned());
        }
    }
    if untrusted_sources.is_empty() {
        return escape_untrusted_tags(&raw);
    }
    let source_label = untrusted_sources.join(",");
    format!(
        "<gap:untrusted source=\"{}\">{}</gap:untrusted>",
        escape_spotlight_source_attr(&source_label),
        escape_untrusted_tags(&raw)
    )
}

fn escape_spotlight_source_attr(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escapes any literal `<gap:untrusted` or `</gap:untrusted` delimiters in untrusted text (`CMP-028`).
#[must_use]
pub(crate) fn escape_untrusted_tags(raw: &str) -> String {
    const OPEN: &[u8] = b"<gap:untrusted";
    const CLOSE: &[u8] = b"</gap:untrusted";

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let tail = &bytes[i..];
            let hit = (tail.len() >= OPEN.len() && tail[..OPEN.len()].eq_ignore_ascii_case(OPEN))
                || (tail.len() >= CLOSE.len() && tail[..CLOSE.len()].eq_ignore_ascii_case(CLOSE));
            if hit {
                out.push_str(&raw[last..i]);
                out.push_str("\\u003c");
                i += 1;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if last < raw.len() {
        out.push_str(&raw[last..]);
    }
    out
}

fn sse_ok_response(events: &[AgUiEvent]) -> HttpExchangeResponse {
    HttpExchangeResponse {
        status: 200,
        headers: vec![
            (
                "content-type".to_owned(),
                "text/event-stream; charset=utf-8".to_owned(),
            ),
            ("cache-control".to_owned(), "no-cache".to_owned()),
        ],
        body: encode_sse_stream(events),
    }
}

fn plain_json_error(status: u16, code: &str, message: &str) -> HttpExchangeResponse {
    let body = serde_json::to_vec(&json!({ "code": code, "message": message }))
        .unwrap_or_else(|_| b"{}".to_vec());
    HttpExchangeResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body,
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::{GraphqlRequest, escape_spotlight_source_attr, extract_root_type_and_aliases};

    // spec: CMP-028
    #[test]
    fn spotlight_source_attribute_escapes_delimiters() {
        assert_eq!(
            escape_spotlight_source_attr("a\"<b>&c"),
            "a&quot;&lt;b&gt;&amp;c"
        );
    }

    #[test]
    fn r8_polymorphic_fragment_preserves_t0_and_t2_alias_candidates() {
        let req = GraphqlRequest {
            query: Some(
                r#"
                    query {
                        node {
                            ... on T0Node { ...Frag }
                            ... on T2Node { ...Frag }
                        }
                    }
                    fragment Frag on Node { sharedSecret }
                "#
                .to_owned(),
            ),
            ..GraphqlRequest::default()
        };
        let (_root, aliases) =
            extract_root_type_and_aliases(Some(&req), &gap_core::config::LimitsConfig::default());
        let cands = aliases
            .get("node.sharedSecret")
            .expect("node.sharedSecret candidates");
        assert!(
            cands
                .iter()
                .any(|c| c.type_conditions.iter().any(|t| t == "T0Node")),
            "expected T0Node candidate, got {cands:?}"
        );
        assert!(
            cands
                .iter()
                .any(|c| c.type_conditions.iter().any(|t| t == "T2Node")),
            "expected T2Node candidate, got {cands:?}"
        );
    }

    #[test]
    fn r9_cyclic_fragment_with_field_does_not_stack_overflow() {
        for (name, query, expected_root, expected_field) in [
            (
                "cyclic_query",
                "query { ...F } fragment F on Query { ping { ...F } }",
                "Query",
                "ping",
            ),
            (
                "cyclic_mutation",
                "mutation { ...F } fragment F on Mutation { safeMut { ...F } }",
                "Mutation",
                "safeMut",
            ),
        ] {
            let req = GraphqlRequest {
                query: Some(query.to_owned()),
                ..GraphqlRequest::default()
            };
            let (root, aliases) = extract_root_type_and_aliases(
                Some(&req),
                &gap_core::config::LimitsConfig::default(),
            );
            assert_eq!(root, expected_root, "{name}");
            assert!(aliases.contains_key(expected_field), "{name}: {aliases:?}");
        }
    }
}
