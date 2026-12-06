//! Single-chunk execution for batched `FOREACH_ITEM` pipeline steps (`FLOW-013`, `ADR-044`).

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::bend_fold::ConfluentMonoid;

pub(super) type IncludedBatchItem = (
    usize,
    serde_json::Map<String, serde_json::Value>,
    serde_json::Map<String, serde_json::Value>,
);

/// Associative monoid accumulating slot projections, non-fatal item errors, cost units, and
/// dispatched variable rows across concurrent `FOREACH_ITEM` chunks (`FLOW-013`, `INV-02`).
#[derive(Default)]
pub(super) struct BatchChunkMonoid {
    pub slots: Vec<(usize, serde_json::Value)>,
    pub step_errors: Vec<GraphqlError>,
    pub actual_cost: u64,
    pub dispatched_step_vars: Vec<serde_json::Map<String, serde_json::Value>>,
}

impl ConfluentMonoid for BatchChunkMonoid {
    fn empty() -> Self {
        Self::default()
    }

    fn combine(mut self, mut right: Self) -> Self {
        self.slots.append(&mut right.slots);
        self.step_errors.append(&mut right.step_errors);
        self.actual_cost = self.actual_cost.saturating_add(right.actual_cost);
        self.dispatched_step_vars
            .append(&mut right.dispatched_step_vars);
        self
    }
}

/// Terminal fail-fast abort propagated out of a batched chunk leaf (`FLOW-013`).
pub(super) enum BatchChunkAbort {
    Canceled(Vec<GraphqlError>),
    Failed(Vec<GraphqlError>),
}

/// Read-only step context shared across all concurrent `FOREACH_ITEM` batch chunks.
pub(super) struct BatchChunkContext<'a> {
    pub exec_ctx: &'a PipelineExecContext,
    pub step: &'a PipelineStepPlan,
    pub fetch: &'a Fetch,
    pub field_def: &'a FieldDefinition,
    pub static_bound_args: &'a serde_json::Map<String, serde_json::Value>,
    pub order_by: &'a [OrderBy],
    pub page: Option<&'a Page>,
    pub fallback_mode: bool,
    pub per_key_fallback_flag: Option<&'a AtomicBool>,
    pub sensitive_secrets: &'a [&'a str],
    pub runtime_poly_rules: &'a PolymorphicDenyRules,
    pub base_weight: u64,
    pub branch_timeout_ms: u32,
    pub budget: &'a ResponseSizeBudget,
}

impl PipelineExecutor {
    fn abort_for_error(
        prefix: BatchChunkMonoid,
        err: GraphqlError,
    ) -> Result<BatchChunkMonoid, (BatchChunkMonoid, BatchChunkAbort)> {
        if err.code() == ErrorCode::Cancelled {
            Err((prefix, BatchChunkAbort::Canceled(vec![err])))
        } else {
            Err((prefix, BatchChunkAbort::Failed(vec![err])))
        }
    }

    fn map_chunk_ngc_error(
        &self,
        chunk_ctx: &BatchChunkContext<'_>,
        ngc_err: &gap_core::error::NgcErrorInfo,
        path: Option<Vec<PathSegment>>,
        request_deadline_bound: bool,
    ) -> GraphqlError {
        remap_branch_timeout_if_request_deadline(
            map_ngc_error_with_redactor(
                ngc_err,
                path,
                chunk_ctx.sensitive_secrets,
                Some(self.deps.secret_redactor.as_ref()),
            ),
            request_deadline_bound,
            chunk_ctx.exec_ctx.deadline,
            &chunk_ctx.exec_ctx.limits,
            chunk_ctx.step,
        )
    }

    fn handle_chunk_ngc_failure(
        &self,
        mut local: BatchChunkMonoid,
        chunk_ctx: &BatchChunkContext<'_>,
        chunk: &[IncludedBatchItem],
        ngc_err: &gap_core::error::NgcErrorInfo,
        request_deadline_bound: bool,
    ) -> Result<BatchChunkMonoid, (BatchChunkMonoid, BatchChunkAbort)> {
        let mapped = self.map_chunk_ngc_error(
            chunk_ctx,
            ngc_err,
            Some(vec![PathSegment::Field(chunk_ctx.step.step_id.clone())]),
            request_deadline_bound,
        );
        if mapped.code() == ErrorCode::Cancelled || chunk_ctx.exec_ctx.pipeline.fail_fast {
            return Self::abort_for_error(local, mapped);
        }
        for &(global_idx, _, _) in chunk {
            local.slots.push((global_idx, serde_json::Value::Null));
            let item_err = self.map_chunk_ngc_error(
                chunk_ctx,
                ngc_err,
                Some(vec![
                    PathSegment::Field(chunk_ctx.step.step_id.clone()),
                    PathSegment::Index(global_idx),
                ]),
                request_deadline_bound,
            );
            local.step_errors.push(item_err);
        }
        Ok(local)
    }

    /// Executes a single `FOREACH_ITEM` batch chunk and returns its associative [`BatchChunkMonoid`]
    /// or a fail-fast [`BatchChunkAbort`] (`FLOW-013`).
    #[allow(clippy::too_many_lines)]
    pub(super) async fn execute_single_batch_chunk(
        &self,
        chunk_ctx: &BatchChunkContext<'_>,
        chunk: &[IncludedBatchItem],
        cancel: CancellationToken,
    ) -> Result<BatchChunkMonoid, (BatchChunkMonoid, BatchChunkAbort)> {
        let mut local = BatchChunkMonoid::empty();
        let chunk_vars: Vec<&serde_json::Map<String, serde_json::Value>> =
            chunk.iter().map(|(_, mv, _)| mv).collect();
        let proto_selection =
            build_proto_selection_for_batch(&chunk_ctx.fetch.selection, &chunk_vars);

        if cancel.is_cancelled() {
            return Err((
                local,
                BatchChunkAbort::Canceled(vec![GraphqlError::new(
                    ErrorCode::Cancelled,
                    "foreach batch cancelled",
                )]),
            ));
        }

        let (call_deadline, deadline_unix_ms, request_deadline_bound) =
            match compute_per_call_deadline_with_origin(
                chunk_ctx.exec_ctx.deadline,
                &chunk_ctx.exec_ctx.limits,
                chunk_ctx.branch_timeout_ms,
                &*self.deps.clock,
                &chunk_ctx.step.step_id,
            ) {
                Ok(triple) => triple,
                Err(err) => return Err((local, BatchChunkAbort::Failed(vec![err]))),
            };

        let foreach_sets: Vec<VariableSet> = chunk
            .iter()
            .enumerate()
            .map(|(local_idx, (_, _, bound_args))| VariableSet {
                index: u32::try_from(local_idx).unwrap_or(u32::MAX),
                values: Some(json_map_to_prost_struct(bound_args)),
            })
            .collect();
        if chunk_ctx.fallback_mode
            && let Some(flag) = chunk_ctx.per_key_fallback_flag
        {
            flag.store(true, Ordering::Release);
        }

        let query_req = QueryRequest {
            ctx: Some(CallContext {
                tenant_id: chunk_ctx.exec_ctx.snapshot.tenant_id.as_str().to_owned(),
                request_id: chunk_ctx.exec_ctx.request_id.clone(),
                traceparent: String::new(),
                deadline_unix_ms,
                remaining_cost_units: u32::try_from(
                    chunk_ctx
                        .exec_ctx
                        .plan
                        .cost
                        .effective_budget
                        .unwrap_or(chunk_ctx.exec_ctx.plan.cost.planned_cost),
                )
                .unwrap_or(u32::MAX),
                principal: None,
                hop_count: 0,
                trace_path: Vec::new(),
                idempotency_key: String::new(),
                snapshot_generation: chunk_ctx.exec_ctx.snapshot.generation,
            }),
            operation: chunk_ctx.fetch.operation.clone(),
            arguments: (!chunk_ctx.static_bound_args.is_empty())
                .then(|| json_map_to_prost_struct(chunk_ctx.static_bound_args)),
            selection: (!proto_selection.is_empty()).then_some(ProtoSelection {
                fields: proto_selection,
            }),
            predicate: None,
            order_by: chunk_ctx.order_by.to_vec(),
            page: chunk_ctx.page.cloned(),
            foreach: foreach_sets,
            as_of: String::new(),
        };

        let mut call_metadata = BTreeMap::new();
        if chunk_ctx.exec_ctx.request_receipt
            || gap_ngc_sdk::peer::is_peer_receipt_collection_active()
        {
            call_metadata.insert(
                gap_ngc_sdk::peer::HDR_REQUEST_PEER_RECEIPT.to_owned(),
                "true".to_owned(),
            );
        }
        let call_scope = CallScope {
            deadline: call_deadline,
            cancel: cancel.child_token(),
            request_id: chunk_ctx.exec_ctx.request_id.clone(),
            tenant_id: chunk_ctx.exec_ctx.snapshot.tenant_id.as_str().to_owned(),
            traceparent: String::new(),
            metadata: call_metadata,
        };

        let stream = match self
            .deps
            .registry
            .open_query(&chunk_ctx.fetch.branch_uid, query_req, call_scope)
            .await
        {
            Ok(s) => {
                local
                    .dispatched_step_vars
                    .extend(chunk.iter().map(|(_, mv, _)| mv.clone()));
                s
            }
            Err(BranchQueryError::Registry(gap_err)) => {
                let err = GraphqlError::from(gap_err.clone());
                if err.code() == ErrorCode::Cancelled || chunk_ctx.exec_ctx.pipeline.fail_fast {
                    return Self::abort_for_error(local, err);
                }
                for &(global_idx, _, _) in chunk {
                    local.slots.push((global_idx, serde_json::Value::Null));
                    local
                        .step_errors
                        .push(GraphqlError::from(gap_err.clone()).with_path(vec![
                            PathSegment::Field(chunk_ctx.step.step_id.clone()),
                            PathSegment::Index(global_idx),
                        ]));
                }
                return Ok(local);
            }
            Err(BranchQueryError::Connector(ngc_err)) => {
                local
                    .dispatched_step_vars
                    .extend(chunk.iter().map(|(_, mv, _)| mv.clone()));
                local.actual_cost = local.actual_cost.saturating_add(chunk_ctx.base_weight);
                return self.handle_chunk_ngc_failure(
                    local,
                    chunk_ctx,
                    chunk,
                    &ngc_err,
                    request_deadline_bound,
                );
            }
        };

        local.actual_cost = local.actual_cost.saturating_add(chunk_ctx.base_weight);

        let collected = match ForeachCollector::new(chunk.len())
            .collect_stream(stream)
            .await
        {
            Ok(c) => c,
            Err(ngc_err) => {
                return self.handle_chunk_ngc_failure(
                    local,
                    chunk_ctx,
                    chunk,
                    &ngc_err,
                    request_deadline_bound,
                );
            }
        };

        if collected.saw_complete && collected.complete.truncated {
            if chunk_ctx.exec_ctx.pipeline.fail_fast {
                return Err((
                    local,
                    BatchChunkAbort::Failed(vec![
                        GraphqlError::new(
                            ErrorCode::ResponseTooLarge,
                            "branch response exceeded connector max_response_bytes and was truncated",
                        )
                        .with_path(vec![PathSegment::Field(chunk_ctx.step.step_id.clone())]),
                    ]),
                ));
            }
            for &(global_idx, _, _) in chunk {
                local.slots.push((global_idx, serde_json::Value::Null));
                local.step_errors.push(
                    GraphqlError::new(
                        ErrorCode::ResponseTooLarge,
                        "branch response exceeded connector max_response_bytes and was truncated",
                    )
                    .with_path(vec![
                        PathSegment::Field(chunk_ctx.step.step_id.clone()),
                        PathSegment::Index(global_idx),
                    ]),
                );
            }
            return Ok(local);
        }

        if !collected.saw_complete {
            local.step_errors.push(
                GraphqlError::new(
                    ErrorCode::PartialResult,
                    "foreach response stream ended without Complete frame (truncated)",
                )
                .with_path(vec![PathSegment::Field(chunk_ctx.step.step_id.clone())]),
            );
        }

        for ((global_idx, merged_vars, _), slot_res) in chunk.iter().zip(collected.slots) {
            let global_idx = *global_idx;
            let rows = match slot_res {
                Ok(rows) => rows,
                Err(info) => {
                    let mapped = self.map_chunk_ngc_error(
                        chunk_ctx,
                        &info,
                        Some(vec![
                            PathSegment::Field(chunk_ctx.step.step_id.clone()),
                            PathSegment::Index(global_idx),
                        ]),
                        request_deadline_bound,
                    );
                    local.step_errors.push(mapped);
                    local.slots.push((global_idx, serde_json::Value::Null));
                    continue;
                }
            };

            let resps = vec![
                QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(
                        gap_proto::ngc::v1::RowSetChunk {
                            foreach_index: 0,
                            rows,
                            last_for_index: true,
                            error: None,
                        },
                    )),
                },
                QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(
                        gap_proto::ngc::v1::Complete::default(),
                    )),
                },
            ];
            let idx_stream = Box::pin(futures_util::stream::iter(resps.into_iter().map(Ok)));
            let pii_redactor = PipelinePiiRedactor {
                inner: &*self.deps.redactor,
                has_pii_scope: principal_has_pii_read(
                    &chunk_ctx.exec_ctx.principal,
                    &chunk_ctx.exec_ctx.delegators,
                ),
                poly_rules: chunk_ctx.runtime_poly_rules,
                forbidden_paths: crate::lockfree::LockFreeLog::new(),
            };
            let assembly_out = consume_and_project_fetch(
                FetchAssemblyInput {
                    snapshot: &chunk_ctx.exec_ctx.snapshot,
                    fetch: chunk_ctx.fetch,
                    root_field_ty: &chunk_ctx.field_def.ty,
                    variables: merged_vars,
                    sensitive_secrets: chunk_ctx.sensitive_secrets,
                    secret_redactor: Some(self.deps.secret_redactor.as_ref()),
                    redactor: &pii_redactor,
                    budget: chunk_ctx.budget,
                },
                idx_stream,
            )
            .await;

            match assembly_out {
                FetchAssemblyOutcome::Field {
                    value,
                    mut errors,
                    rows_observed,
                } => {
                    local.actual_cost = local.actual_cost.saturating_add(rows_observed);
                    for p in pii_redactor.forbidden_paths.iter() {
                        let mut full_path = vec![
                            PathSegment::Field(chunk_ctx.step.step_id.clone()),
                            PathSegment::Index(global_idx),
                        ];
                        full_path.extend(p.iter().cloned());
                        errors.push(
                            GraphqlError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE)
                                .with_path(full_path),
                        );
                    }
                    if !errors.is_empty() {
                        local.step_errors.extend(errors);
                    }
                    let mut item_obj = serde_json::Map::new();
                    item_obj.insert(chunk_ctx.fetch.response_key.clone(), value);
                    local
                        .slots
                        .push((global_idx, serde_json::Value::Object(item_obj)));
                }
                FetchAssemblyOutcome::PropagateTopNull {
                    errors,
                    rows_observed,
                } => {
                    local.actual_cost = local.actual_cost.saturating_add(rows_observed);
                    local.step_errors.extend(errors);
                    local.slots.push((global_idx, serde_json::Value::Null));
                }
                FetchAssemblyOutcome::TooLarge {
                    error,
                    rows_observed,
                } => {
                    local.actual_cost = local.actual_cost.saturating_add(rows_observed);
                    return Err((local, BatchChunkAbort::Failed(vec![error])));
                }
            }
        }

        Ok(local)
    }
}
