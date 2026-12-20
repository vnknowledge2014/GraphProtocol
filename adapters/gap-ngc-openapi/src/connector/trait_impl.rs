//! `gap_ngc_sdk::Connector` trait implementation for [`OpenApiConnector`].

use super::*;

impl<U: Upstream> Connector for OpenApiConnector<U> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        if !request.known_spec_hash.is_empty()
            && request.known_spec_hash == self.shared.description.spec_hash
        {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(self.shared.description.clone()),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;

        let Some(reg) = self
            .shared
            .operations
            .get(&request.operation)
            .or_else(|| {
                request
                    .operation
                    .split_once('.')
                    .and_then(|(_, op)| self.shared.operations.get(op))
            })
            .cloned()
        else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "unknown query operation",
            ));
        };

        if request.predicate.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "predicate pushdown is not supported by this connector",
            ));
        }

        if !request.as_of.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "as_of time travel is not supported by this connector",
            ));
        }

        let user_args = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };

        let permit = self.acquire_permit()?;

        if !request.foreach.is_empty() {
            return self.execute_foreach(&reg, user_args, request, &scope, permit);
        }

        // Validate base user arguments first before injecting pagination/sort query parameters.
        validate_arguments(&reg.schema.input_json_schema, &user_args)
            .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let mut effective_args = user_args.clone();

        if !request.order_by.is_empty() {
            if !reg.extracted.has_sort {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "operation does not support order_by",
                ));
            }
            if request.order_by.len() > 1 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "only single-column order_by is supported",
                ));
            }
            let ob = &request.order_by[0];
            if ob.path.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "order_by path must not be empty",
                ));
            }
            let sort_expr = if ob.descending {
                format!("-{}", ob.path)
            } else {
                ob.path.clone()
            };
            let sort_sdl_arg = reg
                .extracted
                .parameters
                .iter()
                .find(|p| p.location == ParamLocation::Query && p.name == "sort")
                .map_or_else(|| "sort".to_owned(), |p| p.sdl_arg_name.clone());
            effective_args.insert(sort_sdl_arg, Value::String(sort_expr));
        }

        let args_hash = canonical_args_and_order_hash(&user_args, &request.order_by);
        let mut start_offset = 0_u64;
        let mut requested_page_limit: Option<u32> = None;

        if let Some(ref page) = request.page {
            let has_paging_fields = !page.cursor.is_empty() || page.limit > 0 || page.offset > 0;
            if has_paging_fields && !reg.extracted.has_offset_pagination {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "operation does not support pagination",
                ));
            }
            if !page.cursor.is_empty() {
                start_offset = decode_and_verify_cursor(
                    &self.shared.cursor_key,
                    &page.cursor,
                    &reg.extracted.name,
                    &args_hash,
                    &scope.tenant_id,
                )?;
            } else if page.offset > 0 {
                start_offset = u64::from(page.offset);
            }
            if page.limit > 0 {
                let op_page_cap = match reg.extracted.limit_maximum {
                    Some(lim_max) => self
                        .shared
                        .config
                        .max_page_size
                        .min(lim_max.saturating_sub(1)),
                    None => self.shared.config.max_page_size,
                };
                requested_page_limit = Some(page.limit.min(op_page_cap));
            }
        }

        if reg.extracted.has_offset_pagination {
            let limit_sdl_arg = reg
                .extracted
                .parameters
                .iter()
                .find(|p| p.location == ParamLocation::Query && p.name == "limit")
                .map_or_else(|| "limit".to_owned(), |p| p.sdl_arg_name.clone());
            let offset_sdl_arg = reg
                .extracted
                .parameters
                .iter()
                .find(|p| p.location == ParamLocation::Query && p.name == "offset")
                .map_or_else(|| "offset".to_owned(), |p| p.sdl_arg_name.clone());
            if let Some(lim) = requested_page_limit {
                // Effective page size `P = min(page.limit, config.max_page_size, limit_maximum - 1)`.
                // Send `max(P + 1, limit_minimum) <= limit_maximum` so exact last pages emit
                // `next_cursor = ""` without violating upstream schema bounds; truncate locally to `P`.
                let min_limit = u64::from(reg.extracted.limit_minimum.unwrap_or(1));
                let upstream_limit = u64::from(lim).saturating_add(1).max(min_limit);
                effective_args.insert(limit_sdl_arg, json!(upstream_limit));
                effective_args.insert(offset_sdl_arg, json!(start_offset));
            } else if start_offset > 0 {
                effective_args.insert(offset_sdl_arg, json!(start_offset));
            }
        }

        let built = build_request(
            &reg.extracted,
            &reg.schema.input_json_schema,
            &effective_args,
        )
        .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let shared = Arc::clone(&self.shared);
        let is_keyed = !reg.extracted.key_fields.is_empty();
        let is_paginated = reg.extracted.has_offset_pagination;
        let op_name = reg.extracted.name.clone();
        let max_response_bytes = self.shared.config.max_response_bytes;

        struct SoloState<U> {
            shared: Arc<ConnectorShared<U>>,
            built: Option<BuiltRequest>,
            pending_complete: Option<Complete>,
            scope: CallScope,
            is_keyed: bool,
            is_paginated: bool,
            op_name: String,
            args_hash: String,
            start_offset: u64,
            requested_page_limit: Option<u32>,
            max_response_bytes: u64,
            done: bool,
        }

        let init = SoloState {
            shared,
            built: Some(built),
            pending_complete: None,
            scope,
            is_keyed,
            is_paginated,
            op_name,
            args_hash,
            start_offset,
            requested_page_limit,
            max_response_bytes,
            done: false,
        };

        let inner: BoxStream<QueryResponse> = Box::pin(stream::unfold(init, |mut st| async move {
            if st.done {
                return None;
            }
            if let Some(complete) = st.pending_complete.take() {
                st.done = true;
                return Some((
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(complete)),
                    }),
                    st,
                ));
            }

            let built_req = st.built.take()?;

            let attempts = AtomicU32::new(0);
            let started = Instant::now();
            match st
                .shared
                .send_with_retry(built_req, st.is_keyed, &st.scope, &attempts)
                .await
            {
                Err(err) => {
                    st.done = true;
                    Some((Err(err), st))
                }
                Ok(payload_opt) => {
                    let mut rows = match payload_opt {
                        None => Vec::new(),
                        Some(payload) => json_payload_to_rows(payload),
                    };

                    let mut has_more_page = false;
                    if let Some(lim) = st.requested_page_limit {
                        let lim_usize = usize::try_from(lim).unwrap_or(usize::MAX);
                        if rows.len() > lim_usize {
                            rows.truncate(lim_usize);
                            has_more_page = true;
                        }
                    }

                    let truncated = truncate_rows_to_byte_cap(&mut rows, st.max_response_bytes);

                    let emitted_u64 = u64::try_from(rows.len()).unwrap_or(u64::MAX);
                    let next_cursor =
                        if st.is_paginated && (has_more_page || (truncated && emitted_u64 > 0)) {
                            encode_cursor(
                                &st.shared.cursor_key,
                                &st.op_name,
                                &st.args_hash,
                                &st.scope.tenant_id,
                                st.start_offset.saturating_add(emitted_u64),
                            )
                        } else {
                            String::new()
                        };

                    let latency_us =
                        u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
                    st.pending_complete = Some(Complete {
                        next_cursor,
                        truncated,
                        rows_total: emitted_u64,
                        upstream_calls: attempts.load(Ordering::Acquire),
                        latency_us,
                    });

                    Some((
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows,
                                last_for_index: true,
                                error: None,
                            })),
                        }),
                        st,
                    ))
                }
            }
        }));

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let weight = self.shared.current_capacity_weight();
        let mut details = Map::with_capacity(1);
        details.insert("capacity_weight".to_owned(), json!(weight));
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: Some(json_map_to_prost_struct(&details)),
        })
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        if !self.shared.config.enable_mutations {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "OpenAPI connector is read-only when enable_mutations=false",
            ));
        }
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let _permit = self.acquire_permit()?;

        let reg = self
            .shared
            .operations
            .get(&request.operation)
            .or_else(|| {
                request
                    .operation
                    .split_once('.')
                    .and_then(|(_, op)| self.shared.operations.get(op))
            })
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("unknown OpenAPI operation `{}`", request.operation),
                )
            })?;
        if reg.extracted.method == HttpMethod::Get {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("operation `{}` is a read-only query", request.operation),
            ));
        }

        let args_map = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };
        let (mut built, body_bytes) =
            build_mutation_request(&reg.extracted, &reg.schema.input_json_schema, &args_map)
                .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let idem_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .filter(|s| !s.is_empty());

        let canon_args_val = canonicalize_json_for_hash(&Value::Object(args_map.clone()));
        let args_canon = serde_json::to_string(&canon_args_val).unwrap_or_else(|_| "{}".to_owned());
        let raw_args_val = Value::Object(args_map.clone());

        if request.dry_run {
            if let Some(ref proof) = request.approval {
                let vk = self
                    .shared
                    .config
                    .approval_verifying_key
                    .as_ref()
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::FailedPrecondition,
                            "approval_verifying_key must be configured to verify ApprovalProof",
                        )
                    })?;
                verify_approval_proof_v2(
                    vk,
                    proof,
                    &scope.tenant_id,
                    &self.shared.config.connector_id,
                    &request.operation,
                    &raw_args_val,
                    idem_key.as_deref().unwrap_or(""),
                    current_unix_ms(),
                    self.shared.config.max_approval_ttl_ms,
                )?;
            }
            let mut report = Map::new();
            report.insert("dryRun".to_owned(), Value::Bool(true));
            report.insert("valid".to_owned(), Value::Bool(true));
            report.insert(
                "operation".to_owned(),
                Value::String(reg.extracted.name.clone()),
            );
            return Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeDryRun as i32,
                was_replayed: false,
                compensation_token: String::new(),
                error: None,
                dry_run_report: Some(json_map_to_prost_struct(&report)),
            });
        }

        // Verify ApprovalProof before replay lookup or upstream dispatch (`NGC-032`, `INV-09`).
        let verified_approval_id: Option<String> = match reg.extracted.side_effect {
            crate::extract::OpenApiSideEffect::Irreversible => {
                let proof = request.approval.as_ref().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        format!(
                            "ApprovalProof is required before executing irreversible OpenAPI mutation `{}`",
                            reg.extracted.name
                        ),
                    )
                })?;
                let key = idem_key.as_deref().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "irreversible OpenAPI mutation requires a non-empty idempotency_key bound in ApprovalProof",
                    )
                })?;
                let vk = self
                    .shared
                    .config
                    .approval_verifying_key
                    .as_ref()
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::FailedPrecondition,
                            "approval_verifying_key must be configured to execute irreversible OpenAPI mutations",
                        )
                    })?;
                verify_approval_proof_v2(
                    vk,
                    proof,
                    &scope.tenant_id,
                    &self.shared.config.connector_id,
                    &request.operation,
                    &raw_args_val,
                    key,
                    current_unix_ms(),
                    self.shared.config.max_approval_ttl_ms,
                )?;
                Some(proof.approval_id.clone())
            }
            crate::extract::OpenApiSideEffect::Reversible
            | crate::extract::OpenApiSideEffect::None => {
                if let Some(ref proof) = request.approval {
                    let vk = self
                        .shared
                        .config
                        .approval_verifying_key
                        .as_ref()
                        .ok_or_else(|| {
                            NgcErrorInfo::new(
                                NgcErrorCode::FailedPrecondition,
                                "approval_verifying_key must be configured to verify ApprovalProof",
                            )
                        })?;
                    verify_approval_proof_v2(
                        vk,
                        proof,
                        &scope.tenant_id,
                        &self.shared.config.connector_id,
                        &request.operation,
                        &raw_args_val,
                        idem_key.as_deref().unwrap_or(""),
                        current_unix_ms(),
                        self.shared.config.max_approval_ttl_ms,
                    )?;
                    Some(proof.approval_id.clone())
                } else {
                    None
                }
            }
        };

        if let Some(ref key) = idem_key {
            let cache_key = (
                scope.tenant_id.clone(),
                reg.extracted.name.clone(),
                key.clone(),
            );
            let mut guard = self.shared.mutate_idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency cache lock poisoned")
            })?;
            if let Some(replayed) = guard.lookup(&cache_key, &args_canon, SystemTime::now())? {
                return Ok(replayed);
            }
        }

        if let Some(ref approval_id) = verified_approval_id {
            let mut replay_guard = self.shared.approval_replay.lock().map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    "approval replay cache lock poisoned",
                )
            })?;
            if !replay_guard.consume_once(
                &scope.tenant_id,
                approval_id,
                current_unix_ms(),
                self.shared.config.max_approval_ttl_ms,
            ) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "approval proof replay rejected",
                ));
            }
        }

        if let Some(ref key) = idem_key
            && let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(b"idempotency-key"),
                HeaderValue::from_str(key),
            )
        {
            built.headers.push((hname, hval));
        }

        let authed = self.shared.attach_auth(built)?;
        let now = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let remaining = scope.deadline.duration_since(now);
        let timeout = self.shared.config.request_timeout.min(remaining);
        let up_req = UpstreamRequest {
            path_and_query: authed.path_and_query,
            headers: authed.headers,
            timeout,
        };
        let method = reg.extracted.method.as_str();
        let send_outcome = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(scope.deadline) => {
                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
            }
            res = self.shared.upstream.send_with_method(method, up_req, body_bytes) => res,
        };

        let resp = match send_outcome {
            Ok(r) => r,
            Err(UpstreamError::Timeout) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "upstream mutation timed out",
                ));
            }
            Err(UpstreamError::Connect) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    "upstream connection failed",
                ));
            }
            Err(UpstreamError::BodyTooLarge { max_bytes }) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("upstream response body exceeds cap of {max_bytes} bytes"),
                ));
            }
            Err(UpstreamError::Transport) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream HTTP transport error",
                ));
            }
            Err(UpstreamError::EgressDenied) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "outbound HTTP request denied by egress policy",
                ));
            }
        };

        self.shared
            .update_capacity_weight(&resp.headers, &scope.request_id);
        let status = resp.status;
        if !status.is_success() {
            if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "upstream rejected mutation arguments",
                ));
            }
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream rejected connector credentials",
                ));
            }
            if status == StatusCode::NOT_FOUND {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    "upstream mutation endpoint returned 404",
                ));
            }
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream mutation failed with status {}", status.as_u16()),
            ));
        }

        let json_val = decode_2xx_payload(
            &resp.headers,
            &resp.body,
            self.shared.config.max_upstream_body_bytes,
            self.shared.config.allow_binary,
        )
        .map_err(|e| NgcErrorInfo::new(NgcErrorCode::UpstreamError, e.to_string()))?;

        let result_map = match json_val {
            Value::Object(map) => map,
            other => {
                let mut m = Map::new();
                m.insert("value".to_owned(), other);
                m
            }
        };
        let compensation_token = result_map
            .get("compensation_token")
            .or_else(|| result_map.get("compensationToken"))
            .or_else(|| result_map.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        let mutate_resp = MutateResponse {
            result: Some(json_map_to_prost_struct(&result_map)),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token,
            error: None,
            dry_run_report: None,
        };

        if let Some(ref key) = idem_key
            && let Ok(mut guard) = self.shared.mutate_idempotency.lock()
        {
            guard.insert(
                (
                    scope.tenant_id.clone(),
                    reg.extracted.name.clone(),
                    key.clone(),
                ),
                args_canon,
                mutate_resp.clone(),
                SystemTime::now(),
            );
        }

        Ok(mutate_resp)
    }
}
