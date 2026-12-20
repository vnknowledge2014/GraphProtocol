//! Native and emulated `foreach` fanout execution for [`OpenApiConnector`].

use super::*;

impl<U: Upstream> OpenApiConnector<U> {
    pub(super) fn execute_foreach(
        &self,
        reg: &RegisteredOperation,
        base_args: Map<String, Value>,
        request: QueryRequest,
        scope: &CallScope,
        permit: OwnedSemaphorePermit,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        if request.page.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "pagination cannot be combined with foreach",
            ));
        }
        if !request.order_by.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "order_by cannot be combined with foreach",
            ));
        }

        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_for_complete = Arc::clone(&attempts);
        let shared = Arc::clone(&self.shared);
        let scope_owned = scope.clone();

        let foreach_run = if let Some(nb) = reg.extracted.native_batch.clone() {
            self.start_native_foreach(
                reg,
                nb,
                base_args,
                request.foreach,
                scope,
                scope_owned,
                shared,
                attempts,
            )?
        } else {
            self.start_emulated_foreach(
                reg,
                base_args,
                request.foreach,
                scope,
                scope_owned,
                shared,
                attempts,
            )?
        };

        let inner = foreach_run
            .with_upstream_calls(attempts_for_complete)
            .into_bounded_query_stream(self.shared.config.max_response_bytes);

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_native_foreach(
        &self,
        reg: &RegisteredOperation,
        nb: NativeBatchSpec,
        base_args: Map<String, Value>,
        sets: Vec<gap_proto::ngc::v1::VariableSet>,
        scope: &CallScope,
        scope_owned: CallScope,
        shared: Arc<ConnectorShared<U>>,
        attempts: Arc<AtomicU32>,
    ) -> NgcResult<gap_ngc_sdk::foreach::ForeachRun> {
        let Some(target_name) = self.shared.by_path.get(&nb.path) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch target operation missing from connector registry",
            ));
        };
        let Some(target_reg) = self.shared.operations.get(target_name).cloned() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch target schema missing from connector registry",
            ));
        };
        let Some(key_param) = reg.extracted.key_fields.first().cloned() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch operation lacks key parameter",
            ));
        };
        let key_sdl_arg = reg
            .extracted
            .parameters
            .iter()
            .find(|p| p.name == key_param)
            .map_or_else(|| key_param.clone(), |p| p.sdl_arg_name.clone());

        let batch_cap = usize::try_from(nb.max_batch_size).unwrap_or(1).max(1);
        let cfg = ForeachConfig::new(batch_cap, self.shared.config.fanout_concurrency.max(1));
        let item_extracted = reg.extracted.clone();
        let item_input_schema = reg.schema.input_json_schema.clone();

        foreach(sets, cfg, scope, move |batch_structs| {
            let shared = Arc::clone(&shared);
            let target_reg = target_reg.clone();
            let base_args = base_args.clone();
            let item_extracted = item_extracted.clone();
            let item_input_schema = item_input_schema.clone();
            let key_sdl_arg = key_sdl_arg.clone();
            let nb = nb.clone();
            let scope_owned = scope_owned.clone();
            let attempts = Arc::clone(&attempts);

            async move {
                struct NativeBatchGroup {
                    shared_vars: Map<String, Value>,
                    entries: Vec<(usize, Value)>,
                }

                let mut elem_outcomes: Vec<Option<NgcResult<SlotRows>>> =
                    vec![None; batch_structs.len()];
                let mut groups: BTreeMap<String, NativeBatchGroup> = BTreeMap::new();

                for (pos, st) in batch_structs.iter().enumerate() {
                    let mut merged = base_args.clone();
                    match prost_struct_to_json_map_strict(st) {
                        Ok(vars) => merged.extend(vars),
                        Err(err) => {
                            elem_outcomes[pos] = Some(Err(err));
                            continue;
                        }
                    }
                    if let Err(err) = build_request(&item_extracted, &item_input_schema, &merged) {
                        elem_outcomes[pos] = Some(Err(err.into_ngc_error()));
                        continue;
                    }
                    let Some(key_val) = merged.get(&key_sdl_arg).cloned() else {
                        elem_outcomes[pos] = Some(Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "missing required key parameter",
                        )));
                        continue;
                    };

                    let mut shared_vars = Map::new();
                    let mut unsupported_err: Option<NgcErrorInfo> = None;
                    for (var_name, var_val) in &merged {
                        if var_name == &key_sdl_arg || var_val.is_null() {
                            continue;
                        }
                        let item_param_opt = item_extracted
                            .parameters
                            .iter()
                            .find(|p| p.sdl_arg_name == *var_name);
                        let target_param_opt = item_param_opt.and_then(|ip| {
                            target_reg.extracted.parameters.iter().find(|tp| {
                                if tp.name == nb.param {
                                    return false;
                                }
                                if nb.target_has_limit && tp.name == "limit" {
                                    return false;
                                }
                                if target_reg.extracted.has_offset_pagination
                                    && matches!(tp.name.as_str(), "limit" | "offset")
                                {
                                    return false;
                                }
                                if tp.location != ip.location || tp.shape != ip.shape {
                                    return false;
                                }
                                match ip.location {
                                    ParamLocation::Header => tp.name.eq_ignore_ascii_case(&ip.name),
                                    ParamLocation::Query => tp.name == ip.name,
                                    ParamLocation::Path => false,
                                }
                            })
                        });
                        match target_param_opt {
                            Some(tp) => {
                                shared_vars.insert(tp.sdl_arg_name.clone(), var_val.clone());
                            }
                            None => {
                                unsupported_err = Some(NgcErrorInfo::new(
                                    NgcErrorCode::InvalidArgument,
                                    format!(
                                        "variable `{var_name}` is not supported by the batch endpoint of `{}`",
                                        item_extracted.name
                                    ),
                                ));
                                break;
                            }
                        }
                    }

                    if let Some(err) = unsupported_err {
                        elem_outcomes[pos] = Some(Err(err));
                        continue;
                    }

                    let group_key = serde_json::to_string(&canonicalize_json_for_hash(
                        &Value::Object(shared_vars.clone()),
                    ))
                    .unwrap_or_default();
                    groups
                        .entry(group_key)
                        .or_insert_with(|| NativeBatchGroup {
                            shared_vars,
                            entries: Vec::new(),
                        })
                        .entries
                        .push((pos, key_val));
                }

                for group in groups.into_values() {
                    let mut batch_args = group.shared_vars;
                    let mut seen_keys = BTreeSet::new();
                    let mut keys_array = Vec::with_capacity(group.entries.len());
                    for (_, kv) in &group.entries {
                        let k_canon = serde_json::to_string(&canonicalize_json_for_hash(kv))
                            .unwrap_or_default();
                        if seen_keys.insert(k_canon) {
                            keys_array.push(kv.clone());
                        }
                    }
                    let key_count = keys_array.len();
                    let batch_sdl_arg = target_reg
                        .extracted
                        .parameters
                        .iter()
                        .find(|p| p.location == ParamLocation::Query && p.name == nb.param)
                        .map_or_else(|| nb.param.clone(), |p| p.sdl_arg_name.clone());
                    batch_args.insert(batch_sdl_arg, Value::Array(keys_array.clone()));
                    let limit_sdl_arg = target_reg
                        .extracted
                        .parameters
                        .iter()
                        .find(|p| p.location == ParamLocation::Query && p.name == "limit")
                        .map_or_else(|| "limit".to_owned(), |p| p.sdl_arg_name.clone());
                    let offset_sdl_arg = target_reg
                        .extracted
                        .parameters
                        .iter()
                        .find(|p| p.location == ParamLocation::Query && p.name == "offset")
                        .map_or_else(|| "offset".to_owned(), |p| p.sdl_arg_name.clone());
                    let sent_limit: Option<u32> = if nb.target_has_limit {
                        let limit_schema = target_reg
                            .extracted
                            .parameters
                            .iter()
                            .find(|p| p.location == ParamLocation::Query && p.name == "limit")
                            .map(|p| &p.schema);
                        let min_lim = limit_schema
                            .and_then(|s| s.get("minimum"))
                            .and_then(Value::as_f64)
                            .filter(|f| f.is_finite())
                            .map_or(1, |f| {
                                let c = f.ceil();
                                if c <= 1.0 {
                                    1
                                } else if c >= f64::from(u32::MAX) {
                                    u32::MAX
                                } else {
                                    #[allow(
                                        clippy::cast_possible_truncation,
                                        clippy::cast_sign_loss
                                    )]
                                    {
                                        c as u32
                                    }
                                }
                            })
                            .max(1);
                        let max_lim_opt = limit_schema
                            .and_then(|s| s.get("maximum"))
                            .and_then(Value::as_f64)
                            .filter(|f| f.is_finite() && *f >= 1.0)
                            .map(|f| {
                                let fl = f.floor();
                                if fl >= f64::from(u32::MAX) {
                                    u32::MAX
                                } else {
                                    #[allow(
                                        clippy::cast_possible_truncation,
                                        clippy::cast_sign_loss
                                    )]
                                    {
                                        fl as u32
                                    }
                                }
                            });
                        let kc_u32 = u32::try_from(key_count).unwrap_or(u32::MAX);
                        let desired = match max_lim_opt {
                            Some(max_lim) => {
                                if min_lim <= max_lim {
                                    max_lim.max(min_lim)
                                } else {
                                    max_lim
                                }
                            }
                            None => shared.config.max_page_size.max(kc_u32).max(min_lim),
                        };
                        batch_args.insert(limit_sdl_arg.clone(), json!(desired));
                        Some(desired)
                    } else {
                        None
                    };

                    let built = match build_request(
                        &target_reg.extracted,
                        &target_reg.schema.input_json_schema,
                        &batch_args,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            let ngc_err = err.into_ngc_error();
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(ngc_err.clone()));
                            }
                            continue;
                        }
                    };

                    // Native batch targets are collection endpoints: HTTP 404 is an upstream error,
                    // never silently swallowed as empty rows (`ADR-035`, `NGC-020`).
                    let payload_opt = match shared
                        .send_with_retry(built, false, &scope_owned, &attempts)
                        .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            if matches!(
                                err.code,
                                NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                            ) {
                                return Err(err);
                            }
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    let decode_objects =
                        |payload: Option<Value>| -> NgcResult<Vec<Map<String, Value>>> {
                            match payload {
                                None | Some(Value::Null) => Ok(Vec::new()),
                                Some(Value::Array(items)) => items
                                    .into_iter()
                                    .map(|v| match v {
                                        Value::Object(m) => Ok(m),
                                        _ => Err(NgcErrorInfo::new(
                                            NgcErrorCode::UpstreamError,
                                            "native batch endpoint returned non-object element in array",
                                        )),
                                    })
                                    .collect(),
                                Some(Value::Object(m)) => Ok(vec![m]),
                                Some(_) => Err(NgcErrorInfo::new(
                                    NgcErrorCode::UpstreamError,
                                    "native batch endpoint returned non-object/non-array JSON payload",
                                )),
                            }
                        };

                    let mut raw_objects = match decode_objects(payload_opt) {
                        Ok(objs) => objs,
                        Err(err) => {
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    let mut group_truncated = false;
                    let mut page_error: Option<NgcErrorInfo> = None;
                    if let Some(lim) = sent_limit {
                        let lim_usize = usize::try_from(lim).unwrap_or(usize::MAX);
                        if raw_objects.len() >= lim_usize {
                            // Single-object keyed item ops (`response_schema` strictly `object`) yield at most
                            // 1 row per key, so matching all `key_count` keys once proves nothing more exists (`INV-18`).
                            // Multi-row (`array`) or untyped item ops can hold extra rows on later pages even when
                            // page 1 happens to return 1 row per key, so saturation requires offset pagination/truncation.
                            let is_single_object_item = item_extracted
                                .response_schema
                                .as_ref()
                                .is_some_and(is_strict_object_schema);
                            let needs_more = if is_single_object_item {
                                let canonical_req_keys: Vec<CanonicalKey> = keys_array
                                    .iter()
                                    .map(CanonicalKey::from_json_value)
                                    .collect();
                                raw_objects.len() > key_count
                                    || canonical_req_keys.iter().any(|ck| {
                                        let count = raw_objects
                                            .iter()
                                            .filter(|row| {
                                                row.get(&nb.key_field).is_some_and(|field_val| {
                                                    CanonicalKey::from_json_value(field_val) == *ck
                                                })
                                            })
                                            .count();
                                        count != 1
                                    })
                            } else {
                                true
                            };
                            if target_reg.extracted.has_offset_pagination && needs_more {
                                const MAX_NATIVE_BATCH_PAGES: usize = 32;
                                let mut last_page_len = raw_objects.len();
                                let mut pages = 1_usize;
                                while last_page_len >= lim_usize && pages < MAX_NATIVE_BATCH_PAGES {
                                    let mut page_args = batch_args.clone();
                                    page_args
                                        .insert(offset_sdl_arg.clone(), json!(raw_objects.len()));
                                    let Ok(next_built) = build_request(
                                        &target_reg.extracted,
                                        &target_reg.schema.input_json_schema,
                                        &page_args,
                                    ) else {
                                        break;
                                    };
                                    match shared
                                        .send_with_retry(next_built, false, &scope_owned, &attempts)
                                        .await
                                    {
                                        Ok(next_payload) => match decode_objects(next_payload) {
                                            Ok(page_objs) => {
                                                last_page_len = page_objs.len();
                                                if page_objs.is_empty() {
                                                    break;
                                                }
                                                raw_objects.extend(page_objs);
                                                pages += 1;
                                            }
                                            Err(err) => {
                                                page_error = Some(err);
                                                break;
                                            }
                                        },
                                        Err(err) => {
                                            if matches!(
                                                err.code,
                                                NgcErrorCode::Cancelled
                                                    | NgcErrorCode::DeadlineExceeded
                                            ) {
                                                return Err(err);
                                            }
                                            page_error = Some(err);
                                            break;
                                        }
                                    }
                                }
                                if page_error.is_none() && last_page_len >= lim_usize {
                                    group_truncated = true;
                                }
                            } else if !target_reg.extracted.has_offset_pagination && needs_more {
                                group_truncated = true;
                            }
                        }
                    }

                    if let Some(err) = page_error {
                        for (pos, _) in group.entries {
                            elem_outcomes[pos] = Some(Err(err.clone()));
                        }
                        continue;
                    }

                    let slot_keys: Vec<CanonicalKey> = group
                        .entries
                        .iter()
                        .map(|(_, kv)| CanonicalKey::from_json_value(kv))
                        .collect();
                    let partitioned = partition_by_key(
                        &slot_keys,
                        raw_objects,
                        |row| row.get(&nb.key_field).map(CanonicalKey::from_json_value),
                        |row| json_map_to_prost_struct(&row),
                        PartitionOptions {
                            per_slot_cap: None,
                            upstream_truncated: group_truncated,
                            fail_unverified_trailing_slots: false,
                        },
                    );
                    for ((pos, _), slot_res) in group.entries.into_iter().zip(partitioned) {
                        elem_outcomes[pos] = Some(slot_res);
                    }
                }

                let finalized: Vec<NgcResult<SlotRows>> = elem_outcomes
                    .into_iter()
                    .map(|opt| {
                        opt.unwrap_or_else(|| {
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::Internal,
                                "unpopulated foreach batch slot",
                            ))
                        })
                    })
                    .collect();
                Ok(finalized)
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_emulated_foreach(
        &self,
        reg: &RegisteredOperation,
        base_args: Map<String, Value>,
        sets: Vec<gap_proto::ngc::v1::VariableSet>,
        scope: &CallScope,
        scope_owned: CallScope,
        shared: Arc<ConnectorShared<U>>,
        attempts: Arc<AtomicU32>,
    ) -> NgcResult<gap_ngc_sdk::foreach::ForeachRun> {
        let cfg = ForeachConfig::new(1, self.shared.config.fanout_concurrency.max(1));
        let op_clone = reg.clone();
        let is_keyed = !op_clone.extracted.key_fields.is_empty();

        foreach(sets, cfg, scope, move |batch_structs| {
            let shared = Arc::clone(&shared);
            let op_clone = op_clone.clone();
            let base_args = base_args.clone();
            let scope_owned = scope_owned.clone();
            let attempts = Arc::clone(&attempts);

            async move {
                let mut results: Vec<NgcResult<SlotRows>> = Vec::with_capacity(batch_structs.len());
                for st in &batch_structs {
                    let mut merged = base_args.clone();
                    match prost_struct_to_json_map_strict(st) {
                        Ok(vars) => merged.extend(vars),
                        Err(err) => {
                            results.push(Err(err));
                            continue;
                        }
                    }
                    let built = match build_request(
                        &op_clone.extracted,
                        &op_clone.schema.input_json_schema,
                        &merged,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            results.push(Err(err.into_ngc_error()));
                            continue;
                        }
                    };
                    match shared
                        .send_with_retry(built, is_keyed, &scope_owned, &attempts)
                        .await
                    {
                        Ok(None) => results.push(Ok(SlotRows::empty())),
                        Ok(Some(payload)) => {
                            results.push(Ok(SlotRows::new(json_payload_to_rows(payload))));
                        }
                        Err(err) => {
                            if matches!(
                                err.code,
                                NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                            ) {
                                return Err(err);
                            }
                            results.push(Err(err));
                        }
                    }
                }
                Ok(results)
            }
        })
    }
}
