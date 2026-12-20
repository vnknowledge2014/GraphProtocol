//! `Connector` implementation for `gap-ngc-browser` (`CUA-001`..`CUA-014`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, Limits, MetaSummary, MutateRequest, MutateResponse, MutationOutcome, OpKind,
    OperationDescriptor, Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus,
    SideEffectHint, query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use prost_types::{
    ListValue, Struct as ProtoStruct, Value as ProtoValue, value::Kind as ProtoKind,
};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::driver::{BrowserActionKind, BrowserActionRequest, BrowserDriver};
use crate::macro_distill::{ActionTraceEntry, compile_browser_macro};
use crate::policy::{
    AxSnapshot, BrowserPolicy, CuaError, KillSwitch, compute_ax_diff, is_destructive_action,
    is_sensitive_node, mask_and_spotlight_snapshot, spotlight_untrusted,
};
use crate::webmcp::{
    is_tools_policy_allowed_for_origin, normalize_origin, webmcp_to_operation_descriptor,
};

/// Canonical protocol tag stored in `ConnectorDescription` annotations (`CUA-002`).
pub const BROWSER_PROTOCOL_TAG: &str = "browser";

/// Query operation returning the masked, spotlighted semantic AX snapshot or incremental diff.
pub const OP_BROWSER_SNAPSHOT_TREE: &str = "browserSnapshotTree";
/// Query operation filtering semantic AX nodes by role, name substring, or interactivity.
pub const OP_BROWSER_QUERY_NODES: &str = "browserQueryNodes";
/// Query operation returning bounded, non-cacheable screenshot bytes + BLAKE3 + optional Set-of-Mark.
pub const OP_BROWSER_CAPTURE_SCREEN: &str = "browserCaptureScreen";
/// Query operation listing W3C WebMCP tools permitted by `Permissions-Policy`.
pub const OP_WEBMCP_LIST_TOOLS: &str = "webmcpListTools";
/// Mutation operation navigating to a policy-validated `http://` or `https://` URL.
pub const OP_BROWSER_NAVIGATE: &str = "browserNavigate";
/// Mutation operation executing a semantic browser action (`click`, `typeText`, `pressKey`, ...).
pub const OP_BROWSER_ACT: &str = "browserAct";
/// Mutation operation injecting a `Vault`-resolved `SecretRef` without echoing raw secret material.
pub const OP_BROWSER_TYPE_SECRET: &str = "browserTypeSecret";
/// Mutation operation invoking a W3C WebMCP tool subject to `Permissions-Policy` and approval gates.
pub const OP_WEBMCP_CALL_TOOL: &str = "webmcpCallTool";
/// Mutation operation compiling a verified action trace into a deterministic replayable macro.
pub const OP_BROWSER_COMPILE_MACRO: &str = "browserCompileMacro";

/// Native Graph Connector exposing semantic browser AX trees and W3C WebMCP (`CUA-001`..`CUA-014`).
#[derive(Clone)]
pub struct BrowserConnector {
    connector_id: String,
    policy: BrowserPolicy,
    driver: Arc<dyn BrowserDriver>,
    spec_hash: String,
    /// Tenant-scoped last sanitized snapshot for optional incremental AX diffing (`CUA-013`, `INV-09`).
    /// Never used as a `ResponseCache` (`CUA-014`).
    last_snapshots: Arc<Mutex<BTreeMap<String, AxSnapshot>>>,
}

impl std::fmt::Debug for BrowserConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserConnector")
            .field("connector_id", &self.connector_id)
            .field("policy", &self.policy)
            .finish()
    }
}

impl BrowserConnector {
    /// Creates a new [`BrowserConnector`] with default trust tier `T2` and tag `"browser"` (`CUA-002`).
    #[must_use]
    pub fn new(
        connector_id: impl Into<String>,
        policy: BrowserPolicy,
        driver: Arc<dyn BrowserDriver>,
    ) -> Self {
        let id = connector_id.into();
        let sig = format!(
            "{id}:{}:{}:{}:{}",
            BROWSER_PROTOCOL_TAG,
            policy.spec.cdp_endpoint,
            policy.spec.webmcp_enabled,
            policy.spec.allow_screenshots
        );
        let spec_hash = hex_encode(&blake3_hash(sig.as_bytes()));
        Self {
            connector_id: id,
            policy,
            driver,
            spec_hash,
            last_snapshots: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Returns the active [`BrowserPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &BrowserPolicy {
        &self.policy
    }

    /// Returns the cooperative [`KillSwitch`] handle (`CUA-010`).
    #[must_use]
    pub fn kill_switch(&self) -> &KillSwitch {
        &self.policy.kill_switch
    }

    /// Returns total actions consumed from the session budget (`CUA-010`).
    #[must_use]
    pub fn actions_executed(&self) -> u32 {
        self.policy.budget.used()
    }

    fn source_label(&self, origin: &str) -> String {
        format!("{BROWSER_PROTOCOL_TAG}:{}/{}", self.connector_id, origin)
    }

    fn describe_operations(&self) -> Vec<OperationDescriptor> {
        let base_ann = || {
            let mut m = HashMap::new();
            m.insert(
                "gap.protocolTag".to_owned(),
                BROWSER_PROTOCOL_TAG.to_owned(),
            );
            m.insert("gap.trustTier".to_owned(), "T2".to_owned());
            m.insert("gap.cacheable".to_owned(), "false".to_owned());
            m.insert("gap.untrustedContent".to_owned(), "true".to_owned());
            m
        };
        let mk = |name: &str, kind: OpKind, desc: &str, side_effect: SideEffectHint, idem: bool| {
            OperationDescriptor {
                name: name.to_owned(),
                kind: kind as i32,
                description: desc.to_owned(),
                input_schema: None,
                output_schema: None,
                side_effect_hint: side_effect as i32,
                idempotent_hint: idem,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 1,
                pagination: 0,
                key_fields: Vec::new(),
                annotations: base_ann(),
            }
        };
        vec![
            mk(
                OP_BROWSER_SNAPSHOT_TREE,
                OpKind::Query,
                "Capture masked, spotlighted semantic accessibility tree or incremental diff",
                SideEffectHint::SeNone,
                true,
            ),
            mk(
                OP_BROWSER_QUERY_NODES,
                OpKind::Query,
                "Query semantic accessibility nodes by role, text, or interactivity",
                SideEffectHint::SeNone,
                true,
            ),
            mk(
                OP_BROWSER_CAPTURE_SCREEN,
                OpKind::Query,
                "Opt-in bounded non-cacheable screenshot fallback with BLAKE3 digest",
                SideEffectHint::SeNone,
                true,
            ),
            mk(
                OP_WEBMCP_LIST_TOOLS,
                OpKind::Query,
                "List W3C WebMCP navigator.modelContext tools permitted by Permissions-Policy",
                SideEffectHint::SeNone,
                true,
            ),
            mk(
                OP_BROWSER_NAVIGATE,
                OpKind::Mutation,
                "Navigate active tab to a policy-validated http(s) URL",
                SideEffectHint::SeReversible,
                false,
            ),
            mk(
                OP_BROWSER_ACT,
                OpKind::Mutation,
                "Execute a semantic browser action with destructive approval gating",
                SideEffectHint::SeReversible,
                false,
            ),
            mk(
                OP_BROWSER_TYPE_SECRET,
                OpKind::Mutation,
                "Inject a vault-resolved SecretRef into a sensitive field without echoing plaintext",
                SideEffectHint::SeReversible,
                false,
            ),
            mk(
                OP_WEBMCP_CALL_TOOL,
                OpKind::Mutation,
                "Invoke a W3C WebMCP tool honoring Permissions-Policy and approval gates",
                SideEffectHint::SeReversible,
                false,
            ),
            mk(
                OP_BROWSER_COMPILE_MACRO,
                OpKind::Mutation,
                "Compile verified action trace into a deterministic secret-free replayable macro",
                SideEffectHint::SeNone,
                true,
            ),
        ]
    }

    async fn exec_query(&self, request: QueryRequest, scope: CallScope) -> NgcResult<Value> {
        let permit = self
            .policy
            .begin_action(&scope.cancel, scope.deadline)
            .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
        let args = proto_struct_to_json(request.arguments.as_ref());
        let cancel = permit.cancel_token();
        let deadline = permit.deadline();

        let op_name = request
            .operation
            .strip_prefix(&format!("{}.", self.connector_id))
            .unwrap_or(request.operation.as_str());
        let mut val = match op_name {
            OP_BROWSER_SNAPSHOT_TREE => {
                let raw = self
                    .driver
                    .snapshot_tree(cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let src = self.source_label(&raw.url);
                let sanitized = mask_and_spotlight_snapshot(
                    &raw,
                    &src,
                    self.policy.spec.mask_sensitive_fields,
                    &self.policy.redactor,
                );
                let incremental = args
                    .get("incremental")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let since_id = args.get("sinceSnapshotId").and_then(Value::as_str);
                let mut cache = self.last_snapshots.lock().await;
                let prev_opt = cache.get(&scope.tenant_id).cloned();
                cache.insert(scope.tenant_id.clone(), sanitized.clone());
                drop(cache);

                if (incremental || since_id.is_some())
                    && let Some(prev) = prev_opt
                    && since_id.is_none_or(|id| id == prev.snapshot_id)
                {
                    let diff = compute_ax_diff(&prev, &sanitized);
                    json!({
                        "mode": "diff",
                        "trustTier": "T2",
                        "cacheable": false,
                        "cacheControl": "no-store",
                        "tenantId": scope.tenant_id,
                        "diff": diff,
                    })
                } else {
                    json!({
                        "mode": "full",
                        "trustTier": "T2",
                        "cacheable": false,
                        "cacheControl": "no-store",
                        "tenantId": scope.tenant_id,
                        "snapshot": sanitized,
                    })
                }
            }
            OP_BROWSER_QUERY_NODES => {
                let raw = self
                    .driver
                    .snapshot_tree(cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let role_filter = args
                    .get("role")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase);
                let text_filter = args
                    .get("text")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase);
                let interactive_only = args
                    .get("interactiveOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                // Filter raw AX text BEFORE wrapping fields with `<gap:untrusted>` spotlight tags
                // so queries never match synthetic tag markup.
                let filtered_nodes: Vec<_> = raw
                    .nodes
                    .iter()
                    .filter(|n| {
                        role_filter
                            .as_deref()
                            .is_none_or(|r| n.role.eq_ignore_ascii_case(r))
                    })
                    .filter(|n| {
                        text_filter.as_deref().is_none_or(|q| {
                            n.name.to_ascii_lowercase().contains(q)
                                || n.description
                                    .as_deref()
                                    .is_some_and(|d| d.to_ascii_lowercase().contains(q))
                        })
                    })
                    .filter(|n| !interactive_only || n.interactive)
                    .cloned()
                    .collect();
                let filtered_raw = AxSnapshot {
                    nodes: filtered_nodes,
                    ..raw.clone()
                };
                let src = self.source_label(&raw.url);
                let sanitized = mask_and_spotlight_snapshot(
                    &filtered_raw,
                    &src,
                    self.policy.spec.mask_sensitive_fields,
                    &self.policy.redactor,
                );
                json!({
                    "snapshotId": sanitized.snapshot_id,
                    "trustTier": "T2",
                    "cacheable": false,
                    "cacheControl": "no-store",
                    "nodes": sanitized.nodes,
                })
            }
            OP_BROWSER_CAPTURE_SCREEN => {
                if !self.policy.spec.allow_screenshots {
                    return Err(CuaError::ScreenshotDenied(
                        "allow_screenshots is false (CUA-007)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let snap_opt = if self.policy.spec.allow_set_of_mark {
                    let raw_snap = self
                        .driver
                        .snapshot_tree(cancel.clone(), deadline)
                        .await
                        .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                    let src = self.source_label(&raw_snap.url);
                    Some(mask_and_spotlight_snapshot(
                        &raw_snap,
                        &src,
                        self.policy.spec.mask_sensitive_fields,
                        &self.policy.redactor,
                    ))
                } else {
                    None
                };
                let shot = self
                    .driver
                    .capture_screenshot(cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let result = self
                    .policy
                    .build_screenshot_result(
                        shot.media_type,
                        &shot.data,
                        shot.width,
                        shot.height,
                        snap_opt.as_ref(),
                    )
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                serde_json::to_value(result).map_err(|e| {
                    CuaError::Transport(e.to_string()).into_ngc_redacted(&self.policy.redactor)
                })?
            }
            OP_WEBMCP_LIST_TOOLS => {
                if !self.policy.spec.webmcp_enabled {
                    return Err(CuaError::WebMcpDenied(
                        "webmcp_enabled is false (CUA-004)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let snap = self
                    .driver
                    .snapshot_tree(cancel.clone(), deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let live_origin = normalize_origin(&snap.url);
                let (perm_policy, tools) = self
                    .driver
                    .list_webmcp_tools(cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let policy_slice: Vec<&str> = perm_policy.as_deref().into_iter().collect();
                if !is_tools_policy_allowed_for_origin(&policy_slice, live_origin.as_deref()) {
                    return Err(CuaError::WebMcpDenied(
                        "origin Permissions-Policy suppresses WebMCP (CUA-004)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let origin = live_origin.as_deref().unwrap_or(&snap.url);
                let src = self.source_label(origin);
                let descriptors: Vec<_> = tools
                    .iter()
                    .map(|t| {
                        let desc = webmcp_to_operation_descriptor(t, origin, &self.policy.redactor);
                        json!({
                            "name": desc.name,
                            "toolName": spotlight_untrusted(&src, &self.policy.redactor.redact_text(&t.name)),
                            "kind": if desc.kind == OpKind::Query as i32 { "QUERY" } else { "MUTATION" },
                            "sideEffectHint": desc.side_effect_hint,
                            "description": desc.description,
                            "annotations": desc.annotations,
                        })
                    })
                    .collect();
                json!({
                    "trustTier": "T2",
                    "cacheable": false,
                    "cacheControl": "no-store",
                    "permissionsPolicy": perm_policy.as_deref().map(|p| spotlight_untrusted(&src, &self.policy.redactor.redact_text(p))),
                    "tools": descriptors,
                })
            }
            other => {
                return Err(
                    CuaError::NotFound(format!("unknown browser query `{other}`"))
                        .into_ngc_redacted(&self.policy.redactor),
                );
            }
        };

        self.policy
            .redactor
            .redact_json_registered_secrets(&mut val);
        Ok(val)
    }

    async fn exec_mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> NgcResult<MutateResponse> {
        let permit = self
            .policy
            .begin_action(&scope.cancel, scope.deadline)
            .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
        let args = proto_struct_to_json(request.arguments.as_ref());
        let idem_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.as_str())
            .filter(|s| !s.is_empty());
        let cancel = permit.cancel_token();
        let deadline = permit.deadline();

        let op_name = request
            .operation
            .strip_prefix(&format!("{}.", self.connector_id))
            .unwrap_or(request.operation.as_str());
        let out = match op_name {
            OP_BROWSER_NAVIGATE => {
                let url = args
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CuaError::InvalidArgument("missing `url` argument".to_owned()))
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                self.policy
                    .validate_navigation_url(url)
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let escalation = self
                    .policy
                    .check_action_gate(
                        OP_BROWSER_NAVIGATE,
                        &args,
                        false,
                        request.approval.as_ref(),
                        idem_key,
                    )
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let page = self
                    .driver
                    .navigate(url, cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                // Re-validate post-redirect final URL against navigation policy (`CUA-003`).
                self.policy
                    .validate_navigation_url(&page.url)
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let src = self.source_label(&page.url);
                Ok(json!({
                    "url": spotlight_untrusted(&src, &self.policy.redactor.redact_text(&page.url)),
                    "title": spotlight_untrusted(&src, &self.policy.redactor.redact_text(&page.title)),
                    "trustTier": "T2",
                    "cacheable": false,
                    "ruleOfTwo": escalation,
                }))
            }
            OP_BROWSER_ACT => {
                let req = parse_action_request(&args)
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let mut destructive = is_destructive_action(
                    req.label_hint.as_deref(),
                    req.key_combo.as_deref(),
                    false,
                    false,
                );
                let mut action_source = format!("{BROWSER_PROTOCOL_TAG}:{}", self.connector_id);
                if let Some(target_id) = req.node_id.as_deref() {
                    let live_snap = self
                        .driver
                        .snapshot_tree(cancel.clone(), deadline)
                        .await
                        .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                    action_source = self.source_label(&live_snap.url);
                    let target = live_snap
                        .nodes
                        .iter()
                        .find(|n| n.node_id == target_id)
                        .ok_or_else(|| {
                            CuaError::NotFound(format!("target AX node `{target_id}` not found"))
                        })
                        .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                    destructive = destructive
                        || is_destructive_action(Some(&target.name), None, false, false)
                        || is_destructive_action(target.description.as_deref(), None, false, false)
                        || is_destructive_action(Some(&target.role), None, false, false);
                }
                let escalation = self
                    .policy
                    .check_action_gate(
                        OP_BROWSER_ACT,
                        &args,
                        destructive,
                        request.approval.as_ref(),
                        idem_key,
                    )
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let res = self
                    .driver
                    .act(&req, cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let sanitized_snap = res.snapshot.as_ref().map(|s| {
                    let src = self.source_label(&s.url);
                    action_source.clone_from(&src);
                    mask_and_spotlight_snapshot(
                        s,
                        &src,
                        self.policy.spec.mask_sensitive_fields,
                        &self.policy.redactor,
                    )
                });
                Ok(json!({
                    "ok": res.ok,
                    "nodeId": res.node_id,
                    "message": spotlight_untrusted(&action_source, &self.policy.redactor.redact_text(&res.message)),
                    "destructive": destructive,
                    "trustTier": "T2",
                    "ruleOfTwo": escalation,
                    "snapshot": sanitized_snap,
                }))
            }
            OP_BROWSER_TYPE_SECRET => {
                let node_id = args
                    .get("nodeId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CuaError::InvalidArgument("missing `nodeId` argument".to_owned())
                    })
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let secret_ref = args
                    .get("secretRef")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CuaError::SecretError(
                            "browserTypeSecret requires `secretRef` (plaintext forbidden, CUA-005)"
                                .to_owned(),
                        )
                    })
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                if args.get("value").is_some() || args.get("plaintext").is_some() {
                    return Err(CuaError::SecretError(
                        "plaintext secret arguments are forbidden in browserTypeSecret (CUA-005)"
                            .to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                // Verify target exists in live AX tree and is sensitive/password BEFORE resolving
                // any secret material from the vault (`CUA-005`).
                let live_snap = self
                    .driver
                    .snapshot_tree(cancel.clone(), deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let mut action_source = self.source_label(&live_snap.url);
                let target = live_snap
                    .nodes
                    .iter()
                    .find(|n| n.node_id == node_id)
                    .ok_or_else(|| {
                        CuaError::NotFound(format!("target AX node `{node_id}` not found"))
                    })
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let is_sensitive = target.sensitive
                    || is_sensitive_node(
                        &target.role,
                        target.input_type.as_deref(),
                        target.autocomplete.as_deref(),
                        &target.name,
                    );
                if !is_sensitive {
                    return Err(CuaError::SecretError(
                        "target node is not a sensitive/password field (CUA-005)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let secret = self
                    .policy
                    .resolve_secret_ref(secret_ref)
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let res = self
                    .driver
                    .type_secret(node_id, secret, cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let sanitized_snap = res.snapshot.as_ref().map(|s| {
                    let src = self.source_label(&s.url);
                    action_source.clone_from(&src);
                    mask_and_spotlight_snapshot(
                        s,
                        &src,
                        self.policy.spec.mask_sensitive_fields,
                        &self.policy.redactor,
                    )
                });
                Ok(json!({
                    "ok": res.ok,
                    "nodeId": res.node_id,
                    "message": spotlight_untrusted(&action_source, &self.policy.redactor.redact_text(&res.message)),
                    "secretRef": secret_ref,
                    "masked": self.policy.spec.mask_sensitive_fields,
                    "trustTier": "T2",
                    "snapshot": sanitized_snap,
                }))
            }
            OP_WEBMCP_CALL_TOOL => {
                if !self.policy.spec.webmcp_enabled {
                    return Err(CuaError::WebMcpDenied(
                        "webmcp_enabled is false (CUA-004)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let tool_name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CuaError::InvalidArgument("missing `name` argument".to_owned()))
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let tool_args = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let live_snap = self
                    .driver
                    .snapshot_tree(cancel.clone(), deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let live_origin = normalize_origin(&live_snap.url);
                let (perm_policy, tools) = self
                    .driver
                    .list_webmcp_tools(cancel.clone(), deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let policy_slice: Vec<&str> = perm_policy.as_deref().into_iter().collect();
                if !is_tools_policy_allowed_for_origin(&policy_slice, live_origin.as_deref()) {
                    return Err(CuaError::WebMcpDenied(
                        "origin Permissions-Policy suppresses WebMCP (CUA-004)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let tool = tools
                    .iter()
                    .find(|t| t.name == tool_name)
                    .ok_or_else(|| {
                        CuaError::NotFound(format!("WebMCP tool `{tool_name}` not found"))
                    })
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                // Never trust page-supplied `destructive_hint: false` to waive approval gates on
                // obviously destructive tool names or descriptions (`CUA-004`, `CUA-006`).
                let destructive =
                    is_destructive_action(
                        Some(tool_name),
                        None,
                        tool.hints.destructive_hint,
                        tool.hints.consequential_hint,
                    ) || is_destructive_action(Some(&tool.description), None, false, false);
                let escalation = self
                    .policy
                    .check_action_gate(
                        OP_WEBMCP_CALL_TOOL,
                        &args,
                        destructive,
                        request.approval.as_ref(),
                        idem_key,
                    )
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let (post_policy, result_val) = self
                    .driver
                    .call_webmcp_tool(tool_name, tool_args, cancel, deadline)
                    .await
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let post_slice: Vec<&str> = post_policy.as_deref().into_iter().collect();
                if !is_tools_policy_allowed_for_origin(&post_slice, live_origin.as_deref()) {
                    return Err(CuaError::WebMcpDenied(
                        "origin Permissions-Policy suppressed WebMCP result (CUA-004)".to_owned(),
                    )
                    .into_ngc_redacted(&self.policy.redactor));
                }
                let serialized =
                    serde_json::to_string(&result_val).unwrap_or_else(|_| "null".to_owned());
                let src = format!("webmcp:{tool_name}");
                let spotlighted =
                    spotlight_untrusted(&src, &self.policy.redactor.redact_text(&serialized));
                Ok(json!({
                    "tool": spotlight_untrusted(&src, &self.policy.redactor.redact_text(tool_name)),
                    "trustTier": "T2",
                    "untrustedContent": true,
                    "ruleOfTwo": escalation,
                    "result": spotlighted,
                }))
            }
            OP_BROWSER_COMPILE_MACRO => {
                let macro_id = args
                    .get("macroId")
                    .and_then(Value::as_str)
                    .unwrap_or("macro-default");
                let trace_val = args
                    .get("trace")
                    .cloned()
                    .ok_or_else(|| CuaError::InvalidMacro("missing `trace` array".to_owned()))
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                let trace: Vec<ActionTraceEntry> =
                    serde_json::from_value(trace_val).map_err(|e| {
                        CuaError::InvalidMacro(e.to_string())
                            .into_ngc_redacted(&self.policy.redactor)
                    })?;
                let compiled = compile_browser_macro(macro_id, &trace)
                    .map_err(|e| e.into_ngc_redacted(&self.policy.redactor))?;
                serde_json::to_value(compiled)
                    .map_err(|e| NgcErrorInfo::new(NgcErrorCode::Internal, e.to_string()))
            }
            other => Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown browser mutation `{other}`"),
            )),
        };

        let mut payload = out?;
        self.policy
            .redactor
            .redact_json_registered_secrets(&mut payload);
        Ok(MutateResponse {
            result: Some(json_to_proto_struct(&payload)),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: None,
        })
    }
}

impl Connector for BrowserConnector {
    fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> impl Future<Output = NgcResult<DescribeResponse>> + Send {
        let not_modified = !request.known_spec_hash.is_empty()
            && gap_sec::crypto::ct_eq(
                request.known_spec_hash.as_bytes(),
                self.spec_hash.as_bytes(),
            );
        let resp = if not_modified {
            DescribeResponse {
                not_modified: true,
                description: None,
            }
        } else {
            DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: self.connector_id.clone(),
                    connector_version: env!("CARGO_PKG_VERSION").to_owned(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: Protocol::Custom as i32,
                    spec_hash: self.spec_hash.clone(),
                    capabilities: Some(Capabilities {
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 1,
                        max_in_flight: 1,
                        max_page_size: 1000,
                        default_timeout_ms: self.policy.spec.session_timeout_ms,
                        max_response_bytes: u64::from(self.policy.spec.max_screenshot_bytes)
                            .saturating_mul(2),
                    }),
                    schema_sdl: format!(
                        "# protocol_tag: {BROWSER_PROTOCOL_TAG}\n# trust_tier: T2\ntype Query {{\n  {OP_BROWSER_SNAPSHOT_TREE}(incremental: Boolean, sinceSnapshotId: String): JSON!\n  {OP_BROWSER_QUERY_NODES}(role: String, text: String, interactiveOnly: Boolean): JSON!\n  {OP_BROWSER_CAPTURE_SCREEN}: JSON!\n  {OP_WEBMCP_LIST_TOOLS}(origin: String): JSON!\n}}\ntype Mutation {{\n  {OP_BROWSER_NAVIGATE}(url: String!): JSON!\n  {OP_BROWSER_ACT}(action: String, nodeId: String, value: String, keyCombo: String, label: String, labelHint: String): JSON!\n  {OP_BROWSER_TYPE_SECRET}(nodeId: String!, secretRef: String!): JSON!\n  {OP_WEBMCP_CALL_TOOL}(name: String!, arguments: JSON): JSON!\n  {OP_BROWSER_COMPILE_MACRO}(macroId: String, trace: JSON!): JSON!\n}}"
                    ),
                    operations: self.describe_operations(),
                    meta: Some(MetaSummary {
                        node_categories: vec!["ax_node".to_owned(), "webmcp_tool".to_owned()],
                        edge_predicates: vec!["parent_of".to_owned()],
                        synopsis_hint: format!("{BROWSER_PROTOCOL_TAG}:T2 semantic UI graph"),
                    }),
                    auth: None,
                }),
            }
        };
        std::future::ready(Ok(resp))
    }

    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send {
        let this = self.clone();
        async move {
            if !request.foreach.is_empty() {
                return Err(CuaError::InvalidArgument(
                    "browser connector does not support foreach batching (max_batch_size = 1)"
                        .to_owned(),
                )
                .into_ngc_redacted(&this.policy.redactor));
            }
            let started = Instant::now();
            let val = this.exec_query(request, scope).await?;
            let row = json_to_proto_struct(&val);
            let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
            let rows_chunk = QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![row],
                    last_for_index: true,
                    error: None,
                })),
            };
            let complete_chunk = QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    next_cursor: String::new(),
                    truncated: false,
                    rows_total: 1,
                    upstream_calls: 1,
                    latency_us,
                })),
            };
            Ok(
                Box::pin(stream::iter(vec![Ok(rows_chunk), Ok(complete_chunk)]))
                    as BoxStream<QueryResponse>,
            )
        }
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<MutateResponse>> + Send {
        let this = self.clone();
        async move { this.exec_mutate(request, scope).await }
    }

    fn health(
        &self,
        _request: HealthRequest,
        scope: CallScope,
    ) -> impl Future<Output = NgcResult<HealthResponse>> + Send {
        let this = self.clone();
        async move {
            let status = if this.policy.kill_switch.is_tripped() {
                ServingStatus::NotServing
            } else {
                let deadline = scope
                    .deadline
                    .min(Instant::now() + std::time::Duration::from_secs(5));
                match this.driver.health_check(scope.cancel, deadline).await {
                    Ok(true) => ServingStatus::Serving,
                    Ok(false) | Err(_) => ServingStatus::Degraded,
                }
            };
            Ok(HealthResponse {
                status: status as i32,
                version: NGC_WIRE_VERSION.to_owned(),
                details: None,
            })
        }
    }
}

fn parse_action_request(args: &Value) -> Result<BrowserActionRequest, CuaError> {
    let kind_str = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("click");
    let kind = match kind_str {
        "click" => BrowserActionKind::Click,
        "typeText" => BrowserActionKind::TypeText,
        "pressKey" => BrowserActionKind::PressKey,
        "scroll" => BrowserActionKind::Scroll,
        "selectOption" => BrowserActionKind::SelectOption,
        "focus" => BrowserActionKind::Focus,
        "hover" => BrowserActionKind::Hover,
        other => {
            return Err(CuaError::InvalidArgument(format!(
                "unsupported browser action `{other}`"
            )));
        }
    };
    Ok(BrowserActionRequest {
        node_id: args
            .get("nodeId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        kind,
        value: args.get("value").and_then(Value::as_str).map(str::to_owned),
        key_combo: args
            .get("keyCombo")
            .and_then(Value::as_str)
            .map(str::to_owned),
        label_hint: args
            .get("label")
            .or_else(|| args.get("labelHint"))
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// Converts an optional [`ProtoStruct`] to a [`serde_json::Value`] object.
#[must_use]
pub fn proto_struct_to_json(s: Option<&ProtoStruct>) -> Value {
    let Some(st) = s else {
        return Value::Object(Map::new());
    };
    let mut map = Map::with_capacity(st.fields.len());
    for (k, v) in &st.fields {
        map.insert(k.clone(), proto_value_to_json(v));
    }
    Value::Object(map)
}

fn proto_value_to_json(v: &ProtoValue) -> Value {
    match &v.kind {
        None | Some(ProtoKind::NullValue(_)) => Value::Null,
        Some(ProtoKind::BoolValue(b)) => Value::Bool(*b),
        Some(ProtoKind::NumberValue(n)) => {
            const MAX_EXACT_INT: f64 = 9_007_199_254_740_992.0; // 2^53
            if n.is_finite() && n.fract() == 0.0 && (-MAX_EXACT_INT..=MAX_EXACT_INT).contains(n) {
                #[allow(clippy::cast_possible_truncation)]
                Value::Number(serde_json::Number::from(*n as i64))
            } else {
                serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number)
            }
        }
        Some(ProtoKind::StringValue(s)) => Value::String(s.clone()),
        Some(ProtoKind::StructValue(st)) => proto_struct_to_json(Some(st)),
        Some(ProtoKind::ListValue(list)) => {
            Value::Array(list.values.iter().map(proto_value_to_json).collect())
        }
    }
}

/// Converts a [`serde_json::Value`] into a [`ProtoStruct`].
#[must_use]
pub fn json_to_proto_struct(v: &Value) -> ProtoStruct {
    let mut fields = BTreeMap::new();
    if let Value::Object(map) = v {
        for (k, val) in map {
            fields.insert(k.clone(), json_to_proto_value(val));
        }
    } else {
        fields.insert("value".to_owned(), json_to_proto_value(v));
    }
    ProtoStruct { fields }
}

fn json_to_proto_value(v: &Value) -> ProtoValue {
    let kind = match v {
        Value::Null => Some(ProtoKind::NullValue(0)),
        Value::Bool(b) => Some(ProtoKind::BoolValue(*b)),
        Value::Number(n) => Some(ProtoKind::NumberValue(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => Some(ProtoKind::StringValue(s.clone())),
        Value::Array(arr) => Some(ProtoKind::ListValue(ListValue {
            values: arr.iter().map(json_to_proto_value).collect(),
        })),
        Value::Object(_) => Some(ProtoKind::StructValue(json_to_proto_struct(v))),
    };
    ProtoValue { kind }
}
