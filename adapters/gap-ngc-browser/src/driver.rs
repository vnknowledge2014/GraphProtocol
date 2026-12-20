//! `BrowserDriver` abstraction with `CdpBrowserDriver` (over pinned RFC 6455 WebSocket) and
//! deterministic `MockBrowserDriver` (`CUA-001`, `CUA-003`, `CUA-004`, `CUA-005`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gap_sec::vault::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::cdp_ws::{CdpWsClient, DEFAULT_MAX_FRAME_BYTES};
use crate::policy::{
    AxNode, AxSnapshot, BrowserPolicy, CuaError, is_sensitive_node, normalize_bounds,
};
use crate::webmcp::WebMcpTool;

/// Boxed `Send` future returned by [`BrowserDriver`] methods.
pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, CuaError>> + Send + 'a>>;

/// Supported semantic browser actions (`CUA-001`, `CUA-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BrowserActionKind {
    /// Activate a button, link, or interactive control.
    Click,
    /// Enter non-secret text into an input control.
    TypeText,
    /// Press a keyboard key or shortcut combination.
    PressKey,
    /// Scroll the viewport or target node.
    Scroll,
    /// Select an option in a combo/select control.
    SelectOption,
    /// Focus a semantic node.
    Focus,
    /// Hover over a semantic node.
    Hover,
}

/// Request payload for [`BrowserDriver::act`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserActionRequest {
    /// Target semantic AX node ID (optional for viewport key/scroll actions).
    pub node_id: Option<String>,
    /// Semantic action kind.
    pub kind: BrowserActionKind,
    /// Non-secret text/option value (must never carry credentials; use `type_secret`).
    pub value: Option<String>,
    /// Optional hotkey combination (e.g. `"Ctrl+Shift+Delete"`).
    pub key_combo: Option<String>,
    /// Optional target label hint used for destructive-action gating.
    pub label_hint: Option<String>,
}

/// Result returned by [`BrowserDriver::act`] and [`BrowserDriver::type_secret`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserActionResult {
    /// Whether the browser executed the action successfully.
    pub ok: bool,
    /// Target node ID if applicable.
    pub node_id: Option<String>,
    /// Status message (must never contain secret values).
    pub message: String,
    /// Optional post-action AX snapshot.
    pub snapshot: Option<AxSnapshot>,
}

/// Active page metadata returned by [`BrowserDriver::navigate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageState {
    /// Active URL.
    pub url: String,
    /// Active page title (untrusted; spotlighted by connector).
    pub title: String,
    /// Optional HTTP `Permissions-Policy` response header (`CUA-004`).
    pub permissions_policy: Option<String>,
    /// Optional W3C WebMCP tools discovered on the origin.
    pub webmcp_tools: Vec<WebMcpTool>,
}

/// Raw image bytes returned by [`BrowserDriver::capture_screenshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawScreenshot {
    /// Image MIME type (e.g. `"image/png"`).
    pub media_type: String,
    /// Encoded image bytes.
    pub data: Vec<u8>,
    /// Image/viewport width in pixels.
    pub width: u32,
    /// Image/viewport height in pixels.
    pub height: u32,
}

/// Abstraction over real CDP WebSocket and deterministic mock browser engines (`CUA-001`).
pub trait BrowserDriver: Send + Sync + 'static {
    /// Captures the semantic accessibility tree snapshot.
    fn snapshot_tree<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, AxSnapshot>;

    /// Navigates the active tab to a pre-validated `http://` or `https://` URL.
    fn navigate<'a>(
        &'a self,
        url: &'a str,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, PageState>;

    /// Performs a semantic action on the active page.
    fn act<'a>(
        &'a self,
        req: &'a BrowserActionRequest,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult>;

    /// Injects a vault-resolved [`SecretString`] into a sensitive input without echoing it (`CUA-005`).
    fn type_secret<'a>(
        &'a self,
        node_id: &'a str,
        secret: SecretString,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult>;

    /// Captures raw viewport screenshot bytes (`CUA-007`).
    fn capture_screenshot<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, RawScreenshot>;

    /// Lists W3C WebMCP tools plus the origin's `Permissions-Policy` header (`CUA-004`).
    fn list_webmcp_tools<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Vec<WebMcpTool>)>;

    /// Executes a W3C WebMCP tool and returns `(permissions_policy, result_json)` (`CUA-004`).
    fn call_webmcp_tool<'a>(
        &'a self,
        name: &'a str,
        args: Value,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Value)>;

    /// Probes backend reachability.
    fn health_check<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, bool>;
}

/// Real Chrome DevTools Protocol driver over [`CdpWsClient`] pinned through `gap-net` (`CUA-003`).
#[derive(Clone)]
pub struct CdpBrowserDriver {
    policy: BrowserPolicy,
    ws: Arc<Mutex<Option<CdpWsClient>>>,
    snap_seq: Arc<AtomicU64>,
    max_frame_bytes: usize,
}

impl std::fmt::Debug for CdpBrowserDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpBrowserDriver")
            .field("endpoint", &self.policy.spec.cdp_endpoint)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish()
    }
}

impl CdpBrowserDriver {
    /// Creates a lazy [`CdpBrowserDriver`] validated against `policy` on connect.
    #[must_use]
    pub fn new(policy: BrowserPolicy) -> Self {
        Self {
            policy,
            ws: Arc::new(Mutex::new(None)),
            snap_seq: Arc::new(AtomicU64::new(1)),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    /// Wraps an already-connected [`CdpWsClient`].
    #[must_use]
    pub fn with_client(policy: BrowserPolicy, client: CdpWsClient) -> Self {
        Self {
            policy,
            ws: Arc::new(Mutex::new(Some(client))),
            snap_seq: Arc::new(AtomicU64::new(1)),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    /// Returns a connected [`CdpWsClient`], establishing a pinned connection if needed.
    /// Automatically drops and reconnects any cached stream that was closed or desynced.
    ///
    /// # Errors
    ///
    /// Returns [`CuaError`] if endpoint validation, egress pinning, TLS, or upgrade fails.
    pub async fn client(&self) -> Result<CdpWsClient, CuaError> {
        let mut guard = self.ws.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
            *guard = None;
        }
        let pinned = self
            .policy
            .check_and_pin_endpoint(&self.policy.spec.cdp_endpoint)?;
        let timeout = Duration::from_millis(u64::from(self.policy.spec.session_timeout_ms));
        let client = CdpWsClient::connect_pinned(
            &pinned,
            self.policy.tls_config.as_ref(),
            timeout,
            self.max_frame_bytes,
        )
        .await?;
        *guard = Some(client.clone());
        Ok(client)
    }

    async fn invalidate_client_if_same(&self, failed: &CdpWsClient) {
        if failed.is_closed() {
            let mut guard = self.ws.lock().await;
            if guard.as_ref().is_some_and(CdpWsClient::is_closed) {
                *guard = None;
            }
        }
    }

    async fn cdp_call(
        &self,
        method: &str,
        params: Value,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Value, CuaError> {
        let client = self.client().await?;
        let res = client.call(method, params, cancel, deadline).await;
        if res.is_err() {
            self.invalidate_client_if_same(&client).await;
        }
        res
    }
}

impl BrowserDriver for CdpBrowserDriver {
    fn snapshot_tree<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, AxSnapshot> {
        Box::pin(async move {
            let ax_res = self
                .cdp_call("Accessibility.getFullAXTree", json!({}), &cancel, deadline)
                .await?;
            let url = ax_res
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let title = ax_res
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let vw = ax_res
                .get("viewportWidth")
                .and_then(Value::as_f64)
                .unwrap_or(1280.0)
                .max(1.0) as u32;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let vh = ax_res
                .get("viewportHeight")
                .and_then(Value::as_f64)
                .unwrap_or(720.0)
                .max(1.0) as u32;
            let nodes = parse_cdp_ax_nodes(&ax_res, f64::from(vw), f64::from(vh));
            let seq = self.snap_seq.fetch_add(1, Ordering::Relaxed);
            Ok(AxSnapshot {
                snapshot_id: format!("cdp-snap-{seq}"),
                url,
                title,
                viewport_width: vw,
                viewport_height: vh,
                nodes,
            })
        })
    }

    fn navigate<'a>(
        &'a self,
        url: &'a str,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, PageState> {
        Box::pin(async move {
            let res = self
                .cdp_call("Page.navigate", json!({ "url": url }), &cancel, deadline)
                .await?;
            if let Some(err_text) = res.get("errorText").and_then(Value::as_str)
                && !err_text.is_empty()
            {
                return Err(CuaError::Transport(format!(
                    "navigation failed: {err_text}"
                )));
            }
            let final_url = res
                .get("finalUrl")
                .or_else(|| res.get("url"))
                .and_then(Value::as_str)
                .unwrap_or(url)
                .to_owned();
            let title = res
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let permissions_policy = res
                .get("permissionsPolicy")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Ok(PageState {
                url: final_url,
                title,
                permissions_policy,
                webmcp_tools: Vec::new(),
            })
        })
    }

    fn act<'a>(
        &'a self,
        req: &'a BrowserActionRequest,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult> {
        Box::pin(async move {
            let (method, params) = match req.kind {
                BrowserActionKind::Click => (
                    "Runtime.callFunctionOn",
                    json!({ "action": "click", "nodeId": req.node_id }),
                ),
                BrowserActionKind::TypeText => (
                    "Input.insertText",
                    json!({ "text": req.value.clone().unwrap_or_default(), "nodeId": req.node_id }),
                ),
                BrowserActionKind::PressKey => (
                    "Input.dispatchKeyEvent",
                    json!({ "type": "keyDown", "key": req.key_combo.clone().unwrap_or_default() }),
                ),
                BrowserActionKind::Scroll => (
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "nodeId": req.node_id }),
                ),
                BrowserActionKind::SelectOption => (
                    "DOM.setAttributeValue",
                    json!({ "nodeId": req.node_id, "name": "value", "value": req.value.clone().unwrap_or_default() }),
                ),
                BrowserActionKind::Focus => ("DOM.focus", json!({ "nodeId": req.node_id })),
                BrowserActionKind::Hover => (
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseMoved", "nodeId": req.node_id }),
                ),
            };
            let _ = self.cdp_call(method, params, &cancel, deadline).await?;
            Ok(BrowserActionResult {
                ok: true,
                node_id: req.node_id.clone(),
                message: format!("executed {:?} via CDP", req.kind),
                snapshot: None,
            })
        })
    }

    fn type_secret<'a>(
        &'a self,
        node_id: &'a str,
        secret: SecretString,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult> {
        Box::pin(async move {
            let _ = self
                .cdp_call("DOM.focus", json!({ "nodeId": node_id }), &cancel, deadline)
                .await?;
            let _ = self
                .cdp_call(
                    "Input.insertText",
                    json!({ "text": secret.expose_secret() }),
                    &cancel,
                    deadline,
                )
                .await?;
            Ok(BrowserActionResult {
                ok: true,
                node_id: Some(node_id.to_owned()),
                message: "secret injected into target field".to_owned(),
                snapshot: None,
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, RawScreenshot> {
        Box::pin(async move {
            let res = self
                .cdp_call(
                    "Page.captureScreenshot",
                    json!({ "format": "png" }),
                    &cancel,
                    deadline,
                )
                .await?;
            let b64 = res.get("data").and_then(Value::as_str).ok_or_else(|| {
                CuaError::Transport("CDP captureScreenshot omitted `data`".to_owned())
            })?;
            let data = gap_sec::crypto::base64_decode(b64)
                .map_err(|_| CuaError::Protocol("invalid base64 screenshot from CDP".to_owned()))?;
            Ok(RawScreenshot {
                media_type: "image/png".to_owned(),
                data,
                width: 1280,
                height: 720,
            })
        })
    }

    fn list_webmcp_tools<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Vec<WebMcpTool>)> {
        Box::pin(async move {
            let res = self
                .cdp_call(
                    "Runtime.evaluate",
                    json!({
                        "expression": "JSON.stringify({tools:(navigator.modelContext&&navigator.modelContext.getTools)?navigator.modelContext.getTools():[]})",
                        "returnByValue": true,
                        "awaitPromise": true
                    }),
                    &cancel,
                    deadline,
                )
                .await?;
            let policy = res
                .get("permissionsPolicy")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let raw_json = res
                .pointer("/result/value")
                .and_then(Value::as_str)
                .unwrap_or("{\"tools\":[]}");
            let parsed: Value =
                serde_json::from_str(raw_json).unwrap_or_else(|_| json!({ "tools": [] }));
            let tools = parsed
                .get("tools")
                .cloned()
                .and_then(|v| serde_json::from_value::<Vec<WebMcpTool>>(v).ok())
                .unwrap_or_default();
            Ok((policy, tools))
        })
    }

    fn call_webmcp_tool<'a>(
        &'a self,
        name: &'a str,
        args: Value,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Value)> {
        Box::pin(async move {
            // Encode name and args strictly as JSON literals to avoid JS code injection (`SEC-083`).
            let name_lit = serde_json::to_string(name)
                .map_err(|err| CuaError::InvalidArgument(err.to_string()))?;
            let args_lit = serde_json::to_string(&args)
                .map_err(|err| CuaError::InvalidArgument(err.to_string()))?;
            let expr = format!("navigator.modelContext.executeTool({name_lit}, {args_lit})");
            let res = self
                .cdp_call(
                    "Runtime.evaluate",
                    json!({
                        "expression": expr,
                        "returnByValue": true,
                        "awaitPromise": true
                    }),
                    &cancel,
                    deadline,
                )
                .await?;
            let policy = res
                .get("permissionsPolicy")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let val = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
            Ok((policy, val))
        })
    }

    fn health_check<'a>(
        &'a self,
        cancel: CancellationToken,
        deadline: Instant,
    ) -> DriverFuture<'a, bool> {
        Box::pin(async move {
            let res = self
                .cdp_call("Browser.getVersion", json!({}), &cancel, deadline)
                .await;
            Ok(res.is_ok())
        })
    }
}

fn parse_cdp_ax_nodes(ax_res: &Value, vw: f64, vh: f64) -> Vec<AxNode> {
    let Some(arr) = ax_res.get("nodes").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let node_id = item
                .get("nodeId")
                .and_then(Value::as_str)
                .map(str::to_owned)?;
            let parent_id = item
                .get("parentId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let role = extract_cdp_str(item, "role").unwrap_or_else(|| "generic".to_owned());
            let name = extract_cdp_str(item, "name").unwrap_or_default();
            let value = extract_cdp_str(item, "value");
            let description = extract_cdp_str(item, "description");
            let input_type = extract_cdp_prop(item, "type");
            let autocomplete = extract_cdp_prop(item, "autocomplete");
            let x = item
                .pointer("/bounds/x")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let y = item
                .pointer("/bounds/y")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let w = item
                .pointer("/bounds/width")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let h = item
                .pointer("/bounds/height")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let sensitive =
                is_sensitive_node(&role, input_type.as_deref(), autocomplete.as_deref(), &name);
            let interactive = matches!(
                role.to_ascii_lowercase().as_str(),
                "button" | "link" | "textbox" | "checkbox" | "radio" | "combobox" | "menuitem"
            ) || sensitive;
            Some(AxNode {
                node_id,
                parent_id,
                role,
                name,
                value,
                description,
                input_type,
                autocomplete,
                bounds: normalize_bounds(x, y, w, h, vw, vh),
                sensitive,
                interactive,
            })
        })
        .collect()
}

fn extract_cdp_str(node: &Value, field: &str) -> Option<String> {
    node.get(field).and_then(|v| {
        v.as_str()
            .or_else(|| v.get("value").and_then(Value::as_str))
            .map(str::to_owned)
    })
}

fn extract_cdp_prop(node: &Value, prop_name: &str) -> Option<String> {
    node.get("properties")
        .and_then(Value::as_array)?
        .iter()
        .find(|p| p.get("name").and_then(Value::as_str) == Some(prop_name))
        .and_then(|p| p.pointer("/value/value").and_then(Value::as_str))
        .map(str::to_owned)
}

/// Mutable state backing [`MockBrowserDriver`].
#[derive(Debug, Clone)]
pub struct MockBrowserState {
    /// Current accessibility snapshot.
    pub snapshot: AxSnapshot,
    /// Current page metadata (including `Permissions-Policy`).
    pub permissions_policy: Option<String>,
    /// Available WebMCP tools.
    pub webmcp_tools: Vec<WebMcpTool>,
    /// Deterministic screenshot payload returned by `capture_screenshot`.
    pub screenshot: RawScreenshot,
    /// Recorded navigation URLs.
    pub nav_history: Vec<String>,
    /// Recorded non-secret actions.
    pub actions: Vec<BrowserActionRequest>,
    /// Captured secret values injected via `type_secret` (for test verification only).
    pub injected_secrets: BTreeMap<String, String>,
    /// Recorded WebMCP tool calls `(name, args)`.
    pub webmcp_calls: Vec<(String, Value)>,
    /// Snapshot sequence counter incremented on mutations/navigations.
    pub seq: u64,
}

/// Deterministic in-memory [`BrowserDriver`] for unit and integration testing.
#[derive(Debug, Clone)]
pub struct MockBrowserDriver {
    state: Arc<Mutex<MockBrowserState>>,
}

impl MockBrowserDriver {
    /// Creates a new [`MockBrowserDriver`] from initial state.
    #[must_use]
    pub fn new(state: MockBrowserState) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Reads a clone of the internal mock state (test inspection helper).
    pub async fn state(&self) -> MockBrowserState {
        self.state.lock().await.clone()
    }

    /// Replaces the current snapshot (e.g. to simulate DOM mutations for incremental AX diffs).
    pub async fn set_snapshot(&self, snapshot: AxSnapshot) {
        self.state.lock().await.snapshot = snapshot;
    }

    /// Updates the simulated HTTP `Permissions-Policy` header (`CUA-004`).
    pub async fn set_permissions_policy(&self, policy: Option<String>) {
        self.state.lock().await.permissions_policy = policy;
    }

    /// Updates the simulated screenshot bytes (`CUA-007`).
    pub async fn set_screenshot(&self, screenshot: RawScreenshot) {
        self.state.lock().await.screenshot = screenshot;
    }
}

impl BrowserDriver for MockBrowserDriver {
    fn snapshot_tree<'a>(
        &'a self,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, AxSnapshot> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock snapshot cancelled".to_owned()));
            }
            Ok(self.state.lock().await.snapshot.clone())
        })
    }

    fn navigate<'a>(
        &'a self,
        url: &'a str,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, PageState> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock navigate cancelled".to_owned()));
            }
            let mut st = self.state.lock().await;
            st.seq += 1;
            st.nav_history.push(url.to_owned());
            st.snapshot.url = url.to_owned();
            st.snapshot.snapshot_id = format!("mock-snap-{}", st.seq);
            Ok(PageState {
                url: st.snapshot.url.clone(),
                title: st.snapshot.title.clone(),
                permissions_policy: st.permissions_policy.clone(),
                webmcp_tools: st.webmcp_tools.clone(),
            })
        })
    }

    fn act<'a>(
        &'a self,
        req: &'a BrowserActionRequest,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock act cancelled".to_owned()));
            }
            let mut st = self.state.lock().await;
            st.seq += 1;
            st.actions.push(req.clone());
            st.snapshot.snapshot_id = format!("mock-snap-{}", st.seq);
            if req.kind == BrowserActionKind::TypeText
                && let Some(target_id) = &req.node_id
                && let Some(node) = st
                    .snapshot
                    .nodes
                    .iter_mut()
                    .find(|n| &n.node_id == target_id)
            {
                node.value.clone_from(&req.value);
            }
            Ok(BrowserActionResult {
                ok: true,
                node_id: req.node_id.clone(),
                message: format!("mock executed {:?}", req.kind),
                snapshot: Some(st.snapshot.clone()),
            })
        })
    }

    fn type_secret<'a>(
        &'a self,
        node_id: &'a str,
        secret: SecretString,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, BrowserActionResult> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock type_secret cancelled".to_owned()));
            }
            let mut st = self.state.lock().await;
            st.seq += 1;
            st.injected_secrets
                .insert(node_id.to_owned(), secret.expose_secret().to_owned());
            if let Some(node) = st.snapshot.nodes.iter_mut().find(|n| n.node_id == node_id) {
                node.value = Some(secret.expose_secret().to_owned());
            } else {
                return Err(CuaError::NotFound(format!("node `{node_id}` not found")));
            }
            st.snapshot.snapshot_id = format!("mock-snap-{}", st.seq);
            Ok(BrowserActionResult {
                ok: true,
                node_id: Some(node_id.to_owned()),
                message: "secret injected".to_owned(),
                snapshot: Some(st.snapshot.clone()),
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, RawScreenshot> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock screenshot cancelled".to_owned()));
            }
            Ok(self.state.lock().await.screenshot.clone())
        })
    }

    fn list_webmcp_tools<'a>(
        &'a self,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Vec<WebMcpTool>)> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock webmcp list cancelled".to_owned()));
            }
            let st = self.state.lock().await;
            Ok((st.permissions_policy.clone(), st.webmcp_tools.clone()))
        })
    }

    fn call_webmcp_tool<'a>(
        &'a self,
        name: &'a str,
        args: Value,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, (Option<String>, Value)> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CuaError::Cancelled("mock webmcp call cancelled".to_owned()));
            }
            let mut st = self.state.lock().await;
            st.webmcp_calls.push((name.to_owned(), args));
            Ok((
                st.permissions_policy.clone(),
                json!({ "tool": name, "status": "ok" }),
            ))
        })
    }

    fn health_check<'a>(
        &'a self,
        cancel: CancellationToken,
        _deadline: Instant,
    ) -> DriverFuture<'a, bool> {
        Box::pin(async move { Ok(!cancel.is_cancelled()) })
    }
}
