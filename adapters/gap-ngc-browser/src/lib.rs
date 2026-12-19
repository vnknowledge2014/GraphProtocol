//! Semantic-first Browser AXTree & W3C WebMCP `NGC` adapter over pinned RFC 6455 CDP WebSocket
//! (`spec/19-computer-use.md`, `CUA-001`..`CUA-014`, `WP-M19-02`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod cdp_ws;
pub mod connector;
pub mod driver;
pub mod macro_distill;
pub mod policy;
pub mod webmcp;

pub use cdp_ws::{CdpWsClient, DEFAULT_MAX_FRAME_BYTES, ws_accept_key, sha1};
pub use connector::{
    BROWSER_PROTOCOL_TAG, BrowserConnector, OP_BROWSER_ACT, OP_BROWSER_CAPTURE_SCREEN,
    OP_BROWSER_COMPILE_MACRO, OP_BROWSER_NAVIGATE, OP_BROWSER_QUERY_NODES,
    OP_BROWSER_SNAPSHOT_TREE, OP_BROWSER_TYPE_SECRET, OP_WEBMCP_CALL_TOOL, OP_WEBMCP_LIST_TOOLS,
};
pub use driver::{
    BrowserActionKind, BrowserActionRequest, BrowserActionResult, BrowserDriver, CdpBrowserDriver,
    MockBrowserDriver, PageState, RawScreenshot,
};
pub use macro_distill::{
    ActionTraceEntry, CompiledBrowserMacro, CompiledMacroStep, compile_browser_macro,
};
pub use policy::{
    ActionPermit, AxDiff, AxNode, AxSnapshot, BoundsNorm, BrowserPolicy, CuaError, KillSwitch,
    RuleOfTwoEscalation, ScreenshotResult, SessionBudget, SetOfMarkOverlay, compute_ax_diff,
    derive_set_of_mark, escape_spotlight_tags, is_destructive_action, is_sensitive_node,
    mask_and_spotlight_snapshot, normalize_bounds, spotlight_untrusted,
};
pub use webmcp::{
    WebMcpHints, WebMcpTool, is_tools_policy_allowed, webmcp_to_operation_descriptor,
};
