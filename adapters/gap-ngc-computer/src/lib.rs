//! Semantic-first desktop accessibility Native Graph Connector (`CUA-001`..`CUA-016`, `WP-M19-03`).
//!
//! Layer `L4`, zero ML dependencies (`ARC-002`), zero new external crates (`CUA-011`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod connector;
pub mod driver;
pub mod macro_distill;
pub mod policy;

pub use connector::{
    COMPUTER_OPERATIONS, ComputerConnector, ComputerConnectorConfig, OP_COMPUTER_ACT,
    OP_COMPUTER_CAPTURE_SCREEN, OP_COMPUTER_COMPILE_MACRO, OP_COMPUTER_FIND_NODES,
    OP_COMPUTER_LIST_WINDOWS, OP_COMPUTER_PRESS_HOTKEY, OP_COMPUTER_SNAPSHOT_TREE,
    OP_COMPUTER_TYPE_SECRET,
};
pub use driver::{
    ActionResult, AxNode, AxWindow, DesktopAction, DesktopActionKind, DesktopDriver, DriverError,
    DriverFuture, FORBIDDEN_SHELL_BINARIES, FixedArgvCommand, LinuxAtSpiDriver, MacOsAxDriver,
    RawAxSnapshot, RawScreenCapture, SandboxedDesktopDriver, WindowsUiaDriver,
};
pub use macro_distill::{ActionTraceEntry, CompiledMacro, MacroStep, compile_macro};
pub use policy::{
    ActionGateRequest, AxNodeChange, AxTreeDiff, AxTreeSnapshot, COMPUTER_PROTOCOL_TAG,
    ComputerPolicy, ComputerPolicyError, DEFAULT_COMPUTER_TRUST_TIER, DESTRUCTIVE_HOTKEYS,
    DESTRUCTIVE_LABEL_TOKENS, DeadlineGuard, KillSwitch, NORMALIZED_COORD_MAX, NormalizedRect,
    SECRET_MASK, SECURE_ROLES, ScreenCapture, SessionBudget, SetOfMarkEntry,
    approval_signing_bytes, diff_ax_trees, escape_spotlight_tags, is_builtin_denied_app,
    is_destructive_hotkey, is_destructive_label, is_secure_node, mask_node_if_sensitive,
    normalize_app_token, spotlight_text,
};
