//! Desktop accessibility driver trait, deterministic sandbox mock, and fixed-argv non-shell OS
//! accessibility drivers (`CUA-001`, `CUA-005`, `CUA-007`, `CUA-009`).

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use gap_core::config::ComputerDriverKind;
use gap_sec::vault::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::policy::{NormalizedRect, SECRET_MASK};

/// Default macOS `AXUIElement` fixed-argv helper executable path (`CUA-009`).
pub const DEFAULT_MACOS_AX_HELPER: &str = "/usr/libexec/gap-ax-macos";

/// Default Linux `AT-SPI2` fixed-argv helper executable path (`CUA-009`).
pub const DEFAULT_LINUX_ATSPI_HELPER: &str = "/usr/libexec/gap-atspi-linux";

/// Default Windows `UIA` fixed-argv helper executable path (`CUA-009`).
pub const DEFAULT_WINDOWS_UIA_HELPER: &str = r"C:\Program Files\GAP\gap-uia-windows.exe";

/// Maximum helper stdout bytes read by fixed-argv OS drivers (prevents OOM).
pub const MAX_DRIVER_OUTPUT_BYTES: usize = 16 * 1024 * 1024 + 4096;

/// Shell, script-interpreter, and launcher binaries strictly forbidden as OS accessibility driver executables (`CUA-009`).
pub const FORBIDDEN_SHELL_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ash",
    "csh",
    "tcsh",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "osascript",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "env",
    "open",
    "xdg-open",
    "swift",
    "nohup",
    "xargs",
    "sudo",
    "su",
    "doas",
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
];

fn is_forbidden_interpreter_name(raw_name: &str) -> bool {
    let lower = raw_name.trim().to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".com"))
        .or_else(|| lower.strip_suffix(".bat"))
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bin"))
        .unwrap_or(lower.as_str());
    if FORBIDDEN_SHELL_BINARIES.contains(&lower.as_str())
        || FORBIDDEN_SHELL_BINARIES.contains(&stem)
    {
        return true;
    }
    for prefix in ["python", "perl", "ruby"] {
        if let Some(rest) = stem.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return true;
        }
    }
    false
}

/// Boxed `Send` future returned by [`DesktopDriver`] operations.
pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;

/// Typed desktop driver errors (`CUA-009`, `CUA-010`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DriverError {
    /// Target window was not found.
    #[error("window `{window_id}` not found")]
    WindowNotFound {
        /// Missing window identifier.
        window_id: String,
    },
    /// Target accessibility node was not found.
    #[error("node `{node_id}` not found in window `{window_id}`")]
    NodeNotFound {
        /// Window identifier.
        window_id: String,
        /// Missing node identifier.
        node_id: String,
    },
    /// Fixed-argv validation rejected a shell binary or shell-evaluation flag (`CUA-009`).
    #[error("non-shell fixed-argv policy violation: {reason} (CUA-009)")]
    ShellCommandForbidden {
        /// Rejection detail.
        reason: String,
    },
    /// Operation was cooperatively cancelled before completion (`CUA-010`).
    #[error("driver operation cancelled (CUA-010)")]
    Cancelled,
    /// Helper process failed to spawn or exited non-zero.
    #[error("desktop driver execution failed: {reason}")]
    ExecutionFailed {
        /// Redacted failure summary.
        reason: String,
    },
    /// Driver output exceeded bounded byte cap or failed JSON decoding.
    #[error("invalid desktop driver output: {reason}")]
    InvalidOutput {
        /// Decoding or cap detail.
        reason: String,
    },
    /// Requested action was invalid for the target node.
    #[error("invalid desktop action: {reason}")]
    InvalidAction {
        /// Action validation detail.
        reason: String,
    },
}

/// Metadata describing an open desktop window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxWindow {
    /// Stable window identifier.
    pub window_id: String,
    /// Owning application identifier / bundle name.
    pub app_id: String,
    /// Window title (untrusted; spotlighted before returning to callers, `CUA-002`).
    pub title: String,
    /// Whether the window is currently focused.
    pub focused: bool,
    /// Window bounding box normalized to `[0..1000]`.
    pub bounds: NormalizedRect,
}

/// Single semantic accessibility tree node (`CUA-001`, `CUA-005`, `CUA-013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxNode {
    /// Stable node identifier within the window.
    pub node_id: String,
    /// Optional parent node identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Accessibility role (e.g. `AXButton`, `AXTextField`, `AXSecureTextField`).
    pub role: String,
    /// Accessibility label/title (untrusted; spotlighted on egress, `CUA-002`).
    pub name: String,
    /// Accessibility description (untrusted; spotlighted on egress, `CUA-002`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Current node value (masked when `is_secure = true` and `mask_sensitive_fields = true`, `CUA-005`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Bounding box normalized to `[0..1000]`.
    pub bounds: NormalizedRect,
    /// Whether the node is interactive/enabled.
    pub enabled: bool,
    /// Whether the node holds keyboard focus.
    pub focused: bool,
    /// Whether the node is a sensitive password/OTP/PIN field (`CUA-005`).
    #[serde(default)]
    pub is_secure: bool,
    /// Whether `value` has been redacted by policy masking (`CUA-005`).
    #[serde(default)]
    pub masked: bool,
}

/// Raw accessibility tree snapshot returned by a [`DesktopDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAxSnapshot {
    /// Window metadata.
    pub window: AxWindow,
    /// Ordered accessibility nodes.
    pub nodes: Vec<AxNode>,
}

/// Raw screenshot bytes returned by a [`DesktopDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawScreenCapture {
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Image MIME type.
    pub mime_type: String,
    /// Raw encoded image bytes.
    pub data: Vec<u8>,
}

/// Desktop interaction primitive kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopActionKind {
    /// Primary click on a node or normalized coordinates.
    Click,
    /// Double-click on a node or normalized coordinates.
    DoubleClick,
    /// Move keyboard focus to a node.
    Focus,
    /// Replace/type non-secret text into a node.
    SetValue,
    /// Press a keyboard shortcut / hotkey.
    PressHotkey,
    /// Scroll a region or node.
    Scroll,
    /// Select an item/option.
    Select,
}

/// Non-secret desktop action request passed to [`DesktopDriver::perform_action`].
///
/// Secrets MUST NOT be passed through [`DesktopAction`]; use [`DesktopDriver::type_secret`] (`CUA-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopAction {
    /// Target window identifier.
    pub window_id: String,
    /// Target semantic accessibility node identifier (preferred over pixel coords, `CUA-001`).
    pub node_id: Option<String>,
    /// Interaction kind.
    pub kind: DesktopActionKind,
    /// Optional non-secret text argument.
    pub text: Option<String>,
    /// Optional hotkey chord (e.g. `"cmd+s"`).
    pub hotkey: Option<String>,
    /// Optional fallback normalized `[0..1000]` coordinates.
    pub coordinates: Option<(u16, u16)>,
}

/// Result returned by a driver mutation (`perform_action` or `type_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    /// Whether the action completed.
    pub applied: bool,
    /// Human-readable status summary (never contains secret values).
    pub message: String,
}

/// Fixed-argv, non-shell command descriptor (`CUA-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedArgvCommand {
    /// Direct helper executable path (never a shell binary).
    pub program: PathBuf,
    /// Explicit argv array passed directly to `execve`/`CreateProcess` without shell interpolation.
    pub args: Vec<String>,
}

impl FixedArgvCommand {
    /// Validates and constructs a [`FixedArgvCommand`], rejecting shells and NUL bytes (`CUA-009`).
    pub fn new(program: PathBuf, args: Vec<String>) -> Result<Self, DriverError> {
        let cmd = Self { program, args };
        cmd.validate_non_shell()?;
        Ok(cmd)
    }

    /// Rejects shell executables, NUL bytes, and inline shell-eval flags (`-c`, `/c`, `-command`) (`CUA-009`).
    pub fn validate_non_shell(&self) -> Result<(), DriverError> {
        let raw_prog = self.program.to_string_lossy();
        if raw_prog.trim().is_empty() || raw_prog.contains('\0') {
            return Err(DriverError::ShellCommandForbidden {
                reason: "helper executable path is empty or contains NUL".to_owned(),
            });
        }
        let file_name = self
            .program
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| raw_prog.to_ascii_lowercase());
        let file_name_base = file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_name.as_str());
        if is_forbidden_interpreter_name(file_name_base) {
            return Err(DriverError::ShellCommandForbidden {
                reason: format!("shell/interpreter binary `{file_name_base}` is forbidden"),
            });
        }
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(DriverError::ShellCommandForbidden {
                    reason: "command argument contains NUL byte".to_owned(),
                });
            }
            let lower = arg.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "-c" | "/c" | "/k" | "-command" | "-encodedcommand" | "-enc"
            ) {
                return Err(DriverError::ShellCommandForbidden {
                    reason: format!("shell evaluation flag `{arg}` is forbidden"),
                });
            }
        }
        Ok(())
    }

    /// Materializes a validated [`tokio::process::Command`] with cleared env and `kill_on_drop(true)`.
    pub fn to_tokio_command(&self) -> Result<tokio::process::Command, DriverError> {
        self.validate_non_shell()?;
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.args(&self.args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        Ok(cmd)
    }

    /// Materializes a validated [`std::process::Command`] with cleared env.
    pub fn to_std_command(&self) -> Result<std::process::Command, DriverError> {
        self.validate_non_shell()?;
        let mut cmd = std::process::Command::new(&self.program);
        cmd.args(&self.args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(cmd)
    }
}

/// Platform-agnostic semantic desktop accessibility driver (`CUA-001`, `CUA-009`).
pub trait DesktopDriver: Send + Sync + 'static {
    /// Returns the configured [`ComputerDriverKind`].
    fn driver_kind(&self) -> ComputerDriverKind;

    /// Lists visible windows across applications.
    fn list_windows<'a>(&'a self, cancel: &'a AtomicBool) -> DriverFuture<'a, Vec<AxWindow>>;

    /// Captures the semantic accessibility tree for `window_id`.
    fn snapshot_tree<'a>(
        &'a self,
        window_id: &'a str,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, RawAxSnapshot>;

    /// Captures raw viewport screenshot bytes for `window_id` (`CUA-007`).
    fn capture_screen<'a>(
        &'a self,
        window_id: &'a str,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, RawScreenCapture>;

    /// Performs a non-secret interaction on `action.window_id`.
    fn perform_action<'a>(
        &'a self,
        action: &'a DesktopAction,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, ActionResult>;

    /// Enters a vault-resolved [`SecretString`] into a target field without exposing it (`CUA-005`).
    fn type_secret<'a>(
        &'a self,
        window_id: &'a str,
        node_id: &'a str,
        secret: &'a SecretString,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, ActionResult>;

    /// Reports driver readiness.
    fn health_check<'a>(&'a self) -> DriverFuture<'a, bool>;
}

#[derive(Debug, Default)]
struct SandboxState {
    windows: Vec<RawAxSnapshot>,
    screenshots: std::collections::BTreeMap<String, RawScreenCapture>,
    recorded_actions: Vec<String>,
    secret_entry_count: usize,
    healthy: bool,
}

/// Deterministic in-memory sandbox desktop driver (default for `CuaIsolationMode::Sandboxed`).
#[derive(Clone)]
pub struct SandboxedDesktopDriver {
    state: Arc<Mutex<SandboxState>>,
}

impl fmt::Debug for SandboxedDesktopDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedDesktopDriver").finish()
    }
}

impl Default for SandboxedDesktopDriver {
    fn default() -> Self {
        Self::with_fixture_workspace()
    }
}

impl SandboxedDesktopDriver {
    /// Creates an empty sandboxed driver.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            state: Arc::new(Mutex::new(SandboxState {
                windows: Vec::new(),
                screenshots: std::collections::BTreeMap::new(),
                recorded_actions: Vec::new(),
                secret_entry_count: 0,
                healthy: true,
            })),
        }
    }

    /// Creates a deterministic fixture workspace containing a permitted app, a secure field,
    /// and a destructive button for safe tests and sandbox smoke runs.
    #[must_use]
    pub fn with_fixture_workspace() -> Self {
        let driver = Self::empty();
        driver.insert_window(RawAxSnapshot {
            window: AxWindow {
                window_id: "win-notes-1".to_owned(),
                app_id: "notes".to_owned(),
                title: "Notes — Sprint Plan".to_owned(),
                focused: true,
                bounds: NormalizedRect {
                    x: 50,
                    y: 50,
                    width: 900,
                    height: 850,
                },
            },
            nodes: vec![
                AxNode {
                    node_id: "node-title".to_owned(),
                    parent_id: None,
                    role: "AXTextField".to_owned(),
                    name: "Document Title".to_owned(),
                    description: "Title input".to_owned(),
                    value: Some("Q4 Roadmap".to_owned()),
                    bounds: NormalizedRect {
                        x: 100,
                        y: 120,
                        width: 400,
                        height: 60,
                    },
                    enabled: true,
                    focused: true,
                    is_secure: false,
                    masked: false,
                },
                AxNode {
                    node_id: "node-password".to_owned(),
                    parent_id: None,
                    role: "AXSecureTextField".to_owned(),
                    name: "Vault Passphrase".to_owned(),
                    description: "Protected password field".to_owned(),
                    value: Some("s3cr3t-initial-value".to_owned()),
                    bounds: NormalizedRect {
                        x: 100,
                        y: 220,
                        width: 400,
                        height: 60,
                    },
                    enabled: true,
                    focused: false,
                    is_secure: true,
                    masked: false,
                },
                AxNode {
                    node_id: "node-save".to_owned(),
                    parent_id: None,
                    role: "AXButton".to_owned(),
                    name: "Save Draft".to_owned(),
                    description: "Persist current draft".to_owned(),
                    value: None,
                    bounds: NormalizedRect {
                        x: 520,
                        y: 120,
                        width: 140,
                        height: 50,
                    },
                    enabled: true,
                    focused: false,
                    is_secure: false,
                    masked: false,
                },
                AxNode {
                    node_id: "node-delete".to_owned(),
                    parent_id: None,
                    role: "AXButton".to_owned(),
                    name: "Delete Note".to_owned(),
                    description: "Permanently deletes note".to_owned(),
                    value: None,
                    bounds: NormalizedRect {
                        x: 680,
                        y: 120,
                        width: 160,
                        height: 50,
                    },
                    enabled: true,
                    focused: false,
                    is_secure: false,
                    masked: false,
                },
            ],
        });
        driver
    }

    /// Inserts or replaces a window snapshot in the deterministic sandbox.
    pub fn insert_window(&self, snapshot: RawAxSnapshot) {
        if let Ok(mut guard) = self.state.lock() {
            let wid = snapshot.window.window_id.clone();
            guard.windows.retain(|w| w.window.window_id != wid);
            guard.windows.push(snapshot);
        }
    }

    /// Registers synthetic screenshot bytes for `window_id`.
    pub fn set_screenshot(&self, window_id: impl Into<String>, capture: RawScreenCapture) {
        if let Ok(mut guard) = self.state.lock() {
            guard.screenshots.insert(window_id.into(), capture);
        }
    }

    /// Sets simulated driver health status.
    pub fn set_healthy(&self, healthy: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.healthy = healthy;
        }
    }

    /// Returns the number of `type_secret` operations received (never exposing secret bytes).
    #[must_use]
    pub fn secret_entry_count(&self) -> usize {
        self.state.lock().map_or(0, |g| g.secret_entry_count)
    }

    /// Returns recorded non-secret action summaries.
    #[must_use]
    pub fn recorded_actions(&self) -> Vec<String> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.recorded_actions.clone())
    }
}

impl DesktopDriver for SandboxedDesktopDriver {
    fn driver_kind(&self) -> ComputerDriverKind {
        ComputerDriverKind::Sandboxed
    }

    fn list_windows<'a>(&'a self, cancel: &'a AtomicBool) -> DriverFuture<'a, Vec<AxWindow>> {
        Box::pin(async move {
            if cancel.load(Ordering::Acquire) {
                return Err(DriverError::Cancelled);
            }
            let guard = self
                .state
                .lock()
                .map_err(|_| DriverError::ExecutionFailed {
                    reason: "sandbox lock poisoned".to_owned(),
                })?;
            Ok(guard.windows.iter().map(|s| s.window.clone()).collect())
        })
    }

    fn snapshot_tree<'a>(
        &'a self,
        window_id: &'a str,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, RawAxSnapshot> {
        Box::pin(async move {
            if cancel.load(Ordering::Acquire) {
                return Err(DriverError::Cancelled);
            }
            let guard = self
                .state
                .lock()
                .map_err(|_| DriverError::ExecutionFailed {
                    reason: "sandbox lock poisoned".to_owned(),
                })?;
            guard
                .windows
                .iter()
                .find(|s| s.window.window_id == window_id)
                .cloned()
                .ok_or_else(|| DriverError::WindowNotFound {
                    window_id: window_id.to_owned(),
                })
        })
    }

    fn capture_screen<'a>(
        &'a self,
        window_id: &'a str,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, RawScreenCapture> {
        Box::pin(async move {
            if cancel.load(Ordering::Acquire) {
                return Err(DriverError::Cancelled);
            }
            let guard = self
                .state
                .lock()
                .map_err(|_| DriverError::ExecutionFailed {
                    reason: "sandbox lock poisoned".to_owned(),
                })?;
            if !guard
                .windows
                .iter()
                .any(|s| s.window.window_id == window_id)
            {
                return Err(DriverError::WindowNotFound {
                    window_id: window_id.to_owned(),
                });
            }
            if let Some(capture) = guard.screenshots.get(window_id) {
                return Ok(capture.clone());
            }
            Ok(RawScreenCapture {
                width: 1280,
                height: 720,
                mime_type: "image/png".to_owned(),
                data: b"\x89PNG\r\n\x1a\nGAP_SANDBOX_FRAME".to_vec(),
            })
        })
    }

    fn perform_action<'a>(
        &'a self,
        action: &'a DesktopAction,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, ActionResult> {
        Box::pin(async move {
            if cancel.load(Ordering::Acquire) {
                return Err(DriverError::Cancelled);
            }
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DriverError::ExecutionFailed {
                    reason: "sandbox lock poisoned".to_owned(),
                })?;
            let Some(win) = guard
                .windows
                .iter_mut()
                .find(|s| s.window.window_id == action.window_id)
            else {
                return Err(DriverError::WindowNotFound {
                    window_id: action.window_id.clone(),
                });
            };
            if let Some(node_id) = &action.node_id {
                let Some(node) = win.nodes.iter_mut().find(|n| n.node_id == *node_id) else {
                    return Err(DriverError::NodeNotFound {
                        window_id: action.window_id.clone(),
                        node_id: node_id.clone(),
                    });
                };
                match action.kind {
                    DesktopActionKind::Focus => node.focused = true,
                    DesktopActionKind::SetValue => {
                        if node.is_secure {
                            return Err(DriverError::InvalidAction {
                                reason: "secure fields require typeSecret(SecretRef) (CUA-005)"
                                    .to_owned(),
                            });
                        }
                        node.value.clone_from(&action.text);
                    }
                    DesktopActionKind::Click
                    | DesktopActionKind::DoubleClick
                    | DesktopActionKind::PressHotkey
                    | DesktopActionKind::Scroll
                    | DesktopActionKind::Select => {}
                }
            }
            let summary = match (&action.kind, &action.node_id, &action.hotkey) {
                (DesktopActionKind::PressHotkey, _, Some(hk)) => format!("hotkey:{hk}"),
                (kind, Some(nid), _) => format!("{kind:?}:{nid}"),
                (kind, None, _) => format!("{kind:?}:{}", action.window_id),
            };
            guard.recorded_actions.push(summary.clone());
            Ok(ActionResult {
                applied: true,
                message: format!("sandbox applied {summary}"),
            })
        })
    }

    fn type_secret<'a>(
        &'a self,
        window_id: &'a str,
        node_id: &'a str,
        secret: &'a SecretString,
        cancel: &'a AtomicBool,
    ) -> DriverFuture<'a, ActionResult> {
        Box::pin(async move {
            if cancel.load(Ordering::Acquire) {
                return Err(DriverError::Cancelled);
            }
            if secret.expose_secret().is_empty() {
                return Err(DriverError::InvalidAction {
                    reason: "resolved secret value is empty".to_owned(),
                });
            }
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DriverError::ExecutionFailed {
                    reason: "sandbox lock poisoned".to_owned(),
                })?;
            let Some(win) = guard
                .windows
                .iter_mut()
                .find(|s| s.window.window_id == window_id)
            else {
                return Err(DriverError::WindowNotFound {
                    window_id: window_id.to_owned(),
                });
            };
            let Some(node) = win.nodes.iter_mut().find(|n| n.node_id == node_id) else {
                return Err(DriverError::NodeNotFound {
                    window_id: window_id.to_owned(),
                    node_id: node_id.to_owned(),
                });
            };
            // Store only the redaction placeholder — never retain raw secret bytes in sandbox state.
            node.value = Some(SECRET_MASK.to_owned());
            node.is_secure = true;
            node.masked = true;
            guard.secret_entry_count += 1;
            guard
                .recorded_actions
                .push(format!("type_secret:{node_id}:[REDACTED]"));
            Ok(ActionResult {
                applied: true,
                message: "secret entered into target field (redacted)".to_owned(),
            })
        })
    }

    fn health_check<'a>(&'a self) -> DriverFuture<'a, bool> {
        Box::pin(async move { Ok(self.state.lock().is_ok_and(|g| g.healthy)) })
    }
}

async fn exec_fixed_argv_json<T: for<'de> Deserialize<'de>>(
    cmd_spec: FixedArgvCommand,
    stdin_payload: Option<&[u8]>,
    cancel: &AtomicBool,
) -> Result<T, DriverError> {
    if cancel.load(Ordering::Acquire) {
        return Err(DriverError::Cancelled);
    }
    let mut cmd = cmd_spec.to_tokio_command()?;
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|err| DriverError::ExecutionFailed {
        reason: format!(
            "failed to spawn helper `{}`: {err}",
            cmd_spec.program.display()
        ),
    })?;

    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(payload)
            .await
            .map_err(|err| DriverError::ExecutionFailed {
                reason: format!("failed writing stdin to helper: {err}"),
            })?;
        stdin
            .shutdown()
            .await
            .map_err(|err| DriverError::ExecutionFailed {
                reason: format!("failed closing helper stdin: {err}"),
            })?;
    }

    let mut stdout_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take((MAX_DRIVER_OUTPUT_BYTES + 1) as u64);
        limited
            .read_to_end(&mut stdout_bytes)
            .await
            .map_err(|err| DriverError::ExecutionFailed {
                reason: format!("failed reading helper stdout: {err}"),
            })?;
        if stdout_bytes.len() > MAX_DRIVER_OUTPUT_BYTES {
            let _ = child.kill().await;
            return Err(DriverError::InvalidOutput {
                reason: format!("helper stdout exceeded {MAX_DRIVER_OUTPUT_BYTES} bytes"),
            });
        }
    }

    let status = child
        .wait()
        .await
        .map_err(|err| DriverError::ExecutionFailed {
            reason: format!("failed waiting for helper: {err}"),
        })?;
    if !status.success() {
        return Err(DriverError::ExecutionFailed {
            reason: format!("helper exited with status {status}"),
        });
    }
    serde_json::from_slice(&stdout_bytes).map_err(|err| DriverError::InvalidOutput {
        reason: format!("invalid JSON from helper: {err}"),
    })
}

fn build_helper_command(
    program: &std::path::Path,
    op: &str,
    extra_args: &[(&str, &str)],
) -> Result<FixedArgvCommand, DriverError> {
    let mut args = vec![
        "--op".to_owned(),
        op.to_owned(),
        "--format".to_owned(),
        "json".to_owned(),
    ];
    for (flag, val) in extra_args {
        if val.starts_with('-') {
            return Err(DriverError::InvalidAction {
                reason: format!("helper argument value for `{flag}` must not start with `-`"),
            });
        }
        args.push((*flag).to_owned());
        args.push((*val).to_owned());
    }
    FixedArgvCommand::new(program.to_path_buf(), args)
}

macro_rules! impl_os_fixed_argv_driver {
    ($name:ident, $kind:expr, $default_path:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone)]
        pub struct $name {
            helper_path: PathBuf,
        }

        impl Default for $name {
            fn default() -> Self {
                Self {
                    helper_path: PathBuf::from($default_path),
                }
            }
        }

        impl $name {
            /// Constructs the driver targeting an explicit non-shell helper executable (`CUA-009`).
            pub fn new(helper_path: PathBuf) -> Result<Self, DriverError> {
                let probe = FixedArgvCommand::new(helper_path.clone(), Vec::new())?;
                Ok(Self {
                    helper_path: probe.program,
                })
            }

            /// Returns the configured helper executable path.
            #[must_use]
            pub fn helper_path(&self) -> &std::path::Path {
                &self.helper_path
            }

            /// Builds a validated fixed-argv non-shell command for `op` (`CUA-009`).
            pub fn build_command(
                &self,
                op: &str,
                extra_args: &[(&str, &str)],
            ) -> Result<FixedArgvCommand, DriverError> {
                build_helper_command(&self.helper_path, op, extra_args)
            }
        }

        impl DesktopDriver for $name {
            fn driver_kind(&self) -> ComputerDriverKind {
                $kind
            }

            fn list_windows<'a>(
                &'a self,
                cancel: &'a AtomicBool,
            ) -> DriverFuture<'a, Vec<AxWindow>> {
                Box::pin(async move {
                    let cmd = self.build_command("list-windows", &[])?;
                    exec_fixed_argv_json(cmd, None, cancel).await
                })
            }

            fn snapshot_tree<'a>(
                &'a self,
                window_id: &'a str,
                cancel: &'a AtomicBool,
            ) -> DriverFuture<'a, RawAxSnapshot> {
                Box::pin(async move {
                    let cmd = self.build_command("snapshot-tree", &[("--window-id", window_id)])?;
                    exec_fixed_argv_json(cmd, None, cancel).await
                })
            }

            fn capture_screen<'a>(
                &'a self,
                window_id: &'a str,
                cancel: &'a AtomicBool,
            ) -> DriverFuture<'a, RawScreenCapture> {
                Box::pin(async move {
                    let cmd =
                        self.build_command("capture-screen", &[("--window-id", window_id)])?;
                    exec_fixed_argv_json(cmd, None, cancel).await
                })
            }

            fn perform_action<'a>(
                &'a self,
                action: &'a DesktopAction,
                cancel: &'a AtomicBool,
            ) -> DriverFuture<'a, ActionResult> {
                Box::pin(async move {
                    let payload =
                        serde_json::to_vec(action).map_err(|err| DriverError::InvalidAction {
                            reason: format!("failed encoding action JSON: {err}"),
                        })?;
                    let cmd = self.build_command("perform-action", &[])?;
                    exec_fixed_argv_json(cmd, Some(&payload), cancel).await
                })
            }

            fn type_secret<'a>(
                &'a self,
                window_id: &'a str,
                node_id: &'a str,
                secret: &'a SecretString,
                cancel: &'a AtomicBool,
            ) -> DriverFuture<'a, ActionResult> {
                Box::pin(async move {
                    // Secret passes via stdin pipe only — never via argv (`CUA-005`, `INV-15`).
                    let cmd = self.build_command(
                        "type-secret",
                        &[("--window-id", window_id), ("--node-id", node_id)],
                    )?;
                    exec_fixed_argv_json(cmd, Some(secret.expose_secret().as_bytes()), cancel).await
                })
            }

            fn health_check<'a>(&'a self) -> DriverFuture<'a, bool> {
                Box::pin(async move {
                    let probe = FixedArgvCommand::new(self.helper_path.clone(), Vec::new());
                    Ok(probe.is_ok() && self.helper_path.exists())
                })
            }
        }
    };
}

impl_os_fixed_argv_driver!(
    MacOsAxDriver,
    ComputerDriverKind::MacOsAx,
    DEFAULT_MACOS_AX_HELPER,
    "Fixed-argv non-shell macOS `AXUIElement` accessibility driver (`CUA-009`)."
);

impl_os_fixed_argv_driver!(
    LinuxAtSpiDriver,
    ComputerDriverKind::LinuxAtSpi,
    DEFAULT_LINUX_ATSPI_HELPER,
    "Fixed-argv non-shell Linux `AT-SPI2` accessibility driver (`CUA-009`)."
);

impl_os_fixed_argv_driver!(
    WindowsUiaDriver,
    ComputerDriverKind::WindowsUia,
    DEFAULT_WINDOWS_UIA_HELPER,
    "Fixed-argv non-shell Windows UI Automation accessibility driver (`CUA-009`)."
);
