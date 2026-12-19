# GAP Specification — 19 Semantic-First Computer Use & Browser UI Graph

Normative IDs `CUA-001`..`CUA-016`. Rationale: `ADR-055`, `ADR-056`. Related: `ADR-002`, `ADR-013`, `ADR-024`, `ADR-033`, `ARC-002`, `ARC-003`, `INV-01`, `INV-04`, `INV-09`, `INV-12`, `INV-15`, `SEC-061`, `SEC-083`.

---

## 1. Semantic-First UI Graph, Trust & Unified Egress (`CUA-001`..`CUA-004`)

- **CUA-001 (Semantic-First UI Graph & Layer L4 Placement — `ARC-002`).**
  - Browser (`gap-ngc-browser`) and desktop (`gap-ngc-computer`) adapters MUST live at Layer `L4` in `tools/layers.toml` and expose a typed, semantic-first UI graph derived from structured accessibility trees (`AXTree`, `AXUIElement`, `AT-SPI2`, `UIA`) rather than pixel-only control loops.
  - Both adapters MUST be listed under `[forbidden].no_ml` and execute zero ML inference on the request or hot execution path (`ARC-002`).

- **CUA-002 (Default `T2` Trust, Custom Protocol Mapping & `<gap:untrusted>` Spotlighting — `ADR-013`, `SEC-083`).**
  - `BranchProtocol::Browser` and `BranchProtocol::Computer` MUST default to `TrustTier::T2` when `trust` is unset and map to `Protocol::Custom` with canonical protocol tags `"browser"` and `"computer"` respectively, preserving `.proto` wire compatibility (`ADR-024`).
  - All UI text, DOM labels, accessibility names/descriptions, page titles, window titles, and WebMCP tool text returned from either adapter MUST be treated as untrusted data and spotlighted with `<gap:untrusted>` delimiters (`SEC-083`); untrusted text MUST never be concatenated into privileged instructions or executed as code.

- **CUA-003 (Unified Pinned Egress & Forbidden URL Schemes — `ADR-033`).**
  - All network egress from `gap-ngc-browser` and `gap-ngc-computer` (including pure-Rust RFC 6455 Chrome DevTools Protocol WebSocket connections and optional sandbox endpoints) MUST route exclusively through `gap-net::stream::connect_pinned_stream`; neither crate may open raw sockets or import `reqwest` or `hyper` directly (`ADR-033`).
  - Navigation and endpoint validation MUST reject forbidden URL schemes (`file:`, `javascript:`, `data:`, `chrome:`, `about:`) and embedded URL userinfo (`INV-15`). Only `ws://`, `wss://`, `http://`, and `https://` are permitted for CDP and sandbox control endpoints.

- **CUA-004 (W3C WebMCP `navigator.modelContext` Integration).**
  - When `webmcp_enabled = true`, `gap-ngc-browser` MUST surface W3C WebMCP (`navigator.modelContext`) tools as typed GAP tool descriptors carrying mapped `readOnly`, `consequential`, `destructive`, and `untrustedContent` annotations for deterministic Cedar authorization (`INV-04`).
  - The adapter MUST respect HTTP `Permissions-Policy: tools=()` and suppress WebMCP tool registration/invocation when disallowed by the origin policy.

---

## 2. Secret Isolation, Destructive Gates & Visual Bounds (`CUA-005`..`CUA-007`)

- **CUA-005 (Secret Field Masking & `typeSecret(SecretRef)` — `INV-15`).**
  - Password, OTP, PIN, and secure text inputs (including `AXSecureTextField`, `input[type=password]`, and platform equivalents) MUST be masked in accessibility snapshots and UI diffs when `mask_sensitive_fields = true` (default `true`).
  - Secret values MUST enter sensitive fields exclusively via `typeSecret(SecretRef)` backed by vault resolution (`INV-15`), never as plaintext arguments, logs, errors, receipts, or snapshot payloads, and all adapter outputs MUST pass redaction.

- **CUA-006 (Destructive Action Approval Gate & Rule-of-Two Escalation — `INV-04`).**
  - Actions targeting destructive UI labels, WebMCP `destructive`/`consequential` hints, or destructive keyboard hotkeys MUST require both a valid `ApprovalProof` and an `IdempotencyKey` when `require_approval_for_destructive = true` (default `true`).
  - When untrusted UI content (`T2`) is combined with state-changing or external-egress actions, the adapter MUST apply Rule-of-Two escalation rather than auto-executing silently.

- **CUA-007 (Bounded Non-Cacheable Screenshots & Optional Set-of-Mark).**
  - Screenshot fallback (`allow_screenshots = false` by default) MUST be opt-in, return normalized coordinates in `[0..1000]`, enforce `max_screenshot_bytes` (default `2 MiB`, hard ceiling `16 MiB`), attach a BLAKE3 content digest, and be excluded from `ResponseCache`.
  - When `allow_set_of_mark = true` (default `false`), overlay annotations MUST be deterministically derived from the pinned semantic AX node IDs without mutating target application state.

---

## 3. Desktop Isolation, Non-Shell Drivers, Deadlines & Hygiene (`CUA-008`..`CUA-011`, `CUA-016`)

- **CUA-008 (Desktop Isolation, Mandatory `allowed_apps` & `prod` Fail-Closed Policy).**
  - `ComputerBranchSpec` MUST declare `CuaIsolationMode` (`sandboxed` default, or `local_desktop`) and a non-empty `allowed_apps` allowlist.
  - Known secret managers and interactive shells (including `1password`, `bitwarden`, `keychain`, `keepass`, `keepassxc`, `dashlane`, `lastpass`, `gnome-keyring`, `kwallet`, `bash`, `sh`, `zsh`, `fish`, `powershell`, `pwsh`, `cmd`, `cmd.exe`, `terminal`, `iterm`, `iterm2`, `alacritty`, `kitty`, `wezterm`) MUST be denied unconditionally even if omitted from `denied_apps`.
  - Selecting `isolation = "local_desktop"` without `allow_local_desktop = true` MUST fail validation, and `profile = "prod"` MUST fail closed whenever `isolation = "local_desktop"` or `allow_local_desktop = true`.

- **CUA-009 (Fixed-Argv Non-Shell OS Accessibility Drivers).**
  - Platform drivers (`MacOsAxDriver`, `LinuxAtSpiDriver`, `WindowsUiaDriver`) MUST invoke fixed-argv helper binaries only, with explicit argument arrays and zero shell interpolation (`sh -c`, `cmd /c`, or equivalent are forbidden).

- **CUA-010 (`KillSwitch`, Session Action Cap & RAII Cancel-on-Drop Guards — `INV-12`).**
  - Every browser and computer session/action MUST enforce a cooperative `KillSwitch`, a bounded `max_actions_per_session` counter (default `100`, range `1..=10_000`), and an RAII cancel-on-drop deadline guard honoring `session_timeout_ms` (default `30_000`, range `1_000..=300_000`) (`INV-12`).

- **CUA-011 (Zero New External Crates & Strict Adapter Safety — `ADR-002`, `ARC-003`).**
  - `gap-ngc-browser` and `gap-ngc-computer` MUST add zero external crates to `Cargo.lock` (`ADR-002`).
  - Both crates MUST declare `#![forbid(unsafe_code)]` (`ARC-003`) and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`.

- **CUA-016 (`gap doctor` `check_cua_branches` Verification).**
  - `gap-cli` doctor MUST provide a `check_cua_branches` diagnostic validating every `browser` and `computer` branch's isolation mode, non-empty `allowed_apps`, secret-manager/shell denylist compliance, forbidden URL schemes, screenshot bounds, and `profile = "prod"` fail-closed rules.

---

## 4. Distillation, Diffing, Caching & Routing (`CUA-012`..`CUA-015`)

- **CUA-012 (Deterministic Macro Distillation — SHOULD).**
  - Adapters SHOULD expose `browserCompileMacro` and `computerCompileMacro` operations that compile verified action traces (excluding secret literals) into deterministic, replayable macro graphs still gated by Cedar authorization and `CUA-006` approvals.

- **CUA-013 (Incremental AX Diffing & Bounding-Box Normalization — SHOULD).**
  - Snapshots SHOULD support compact incremental accessibility-tree diffs keyed by stable node handles and normalized `[0..1000]` bounding boxes to minimize token budgets while preserving semantic fidelity.

- **CUA-014 (`ResponseCache` Exclusion & Live Snapshot Pinning — `INV-01`, SHOULD).**
  - Live UI queries and screenshot responses SHOULD bypass `ResponseCache` while still executing under a pinned GAP snapshot generation (`INV-01`) and tenant-scoped key (`INV-09`).

- **CUA-015 (`gap-route` Deterministic Priority Preference — SHOULD).**
  - `gap-route` SHOULD prefer deterministic execution tiers in descending order when capabilities overlap: structured API/SQL/gRPC/CLI > W3C WebMCP > Browser AX > Computer AX > screenshot fallback.
