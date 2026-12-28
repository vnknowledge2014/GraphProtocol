# GAP Specification — 23 Media Artifacts, Resumable Async Streaming & Cost-Capped Timeline Graph

Normative IDs `MED-001`..`MED-008`. Rationale: `ADR-064`. Related: `ADR-002`, `ADR-013`, `ADR-015`, `ADR-024`, `ARC-002`, `ARC-003`, `FLOW-001`..`FLOW-012`, `INV-01`, `INV-04`, `INV-09`, `INV-12`, `INV-15`, `OPS-003`, `SEC-061`, `SEC-070`, `SEC-083`.

---

## 1. `ArtifactRef` Contract & Inline-Blob Prohibition (`MED-001`..`MED-003`)

- **MED-001 (Typed `ArtifactRef` Envelope — `ADR-064`).**
  - Media payloads (audio, video, images, rendered timelines, subtitle tracks) MUST be exchanged across GAP layers via `gap_core::artifact::ArtifactRef` carrying `artifact_id`, `uri`, `mime_type`, `byte_size`, `blake3_digest` (64 lowercase/ASCII hex characters), optional `duration_ms`, `width`, `height`, `fps`, `ttl_secs`, and `trust_tier`.
  - Validation MUST reject empty IDs, invalid MIME types, zero `ttl_secs`, malformed `blake3_digest`, non-finite/non-positive `fps`, and `width`/`height` set to `Some(0)`.

- **MED-002 (No Inline Base64 Data URIs & Safe URI Schemes — `INV-15`, `ARC-003`).**
  - `ArtifactRef.uri` MUST forbid `data:`, `javascript:`, `about:`, and embedded URL userinfo (`INV-15`), rejecting inline base64 blobs inside JSON-RPC/GraphQL responses and keeping request memory bounded.
  - Permitted URI schemes MUST be strictly bounded (`artifact://`, `file:///`, `https://`), with `file:///` paths normalized without `..` segments or NUL bytes and confined to the branch `workspace_dir` at runtime.

- **MED-003 (Tenant-Scoped TTL & Content Integrity — `INV-09`, `OPS-003`).**
  - Stored artifacts and `ArtifactRef` lookups MUST be keyed by `TenantId` (`INV-09`), enforce `ttl_secs` expiration fail-closed, and verify `BLAKE3` digests and `byte_size` before serving or feeding an artifact into a downstream timeline stage.

---

## 2. Resumable Async Streaming & Cedar Cost-Cap (`MED-004`..`MED-006`)

- **MED-004 (Staged Media Pipeline & Resumable Checkpoints — `INV-12`).**
  - Long-running media jobs MUST report structured progress using `MediaStage` (`Queued`, `Probing`, `Transcoding`, `Rendering`, `Muxing`, `Verifying`, `Completed`, `Failed`, `Cancelled`) and `MediaProgressCheckpoint` (`job_id`, `stage`, `completed_units`, `total_units`, `last_artifact_id`, `resume_token`, `cost_spent_micros`).
  - Resuming from a checkpoint MUST be idempotent per `(TenantId, job_id, resume_token)` and respect cooperative cancellation via RAII guards (`INV-12`).

- **MED-005 (Cedar Cost-Cap & Approval Threshold — `INV-04`, `ADR-015`).**
  - `MediaBranchSpec` and `CostBudgetCap` MUST enforce `max_cost_micros` and `require_approval_above_micros` (with `require_approval_above_micros <= max_cost_micros`).
  - Any estimated or cumulative job cost exceeding `max_cost_micros` MUST fail closed before spawning subprocesses; costs exceeding `require_approval_above_micros` MUST require Cedar `Mutate` + explicit `ApprovalProof` (`NGC-032`).

- **MED-006 (Layer L4 Placement, Protocol Tag & Zero ML — `ARC-002`).**
  - `gap-ngc-media` MUST reside at Layer `L4` in `tools/layers.toml`, be listed under `[forbidden].no_ml`, map `BranchProtocol::Media` to `(Protocol::Custom, Some("media"))`, and execute zero ML inference on the request path (`ARC-002`).

---

## 3. Sandboxed Media Binaries & Timeline Graph (`MED-007`..`MED-008`)

- **MED-007 (Fixed-Argv Non-Shell Tool Execution — `SEC-061`, `SEC-070`).**
  - Optional media tool binaries (`ffmpeg_bin`, `ffprobe_bin`, `remotion_bin`) MUST be absolute paths without `..`, NUL bytes, or shell metacharacters, executed strictly via fixed `argv` arrays with scrubbed environments, workspace confinement (`workspace_dir`), and zero shell interpolation.
  - Missing optional binaries MUST degrade cleanly to deterministic capability errors rather than panicking.

- **MED-008 (Deterministic Timeline Graph & Untrusted Metadata — `SEC-083`, `ARC-003`).**
  - Timeline compositions (`track -> clip -> effect/caption`) MUST be represented as a deterministic DAG/graph with validated finite timestamps and bounded clip counts, spotlighting untrusted embedded media metadata/captions (`SEC-083`).
  - `gap-ngc-media` MUST declare `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`.
