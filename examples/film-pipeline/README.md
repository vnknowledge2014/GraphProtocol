# AI Film Pipeline Example (`ADR-064`, `gap-ngc-media`)

End-to-end GAP configuration and GraphQL workflow illustrating a cost-capped, approval-gated, resumable AI film pipeline across four federated branches:

```text
script_docs (docs, vectorless)
      │
      ▼
  storyboard  ──►  audio_gen (A2A: OmniMusic / TTS)   ──┐
              └──►  video_gen (A2A: ComfyUI / Veo)     ──┼──►  media (ArtifactRef + OTIO v1 + FFmpeg/Remotion)
                                                                      │
                                                                      ▼
                                                         media_extract_frames (QC review loop)
```

## Security & Determinism Guarantees (`spec/23-media-artifacts.md`)

- **No Inline Base64 (`MED-002`):** Every generated audio track, video clip, subtitle file, and rendered output travels strictly as a typed `ArtifactRef` (`artifact://`, `file:///`, or `https://`). `data:`, `javascript:`, `about:`, `blob:`, URL userinfo, `..` traversal, and symlink escapes are rejected.
- **Content Integrity & Anti-Spoofing (`MED-001`, `MED-003`):** `media_verify_artifact` validates exact `byte_size`, `BLAKE3` digest, tenant-scoped `ttl_secs`, magic-byte MIME signature (`ftyp`, EBML `webm`, PNG, JPEG, WebP, `RIFF..WAVE`, `ID3`/MPEG sync, SVG, JSON, SRT), and file extension agreement. Executable signatures (`ELF`, `Mach-O`, `PE`, `#!`) are rejected.
- **Cedar Cost Cap & Ed25519 Approval (`MED-005`):**
  - `media_estimate_cost` and `dryRun: true` return `estimated_cost_micros` without spawning local binaries.
  - Exceeding `max_cost_micros` fails closed with `GAP_BUDGET_EXCEEDED`.
  - Exceeding `require_approval_above_micros` without a valid Ed25519 `ApprovalProof` bound to `(tenant_id, project_id, timeline_hash, estimated_cost_micros)` fails closed with `GAP_APPROVAL_REQUIRED`.
- **Sandboxed Execution & Checkpoint Resume (`MED-004`, `MED-007`):**
  - Local `ffmpeg_bin`, `ffprobe_bin`, and `remotion_bin` are absolute paths executed with fixed `argv`, cleared environment allow-list, bounded timeouts/output, and zero shell interpolation.
  - Absent optional binaries return `GAP_UNSUPPORTED_FEATURE` cleanly.
  - Passing `resumeCheckpoint` skips verified already-completed scenes and rejects tampered cached outputs.
- **Untrusted Metadata Spotlighting (`MED-008`, `SEC-083`):** Project titles, captions, metadata, and storyboard prompts are wrapped in `<gap:untrusted>` tags on `T1`/`T2` branches.

## Optional AI Video/Film Providers (`ADR-066`, `MED-009`..`MED-014`)

`gap.toml` also declares four optional `[[branches.media.providers]]` entries routed through `gap-net` L2 behind pre-dispatch `CostBudgetCap`, Ed25519 approval, resumable checkpoints, magic-byte MIME verification, and tenant-scoped `ArtifactRef` envelopes:
- `local-comfy` (`comfyui`, loopback `http://127.0.0.1:8188`)
- `cloud-veo` (`veo`, `https://generativelanguage.googleapis.com`, `env://VEO_API_KEY`)
- `cloud-kling` (`kling`, `https://api.klingai.com`, `env://KLING_API_KEY`)
- `studio-omni` (`omnistudio`, loopback `http://127.0.0.1:8190`)

## Files

- [`gap.toml`](gap.toml) — Multi-branch GAP config (`script_docs`, `audio_gen`, `video_gen`, `media`).
- [`pipeline.graphql`](pipeline.graphql) — Complete GraphQL operations covering inspection, verification, probing, OTIO v1 export/import, cost estimation, dry-run, approval-gated resumable rendering, and keyframe QC review.

## Quick Setup

```bash
mkdir -p examples/film-pipeline/scripts examples/film-pipeline/workspace
# Set absolute ffmpeg_bin / ffprobe_bin / remotion_bin in gap.toml when local rendering is enabled.
cargo run -p gap-cli -- config check examples/film-pipeline/gap.toml
```

> Note: The placeholder `key_hash` in `gap.toml` is a local development digest copied from `examples/walking-skeleton/gap.toml`. Compute your own `blake3` digest before running outside tests.
