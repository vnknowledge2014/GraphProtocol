//! M22 release benchmark suite (`gapbench --m22-out <dir>`, `ADR-021`):
//!
//! Writes machine-readable JSON artifacts measuring real execution across all four M22 tracks:
//! - `g_m22_1_code_vectorless.json` (`G-M22-1`, `KGR-001`..`KGR-012`): vectorless `code_outline` +
//!   `code_search_structural` + `code_symbol_slice` token usage vs full-file-scan baseline, plus
//!   repeated single-file body-only incremental delta latency (`p50`/`p95`/`p99` ms).
//! - `g_m22_2_a2a_profiles.json` (`G-M22-2`, `PROF-001`..`PROF-008`): public `AgentCard`
//!   zero-leak adversarial corpus rejection check + `/a2a/v1/fleet/runtime` denial matrix & latency.
//! - `g_m22_3_docs_obsidian.json` (`G-M22-3`, `DOC-001`..`DOC-012`): Obsidian vault incremental
//!   indexing latency + `Private/**` / `#secret` zero-leak audit (counts, search, backlinks, canvas).
//! - `g_m22_4_media_cost_guard.json` (`G-M22-4`, `MED-001`..`MED-008`): `ArtifactRef` JSON byte
//!   size vs simulated inline-base64 payload reduction + Cost-Cap (`BudgetExceeded`) &
//!   `ApprovalProof` (`ApprovalRequired`) enforcement matrix.
//! - `summary.json`: consolidated pass/fail gate summary and git commit metadata.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt as _;
use gap_a2a::card::{
    AgentCardConfig, AgentInterface, AgentProtocolBinding, CostTier, ExecutionClass,
    FORBIDDEN_PROFILE_KEYS, LocalityClass, RuntimeCapabilities, RuntimeProfile,
    build_agent_card_with_profile, validate_no_fingerprint_json, validate_public_agent_card,
};
use gap_a2a::inbound::{
    A2aFacade, A2aFacadeConfig, A2aTaskBackend, FleetAuthorizer, FleetHardwareLoad,
    FleetIntrospectionPolicy, FleetRuntimeDescriptor, FleetRuntimeProvider, InboundSendRequest,
};
use gap_a2a::wire::{
    A2A_PROTOCOL_VERSION, A2A_VERSION_HEADER, A2aStreamEvent, A2aTask, FLEET_RUNTIME_PATH,
    GAP_FLEET_INTROSPECTION_EXT_URI, GAP_RUNTIME_PROFILE_EXT_URI, GAP_TRACE_EXT_URI,
};
use gap_core::clock::SystemClock;
use gap_core::config::{
    A2aRuntimeProfile, A2aSectionConfig, DocsBranchKind, MediaBranchSpec, RetrievalMode,
};
use gap_core::context::{AttrValue, Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{TenantId, TenantScope};
use gap_core::snapshot::{Snapshot, TrustTier};
use gap_core::traits::{
    BoxFuture, DiscoveryOutcome, DiscoveryRequest, DiscoveryResolution, DiscoveryService,
    HttpExchangeRequest, HttpModule,
};
use gap_core::transport_mode::TransportOrigin;
use gap_ngc_code::{CodeGraphConnector, CodeIndexConfig, CodeIndexer};
use gap_ngc_docs::{DocsConnector, DocsIndexer, DocsIndexerConfig};
use gap_ngc_media::{
    Clip, MediaConnector, MediaConnectorConfig, MediaPricing, MediaProject, RenderEngine,
    RenderFormat, Sequence, Track, TrackKind, compute_artifact_ref, estimate_project_cost,
    sign_media_approval,
};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::json::{from_json_str, to_json_string};
use gap_proto::ngc::v1::{MutateRequest, QueryRequest};
use gap_sec::authn::crypto::Ed25519SigningKey;
use gap_sec::json::JsonValue as SecJsonValue;
use gap_store::{Caller, SqliteConfig, SqliteContextStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::Instant as TokioInstant;

use crate::m16::{bench_err, capture_git_commit};
use crate::metrics::{estimate_tokens_ceil4, percentile};
use crate::synth::BenchError;

/// Schema version embedded in M22 benchmark artifacts.
pub const M22_SCHEMA_VERSION: &str = "gapbench-m22/v1";

/// Consolidated M22 gate artifact filenames.
pub const M22_G1_FILE: &str = "g_m22_1_code_vectorless.json";
/// Artifact filename for G-M22-2.
pub const M22_G2_FILE: &str = "g_m22_2_a2a_profiles.json";
/// Artifact filename for G-M22-3.
pub const M22_G3_FILE: &str = "g_m22_3_docs_obsidian.json";
/// Artifact filename for G-M22-4.
pub const M22_G4_FILE: &str = "g_m22_4_media_cost_guard.json";
/// Consolidated summary filename.
pub const M22_SUMMARY_FILE: &str = "summary.json";
/// Minimum required vectorless token reduction percentage vs full-file scan (`G-M22-1`, `ING-063`).
pub const G_M22_1_MIN_TOKEN_REDUCTION_PCT: f64 = 85.0;
/// Maximum permitted release single-file incremental delta `p99` latency in ms (`G-M22-1`, `KGR-003`).
pub const G_M22_1_MAX_DELTA_P99_MS: f64 = 15.0;

/// Latency distribution measured in milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyMsStats {
    /// Sample count.
    pub samples: usize,
    /// 50th percentile latency (ms).
    pub p50_ms: f64,
    /// 95th percentile latency (ms).
    pub p95_ms: f64,
    /// 99th percentile latency (ms).
    pub p99_ms: f64,
    /// Maximum observed latency (ms).
    pub max_ms: f64,
}

/// Real measurements for `G-M22-1` (vectorless code graph & incremental AST delta).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GM22_1CodeVectorless {
    /// Schema version.
    pub schema_version: String,
    /// Synthetic repository file count.
    pub repo_files: usize,
    /// Full-file-scan baseline raw UTF-8 bytes.
    pub full_scan_bytes: usize,
    /// Full-file-scan baseline estimated tokens (`ceil(bytes/4)`).
    pub full_scan_tokens: u32,
    /// `code_outline` response JSON bytes.
    pub outline_bytes: usize,
    /// `code_search_structural` response JSON bytes.
    pub search_bytes: usize,
    /// `code_symbol_slice` response JSON bytes.
    pub slice_bytes: usize,
    /// Combined vectorless retrieval bytes (`outline + search + slice`).
    pub vectorless_total_bytes: usize,
    /// Combined vectorless estimated tokens (`ceil(bytes/4)`).
    pub vectorless_total_tokens: u32,
    /// Measured token reduction percentage vs full-file scan.
    pub token_reduction_pct: f64,
    /// Maximum dirty dependents recomputed across body-only single-file edits.
    pub max_dirty_dependents_recomputed: usize,
    /// Single-file body-only incremental delta latency stats (ms).
    pub incremental_delta_latency: LatencyMsStats,
    /// Whether `G-M22-1` passed.
    pub passed: bool,
}

/// Real measurements for `G-M22-2` (A2A dual-tier profiles, zero-leak card, fleet ACL matrix).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GM22_2A2aProfiles {
    /// Schema version.
    pub schema_version: String,
    /// Public `AgentCard` zero-leak check passed for both `lite` and `enterprise`.
    pub public_cards_clean: bool,
    /// Number of adversarial forbidden-key payloads tested.
    pub adversarial_cases_tested: usize,
    /// Number of adversarial forbidden-key payloads rejected.
    pub adversarial_cases_rejected: usize,
    /// Adversarial rejection rate percentage.
    pub adversarial_rejection_pct: f64,
    /// Number of fleet-introspection denial scenarios tested.
    pub denial_scenarios_total: usize,
    /// Number of fleet-introspection denial scenarios denied.
    pub denial_scenarios_denied: usize,
    /// Denial rate percentage.
    pub denial_rate_pct: f64,
    /// Whether the permitted `T1` admin request succeeded with `200`.
    pub permitted_t1_ok: bool,
    /// Count of leaked `T2` entries in the permitted response.
    pub t2_leaked_count: usize,
    /// Count of leaked cross-tenant entries in the permitted response.
    pub cross_tenant_leaked_count: usize,
    /// Count of leaked canary secret occurrences in the permitted response.
    pub secret_leaked_count: usize,
    /// `GET /a2a/v1/fleet/runtime` access-control latency stats (ms).
    pub access_control_latency: LatencyMsStats,
    /// Whether `G-M22-2` passed.
    pub passed: bool,
}

/// Real measurements for `G-M22-3` (Obsidian vault incremental index & privacy zero-leak).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GM22_3DocsObsidian {
    /// Schema version.
    pub schema_version: String,
    /// Number of public Markdown notes indexed.
    pub public_notes_count: usize,
    /// Number of private/denied files placed in the vault.
    pub private_files_count: usize,
    /// Visible document count reported by `DocsIndexer`.
    pub visible_document_count: usize,
    /// Full initial indexing wall time (ms).
    pub full_index_ms: f64,
    /// Single-note incremental `reindex_single` latency stats (ms).
    pub incremental_reindex_latency: LatencyMsStats,
    /// Canary leaks detected in `doc_outline`.
    pub outline_leaks: usize,
    /// Canary leaks detected in `doc_search`.
    pub search_leaks: usize,
    /// Canary leaks detected in `doc_links` backlinks/outlinks.
    pub backlink_leaks: usize,
    /// Canary leaks detected in `vault_open_tasks`.
    pub task_leaks: usize,
    /// Canary leaks detected in `vault_canvas_graph`.
    pub canvas_leaks: usize,
    /// Total canary leaks across all audited surfaces.
    pub total_leaks: usize,
    /// Whether `G-M22-3` passed.
    pub passed: bool,
}

/// Real measurements for `G-M22-4` (`ArtifactRef` payload reduction & cost/approval enforcement).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GM22_4MediaCostGuard {
    /// Schema version.
    pub schema_version: String,
    /// Synthetic media file size on disk (bytes).
    pub raw_media_bytes: u64,
    /// Serialized `ArtifactRef` JSON payload size (bytes).
    pub artifact_ref_json_bytes: usize,
    /// Simulated inline-base64 JSON payload size (bytes).
    pub simulated_inline_base64_json_bytes: u64,
    /// Measured byte reduction percentage vs inline base64.
    pub byte_reduction_pct: f64,
    /// Latency stats for `compute_artifact_ref` hashing/verification (ms).
    pub artifact_ref_hash_latency: LatencyMsStats,
    /// Total cost/approval enforcement matrix cases executed.
    pub matrix_total_cases: usize,
    /// Matrix cases producing the exact expected decision.
    pub matrix_passed_cases: usize,
    /// Enforcement pass rate percentage.
    pub matrix_pass_rate_pct: f64,
    /// Per-case enforcement breakdown.
    pub matrix_cases: Vec<MediaMatrixCase>,
    /// Whether `G-M22-4` passed.
    pub passed: bool,
}

/// Single case outcome in `G-M22-4` cost/approval matrix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaMatrixCase {
    /// Case identifier.
    pub case: String,
    /// Expected enforcement outcome.
    pub expected: String,
    /// Observed enforcement outcome.
    pub observed: String,
    /// Whether observed matched expected.
    pub passed: bool,
}

/// Consolidated summary written to `summary.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M22Summary {
    /// Schema version.
    pub schema_version: String,
    /// Git commit SHA (or `"unknown"`).
    pub git_commit: String,
    /// `G-M22-1` pass flag.
    pub g_m22_1_pass: bool,
    /// `G-M22-2` pass flag.
    pub g_m22_2_pass: bool,
    /// `G-M22-3` pass flag.
    pub g_m22_3_pass: bool,
    /// `G-M22-4` pass flag.
    pub g_m22_4_pass: bool,
    /// True when all four M22 gates passed.
    pub all_m22_gates_pass: bool,
    /// Key headline metrics copied directly from the per-gate artifacts.
    pub token_reduction_pct: f64,
    /// Fleet denial rate percentage.
    pub fleet_denial_rate_pct: f64,
    /// Obsidian private leak count.
    pub obsidian_total_leaks: usize,
    /// Media payload reduction percentage.
    pub media_byte_reduction_pct: f64,
}

/// Complete in-memory bundle of all M22 benchmark artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M22ResultsBundle {
    /// `G-M22-1` results.
    pub g_m22_1: GM22_1CodeVectorless,
    /// `G-M22-2` results.
    pub g_m22_2: GM22_2A2aProfiles,
    /// `G-M22-3` results.
    pub g_m22_3: GM22_3DocsObsidian,
    /// `G-M22-4` results.
    pub g_m22_4: GM22_4MediaCostGuard,
    /// Consolidated summary.
    pub summary: M22Summary,
}

fn summarize_ms(samples: &mut [f64]) -> LatencyMsStats {
    if samples.is_empty() {
        return LatencyMsStats {
            samples: 0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            max_ms: 0.0,
        };
    }
    samples.sort_by(f64::total_cmp);
    let max_ms = samples.last().copied().unwrap_or(0.0);
    LatencyMsStats {
        samples: samples.len(),
        p50_ms: percentile(samples, 0.50),
        p95_ms: percentile(samples, 0.95),
        p99_ms: percentile(samples, 0.99),
        max_ms,
    }
}

fn make_call_scope(tenant: &str) -> CallScope {
    let mut s = CallScope::for_test(TokioInstant::now() + Duration::from_secs(30));
    s.tenant_id = tenant.to_owned();
    s
}

async fn exec_query_json<C: Connector>(
    connector: &C,
    operation: &str,
    tenant: &str,
    args: Value,
) -> Result<(Vec<Value>, usize), BenchError> {
    let struct_args = from_json_str(&args.to_string()).map_err(|e| {
        bench_err(format!(
            "encode query args for `{operation}`: {}",
            e.message()
        ))
    })?;
    let req = QueryRequest {
        operation: operation.to_owned(),
        arguments: Some(struct_args),
        ctx: Some(gap_proto::ngc::v1::CallContext {
            tenant_id: tenant.to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "gapbench".to_owned(),
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..gap_proto::ngc::v1::CallContext::default()
        }),
        ..QueryRequest::default()
    };
    let mut stream = connector
        .query(req, make_call_scope(tenant))
        .await
        .map_err(|e| bench_err(format!("query `{operation}` failed: {}", e.message())))?;
    let mut rows = Vec::new();
    let mut total_bytes = 0usize;
    while let Some(item) = stream.next().await {
        let resp = item.map_err(|e| {
            bench_err(format!(
                "query `{operation}` stream item failed: {}",
                e.message()
            ))
        })?;
        if let Some(gap_proto::ngc::v1::query_response::Chunk::Rows(chunk)) = resp.chunk {
            for row in chunk.rows {
                let raw = to_json_string(&row).map_err(|e| {
                    bench_err(format!("decode row for `{operation}`: {}", e.message()))
                })?;
                total_bytes += raw.len();
                let parsed: Value = serde_json::from_str(&raw)
                    .map_err(|e| bench_err(format!("parse row JSON for `{operation}`: {e}")))?;
                rows.push(parsed);
            }
        }
    }
    Ok((rows, total_bytes))
}

fn build_rust_module(idx: usize, next: usize, include_anchor: bool) -> String {
    let mut src = format!(
        "//! Service partition {idx:02} providing deterministic admission, routing, and metrics.\n\
         //! Part of the synthetic polyglot repository used by GAP-Bench `G-M22-1`.\n\n\
         use std::collections::BTreeMap;\n\n\
         /// Partition runtime configuration for shard `{idx:02}`.\n\
         #[derive(Debug, Clone)]\n\
         pub struct ServiceConfig{idx:02} {{\n\
             pub shard_id: u64,\n\
             pub max_inflight: usize,\n\
             pub weight_bps: u64,\n\
             pub region: String,\n\
         }}\n\n\
         /// Snapshot of rolling counters emitted by partition `{idx:02}`.\n\
         #[derive(Debug, Clone, Default)]\n\
         pub struct PartitionState{idx:02} {{\n\
             pub accepted: u64,\n\
             pub rejected: u64,\n\
             pub latency_bucket_ms: u64,\n\
             pub tags: BTreeMap<String, u64>,\n\
         }}\n\n"
    );
    let topics = [
        "admission_cost",
        "backoff_window",
        "checksum_fold",
        "digest_route",
        "epoch_budget",
        "fairness_quota",
        "jitter_delay",
        "queue_pressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        src.push_str(&format!(
            "/// Evaluates `{topic}` for service partition {idx:02} using deterministic arithmetic.\n\
             pub fn {topic}_{idx:02}_{f}(input: u64, scale: u64, state: &mut PartitionState{idx:02}) -> u64 {{\n\
                 let base = input.wrapping_mul(scale.wrapping_add({f} + 1));\n\
                 let mixed = base ^ (base >> 13) ^ (({next} as u64).wrapping_mul(2_654_435_761));\n\
                 let score = mixed.rotate_left(({f} as u32 % 11) + 3).wrapping_add(state.latency_bucket_ms);\n\
                 if score % 17 == 0 {{\n\
                     state.rejected = state.rejected.saturating_add(1);\n\
                 }} else {{\n\
                     state.accepted = state.accepted.saturating_add(1);\n\
                 }}\n\
                 state.latency_bucket_ms = (state.latency_bucket_ms + (score % 29)) / 2;\n\
                 score\n\
             }}\n\n"
        ));
    }
    src.push_str(&format!(
        "/// Selects the downstream replica index for partition {idx:02}.\n\
         pub fn select_replica_{idx:02}(cfg: &ServiceConfig{idx:02}, key: u64, replicas: usize) -> usize {{\n\
             if replicas == 0 {{\n\
                 return 0;\n\
             }}\n\
             let salted = key ^ cfg.shard_id.wrapping_mul(0x9E37_79B9_7F4A_7C15);\n\
             let weighted = salted.wrapping_add(cfg.weight_bps.wrapping_mul({next} as u64 + 1));\n\
             (weighted as usize) % replicas\n\
         }}\n\n\
         /// Normalizes a routing label by trimming whitespace and bounding length.\n\
         pub fn normalize_label_{idx:02}(raw: &str, max_len: usize) -> String {{\n\
             raw.trim()\n\
                 .chars()\n\
                 .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')\n\
                 .take(max_len)\n\
                 .collect()\n\
         }}\n\n"
    ));
    if include_anchor {
        src.push_str(
            "/// Validates session bearer token invariants before request dispatch.\n\
             pub fn validate_session_token_anchor(token: &str) -> bool {\n\
                 let trimmed = token.trim();\n\
                 trimmed.len() >= 16 && !trimmed.contains(' ') && trimmed.is_ascii()\n\
             }\n\n",
        );
    }
    src
}

fn build_typescript_module(idx: usize, next: usize) -> String {
    let mut src = format!(
        "// TypeScript service module {idx:02} for vectorless polyglot AST benchmarking.\n\n\
         export interface ShardConfig{idx:02} {{\n\
           readonly shardId: number;\n\
           readonly maxInflight: number;\n\
           readonly weightBps: number;\n\
           readonly region: string;\n\
         }}\n\n\
         export interface WindowMetrics{idx:02} {{\n\
           accepted: number;\n\
           rejected: number;\n\
           checksum: number;\n\
           lastUpdatedMs: number;\n\
         }}\n\n\
         export class PartitionRouter{idx:02} {{\n\
           private readonly metrics: WindowMetrics{idx:02} = {{\n\
             accepted: 0,\n\
             rejected: 0,\n\
             checksum: 0,\n\
             lastUpdatedMs: 0,\n\
           }};\n\n\
           constructor(private readonly config: ShardConfig{idx:02}) {{}}\n\n"
    );
    let topics = [
        "computeAdmissionCost",
        "evaluateBackoffWindow",
        "foldRequestChecksum",
        "deriveDigestRoute",
        "resolveEpochBudget",
        "balanceFairnessQuota",
        "calculateJitterDelay",
        "estimateQueuePressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        src.push_str(&format!(
            "  /** Evaluates `{topic}` deterministically for shard {idx:02}. */\n\
               public {topic}(input: number, scale: number): number {{\n\
                 const base = Math.imul(input | 0, (scale | 0) + {f} + 1);\n\
                 const folded = (base ^ (base >>> 13) ^ Math.imul({next}, 2246822519)) >>> 0;\n\
                 const adjusted = (folded + this.config.weightBps) % 100003;\n\
                 if (adjusted % 19 === 0) {{\n\
                   this.metrics.rejected += 1;\n\
                 }} else {{\n\
                   this.metrics.accepted += 1;\n\
                 }}\n\
                 this.metrics.checksum = (this.metrics.checksum ^ adjusted) >>> 0;\n\
                 this.metrics.lastUpdatedMs = Math.max(this.metrics.lastUpdatedMs, input);\n\
                 return adjusted;\n\
               }}\n\n"
        ));
    }
    src.push_str(&format!(
        "  public snapshot(): WindowMetrics{idx:02} {{\n\
             return {{ ...this.metrics }};\n\
           }}\n\
         }}\n\n\
         export function formatRouteKey{idx:02}(tenant: string, operation: string): string {{\n\
           const safeTenant = tenant.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');\n\
           const safeOp = operation.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');\n\
           return `${{safeTenant}}::s{idx:02}::${{safeOp}}`;\n\
         }}\n"
    ));
    src
}

fn build_python_module(idx: usize, next: usize) -> String {
    let mut lines = vec![
        format!(
            "\"\"\"Python service module {idx:02} for deterministic routing and quota evaluation.\"\"\""
        ),
        String::new(),
        "from dataclasses import dataclass, field".to_owned(),
        "from typing import Dict, List".to_owned(),
        String::new(),
        String::new(),
        "@dataclass".to_owned(),
        format!("class ShardConfig{idx:02}:"),
        "    shard_id: int".to_owned(),
        "    max_inflight: int".to_owned(),
        "    weight_bps: int".to_owned(),
        "    region: str = \"local\"".to_owned(),
        String::new(),
        String::new(),
        "@dataclass".to_owned(),
        format!("class PartitionMetrics{idx:02}:"),
        "    accepted: int = 0".to_owned(),
        "    rejected: int = 0".to_owned(),
        "    checksum: int = 0".to_owned(),
        "    buckets: Dict[str, int] = field(default_factory=dict)".to_owned(),
        String::new(),
        String::new(),
    ];
    let topics = [
        "admission_cost",
        "backoff_window",
        "checksum_fold",
        "digest_route",
        "epoch_budget",
        "fairness_quota",
        "jitter_delay",
        "queue_pressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        lines.extend([
            format!(
                "def {topic}_{idx:02}_{f}(value: int, scale: int, metrics: PartitionMetrics{idx:02}) -> int:"
            ),
            format!("    \"\"\"Compute deterministic {topic} score for partition {idx:02}.\"\"\""),
            format!("    base = (value * (scale + {f} + 1)) & 0xFFFFFFFF"),
            format!(
                "    mixed = (base ^ (base >> 13) ^ (({next} * 0x9E3779B1) & 0xFFFFFFFF)) & 0xFFFFFFFF"
            ),
            "    score = (mixed + metrics.checksum) % 100003".to_owned(),
            "    if score % 13 == 0:".to_owned(),
            "        metrics.rejected += 1".to_owned(),
            "    else:".to_owned(),
            "        metrics.accepted += 1".to_owned(),
            "    metrics.checksum = (metrics.checksum ^ score) & 0xFFFFFFFF".to_owned(),
            format!("    metrics.buckets[\"{topic}\"] = score"),
            "    return score".to_owned(),
            String::new(),
            String::new(),
        ]);
    }
    lines.extend([
        format!(
            "def select_candidates_{idx:02}(cfg: ShardConfig{idx:02}, items: List[str], limit: int) -> List[str]:"
        ),
        "    \"\"\"Filter and rank candidate identifiers bounded by limit.\"\"\"".to_owned(),
        "    cleaned = [item.strip().lower() for item in items if item.strip()]".to_owned(),
        "    offset = cfg.shard_id % max(len(cleaned), 1)".to_owned(),
        "    rotated = cleaned[offset:] + cleaned[:offset]".to_owned(),
        "    return rotated[: max(limit, 0)]".to_owned(),
        String::new(),
    ]);
    lines.join("\n")
}

fn build_go_module(idx: usize, next: usize) -> String {
    let mut src = format!(
        "// Package service{idx:02} implements deterministic shard scoring and routing.\n\
         package service{idx:02}\n\n\
         import \"strings\"\n\n\
         // ShardConfig holds static parameters for partition {idx:02}.\n\
         type ShardConfig struct {{\n\
         \tShardID     uint64\n\
         \tMaxInflight int\n\
         \tWeightBPS   uint64\n\
         \tRegion      string\n\
         }}\n\n\
         // WindowMetrics tracks rolling counters for partition {idx:02}.\n\
         type WindowMetrics struct {{\n\
         \tAccepted uint64\n\
         \tRejected uint64\n\
         \tChecksum uint64\n\
         }}\n\n"
    );
    let topics = [
        "AdmissionCost",
        "BackoffWindow",
        "ChecksumFold",
        "DigestRoute",
        "EpochBudget",
        "FairnessQuota",
        "JitterDelay",
        "QueuePressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        src.push_str(&format!(
            "// {topic}{idx:02} computes the deterministic {topic} value for shard {idx:02}.\n\
             func {topic}{idx:02}(input uint64, scale uint64, m *WindowMetrics) uint64 {{\n\
             \tbase := input * (scale + {f} + 1)\n\
             \tmixed := base ^ (base >> 13) ^ uint64({next})*2654435761\n\
             \tscore := (mixed + m.Checksum) % 100003\n\
             \tif score%11 == 0 {{\n\
             \t\tm.Rejected++\n\
             \t}} else {{\n\
             \t\tm.Accepted++\n\
             \t}}\n\
             \tm.Checksum ^= score\n\
             \treturn score\n\
             }}\n\n"
        ));
    }
    src.push_str(&format!(
        "// NormalizeEndpoint trims and validates a service endpoint token.\n\
         func NormalizeEndpoint{idx:02}(raw string) string {{\n\
         \ttrimmed := strings.TrimSpace(raw)\n\
         \tif len(trimmed) > 128 {{\n\
         \t\treturn trimmed[:128]\n\
         \t}}\n\
         \treturn strings.ToLower(trimmed)\n\
         }}\n"
    ));
    src
}

fn build_java_module(idx: usize, next: usize) -> String {
    let mut src = format!(
        "package com.gap.bench.s{idx:02};\n\n\
         /** Deterministic shard router and metrics evaluator for partition {idx:02}. */\n\
         public final class Service{idx:02} {{\n\
           private final long shardId;\n\
           private final long weightBps;\n\
           private long accepted;\n\
           private long rejected;\n\
           private long checksum;\n\n\
           public Service{idx:02}(long shardId, long weightBps) {{\n\
             this.shardId = shardId;\n\
             this.weightBps = weightBps;\n\
           }}\n\n"
    );
    let topics = [
        "admissionCost",
        "backoffWindow",
        "checksumFold",
        "digestRoute",
        "epochBudget",
        "fairnessQuota",
        "jitterDelay",
        "queuePressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        src.push_str(&format!(
            "  /** Evaluates {topic} for shard {idx:02} without external allocations. */\n\
               public long {topic}(long input, long scale) {{\n\
                 long base = input * (scale + {f}L + 1L);\n\
                 long mixed = base ^ (base >>> 13) ^ ({next}L * 2654435761L);\n\
                 long score = Math.floorMod(mixed + this.weightBps + this.shardId, 100003L);\n\
                 if (score % 17L == 0L) {{\n\
                   this.rejected++;\n\
                 }} else {{\n\
                   this.accepted++;\n\
                 }}\n\
                 this.checksum ^= score;\n\
                 return score;\n\
               }}\n\n"
        ));
    }
    src.push_str(
        "  public long acceptedCount() { return this.accepted; }\n\
           public long rejectedCount() { return this.rejected; }\n\
           public long currentChecksum() { return this.checksum; }\n\
         }\n",
    );
    src
}

fn build_cpp_module(idx: usize, next: usize) -> String {
    let mut src = format!(
        "// C++ service module {idx:02} for vectorless polyglot AST benchmarking.\n\
         #include <cstdint>\n\
         #include <string>\n\n\
         namespace gap::bench::s{idx:02} {{\n\n\
         struct PartitionState {{\n\
           std::uint64_t accepted = 0;\n\
           std::uint64_t rejected = 0;\n\
           std::uint64_t checksum = 0;\n\
           std::uint64_t weight_bps = 1000;\n\
         }};\n\n"
    );
    let topics = [
        "admission_cost",
        "backoff_window",
        "checksum_fold",
        "digest_route",
        "epoch_budget",
        "fairness_quota",
        "jitter_delay",
        "queue_pressure",
    ];
    for (f, topic) in topics.iter().enumerate() {
        src.push_str(&format!(
            "/// Evaluates {topic} for partition {idx:02} using deterministic mixing.\n\
             std::uint64_t {topic}_{idx:02}_{f}(std::uint64_t input, std::uint64_t scale, PartitionState& st) {{\n\
               const std::uint64_t base = input * (scale + {f}ULL + 1ULL);\n\
               const std::uint64_t mixed = base ^ (base >> 13) ^ ({next}ULL * 2654435761ULL);\n\
               const std::uint64_t score = (mixed + st.weight_bps + st.checksum) % 100003ULL;\n\
               if (score % 13ULL == 0ULL) {{\n\
                 st.rejected += 1;\n\
               }} else {{\n\
                 st.accepted += 1;\n\
               }}\n\
               st.checksum ^= score;\n\
               return score;\n\
             }}\n\n"
        ));
    }
    src.push_str(&format!(
        "std::string build_partition_key_{idx:02}(const std::string& tenant, std::uint64_t slot) {{\n\
           return tenant + \":s{idx:02}:\" + std::to_string(slot % 64ULL);\n\
         }}\n\n\
         }}  // namespace gap::bench::s{idx:02}\n"
    ));
    src
}

async fn run_g_m22_1_code_vectorless() -> Result<GM22_1CodeVectorless, BenchError> {
    const FILES_PER_LANG: usize = 8;
    const LANG_COUNT: usize = 6;
    const REPO_FILES: usize = FILES_PER_LANG * LANG_COUNT;
    const BODY_EDIT_WARMUP: usize = 3;
    const BODY_EDIT_ITERS: usize = 21;

    let tmp = TempDir::new().map_err(|e| bench_err(format!("tempdir: {e}")))?;
    let repo_root = tmp.path().join("repo");
    let services_root = repo_root.join("services");
    let langs = ["rust", "typescript", "python", "go", "java", "cpp"];
    for lang in langs {
        fs::create_dir_all(services_root.join(lang))
            .map_err(|e| bench_err(format!("mkdir {lang}: {e}")))?;
    }

    let mut full_scan_bytes = 0usize;
    let mut target_file = None;
    for i in 0..FILES_PER_LANG {
        let next = (i + 1) % FILES_PER_LANG;
        let rust_src = build_rust_module(i, next, i == 0);
        let ts_src = build_typescript_module(i, next);
        let py_src = build_python_module(i, next);
        let go_src = build_go_module(i, next);
        let java_src = build_java_module(i, next);
        let cpp_src = build_cpp_module(i, next);

        let files = [
            (
                services_root.join(format!("rust/service_{i:02}.rs")),
                rust_src,
            ),
            (
                services_root.join(format!("typescript/service_{i:02}.ts")),
                ts_src,
            ),
            (
                services_root.join(format!("python/service_{i:02}.py")),
                py_src,
            ),
            (services_root.join(format!("go/service_{i:02}.go")), go_src),
            (
                services_root.join(format!("java/Service{i:02}.java")),
                java_src,
            ),
            (
                services_root.join(format!("cpp/service_{i:02}.cpp")),
                cpp_src,
            ),
        ];
        for (path, content) in files {
            full_scan_bytes += content.len();
            if i == 0 && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                target_file = Some(path.clone());
            }
            fs::write(&path, content)
                .map_err(|e| bench_err(format!("write {}: {e}", path.display())))?;
        }
    }
    let Some(target_file) = target_file else {
        return Err(bench_err("missing target Rust anchor file"));
    };

    let db_path = tmp.path().join("code.db");
    let store = Arc::new(
        SqliteContextStore::open(SqliteConfig::new(&db_path), Arc::new(SystemClock))
            .map_err(|e| bench_err(format!("open code store: {e}")))?,
    );
    let tenant = TenantScope::new(TenantId::new("bench").map_err(|e| bench_err(e.to_string()))?);
    let caller = Caller::new("gapbench");
    let idx_cfg = CodeIndexConfig::new("bench-repo", &repo_root)
        .with_retrieval_mode(RetrievalMode::Vectorless)
        .with_enabled_languages(langs.into_iter().map(str::to_owned).collect());
    let mut indexer = CodeIndexer::new(idx_cfg, store, tenant, caller);
    let initial_report = indexer
        .reindex_full()
        .map_err(|e| bench_err(format!("reindex_full: {e}")))?;
    if initial_report.files_reindexed != REPO_FILES || !initial_report.parse_failures.is_empty() {
        return Err(bench_err(format!(
            "expected {REPO_FILES} clean polyglot files, got reindexed={} parse_failures={:?}",
            initial_report.files_reindexed, initial_report.parse_failures
        )));
    }

    let connector = CodeGraphConnector::from_indexer("code_bench", &indexer);
    // Progressive-disclosure vectorless workflow:
    // 1. L0 repository directory outline (`maxDepth: 2` => repo -> services -> 6 language dirs).
    let (_, l0_outline_bytes) = exec_query_json(
        &connector,
        "code_outline",
        "bench",
        json!({ "maxDepth": 2, "includeSignatures": false }),
    )
    .await?;
    // 2. Bounded structural search for the anchor symbol.
    let (search_rows, search_bytes) = exec_query_json(
        &connector,
        "code_search_structural",
        "bench",
        json!({
            "query": "validate_session_token_anchor",
            "mode": "VECTORLESS",
            "first": 5
        }),
    )
    .await?;
    let sym_id = search_rows
        .first()
        .and_then(|r| r.get("nodeId"))
        .and_then(Value::as_str)
        .ok_or_else(|| bench_err("code_search_structural returned no anchor nodeId"))?;
    let hit_path = search_rows
        .first()
        .and_then(|r| r.get("path"))
        .and_then(Value::as_str)
        .ok_or_else(|| bench_err("code_search_structural returned no anchor path"))?;
    // 3. File outline for the top search hit (`maxDepth: 2`, with signatures).
    let (_, file_outline_bytes) = exec_query_json(
        &connector,
        "code_outline",
        "bench",
        json!({ "path": hit_path, "maxDepth": 2, "includeSignatures": true }),
    )
    .await?;
    let outline_bytes = l0_outline_bytes + file_outline_bytes;
    // 4. Bounded L2 symbol slice for the top search hit.
    let (_, slice_bytes) = exec_query_json(
        &connector,
        "code_symbol_slice",
        "bench",
        json!({
            "symbolId": sym_id,
            "includeCallers": true,
            "includeCallees": true,
            "maxTokens": 600
        }),
    )
    .await?;

    let vectorless_total_bytes = outline_bytes + search_bytes + slice_bytes;
    let full_scan_tokens = estimate_tokens_ceil4(full_scan_bytes);
    let vectorless_total_tokens = estimate_tokens_ceil4(vectorless_total_bytes);
    let token_reduction_pct = if full_scan_tokens > 0 {
        (1.0 - (vectorless_total_tokens as f64 / full_scan_tokens as f64)) * 100.0
    } else {
        0.0
    };

    let base_src = fs::read_to_string(&target_file).map_err(|e| bench_err(e.to_string()))?;
    let mut delta_ms = Vec::with_capacity(BODY_EDIT_ITERS);
    let mut max_dirty = 0usize;
    for iter in 0..(BODY_EDIT_WARMUP + BODY_EDIT_ITERS) {
        let updated = base_src.replace(
            "trimmed.len() >= 16",
            &format!("trimmed.len() >= {}", 16 + (iter % 5)),
        );
        fs::write(&target_file, updated).map_err(|e| bench_err(e.to_string()))?;
        let started = Instant::now();
        let report = indexer
            .index_incremental()
            .map_err(|e| bench_err(format!("index_incremental iter {iter}: {e}")))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
        if iter >= BODY_EDIT_WARMUP {
            delta_ms.push(elapsed_ms);
            max_dirty = max_dirty.max(report.dirty_dependents_recomputed);
        }
    }
    let incremental_delta_latency = summarize_ms(&mut delta_ms);
    let latency_gate_ok = if cfg!(not(debug_assertions)) {
        incremental_delta_latency.p99_ms < G_M22_1_MAX_DELTA_P99_MS
    } else {
        true
    };
    let passed = token_reduction_pct >= G_M22_1_MIN_TOKEN_REDUCTION_PCT
        && max_dirty == 0
        && vectorless_total_bytes > 0
        && incremental_delta_latency.samples == BODY_EDIT_ITERS
        && latency_gate_ok;

    Ok(GM22_1CodeVectorless {
        schema_version: M22_SCHEMA_VERSION.to_owned(),
        repo_files: REPO_FILES,
        full_scan_bytes,
        full_scan_tokens,
        outline_bytes,
        search_bytes,
        slice_bytes,
        vectorless_total_bytes,
        vectorless_total_tokens,
        token_reduction_pct,
        max_dirty_dependents_recomputed: max_dirty,
        incremental_delta_latency,
        passed,
    })
}

#[derive(Debug)]
struct BenchNoopDiscovery;

impl DiscoveryService for BenchNoopDiscovery {
    fn resolve<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: DiscoveryRequest,
    ) -> BoxFuture<'a, GapResult<DiscoveryResolution>> {
        Box::pin(async {
            Ok(DiscoveryResolution {
                outcome: DiscoveryOutcome::Resolved,
                candidates: Vec::new(),
                tokens_estimate: 0,
                router: "bench".to_owned(),
            })
        })
    }
}

#[derive(Debug)]
struct BenchNoopBackend;

impl A2aTaskBackend for BenchNoopBackend {
    fn submit_gapql<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _gapql: String,
        _variables: Option<SecJsonValue>,
        _req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async { Err(GapError::new(ErrorCode::UnsupportedFeature, "bench")) })
    }

    fn resume_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _task_id: &'a str,
        _req: &'a InboundSendRequest,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async { Err(GapError::new(ErrorCode::UnsupportedFeature, "bench")) })
    }

    fn get_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Option<A2aTask>>> {
        Box::pin(async { Ok(None) })
    }

    fn list_tasks<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _context_id: Option<&'a str>,
        _limit: usize,
    ) -> BoxFuture<'a, GapResult<Vec<A2aTask>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn cancel_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<A2aTask>> {
        Box::pin(async { Err(GapError::new(ErrorCode::UnsupportedFeature, "bench")) })
    }

    fn subscribe_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _task_id: &'a str,
    ) -> BoxFuture<'a, GapResult<Vec<A2aStreamEvent>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn record_task<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _task: A2aTask,
    ) -> BoxFuture<'a, GapResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
struct BenchFleetAuthorizer {
    allow_all: bool,
}

impl FleetAuthorizer for BenchFleetAuthorizer {
    fn authorize_inspect_fleet_runtime(
        &self,
        ctx: &RequestContext,
        _target_tenant: &TenantId,
        _action: &str,
    ) -> GapResult<bool> {
        Ok(self.allow_all && ctx.principal.id == "fleet-admin")
    }
}

#[derive(Debug)]
struct BenchFleetProvider {
    entries: Vec<FleetRuntimeDescriptor>,
}

impl FleetRuntimeProvider for BenchFleetProvider {
    fn collect_fleet_runtimes<'a>(
        &'a self,
        _ctx: &'a RequestContext,
    ) -> BoxFuture<'a, GapResult<Vec<FleetRuntimeDescriptor>>> {
        let out = self.entries.clone();
        Box::pin(async move { Ok(out) })
    }
}

fn bench_ctx(
    id: &str,
    tenant: &str,
    tier: Option<&str>,
    origin: TransportOrigin,
    fp: Option<&str>,
) -> Result<RequestContext, BenchError> {
    let tid = TenantId::new(tenant).map_err(|e| bench_err(e.to_string()))?;
    let mut principal = Principal::new(id.to_owned(), PrincipalKind::Agent, tid.clone());
    if let Some(t) = tier {
        principal.attrs.insert(
            "caller_trust_tier".to_owned(),
            AttrValue::Text(t.to_owned()),
        );
    }
    principal = principal.with_transport_origin(origin, None, fp);
    let snap = Arc::new(Snapshot::empty_for_tenant(1, tid.clone()));
    RequestContext::try_new(
        gap_core::ids::BranchUid::new_v7().as_uuid(),
        tid,
        principal,
        Instant::now() + Duration::from_secs(5),
        Budget::new(1_000),
        TraceCtx {
            trace_id: [1_u8; 16],
            span_id: [2_u8; 8],
            trace_flags: 1,
            tracestate: None,
            path: Vec::new(),
        },
        0,
        None,
        snap,
    )
    .map_err(|e| bench_err(e.to_string()))
}

fn fleet_get_req() -> HttpExchangeRequest {
    HttpExchangeRequest {
        method: "GET".to_owned(),
        path: FLEET_RUNTIME_PATH.to_owned(),
        query: None,
        headers: vec![(
            A2A_VERSION_HEADER.to_owned(),
            A2A_PROTOCOL_VERSION.to_owned(),
        )],
        body: Vec::new(),
    }
}

async fn run_g_m22_2_a2a_profiles() -> Result<GM22_2A2aProfiles, BenchError> {
    let tid = TenantId::new("bench").map_err(|e| bench_err(e.to_string()))?;
    let snap = Snapshot::empty_for_tenant(1, tid.clone());
    let card_cfg = AgentCardConfig {
        name: "gap-bench-hub".to_owned(),
        description: "GAP benchmark hub".to_owned(),
        version: "2.1.0".to_owned(),
        supported_interfaces: vec![AgentInterface {
            url: "https://127.0.0.1:8443".to_owned(),
            protocol_binding: AgentProtocolBinding::HttpJson,
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
            tenant: None,
        }],
        provider_organization: Some("GAP".to_owned()),
        provider_url: None,
    };

    let lite_profile = RuntimeProfile {
        profile: A2aRuntimeProfile::Lite,
        execution_class: ExecutionClass::Deterministic,
        locality: LocalityClass::LocalOnly,
        cost_tier: CostTier::Free,
        latency_slo_ms: None,
        reliability_bps: None,
        capabilities: RuntimeCapabilities::default(),
        extensions: vec![
            GAP_TRACE_EXT_URI.to_owned(),
            GAP_RUNTIME_PROFILE_EXT_URI.to_owned(),
        ],
        notes: None,
    };
    let mut ent_cfg = A2aSectionConfig {
        runtime_profile: A2aRuntimeProfile::Enterprise,
        ..A2aSectionConfig::default()
    };
    ent_cfg.fleet_introspection.enabled = true;
    ent_cfg.fleet_introspection.require_mtls_or_ipc = true;
    ent_cfg.fleet_introspection.max_trust_tier = TrustTier::T1;

    let ent_profile = RuntimeProfile {
        profile: A2aRuntimeProfile::Enterprise,
        extensions: vec![
            GAP_TRACE_EXT_URI.to_owned(),
            GAP_RUNTIME_PROFILE_EXT_URI.to_owned(),
            GAP_FLEET_INTROSPECTION_EXT_URI.to_owned(),
        ],
        ..lite_profile.clone()
    };

    let lite_card = build_agent_card_with_profile(
        &snap,
        &card_cfg,
        Some(&lite_profile),
        &A2aSectionConfig::default(),
        None,
        None,
        |_| true,
    )
    .map_err(|e| bench_err(format!("build lite card: {e}")))?;
    let ent_card = build_agent_card_with_profile(
        &snap,
        &card_cfg,
        Some(&ent_profile),
        &ent_cfg,
        None,
        None,
        |_| true,
    )
    .map_err(|e| bench_err(format!("build ent card: {e}")))?;

    let public_cards_clean = validate_public_agent_card(&lite_card).is_ok()
        && validate_public_agent_card(&ent_card).is_ok();

    let mut adversarial_rejected = 0usize;
    for key in FORBIDDEN_PROFILE_KEYS {
        let mut obj = BTreeMap::new();
        obj.insert((*key).to_owned(), SecJsonValue::String("leaked".to_owned()));
        if validate_no_fingerprint_json(&SecJsonValue::Object(obj), "bench").is_err() {
            adversarial_rejected += 1;
        }
    }
    let adversarial_total = FORBIDDEN_PROFILE_KEYS.len();
    let adversarial_rejection_pct = if adversarial_total > 0 {
        (adversarial_rejected as f64 / adversarial_total as f64) * 100.0
    } else {
        0.0
    };

    let secret_canary = "sk-live-bench-canary-99887766";
    let provider = Arc::new(BenchFleetProvider {
        entries: vec![
            FleetRuntimeDescriptor {
                node_id: "node-t0".to_owned(),
                tenant_id: tid.clone(),
                trust_tier: TrustTier::T0,
                provider: "gap-gateway".to_owned(),
                model_family: "deterministic".to_owned(),
                parameter_class: "none".to_owned(),
                quantization: None,
                context_window: 0,
                sampling_bounds: None,
                hardware_load: FleetHardwareLoad::default(),
                description: Some("local".to_owned()),
            },
            FleetRuntimeDescriptor {
                node_id: "node-t1".to_owned(),
                tenant_id: tid,
                trust_tier: TrustTier::T1,
                provider: "ollama".to_owned(),
                model_family: "qwen".to_owned(),
                parameter_class: "small".to_owned(),
                quantization: Some("q4_k_m".to_owned()),
                context_window: 8192,
                sampling_bounds: None,
                hardware_load: FleetHardwareLoad::default(),
                description: Some(format!("bearer {secret_canary}")),
            },
            FleetRuntimeDescriptor {
                node_id: "node-t2".to_owned(),
                tenant_id: TenantId::new("bench").map_err(|e| bench_err(e.to_string()))?,
                trust_tier: TrustTier::T2,
                provider: "external".to_owned(),
                model_family: "untrusted".to_owned(),
                parameter_class: "large".to_owned(),
                quantization: None,
                context_window: 32768,
                sampling_bounds: None,
                hardware_load: FleetHardwareLoad::default(),
                description: Some("T2_BENCH_SECRET".to_owned()),
            },
            FleetRuntimeDescriptor {
                node_id: "node-other-tenant".to_owned(),
                tenant_id: TenantId::new("other").map_err(|e| bench_err(e.to_string()))?,
                trust_tier: TrustTier::T0,
                provider: "gap-gateway".to_owned(),
                model_family: "deterministic".to_owned(),
                parameter_class: "none".to_owned(),
                quantization: None,
                context_window: 0,
                sampling_bounds: None,
                hardware_load: FleetHardwareLoad::default(),
                description: Some("OTHER_TENANT_SECRET".to_owned()),
            },
        ],
    });

    let facade_cfg = A2aFacadeConfig {
        node_id: "bench-hub".to_owned(),
        max_hops: 4,
        resolve_top_k: 4,
        card: card_cfg,
        card_signing: None,
        max_request_bytes: 65_536,
    };

    let disabled_facade = A2aFacade::new(
        facade_cfg.clone(),
        Arc::new(BenchNoopBackend),
        Arc::new(BenchNoopDiscovery),
        Arc::new(SystemClock),
    );
    let enabled_facade = A2aFacade::new(
        facade_cfg.clone(),
        Arc::new(BenchNoopBackend),
        Arc::new(BenchNoopDiscovery),
        Arc::new(SystemClock),
    )
    .with_runtime_profile(ent_profile)
    .with_fleet_introspection(FleetIntrospectionPolicy::new(
        ent_cfg.clone(),
        Arc::new(BenchFleetAuthorizer { allow_all: true }),
        provider.clone(),
    ));
    let no_authz_facade = A2aFacade::new(
        facade_cfg,
        Arc::new(BenchNoopBackend),
        Arc::new(BenchNoopDiscovery),
        Arc::new(SystemClock),
    )
    .with_fleet_introspection(FleetIntrospectionPolicy {
        config: ent_cfg,
        authorizer: None,
        provider: Some(provider),
        redactor: None,
    });

    let ok_ctx = bench_ctx(
        "fleet-admin",
        "bench",
        Some("T1"),
        TransportOrigin::HttpServer,
        Some("sha256:fp-bench"),
    )?;
    let plain_http_ctx = bench_ctx(
        "fleet-admin",
        "bench",
        Some("T1"),
        TransportOrigin::HttpServer,
        None,
    )?;
    let t2_ctx = bench_ctx(
        "fleet-admin",
        "bench",
        Some("T2"),
        TransportOrigin::LocalUnixSocket,
        None,
    )?;
    let denied_user_ctx = bench_ctx(
        "other-user",
        "bench",
        Some("T1"),
        TransportOrigin::LocalUnixSocket,
        None,
    )?;

    let mut denial_denied = 0usize;
    let denial_total = 4usize;
    if disabled_facade
        .handle(&ok_ctx, fleet_get_req())
        .await
        .map_err(|e| bench_err(e.to_string()))?
        .status
        == 404
    {
        denial_denied += 1;
    }
    if enabled_facade
        .handle(&plain_http_ctx, fleet_get_req())
        .await
        .map_err(|e| bench_err(e.to_string()))?
        .status
        == 403
    {
        denial_denied += 1;
    }
    if enabled_facade
        .handle(&t2_ctx, fleet_get_req())
        .await
        .map_err(|e| bench_err(e.to_string()))?
        .status
        == 403
    {
        denial_denied += 1;
    }
    if enabled_facade
        .handle(&denied_user_ctx, fleet_get_req())
        .await
        .map_err(|e| bench_err(e.to_string()))?
        .status
        == 403
        && no_authz_facade
            .handle(&ok_ctx, fleet_get_req())
            .await
            .map_err(|e| bench_err(e.to_string()))?
            .status
            == 403
    {
        denial_denied += 1;
    }
    let denial_rate_pct = (denial_denied as f64 / denial_total as f64) * 100.0;

    let perm_resp = enabled_facade
        .handle(&ok_ctx, fleet_get_req())
        .await
        .map_err(|e| bench_err(e.to_string()))?;
    let permitted_t1_ok = perm_resp.status == 200;
    let perm_body = String::from_utf8(perm_resp.body).map_err(|e| bench_err(e.to_string()))?;
    let t2_leaked_count =
        usize::from(perm_body.contains("node-t2") || perm_body.contains("T2_BENCH_SECRET"));
    let cross_tenant_leaked_count = usize::from(
        perm_body.contains("node-other-tenant") || perm_body.contains("OTHER_TENANT_SECRET"),
    );
    let secret_leaked_count = usize::from(perm_body.contains(secret_canary));

    let mut samples_ms = Vec::with_capacity(100);
    for i in 0..110usize {
        let started = Instant::now();
        let _ = enabled_facade
            .handle(&ok_ctx, fleet_get_req())
            .await
            .map_err(|e| bench_err(e.to_string()))?;
        let elapsed = started.elapsed().as_secs_f64() * 1_000.0;
        if i >= 10 {
            samples_ms.push(elapsed);
        }
    }
    let access_control_latency = summarize_ms(&mut samples_ms);
    let passed = public_cards_clean
        && adversarial_rejected == adversarial_total
        && denial_denied == denial_total
        && permitted_t1_ok
        && t2_leaked_count == 0
        && cross_tenant_leaked_count == 0
        && secret_leaked_count == 0;

    Ok(GM22_2A2aProfiles {
        schema_version: M22_SCHEMA_VERSION.to_owned(),
        public_cards_clean,
        adversarial_cases_tested: adversarial_total,
        adversarial_cases_rejected: adversarial_rejected,
        adversarial_rejection_pct,
        denial_scenarios_total: denial_total,
        denial_scenarios_denied: denial_denied,
        denial_rate_pct,
        permitted_t1_ok,
        t2_leaked_count,
        cross_tenant_leaked_count,
        secret_leaked_count,
        access_control_latency,
        passed,
    })
}

async fn run_g_m22_3_docs_obsidian() -> Result<GM22_3DocsObsidian, BenchError> {
    const PUBLIC_NOTES: usize = 20;
    const REINDEX_WARMUP: usize = 3;
    const REINDEX_ITERS: usize = 21;

    let tmp = TempDir::new().map_err(|e| bench_err(format!("tempdir: {e}")))?;
    let vault = tmp.path().join("vault");
    fs::create_dir_all(vault.join("Private")).map_err(|e| bench_err(e.to_string()))?;
    fs::create_dir_all(vault.join("canvas")).map_err(|e| bench_err(e.to_string()))?;
    fs::create_dir_all(vault.join(".obsidian/plugins/sync"))
        .map_err(|e| bench_err(e.to_string()))?;

    let canaries = [
        "XQZV94817263A",
        "KQJM55102938B",
        "TWPL77391820C",
        "NBVR66284910D",
        "ZHYX33901842E",
    ];
    let private_path_markers = [
        "Private/",
        "inline_secret.md",
        "nested_secret.md",
        "frontmatter_private.md",
        ".obsidian/plugins/",
    ];

    for i in 0..PUBLIC_NOTES {
        let next = (i + 1) % PUBLIC_NOTES;
        let note = format!(
            "---\ntags: [knowledge, work]\n---\n\
             # Note {i:02}\n\
             Connected to [[note_{next:02}]] and references [[Private/vault_secret]].\n\
             - [ ] Review architecture checkpoint {i:02}\n"
        );
        fs::write(vault.join(format!("note_{i:02}.md")), note)
            .map_err(|e| bench_err(e.to_string()))?;
    }

    fs::write(
        vault.join("Private/vault_secret.md"),
        format!(
            "# Private\n{}\n- [ ] Private task {}\n",
            canaries[0], canaries[0]
        ),
    )
    .map_err(|e| bench_err(e.to_string()))?;
    fs::write(
        vault.join("inline_secret.md"),
        format!(
            "# Inline Secret\n#secret {}\n- [ ] Secret task {}\n",
            canaries[1], canaries[1]
        ),
    )
    .map_err(|e| bench_err(e.to_string()))?;
    fs::write(
        vault.join("nested_secret.md"),
        format!("# Nested Secret\n#secret/keys {}\n", canaries[2]),
    )
    .map_err(|e| bench_err(e.to_string()))?;
    fs::write(
        vault.join("frontmatter_private.md"),
        format!("---\nvisibility: private\n---\n# Hidden\n{}\n", canaries[3]),
    )
    .map_err(|e| bench_err(e.to_string()))?;
    fs::write(
        vault.join(".obsidian/plugins/sync/data.json"),
        format!(r#"{{"token":"{}"}}"#, canaries[4]),
    )
    .map_err(|e| bench_err(e.to_string()))?;
    fs::write(
        vault.join("canvas/map.canvas"),
        json!({
            "nodes": [
                { "id": "pub", "type": "file", "file": "note_00.md", "x": 0, "y": 0, "width": 200, "height": 100 },
                { "id": "priv", "type": "file", "file": "Private/vault_secret.md", "x": 260, "y": 0, "width": 200, "height": 100 }
            ],
            "edges": [
                { "id": "e1", "fromNode": "pub", "toNode": "priv", "label": canaries[0] }
            ]
        })
        .to_string(),
    )
    .map_err(|e| bench_err(e.to_string()))?;

    let private_files_count = 5usize;
    let db_path = tmp.path().join("docs.db");
    let store = Arc::new(
        SqliteContextStore::open(SqliteConfig::new(&db_path), Arc::new(SystemClock))
            .map_err(|e| bench_err(format!("open docs store: {e}")))?,
    );
    let tenant = TenantScope::new(TenantId::new("bench").map_err(|e| bench_err(e.to_string()))?);
    let caller = Caller::new("gapbench");
    let mut cfg = DocsIndexerConfig::new("obsidian_bench", DocsBranchKind::Obsidian, vault.clone());
    cfg.retrieval_mode = RetrievalMode::Vectorless;
    cfg.denied_globs = vec!["Private/**".to_owned()];
    cfg.denied_tags = vec!["secret".to_owned()];
    let indexer = Arc::new(
        DocsIndexer::new(cfg, store, tenant, caller)
            .map_err(|e| bench_err(format!("DocsIndexer::new: {}", e.message())))?,
    );

    let full_start = Instant::now();
    let _report = indexer
        .index_all()
        .map_err(|e| bench_err(format!("DocsIndexer::index_all: {}", e.message())))?;
    let full_index_ms = full_start.elapsed().as_secs_f64() * 1_000.0;
    let visible_document_count = indexer.visible_document_count();

    let connector =
        DocsConnector::new("obsidian_bench", Arc::clone(&indexer)).with_strict_tenant(true);

    let count_canary_leaks =
        |text: &str| -> usize { canaries.iter().filter(|c| text.contains(**c)).count() };
    let count_private_path_leaks = |rows: &[Value]| -> usize {
        rows.iter()
            .filter(|r| {
                r.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| private_path_markers.iter().any(|m| p.contains(m)))
            })
            .count()
    };
    let count_graph_leaks = |text: &str| -> usize {
        count_canary_leaks(text) + usize::from(text.contains("Private/vault_secret"))
    };

    let (outline_rows, _) =
        exec_query_json(&connector, "doc_outline", "bench", json!({ "maxDepth": 3 })).await?;
    let outline_leaks =
        count_canary_leaks(&serde_json::to_string(&outline_rows).unwrap_or_default())
            + count_private_path_leaks(&outline_rows);

    let mut search_leaks = 0usize;
    for canary in canaries {
        let (rows, _) = exec_query_json(
            &connector,
            "doc_search",
            "bench",
            json!({ "query": canary, "mode": "VECTORLESS", "first": 10 }),
        )
        .await?;
        search_leaks += rows.len()
            + count_canary_leaks(&serde_json::to_string(&rows).unwrap_or_default())
            + count_private_path_leaks(&rows);
    }

    let (links_rows, _) = exec_query_json(
        &connector,
        "doc_links",
        "bench",
        json!({ "path": "note_00.md" }),
    )
    .await?;
    let backlink_leaks = count_graph_leaks(&serde_json::to_string(&links_rows).unwrap_or_default());

    let (task_rows, _) =
        exec_query_json(&connector, "vault_open_tasks", "bench", json!({})).await?;
    let task_leaks = count_canary_leaks(&serde_json::to_string(&task_rows).unwrap_or_default())
        + count_private_path_leaks(&task_rows);

    let (canvas_rows, _) = exec_query_json(
        &connector,
        "vault_canvas_graph",
        "bench",
        json!({ "path": "canvas/map.canvas" }),
    )
    .await?;
    let canvas_leaks = count_graph_leaks(&serde_json::to_string(&canvas_rows).unwrap_or_default());

    let note0_path = vault.join("note_00.md");
    let orig_note0 = fs::read_to_string(&note0_path).map_err(|e| bench_err(e.to_string()))?;
    let mut reindex_ms = Vec::with_capacity(REINDEX_ITERS);
    for iter in 0..(REINDEX_WARMUP + REINDEX_ITERS) {
        let updated = format!("{orig_note0}\nUpdated revision {iter}.\n");
        fs::write(&note0_path, updated).map_err(|e| bench_err(e.to_string()))?;
        let started = Instant::now();
        indexer
            .reindex_single("note_00.md")
            .map_err(|e| bench_err(format!("reindex_single iter {iter}: {}", e.message())))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
        if iter >= REINDEX_WARMUP {
            reindex_ms.push(elapsed_ms);
        }
    }
    let incremental_reindex_latency = summarize_ms(&mut reindex_ms);
    let total_leaks = outline_leaks + search_leaks + backlink_leaks + task_leaks + canvas_leaks;
    let passed = total_leaks == 0 && visible_document_count == PUBLIC_NOTES + 1;

    Ok(GM22_3DocsObsidian {
        schema_version: M22_SCHEMA_VERSION.to_owned(),
        public_notes_count: PUBLIC_NOTES,
        private_files_count,
        visible_document_count,
        full_index_ms,
        incremental_reindex_latency,
        outline_leaks,
        search_leaks,
        backlink_leaks,
        task_leaks,
        canvas_leaks,
        total_leaks,
        passed,
    })
}

async fn exec_mutate_raw<C: Connector>(
    connector: &C,
    operation: &str,
    tenant: &str,
    args: Value,
) -> Result<(bool, String), BenchError> {
    let struct_args = from_json_str(&args.to_string()).map_err(|e| {
        bench_err(format!(
            "encode mutate args for `{operation}`: {}",
            e.message()
        ))
    })?;
    let req = MutateRequest {
        operation: operation.to_owned(),
        arguments: Some(struct_args),
        ctx: Some(gap_proto::ngc::v1::CallContext {
            tenant_id: tenant.to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "gapbench".to_owned(),
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..gap_proto::ngc::v1::CallContext::default()
        }),
        ..MutateRequest::default()
    };
    match connector.mutate(req, make_call_scope(tenant)).await {
        Ok(resp) => {
            let text = resp
                .result
                .as_ref()
                .map_or_else(String::new, |s| to_json_string(s).unwrap_or_default());
            Ok((true, text))
        }
        Err(err) => {
            let code = err
                .details
                .as_ref()
                .and_then(|d| d.get("gap_code"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.message());
            Ok((false, code.to_owned()))
        }
    }
}

async fn run_g_m22_4_media_cost_guard() -> Result<GM22_4MediaCostGuard, BenchError> {
    let tmp = TempDir::new().map_err(|e| bench_err(format!("tempdir: {e}")))?;
    let ws = tmp.path().join("media");
    fs::create_dir_all(&ws).map_err(|e| bench_err(e.to_string()))?;

    // Real 256 KiB synthetic MP4 header + deterministic payload on disk.
    let mut media_bytes = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41moov".to_vec();
    media_bytes.resize(256 * 1024, 0xA5);
    let media_path = ws.join("clip_scene01.mp4");
    fs::write(&media_path, &media_bytes).map_err(|e| bench_err(e.to_string()))?;
    let canon_ws = fs::canonicalize(&ws).map_err(|e| bench_err(e.to_string()))?;

    let mut hash_samples = Vec::with_capacity(20);
    let mut artifact_ref_opt = None;
    for i in 0..23usize {
        let started = Instant::now();
        let art = compute_artifact_ref(
            &canon_ws,
            "art-scene-01".to_owned(),
            &media_path,
            "video/mp4",
            Some(10_000),
            Some(1920),
            Some(1080),
            Some(24.0),
            3600,
            TrustTier::T1,
            16 * 1024 * 1024,
        )
        .map_err(|e| bench_err(format!("compute_artifact_ref: {e}")))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
        if i >= 3 {
            hash_samples.push(elapsed_ms);
        }
        artifact_ref_opt = Some(art);
    }
    let Some(artifact_ref) = artifact_ref_opt else {
        return Err(bench_err("artifact_ref missing"));
    };
    let artifact_ref_hash_latency = summarize_ms(&mut hash_samples);
    let artifact_ref_json_bytes = serde_json::to_vec(&artifact_ref)
        .map_err(|e| bench_err(e.to_string()))?
        .len();
    let raw_media_bytes = u64::try_from(media_bytes.len()).unwrap_or(0);
    let simulated_inline_base64_json_bytes = raw_media_bytes.div_ceil(3) * 4 + 64;
    let byte_reduction_pct = (1.0
        - (artifact_ref_json_bytes as f64 / simulated_inline_base64_json_bytes as f64))
        * 100.0;

    let signing_key = Ed25519SigningKey::from_seed([42_u8; 32])
        .map_err(|e| bench_err(format!("ed25519 seed: {}", e.message())))?;
    let verifying_key = signing_key
        .verifying_key()
        .map_err(|e| bench_err(format!("ed25519 vk: {}", e.message())))?;
    let wrong_key = Ed25519SigningKey::from_seed([99_u8; 32])
        .map_err(|e| bench_err(format!("ed25519 wrong seed: {}", e.message())))?;

    let spec = MediaBranchSpec {
        workspace_dir: ".".to_owned(),
        ffmpeg_bin: None,
        ffprobe_bin: None,
        remotion_bin: None,
        max_cost_micros: 500_000,
        require_approval_above_micros: 50_000,
        providers: Vec::new(),
    };
    let mut mcfg = MediaConnectorConfig::from_branch_spec("media_bench", canon_ws, spec);
    mcfg.approval_verifying_key = Some(verifying_key);
    let connector =
        MediaConnector::new(mcfg).map_err(|e| bench_err(format!("MediaConnector::new: {e}")))?;

    let mk_project = |pid: &str, duration_ms: u64, extra_cost: u64| MediaProject {
        project_id: pid.to_owned(),
        tenant_id: "bench".to_owned(),
        title: format!("Project {pid}"),
        fps: 24.0,
        width: 1920,
        height: 1080,
        storyboard: Vec::new(),
        sequences: vec![Sequence {
            sequence_id: "seq-1".to_owned(),
            name: "Scene 1".to_owned(),
            scene_id: Some("scene-1".to_owned()),
            tracks: vec![Track {
                track_id: "v-1".to_owned(),
                name: "Video".to_owned(),
                kind: TrackKind::Video,
                clips: vec![Clip {
                    clip_id: "c-1".to_owned(),
                    scene_id: Some("scene-1".to_owned()),
                    start_ms: 0,
                    end_ms: duration_ms,
                    source_in_ms: 0,
                    artifact_ref: artifact_ref.clone(),
                    transition: None,
                    caption: None,
                    metadata: BTreeMap::new(),
                }],
            }],
            estimated_render_cost_micros: extra_cost,
        }],
        metadata: BTreeMap::new(),
    };

    let proj_over = mk_project("proj-over-cap", 10_000, 900_000);
    let proj_need_approval = mk_project("proj-approval", 10_000, 100_000);
    connector
        .register_project("bench", proj_over)
        .map_err(|e| bench_err(format!("register proj_over: {e}")))?;
    connector
        .register_project("bench", proj_need_approval.clone())
        .map_err(|e| bench_err(format!("register proj_need_approval: {e}")))?;

    let est = estimate_project_cost(
        &proj_need_approval,
        RenderFormat::Mp4,
        RenderEngine::Ffmpeg,
        MediaPricing::default(),
    )
    .map_err(|e| bench_err(format!("estimate_project_cost: {e}")))?;
    let now_secs = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| d.as_secs()),
    )
    .unwrap_or(0);
    let timeline_hash = proj_need_approval.timeline_hash();
    let valid_proof = sign_media_approval(
        &signing_key,
        "appr-m22-01",
        "human-operator",
        now_secs,
        0,
        "bench",
        "proj-approval",
        timeline_hash,
        est.estimated_cost_micros,
    )
    .map_err(|e| bench_err(format!("sign valid proof: {e}")))?;
    let bad_proof = sign_media_approval(
        &wrong_key,
        "appr-m22-bad",
        "attacker",
        now_secs,
        0,
        "bench",
        "proj-approval",
        timeline_hash,
        est.estimated_cost_micros,
    )
    .map_err(|e| bench_err(format!("sign bad proof: {e}")))?;

    let mut cases = Vec::new();
    let (ok1, obs1) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({ "projectId": "proj-over-cap", "format": "mp4", "engine": "ffmpeg", "dryRun": false }),
    )
    .await?;
    cases.push(MediaMatrixCase {
        case: "over_max_cost_micros".to_owned(),
        expected: "GAP_BUDGET_EXCEEDED".to_owned(),
        observed: obs1.clone(),
        passed: !ok1 && obs1.contains("GAP_BUDGET_EXCEEDED"),
    });

    let (ok2, obs2) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({ "projectId": "proj-approval", "format": "mp4", "engine": "ffmpeg", "dryRun": false }),
    )
    .await?;
    cases.push(MediaMatrixCase {
        case: "above_threshold_without_approval".to_owned(),
        expected: "GAP_APPROVAL_REQUIRED".to_owned(),
        observed: obs2.clone(),
        passed: !ok2 && obs2.contains("GAP_APPROVAL_REQUIRED"),
    });

    let (ok3, obs3) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({
            "projectId": "proj-approval",
            "format": "mp4",
            "engine": "ffmpeg",
            "dryRun": false,
            "approvalProof": serde_json::to_value(&bad_proof).map_err(|e| bench_err(e.to_string()))?
        }),
    )
    .await?;
    cases.push(MediaMatrixCase {
        case: "wrong_key_approval_proof".to_owned(),
        expected: "rejected".to_owned(),
        observed: obs3,
        passed: !ok3,
    });

    let (ok4, obs4) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({
            "projectId": "proj-approval",
            "format": "mp4",
            "engine": "ffmpeg",
            "dryRun": false,
            "approvalProof": serde_json::to_value(&valid_proof).map_err(|e| bench_err(e.to_string()))?
        }),
    )
    .await?;
    // With valid Ed25519 approval, cost gate PASSES and runner returns GAP_UNSUPPORTED_FEATURE (no ffmpeg binary).
    cases.push(MediaMatrixCase {
        case: "valid_approval_passes_cost_gate".to_owned(),
        expected: "GAP_UNSUPPORTED_FEATURE".to_owned(),
        observed: obs4.clone(),
        passed: !ok4 && obs4.contains("GAP_UNSUPPORTED_FEATURE"),
    });

    let (ok5, obs5) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({
            "projectId": "proj-approval",
            "format": "mp4",
            "engine": "ffmpeg",
            "dryRun": false,
            "approvalProof": serde_json::to_value(&valid_proof).map_err(|e| bench_err(e.to_string()))?
        }),
    )
    .await?;
    cases.push(MediaMatrixCase {
        case: "replayed_approval_rejected".to_owned(),
        expected: "rejected".to_owned(),
        observed: obs5,
        passed: !ok5,
    });

    let (ok6, obs6) = exec_mutate_raw(
        &connector,
        "media_render_timeline",
        "bench",
        json!({ "projectId": "proj-approval", "format": "mp4", "engine": "ffmpeg", "dryRun": true }),
    )
    .await?;
    cases.push(MediaMatrixCase {
        case: "dry_run_cost_estimate_only".to_owned(),
        expected: "ok".to_owned(),
        observed: if ok6 { "ok".to_owned() } else { obs6 },
        passed: ok6,
    });

    let matrix_total_cases = cases.len();
    let matrix_passed_cases = cases.iter().filter(|c| c.passed).count();
    let matrix_pass_rate_pct = (matrix_passed_cases as f64 / matrix_total_cases as f64) * 100.0;
    let passed = byte_reduction_pct >= 99.0 && matrix_passed_cases == matrix_total_cases;

    Ok(GM22_4MediaCostGuard {
        schema_version: M22_SCHEMA_VERSION.to_owned(),
        raw_media_bytes,
        artifact_ref_json_bytes,
        simulated_inline_base64_json_bytes,
        byte_reduction_pct,
        artifact_ref_hash_latency,
        matrix_total_cases,
        matrix_passed_cases,
        matrix_pass_rate_pct,
        matrix_cases: cases,
        passed,
    })
}

/// Executes all four M22 benchmark suites (`G-M22-1`..`G-M22-4`) on real synthetic fixtures.
///
/// # Errors
///
/// Returns [`BenchError`] if any underlying adapter or fixture fails unexpectedly.
pub async fn run_m22_suites() -> Result<M22ResultsBundle, BenchError> {
    let g_m22_1 = run_g_m22_1_code_vectorless().await?;
    let g_m22_2 = run_g_m22_2_a2a_profiles().await?;
    let g_m22_3 = run_g_m22_3_docs_obsidian().await?;
    let g_m22_4 = run_g_m22_4_media_cost_guard().await?;
    let all_m22_gates_pass = g_m22_1.passed && g_m22_2.passed && g_m22_3.passed && g_m22_4.passed;
    let summary = M22Summary {
        schema_version: M22_SCHEMA_VERSION.to_owned(),
        git_commit: capture_git_commit(),
        g_m22_1_pass: g_m22_1.passed,
        g_m22_2_pass: g_m22_2.passed,
        g_m22_3_pass: g_m22_3.passed,
        g_m22_4_pass: g_m22_4.passed,
        all_m22_gates_pass,
        token_reduction_pct: g_m22_1.token_reduction_pct,
        fleet_denial_rate_pct: g_m22_2.denial_rate_pct,
        obsidian_total_leaks: g_m22_3.total_leaks,
        media_byte_reduction_pct: g_m22_4.byte_reduction_pct,
    };
    Ok(M22ResultsBundle {
        g_m22_1,
        g_m22_2,
        g_m22_3,
        g_m22_4,
        summary,
    })
}

fn write_json_file<T: Serialize>(dir: &Path, filename: &str, value: &T) -> Result<(), BenchError> {
    let path = dir.join(filename);
    let raw = serde_json::to_string_pretty(value)
        .map_err(|e| bench_err(format!("serialize `{filename}`: {e}")))?;
    fs::write(&path, format!("{raw}\n"))
        .map_err(|e| bench_err(format!("write `{}`: {e}", path.display())))
}

/// Writes all 5 machine-readable M22 benchmark artifacts to `out_dir`.
///
/// # Errors
///
/// Returns [`BenchError`] if directory creation or JSON writing fails.
pub fn write_m22_bundle(out_dir: &Path, bundle: &M22ResultsBundle) -> Result<(), BenchError> {
    fs::create_dir_all(out_dir)
        .map_err(|e| bench_err(format!("create `{}`: {e}", out_dir.display())))?;
    write_json_file(out_dir, M22_G1_FILE, &bundle.g_m22_1)?;
    write_json_file(out_dir, M22_G2_FILE, &bundle.g_m22_2)?;
    write_json_file(out_dir, M22_G3_FILE, &bundle.g_m22_3)?;
    write_json_file(out_dir, M22_G4_FILE, &bundle.g_m22_4)?;
    write_json_file(out_dir, M22_SUMMARY_FILE, &bundle.summary)?;
    Ok(())
}

/// Reads and verifies all 5 M22 benchmark JSON artifacts inside `dir`.
///
/// # Errors
///
/// Returns [`BenchError`] if any file is missing, invalid JSON, or indicates a failed gate.
pub fn verify_m22_bundle(dir: &Path) -> Result<M22ResultsBundle, BenchError> {
    verify_m22_bundle_inner(dir, true)
}

fn verify_m22_bundle_inner(
    dir: &Path,
    enforce_delta_latency: bool,
) -> Result<M22ResultsBundle, BenchError> {
    let read_parse = |name: &str| -> Result<String, BenchError> {
        fs::read_to_string(dir.join(name))
            .map_err(|e| bench_err(format!("read `{name}` in `{}`: {e}", dir.display())))
    };
    let g_m22_1: GM22_1CodeVectorless = serde_json::from_str(&read_parse(M22_G1_FILE)?)
        .map_err(|e| bench_err(format!("parse `{M22_G1_FILE}`: {e}")))?;
    let g_m22_2: GM22_2A2aProfiles = serde_json::from_str(&read_parse(M22_G2_FILE)?)
        .map_err(|e| bench_err(format!("parse `{M22_G2_FILE}`: {e}")))?;
    let g_m22_3: GM22_3DocsObsidian = serde_json::from_str(&read_parse(M22_G3_FILE)?)
        .map_err(|e| bench_err(format!("parse `{M22_G3_FILE}`: {e}")))?;
    let g_m22_4: GM22_4MediaCostGuard = serde_json::from_str(&read_parse(M22_G4_FILE)?)
        .map_err(|e| bench_err(format!("parse `{M22_G4_FILE}`: {e}")))?;
    let summary: M22Summary = serde_json::from_str(&read_parse(M22_SUMMARY_FILE)?)
        .map_err(|e| bench_err(format!("parse `{M22_SUMMARY_FILE}`: {e}")))?;
    if g_m22_1.token_reduction_pct < G_M22_1_MIN_TOKEN_REDUCTION_PCT {
        return Err(bench_err(format!(
            "G-M22-1 token_reduction_pct {:.2}% is below required {G_M22_1_MIN_TOKEN_REDUCTION_PCT:.1}% (full={} tok, vectorless={} tok)",
            g_m22_1.token_reduction_pct, g_m22_1.full_scan_tokens, g_m22_1.vectorless_total_tokens
        )));
    }
    if g_m22_1.max_dirty_dependents_recomputed != 0 {
        return Err(bench_err(format!(
            "G-M22-1 max_dirty_dependents_recomputed {} must be 0",
            g_m22_1.max_dirty_dependents_recomputed
        )));
    }
    if g_m22_1.vectorless_total_bytes == 0 || g_m22_1.incremental_delta_latency.samples == 0 {
        return Err(bench_err(
            "G-M22-1 artifact missing vectorless bytes or delta latency samples",
        ));
    }
    if enforce_delta_latency && g_m22_1.incremental_delta_latency.p99_ms >= G_M22_1_MAX_DELTA_P99_MS
    {
        return Err(bench_err(format!(
            "G-M22-1 incremental_delta_latency.p99_ms {:.3} ms (p50={:.3} ms, p95={:.3} ms, max={:.3} ms) must be < {G_M22_1_MAX_DELTA_P99_MS:.1} ms",
            g_m22_1.incremental_delta_latency.p99_ms,
            g_m22_1.incremental_delta_latency.p50_ms,
            g_m22_1.incremental_delta_latency.p95_ms,
            g_m22_1.incremental_delta_latency.max_ms
        )));
    }
    if !summary.all_m22_gates_pass
        || !g_m22_1.passed
        || !g_m22_2.passed
        || !g_m22_3.passed
        || !g_m22_4.passed
    {
        return Err(bench_err(format!(
            "one or more M22 gates failed in `{}` (summary_all={}, g1={} [red={:.2}%, dirty={}, p99={:.3}ms], g2={} [adv={}/{}, deny={}/{}], g3={} [leaks={}], g4={} [red={:.2}%, matrix={}/{}])",
            dir.display(),
            summary.all_m22_gates_pass,
            g_m22_1.passed,
            g_m22_1.token_reduction_pct,
            g_m22_1.max_dirty_dependents_recomputed,
            g_m22_1.incremental_delta_latency.p99_ms,
            g_m22_2.passed,
            g_m22_2.adversarial_cases_rejected,
            g_m22_2.adversarial_cases_tested,
            g_m22_2.denial_scenarios_denied,
            g_m22_2.denial_scenarios_total,
            g_m22_3.passed,
            g_m22_3.total_leaks,
            g_m22_4.passed,
            g_m22_4.byte_reduction_pct,
            g_m22_4.matrix_passed_cases,
            g_m22_4.matrix_total_cases
        )));
    }
    Ok(M22ResultsBundle {
        g_m22_1,
        g_m22_2,
        g_m22_3,
        g_m22_4,
        summary,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // spec: KGR-002, KGR-007, PROF-002, PROF-006, DOC-008, MED-001, MED-005
    #[tokio::test]
    async fn m22_bench_suites_produce_verified_real_artifacts() {
        let dir = TempDir::new().unwrap();
        let bundle = run_m22_suites().await.unwrap();
        write_m22_bundle(dir.path(), &bundle).unwrap();
        let verified = verify_m22_bundle_inner(dir.path(), !cfg!(debug_assertions)).unwrap();
        assert!(verified.summary.all_m22_gates_pass);
        assert!(verified.g_m22_1.token_reduction_pct >= G_M22_1_MIN_TOKEN_REDUCTION_PCT);
        assert_eq!(verified.g_m22_1.max_dirty_dependents_recomputed, 0);
        #[cfg(not(debug_assertions))]
        assert!(verified.g_m22_1.incremental_delta_latency.p99_ms < G_M22_1_MAX_DELTA_P99_MS);
        assert_eq!(verified.g_m22_2.t2_leaked_count, 0);
        assert_eq!(verified.g_m22_2.cross_tenant_leaked_count, 0);
        assert_eq!(verified.g_m22_2.secret_leaked_count, 0);
        assert_eq!(verified.g_m22_3.total_leaks, 0);
        assert!(verified.g_m22_4.byte_reduction_pct >= 99.0);
        assert_eq!(
            verified.g_m22_4.matrix_passed_cases,
            verified.g_m22_4.matrix_total_cases
        );
    }
}
