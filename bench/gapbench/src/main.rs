//! GAP-Bench token-efficiency and latency benchmark harness (`L5`, `WP-M2-07`, `ADR-021`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod agent;
pub mod m16;
pub mod m17;
pub mod m21;
pub mod m22;
pub mod m23;
pub mod m8;
pub mod m9;
pub mod metrics;
pub mod synth;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use agent::{BenchAgent, LlmConfig};
use metrics::{run_benchmark, write_report_bundle};
use synth::{BenchError, SuiteFilter};

#[derive(Debug, Clone)]
struct CliArgs {
    suite: SuiteFilter,
    n_values: Vec<usize>,
    scripted: bool,
    llm_endpoint: Option<String>,
    llm_model: Option<String>,
    out_dir: PathBuf,
    verify_results: Option<PathBuf>,
    m9_out: Option<PathBuf>,
    verify_m9: Option<PathBuf>,
    m16_out: Option<PathBuf>,
    verify_m16: Option<PathBuf>,
    m17_out: Option<PathBuf>,
    verify_m17: Option<PathBuf>,
    m21_out: Option<PathBuf>,
    verify_m21: Option<PathBuf>,
    m22_out: Option<PathBuf>,
    verify_m22: Option<PathBuf>,
    m23_out: Option<PathBuf>,
    verify_m23: Option<PathBuf>,
    help: bool,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            suite: SuiteFilter::All,
            n_values: vec![10, 50, 200, 1000],
            scripted: false,
            llm_endpoint: None,
            llm_model: None,
            out_dir: PathBuf::from("target/gapbench-out"),
            verify_results: None,
            m9_out: None,
            verify_m9: None,
            m16_out: None,
            verify_m16: None,
            m17_out: None,
            verify_m17: None,
            m21_out: None,
            verify_m21: None,
            m22_out: None,
            verify_m22: None,
            m23_out: None,
            verify_m23: None,
            help: false,
        }
    }
}

fn parse_cli(args: impl Iterator<Item = String>) -> Result<CliArgs, BenchError> {
    let mut cfg = CliArgs::default();
    let mut it = args.skip(1);

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.help = true;
            }
            "--suite" => {
                let val = it
                    .next()
                    .ok_or_else(|| BenchError::Cli("missing value after `--suite`".to_owned()))?;
                cfg.suite = SuiteFilter::parse(&val)?;
            }
            "--n" => {
                let raw = it
                    .next()
                    .ok_or_else(|| BenchError::Cli("missing CSV list after `--n`".to_owned()))?;
                let mut vals = Vec::new();
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let parsed = trimmed.parse::<usize>().map_err(|_| {
                        BenchError::Cli(format!("invalid integer `{trimmed}` in `--n`"))
                    })?;
                    vals.push(parsed);
                }
                if vals.is_empty() {
                    return Err(BenchError::Cli(
                        "`--n` must specify at least one integer".to_owned(),
                    ));
                }
                cfg.n_values = vals;
            }
            "--scripted" => {
                cfg.scripted = true;
            }
            "--llm-endpoint" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing URL after `--llm-endpoint`".to_owned())
                })?;
                cfg.llm_endpoint = Some(val);
            }
            "--llm-model" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing model name after `--llm-model`".to_owned())
                })?;
                cfg.llm_model = Some(val);
            }
            "--out" => {
                let val = it
                    .next()
                    .ok_or_else(|| BenchError::Cli("missing directory after `--out`".to_owned()))?;
                cfg.out_dir = PathBuf::from(val);
            }
            "--verify-results" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-results`".to_owned())
                })?;
                cfg.verify_results = Some(PathBuf::from(val));
            }
            "--m9-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m9-out`".to_owned())
                })?;
                cfg.m9_out = Some(PathBuf::from(val));
            }
            "--verify-m9" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m9`".to_owned())
                })?;
                cfg.verify_m9 = Some(PathBuf::from(val));
            }
            "--m16-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m16-out`".to_owned())
                })?;
                cfg.m16_out = Some(PathBuf::from(val));
            }
            "--verify-m16" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m16`".to_owned())
                })?;
                cfg.verify_m16 = Some(PathBuf::from(val));
            }
            "--m17-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m17-out`".to_owned())
                })?;
                cfg.m17_out = Some(PathBuf::from(val));
            }
            "--verify-m17" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m17`".to_owned())
                })?;
                cfg.verify_m17 = Some(PathBuf::from(val));
            }
            "--m21-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m21-out`".to_owned())
                })?;
                cfg.m21_out = Some(PathBuf::from(val));
            }
            "--verify-m21" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m21`".to_owned())
                })?;
                cfg.verify_m21 = Some(PathBuf::from(val));
            }
            "--m22-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m22-out`".to_owned())
                })?;
                cfg.m22_out = Some(PathBuf::from(val));
            }
            "--verify-m22" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m22`".to_owned())
                })?;
                cfg.verify_m22 = Some(PathBuf::from(val));
            }
            "--m23-out" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--m23-out`".to_owned())
                })?;
                cfg.m23_out = Some(PathBuf::from(val));
            }
            "--verify-m23" => {
                let val = it.next().ok_or_else(|| {
                    BenchError::Cli("missing directory after `--verify-m23`".to_owned())
                })?;
                cfg.verify_m23 = Some(PathBuf::from(val));
            }
            other => {
                return Err(BenchError::Cli(format!(
                    "unrecognized argument `{other}` (pass `--help` for usage)"
                )));
            }
        }
    }

    Ok(cfg)
}

fn build_agent(cfg: &CliArgs) -> Result<BenchAgent, BenchError> {
    if cfg.scripted || cfg.llm_endpoint.is_none() {
        return Ok(BenchAgent::Scripted);
    }
    let endpoint = cfg
        .llm_endpoint
        .clone()
        .ok_or_else(|| BenchError::Cli("missing `--llm-endpoint`".to_owned()))?;
    let model = cfg
        .llm_model
        .clone()
        .unwrap_or_else(|| "gpt-4o-mini".to_owned());
    let api_key = env::var("GAPBENCH_LLM_API_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    Ok(BenchAgent::Llm(LlmConfig {
        endpoint,
        model,
        api_key,
    }))
}

fn print_usage() {
    println!(
        "GAP-Bench v1 harness (ADR-021, CMP-008, RTE-034)\n\
         \n\
         USAGE:\n\
         \tgapbench [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--suite <all|api_lookup|cross_branch_join|code_graph|m8|receipts|vector|pipeline|federation>   Suite selector (default: all)\n\
         \t--n <csv>                                                Comma-separated N sweep (default: 10,50,200,1000)\n\
         \t--scripted                                               Use deterministic scripted agent (offline)\n\
         \t--llm-endpoint <url>                                     Optional OpenAI-compatible HTTP endpoint\n\
         \t--llm-model <name>                                       Model id forwarded to `--llm-endpoint`\n\
         \t--out <dir>                                              Output directory for baseline.json + README.md\n\
         \t--verify-results <dir>                                   Validate existing baseline.json + README.md bundle\n\
         \t--m9-out <dir>                                           Run M9 suites and write m9_suites.json + README.md\n\
         \t--verify-m9 <dir>                                        Validate existing M9 bundle\n\
         \t--m16-out <dir>                                          Run M16 suites and write m16_suites.json + README.md\n\
         \t--verify-m16 <dir>                                       Validate existing M16 bundle\n\
         \t--m17-out <dir>                                          Run M17 LMAX suites and write m17_suites.json + README.md\n\
         \t--verify-m17 <dir>                                       Validate existing M17 bundle\n\
         \t--m21-out <dir>                                          Run M21 adaptive-engine suites and write m21-results.json + README.md\n\
         \t--verify-m21 <dir>                                       Validate existing M21 bundle\n\
         \t--m22-out <dir>                                          Run M22 knowledge-graph/profiles/docs/media suites and write JSON bundle\n\
         \t--verify-m22 <dir>                                       Validate existing M22 bundle\n\
         \t--m23-out <dir>                                          Run M23 live-UNO/video-providers/AST+WASM suites and write JSON bundle\n\
         \t--verify-m23 <dir>                                       Validate existing M23 bundle\n\
         \t-h, --help                                               Print help\n"
    );
}

fn validate_m8_gates(
    gates: &crate::metrics::M8GateSummary,
    suites: &[crate::metrics::M8SuiteRow],
    source_path: &std::path::Path,
) -> Result<(), BenchError> {
    if !gates.receipts_evaluated
        || !gates.vector_evaluated
        || !gates.pipeline_evaluated
        || !gates.federation_evaluated
    {
        return Err(BenchError::Cli(format!(
            "incomplete M8 gate evaluation flags in `{}`",
            source_path.display()
        )));
    }
    if !gates.receipts_vc_and_merkle_pass
        || !gates.receipts_nonblocking_async_pass
        || !gates.vector_batching_and_prefilter_pass
        || !gates.pipeline_foreach_and_taint_pass
        || !gates.federation_batching_and_inv20_pass
    {
        return Err(BenchError::Cli(format!(
            "M8 sub-gate did not pass in `{}`",
            source_path.display()
        )));
    }
    let expected_all = !suites.is_empty()
        && suites.iter().all(|r| r.passed)
        && (!gates.receipts_evaluated
            || (gates.receipts_vc_and_merkle_pass && gates.receipts_nonblocking_async_pass))
        && (!gates.vector_evaluated || gates.vector_batching_and_prefilter_pass)
        && (!gates.pipeline_evaluated || gates.pipeline_foreach_and_taint_pass)
        && (!gates.federation_evaluated || gates.federation_batching_and_inv20_pass);
    if gates.all_m8_gates_pass != expected_all || !gates.all_m8_gates_pass {
        return Err(BenchError::Cli(format!(
            "M8 benchmark gates did not pass or failed consistency check in `{}`",
            source_path.display()
        )));
    }
    Ok(())
}

fn m8_gates_equal(a: &crate::metrics::M8GateSummary, b: &crate::metrics::M8GateSummary) -> bool {
    a.receipts_evaluated == b.receipts_evaluated
        && a.receipts_vc_and_merkle_pass == b.receipts_vc_and_merkle_pass
        && a.receipts_nonblocking_async_pass == b.receipts_nonblocking_async_pass
        && a.vector_evaluated == b.vector_evaluated
        && a.vector_batching_and_prefilter_pass == b.vector_batching_and_prefilter_pass
        && a.pipeline_evaluated == b.pipeline_evaluated
        && a.pipeline_foreach_and_taint_pass == b.pipeline_foreach_and_taint_pass
        && a.federation_evaluated == b.federation_evaluated
        && a.federation_batching_and_inv20_pass == b.federation_batching_and_inv20_pass
        && a.all_m8_gates_pass == b.all_m8_gates_pass
}

fn verify_results_bundle(
    dir: &std::path::Path,
) -> Result<crate::metrics::GapBenchReport, BenchError> {
    let json_path = dir.join("baseline.json");
    let readme_path = dir.join("README.md");
    let raw_json = std::fs::read_to_string(&json_path)
        .map_err(|e| BenchError::Cli(format!("failed to read `{}`: {e}", json_path.display())))?;
    let report: crate::metrics::GapBenchReport = serde_json::from_str(&raw_json)
        .map_err(|e| BenchError::Cli(format!("failed to parse `{}`: {e}", json_path.display())))?;
    let readme = std::fs::read_to_string(&readme_path)
        .map_err(|e| BenchError::Cli(format!("failed to read `{}`: {e}", readme_path.display())))?;
    let min_scaling_rows = if report.m8_suites.is_empty() { 4 } else { 3 };
    if report.discovery_scaling.len() < min_scaling_rows {
        return Err(BenchError::Cli(format!(
            "expected >= {min_scaling_rows} discovery N-sweep rows in `{}` (found {})",
            json_path.display(),
            report.discovery_scaling.len()
        )));
    }
    for required_suite in ["api_lookup", "cross_branch_join", "code_graph"] {
        if !report
            .suite_comparisons
            .iter()
            .any(|r| r.suite == required_suite)
        {
            return Err(BenchError::Cli(format!(
                "missing `{required_suite}` comparison rows in `{}`",
                json_path.display()
            )));
        }
    }
    if report.m8_suites.is_empty() && report.m8_gates.is_some() {
        return Err(BenchError::Cli(format!(
            "inconsistent `m8_gates` with empty `m8_suites` in `{}`",
            json_path.display()
        )));
    }
    if !report.m8_suites.is_empty() {
        for required_m8 in ["receipts", "vector", "pipeline", "federation"] {
            if !report.m8_suites.iter().any(|r| r.suite == required_m8) {
                return Err(BenchError::Cli(format!(
                    "missing M8 `{required_m8}` rows in `{}`",
                    json_path.display()
                )));
            }
        }
        for row in &report.m8_suites {
            if !row.passed {
                return Err(BenchError::Cli(format!(
                    "M8 suite `{}` (workload `{}`, N={}) did not pass in `{}`",
                    row.suite,
                    row.workload,
                    row.n,
                    json_path.display()
                )));
            }
            if matches!(row.suite.as_str(), "vector" | "pipeline" | "federation") {
                let max_calls = row.n.div_ceil(25);
                if row.n == 0
                    || row.upstream_calls_batched < 1
                    || row.upstream_calls_batched > max_calls
                {
                    return Err(BenchError::Cli(format!(
                        "M8 suite `{}` at N={} violated INV-18 upstream_calls_batched={} (expected 1..={max_calls}) in `{}`",
                        row.suite,
                        row.n,
                        row.upstream_calls_batched,
                        json_path.display()
                    )));
                }
                if row.round_trips_batched != 1 {
                    return Err(BenchError::Cli(format!(
                        "M8 suite `{}` at N={} expected round_trips_batched == 1 (got {}) in `{}`",
                        row.suite,
                        row.n,
                        row.round_trips_batched,
                        json_path.display()
                    )));
                }
            }
        }
        let Some(ref m8_gates) = report.m8_gates else {
            return Err(BenchError::Cli(format!(
                "missing `m8_gates` summary in `{}`",
                json_path.display()
            )));
        };
        validate_m8_gates(m8_gates, &report.m8_suites, &json_path)?;

        let m8_json_path = dir.join("m8_suites.json");
        let raw_m8 = std::fs::read_to_string(&m8_json_path).map_err(|e| {
            BenchError::Cli(format!("failed to read `{}`: {e}", m8_json_path.display()))
        })?;
        let parsed_m8: crate::metrics::M8SuitesBundle =
            serde_json::from_str(&raw_m8).map_err(|e| {
                BenchError::Cli(format!("failed to parse `{}`: {e}", m8_json_path.display()))
            })?;
        for required_m8 in ["receipts", "vector", "pipeline", "federation"] {
            if !parsed_m8.m8_suites.iter().any(|r| r.suite == required_m8) {
                return Err(BenchError::Cli(format!(
                    "missing M8 `{required_m8}` rows in `{}`",
                    m8_json_path.display()
                )));
            }
        }
        if parsed_m8.m8_suites.len() != report.m8_suites.len() {
            return Err(BenchError::Cli(format!(
                "M8 bundle row count {} does not match baseline row count {} in `{}`",
                parsed_m8.m8_suites.len(),
                report.m8_suites.len(),
                m8_json_path.display()
            )));
        }
        for (idx, (rep_row, bun_row)) in report
            .m8_suites
            .iter()
            .zip(parsed_m8.m8_suites.iter())
            .enumerate()
        {
            if rep_row.suite != bun_row.suite
                || rep_row.n != bun_row.n
                || rep_row.workload != bun_row.workload
                || rep_row.passed != bun_row.passed
                || rep_row.upstream_calls_batched != bun_row.upstream_calls_batched
                || rep_row.round_trips_batched != bun_row.round_trips_batched
                || rep_row.seed != bun_row.seed
                || rep_row.ops_count != bun_row.ops_count
            {
                return Err(BenchError::Cli(format!(
                    "M8 row {idx} mismatch between `{}` and `{}`",
                    json_path.display(),
                    m8_json_path.display()
                )));
            }
        }
        validate_m8_gates(&parsed_m8.m8_gates, &parsed_m8.m8_suites, &m8_json_path)?;
        if !m8_gates_equal(m8_gates, &parsed_m8.m8_gates) {
            return Err(BenchError::Cli(format!(
                "M8 gates mismatch between `{}` and `{}`",
                json_path.display(),
                m8_json_path.display()
            )));
        }
    }
    if !report.gates.all_evaluated_gates_pass {
        return Err(BenchError::Cli(format!(
            "benchmark gates did not pass in `{}`",
            json_path.display()
        )));
    }
    if !readme.contains("G-F1") || !readme.contains("G-C1") {
        return Err(BenchError::Cli(format!(
            "`{}` missing G-F1 / G-C1 gate summary",
            readme_path.display()
        )));
    }
    Ok(report)
}

async fn async_main(cfg: CliArgs) -> Result<(), BenchError> {
    if cfg.help {
        print_usage();
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m9 {
        let bundle = m9::verify_m9_bundle(dir)?;
        println!(
            "GAP-Bench M9 verified: dir={}, rows={}, all_m9_gates={}",
            dir.display(),
            bundle.m9_suites.len(),
            bundle.m9_gates.all_m9_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m9_out {
        let bundle = m9::run_m9_suites().await?;
        m9::write_m9_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M9 complete: out={}, rows={}, columnar={}, foreach={}, sub={}, all_m9_gates={}",
            dir.display(),
            bundle.m9_suites.len(),
            bundle.m9_gates.columnar_payload_savings_pass,
            bundle.m9_gates.batched_foreach_inv18_pass,
            bundle.m9_gates.subscription_sse_hardening_pass,
            bundle.m9_gates.all_m9_gates_pass,
        );
        if !bundle.m9_gates.all_m9_gates_pass {
            return Err(BenchError::Cli(
                "one or more M9 capability gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m16 {
        let bundle = m16::verify_m16_bundle(dir)?;
        println!(
            "GAP-Bench M16 verified: dir={}, matrix={}, snap={}, cache={}, dist={}, drain={}, all_m16_gates={}",
            dir.display(),
            bundle.transport_matrix.len(),
            bundle.snapshot_cache_rows.len(),
            bundle.response_cache_rows.len(),
            bundle.distributed_store_rows.len(),
            bundle.multidoor_drain_rows.len(),
            bundle.m16_gates.all_m16_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m16_out {
        let bundle = m16::run_m16_suites().await?;
        m16::write_m16_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M16 complete: out={}, matrix={}, snap={}, cache={}, dist={}, drain={}, all_m16_gates={}",
            dir.display(),
            bundle.transport_matrix.len(),
            bundle.snapshot_cache_rows.len(),
            bundle.response_cache_rows.len(),
            bundle.distributed_store_rows.len(),
            bundle.multidoor_drain_rows.len(),
            bundle.m16_gates.all_m16_gates_pass,
        );
        if !bundle.m16_gates.all_m16_gates_pass {
            return Err(BenchError::Cli(
                "one or more M16 capability gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m17 {
        let bundle = m17::verify_m17_bundle(dir)?;
        println!(
            "GAP-Bench M17 verified: dir={}, rings={}, audit={}, fast_path={}, ipc={}, micro_spmc={}, tpc={}, all_m17_gates={}",
            dir.display(),
            bundle.ring_throughput_rows.len(),
            bundle.audit_diamond_rows.len(),
            bundle.fast_path_rows.len(),
            bundle.ipc_gapb_rows.len(),
            bundle.micro_batch_spmc_rows.len(),
            bundle.thread_per_core_rows.len(),
            bundle.m17_gates.all_m17_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m17_out {
        let bundle = m17::run_m17_suites().await?;
        m17::write_m17_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M17 complete: out={}, rings={}, audit={}, fast_path={}, ipc={}, micro_spmc={}, tpc={}, all_m17_gates={}",
            dir.display(),
            bundle.ring_throughput_rows.len(),
            bundle.audit_diamond_rows.len(),
            bundle.fast_path_rows.len(),
            bundle.ipc_gapb_rows.len(),
            bundle.micro_batch_spmc_rows.len(),
            bundle.thread_per_core_rows.len(),
            bundle.m17_gates.all_m17_gates_pass,
        );
        if !bundle.m17_gates.all_m17_gates_pass {
            return Err(BenchError::Cli(
                "one or more M17 capability gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m21 {
        let bundle = m21::verify_m21_bundle(dir)?;
        println!(
            "GAP-Bench M21 verified: dir={}, redactor={:.2}x, vec={}, bmw={:.2}x, cedar={:.2}x, bloom_red={:.2}%, soa_red={:.2}%, idem_bypass={:.2}%, pool_stab={:.2}%, all_m21_gates={}",
            dir.display(),
            bundle.redactor_aho_corasick.speedup_x,
            bundle.vector_quantized_and_csr_hnsw.rows.len(),
            bundle.bm25_block_max_wand.speedup_x,
            bundle.cedar_equivalence_bitset.speedup_x,
            bundle.bloom_semi_join_and_soa.bloom_wire_reduction_pct,
            bundle.bloom_semi_join_and_soa.soa_ram_reduction_pct,
            bundle.idempotency_shield_and_slot_pool.shield_bypass_pct,
            bundle
                .idempotency_shield_and_slot_pool
                .slot_pool_pointer_stability_pct,
            bundle.m21_gates.all_m21_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m21_out {
        let bundle = m21::run_m21_suites()?;
        m21::write_m21_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M21 complete: out={}, redactor={:.2}x, bmw={:.2}x, cedar={:.2}x, bloom_red={:.2}%, soa_red={:.2}%, idem_bypass={:.2}%, pool_stab={:.2}%, all_m21_gates={}",
            dir.display(),
            bundle.redactor_aho_corasick.speedup_x,
            bundle.bm25_block_max_wand.speedup_x,
            bundle.cedar_equivalence_bitset.speedup_x,
            bundle.bloom_semi_join_and_soa.bloom_wire_reduction_pct,
            bundle.bloom_semi_join_and_soa.soa_ram_reduction_pct,
            bundle.idempotency_shield_and_slot_pool.shield_bypass_pct,
            bundle
                .idempotency_shield_and_slot_pool
                .slot_pool_pointer_stability_pct,
            bundle.m21_gates.all_m21_gates_pass,
        );
        if !bundle.m21_gates.all_m21_gates_pass {
            return Err(BenchError::Cli(
                "one or more M21 adaptive-engine gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m22 {
        let bundle = m22::verify_m22_bundle(dir)?;
        println!(
            "GAP-Bench M22 verified: dir={}, code_red={:.2}%, fleet_deny={:.1}%, obsidian_leaks={}, media_red={:.2}%, all_m22_gates={}",
            dir.display(),
            bundle.g_m22_1.token_reduction_pct,
            bundle.g_m22_2.denial_rate_pct,
            bundle.g_m22_3.total_leaks,
            bundle.g_m22_4.byte_reduction_pct,
            bundle.summary.all_m22_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m22_out {
        let bundle = m22::run_m22_suites().await?;
        m22::write_m22_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M22 complete: out={}, code_red={:.2}%, fleet_deny={:.1}%, obsidian_leaks={}, media_red={:.2}%, all_m22_gates={}",
            dir.display(),
            bundle.g_m22_1.token_reduction_pct,
            bundle.g_m22_2.denial_rate_pct,
            bundle.g_m22_3.total_leaks,
            bundle.g_m22_4.byte_reduction_pct,
            bundle.summary.all_m22_gates_pass,
        );
        if !bundle.summary.all_m22_gates_pass {
            return Err(BenchError::Cli(
                "one or more M22 capability gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_m23 {
        let bundle = m23::verify_m23_bundle(dir)?;
        println!(
            "GAP-Bench M23 verified: dir={}, uno_p95={:.3}ms, media_red={:.2}%, wasm_traps={}/{}, all_m23_gates={}",
            dir.display(),
            bundle.g_m23_1.roundtrip_latency.p95_ms,
            bundle.g_m23_2.artifact_byte_reduction_pct,
            bundle.g_m23_3.wasm_traps_blocked,
            bundle.g_m23_3.wasm_traps_total,
            bundle.summary.all_m23_gates_pass,
        );
        return Ok(());
    }

    if let Some(dir) = &cfg.m23_out {
        let bundle = m23::run_m23_suites().await?;
        m23::write_m23_bundle(dir, &bundle)?;
        println!(
            "GAP-Bench M23 complete: out={}, uno_p95={:.3}ms, media_red={:.2}%, langs={}/{}, wasm_traps={}/{}, all_m23_gates={}",
            dir.display(),
            bundle.g_m23_1.roundtrip_latency.p95_ms,
            bundle.g_m23_2.artifact_byte_reduction_pct,
            bundle.g_m23_3.expanded_languages_passed,
            bundle.g_m23_3.expanded_languages_total,
            bundle.g_m23_3.wasm_traps_blocked,
            bundle.g_m23_3.wasm_traps_total,
            bundle.summary.all_m23_gates_pass,
        );
        if !bundle.summary.all_m23_gates_pass {
            return Err(BenchError::Cli(
                "one or more M23 capability gates failed".to_owned(),
            ));
        }
        return Ok(());
    }

    if let Some(dir) = &cfg.verify_results {
        let report = verify_results_bundle(dir)?;
        println!(
            "GAP-Bench results verified: dir={}, scaling_rows={}, suite_rows={}, g_f1={}, g_c1={}, all_gates={}",
            dir.display(),
            report.discovery_scaling.len(),
            report.suite_comparisons.len(),
            report.gates.g_f1_pass,
            report.gates.g_c1_pass,
            report.gates.all_evaluated_gates_pass,
        );
        return Ok(());
    }

    let agent = build_agent(&cfg)?;
    let report = run_benchmark(&agent, cfg.suite, &cfg.n_values).await?;
    write_report_bundle(&cfg.out_dir, &report)?;

    println!(
        "GAP-Bench complete: out={}, g_f1={}, g_c1={}, search_recall_min={:.4}, search_p95_max={:.3}ms, all_gates={}",
        cfg.out_dir.display(),
        report.gates.g_f1_pass,
        report.gates.g_c1_pass,
        report.gates.min_search_recall_at_10,
        report.gates.max_search_p95_ms,
        report.gates.all_evaluated_gates_pass,
    );

    if !report.gates.all_evaluated_gates_pass {
        return Err(BenchError::Cli(
            "one or more GAP-Bench M2 gates failed threshold checks".to_owned(),
        ));
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match parse_cli(env::args()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match async_main(cfg).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use tempfile::TempDir;

    use crate::agent::{BenchAgent, fetch_gap_tools_list_bytes};
    use crate::metrics::{
        GATE_GC1_MAX_RATIO, GATE_GF1_MAX_TOKENS, GATE_SEARCH_MAX_P95_MS,
        GATE_SEARCH_MIN_RECALL_AT_10, GapBenchReport, estimate_tokens_ceil4, run_benchmark,
        run_v1_benchmark, write_report_bundle,
    };
    use crate::synth::{SuiteFilter, build_synthetic_supergraph};

    static BENCH_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // spec: CMP-008
    #[tokio::test]
    async fn cmp_008_gap_facade_tools_list_stays_under_1200_tokens_across_n_sweep() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let mut prev_direct_bytes = 0usize;
        for n in [10usize, 50, 200, 1000] {
            let sg = build_synthetic_supergraph(n).unwrap();
            let ctx = sg.make_request_context().unwrap();
            let gap_bytes = fetch_gap_tools_list_bytes(&sg.facade, &ctx).await.unwrap();
            let gap_tokens_gql022 = gap_route::estimate_tokens(gap_bytes.len());
            let gap_tokens_ceil4 = estimate_tokens_ceil4(gap_bytes.len());
            assert!(
                gap_tokens_gql022 <= GATE_GF1_MAX_TOKENS,
                "G-F1 violation at N={n}: gql022={gap_tokens_gql022}"
            );
            assert!(
                gap_tokens_ceil4 <= GATE_GF1_MAX_TOKENS,
                "G-F1 violation at N={n}: ceil4={gap_tokens_ceil4}"
            );
            assert!(
                sg.direct_tools_list_bytes.len() > prev_direct_bytes,
                "Direct-MCP tools/list must scale monotonically with N={n}"
            );
            prev_direct_bytes = sg.direct_tools_list_bytes.len();
        }
    }

    // spec: RTE-034
    #[tokio::test]
    async fn rte_034_meta_graph_and_search_latency_scale_across_synthetic_branches() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let report = run_benchmark(
            &BenchAgent::Scripted,
            SuiteFilter::ApiLookup,
            &[10, 50, 200],
        )
        .await
        .unwrap();
        assert_eq!(report.discovery_scaling.len(), 3);
        for row in &report.discovery_scaling {
            assert!(
                row.meta_graph_tokens > 0 && row.meta_graph_tokens < 4_000,
                "bounded L0 __metaGraph size failed at N={}: {}",
                row.n_tools,
                row.meta_graph_tokens
            );
            assert!(
                row.search_recall_at_10 >= GATE_SEARCH_MIN_RECALL_AT_10,
                "__search recall@10 < 0.95 at N={}: {}",
                row.n_tools,
                row.search_recall_at_10
            );
            assert!(
                row.search_p95_ms <= GATE_SEARCH_MAX_P95_MS,
                "__search p95 > 40ms at N={}: {}",
                row.n_tools,
                row.search_p95_ms
            );
        }
    }

    // spec: CMP-008
    #[tokio::test]
    async fn cmp_008_cross_branch_join_and_code_graph_beat_direct_mcp_tokens() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let report = run_benchmark(&BenchAgent::Scripted, SuiteFilter::All, &[50])
            .await
            .unwrap();

        let join_row = report
            .suite_comparisons
            .iter()
            .find(|r| r.suite == "cross_branch_join")
            .unwrap();
        assert!(join_row.gap.mean_round_trips < join_row.direct.mean_round_trips);
        assert!(
            join_row.gap.uncached_tokens_per_success < join_row.direct.uncached_tokens_per_success
        );
        assert!(join_row.gap.success_rate >= 1.0);

        let code_row = report
            .suite_comparisons
            .iter()
            .find(|r| r.suite == "code_graph")
            .unwrap();
        assert!(
            code_row.uncached_token_ratio <= GATE_GC1_MAX_RATIO,
            "G-C1 violation: ratio={}",
            code_row.uncached_token_ratio
        );
        assert!(code_row.direct.uncached_tokens_per_success > 0.0);
        assert!((code_row.direct.mean_accuracy - 1.0).abs() < f64::EPSILON);
        assert!(code_row.gap.mean_accuracy >= code_row.direct.mean_accuracy);
        assert!((code_row.gap.mean_accuracy - 1.0).abs() < f64::EPSILON);
        assert!(report.gates.g_c1_pass);
    }

    // spec: CMP-008, RTE-034
    #[tokio::test]
    async fn cmp_008_rte_034_cli_smoke_writes_baseline_json_and_readme() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let dir = TempDir::new().unwrap();
        let report = run_benchmark(&BenchAgent::Scripted, SuiteFilter::All, &[10, 50])
            .await
            .unwrap();
        let failed_m8: Vec<_> = report.m8_suites.iter().filter(|r| !r.passed).collect();
        assert!(
            report.gates.all_evaluated_gates_pass,
            "gates={:?}, m8_gates={:?}, failed_m8={failed_m8:?}",
            report.gates, report.m8_gates
        );
        write_report_bundle(dir.path(), &report).unwrap();

        let json_raw = std::fs::read_to_string(dir.path().join("baseline.json")).unwrap();
        let parsed: GapBenchReport = serde_json::from_str(&json_raw).unwrap();
        assert_eq!(parsed.discovery_scaling.len(), 2);
        assert!(parsed.gates.g_f1_pass);
        assert!(parsed.gates.g_c1_pass);

        let md_raw = std::fs::read_to_string(dir.path().join("README.md")).unwrap();
        assert!(md_raw.contains("G-F1"));
        assert!(md_raw.contains("G-C1"));
    }

    // spec: CMP-008
    #[tokio::test]
    async fn cmp_008_verify_results_validates_complete_bundle_and_rejects_partial() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let dir = TempDir::new().unwrap();
        // Use 4 distinct N points <= 200 in unoptimized debug `cargo test` (matching
        // `rte_034_meta_graph_and_search_latency_scale_across_synthetic_branches`; `N=1000`
        // is verified in `--release` by `bench/results/gapbench/reproduce.sh`).
        let full = run_v1_benchmark(&BenchAgent::Scripted, &[10, 25, 50, 200])
            .await
            .unwrap();
        assert!(
            full.gates.all_evaluated_gates_pass,
            "v1 gates={:?}",
            full.gates
        );
        write_report_bundle(dir.path(), &full).unwrap();
        let verified = super::verify_results_bundle(dir.path()).unwrap();
        assert_eq!(verified.discovery_scaling.len(), 4);
        assert!(verified.m8_suites.is_empty());

        let partial = run_benchmark(&BenchAgent::Scripted, SuiteFilter::ApiLookup, &[10])
            .await
            .unwrap();
        write_report_bundle(dir.path(), &partial).unwrap();
        assert!(super::verify_results_bundle(dir.path()).is_err());
    }

    #[tokio::test]
    async fn m8_gapbench_suites_verify_end_to_end_and_preserve_invariants() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let dir = TempDir::new().unwrap();
        let report = run_benchmark(&BenchAgent::Scripted, SuiteFilter::All, &[10, 50])
            .await
            .unwrap();
        let failed_m8: Vec<_> = report.m8_suites.iter().filter(|r| !r.passed).collect();
        assert!(
            report.gates.all_evaluated_gates_pass,
            "gates={:?}, m8_gates={:?}, failed_m8={failed_m8:?}",
            report.gates, report.m8_gates
        );
        let m8_gates = report.m8_gates.as_ref().expect("m8_gates populated");
        assert!(m8_gates.all_m8_gates_pass);
        assert!(m8_gates.receipts_vc_and_merkle_pass);
        assert!(m8_gates.receipts_nonblocking_async_pass);
        assert!(m8_gates.vector_batching_and_prefilter_pass);
        assert!(m8_gates.pipeline_foreach_and_taint_pass);
        assert!(m8_gates.federation_batching_and_inv20_pass);
        assert!(report.m8_suites.iter().any(|r| r.suite == "receipts"));
        assert!(report.m8_suites.iter().any(|r| r.suite == "vector"));
        assert!(report.m8_suites.iter().any(|r| r.suite == "pipeline"));
        assert!(report.m8_suites.iter().any(|r| r.suite == "federation"));

        // Verify batched upstream calls <= ceil(N / 25) for vector, pipeline, federation.
        for row in report
            .m8_suites
            .iter()
            .filter(|r| matches!(r.suite.as_str(), "vector" | "pipeline" | "federation"))
        {
            assert!(
                row.upstream_calls_batched <= row.n.div_ceil(25),
                "INV-18 violation in {} at N={}: {}",
                row.suite,
                row.n,
                row.upstream_calls_batched
            );
            assert!(row.passed);
        }

        write_report_bundle(dir.path(), &report).unwrap();
        assert!(dir.path().join("m8_suites.json").exists());
        let md = std::fs::read_to_string(dir.path().join("README.md")).unwrap();
        assert!(md.contains("M8 Capability Gate Verdicts"));
    }

    #[tokio::test]
    async fn m8_verify_results_accepts_three_point_m8_bundle_and_rejects_partial() {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let dir = TempDir::new().unwrap();
        let full_m8 = run_benchmark(&BenchAgent::Scripted, SuiteFilter::All, &[10, 50, 200])
            .await
            .unwrap();
        write_report_bundle(dir.path(), &full_m8).unwrap();
        let verified = super::verify_results_bundle(dir.path()).unwrap();
        assert_eq!(verified.discovery_scaling.len(), 3);
        assert!(verified.m8_gates.as_ref().unwrap().all_m8_gates_pass);

        let partial_m8 = run_benchmark(&BenchAgent::Scripted, SuiteFilter::M8, &[10, 50, 200])
            .await
            .unwrap();
        write_report_bundle(dir.path(), &partial_m8).unwrap();
        assert!(super::verify_results_bundle(dir.path()).is_err());
    }

    // spec: CMP-008, INV-18
    #[tokio::test]
    async fn m8_verify_results_rejects_tampered_inv18_failed_rows_desynced_and_inconsistent_gates()
    {
        let _guard = BENCH_TEST_MUTEX.lock().await;
        let base_report = run_benchmark(&BenchAgent::Scripted, SuiteFilter::All, &[10, 50, 200])
            .await
            .unwrap();

        // 1. Reject `upstream_calls_batched = 999 > ceil(N/25)` on `vector` even if `all_m8_gates_pass = true`.
        {
            let dir = TempDir::new().unwrap();
            let mut tampered = base_report.clone();
            for row in tampered
                .m8_suites
                .iter_mut()
                .filter(|r| r.suite == "vector")
            {
                row.upstream_calls_batched = 999;
            }
            write_report_bundle(dir.path(), &tampered).unwrap();
            let err = super::verify_results_bundle(dir.path()).unwrap_err();
            assert!(
                err.to_string().contains("INV-18"),
                "expected INV-18 rejection, got: {err}"
            );
        }

        // 2. Reject `round_trips_batched != 1` on `pipeline`.
        {
            let dir = TempDir::new().unwrap();
            let mut tampered = base_report.clone();
            let pipe_row = tampered
                .m8_suites
                .iter_mut()
                .find(|r| r.suite == "pipeline")
                .unwrap();
            pipe_row.round_trips_batched = 2;
            write_report_bundle(dir.path(), &tampered).unwrap();
            let err = super::verify_results_bundle(dir.path()).unwrap_err();
            assert!(
                err.to_string().contains("round_trips_batched"),
                "expected round_trips_batched rejection, got: {err}"
            );
        }

        // 3. Reject `m8_suites[0].passed = false` even when `all_m8_gates_pass = true`.
        {
            let dir = TempDir::new().unwrap();
            let mut tampered = base_report.clone();
            tampered.m8_suites[0].passed = false;
            write_report_bundle(dir.path(), &tampered).unwrap();
            let err = super::verify_results_bundle(dir.path()).unwrap_err();
            assert!(
                err.to_string().contains("did not pass"),
                "expected row passed=false rejection, got: {err}"
            );
        }

        // 4. Reject empty / desynced `m8_suites.json` (`m8_suites = []` and mismatched row).
        {
            let dir = TempDir::new().unwrap();
            write_report_bundle(dir.path(), &base_report).unwrap();
            let m8_path = dir.path().join("m8_suites.json");
            let mut m8_json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&m8_path).unwrap()).unwrap();
            m8_json["m8_suites"] = serde_json::json!([]);
            std::fs::write(&m8_path, serde_json::to_string_pretty(&m8_json).unwrap()).unwrap();
            assert!(super::verify_results_bundle(dir.path()).is_err());

            // Also reject same-length desynced row (`upstream_calls_batched` changed in m8_suites.json only).
            write_report_bundle(dir.path(), &base_report).unwrap();
            let mut m8_bundle: crate::metrics::M8SuitesBundle =
                serde_json::from_str(&std::fs::read_to_string(&m8_path).unwrap()).unwrap();
            let vec_idx = m8_bundle
                .m8_suites
                .iter()
                .position(|r| r.suite == "vector")
                .unwrap();
            m8_bundle.m8_suites[vec_idx].upstream_calls_batched = 2;
            std::fs::write(&m8_path, serde_json::to_string_pretty(&m8_bundle).unwrap()).unwrap();
            let err = super::verify_results_bundle(dir.path()).unwrap_err();
            assert!(
                err.to_string().contains("mismatch"),
                "expected row parity mismatch rejection, got: {err}"
            );
        }

        // 5. Reject inconsistent `m8_gates` sub-flags even if `all_m8_gates_pass = true`.
        {
            let dir = TempDir::new().unwrap();
            let mut tampered = base_report.clone();
            let gates = tampered.m8_gates.as_mut().unwrap();
            gates.vector_evaluated = true;
            gates.vector_batching_and_prefilter_pass = false;
            gates.all_m8_gates_pass = true;
            write_report_bundle(dir.path(), &tampered).unwrap();
            assert!(super::verify_results_bundle(dir.path()).is_err());
        }
    }
}
