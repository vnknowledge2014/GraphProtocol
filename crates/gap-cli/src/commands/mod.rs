//! Complete `OPS-044` `gap` CLI engine, JSON output mode, shell completions, documented exit
//! codes, and full `gap doctor` diagnostics (`WP-M7-01`).
//!
//! # Exit Codes (`OPS-044`)
//!
//! - [`EXIT_OK`] (`0`): Command completed successfully (`--check-only`, diagnostics without failures,
//!   or runtime shutdown cleanly).
//! - [`EXIT_RUNTIME_ERROR`] (`1`): Runtime, storage, extraction, or I/O execution failure.
//! - [`EXIT_CONFIG_ERROR`] (`2`): Invalid CLI flags, malformed `gap.toml`, missing local schema,
//!   or failing configuration/diagnostics check.
//! - [`EXIT_SECURITY_DENIED`] (`3`): Authorization, policy compilation/reload, integrity, or
//!   audit hash-chain verification failure (`SEC-020`, `SEC-092`, `SEC-102`).
//! - [`EXIT_NOT_FOUND`] (`4`): Requested task, model ID, snapshot file, or resource not found.

pub mod doctor_full;
pub mod exec;
pub mod hub;
pub mod peer;
pub mod receipt;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Command, CommandFactory, Parser, Subcommand, ValueEnum};
use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::config::{BranchProtocol, EnricherProviderKind, GapConfig};
use gap_core::ids::{BranchId, GroupId, OperationId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint, OpKind,
    OperationDescriptor, Protocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_ingest::cisg::{ExtractLimits, Extractor, SourceHandle};
use gap_ingest::enrich::{EnrichError, EnrichmentCache, EnrichmentConfig, EnrichmentStatus};
use gap_ingest::extractors::openapi::OpenApiExtractor;
use gap_ingest::extractors::prisma::{
    PrismaExtractOptions, PrismaSqlDialect, extract_prisma_schema,
};
use gap_ingest::worker::{WorkerOutcome, WorkerPool, WorkerPoolConfig};
use gap_models::{ModelManager, ModelManifest};
use gap_route::sanitize::{DEFAULT_MAX_QUERY_CHARS, sanitize};
use gap_sec::audit::{ProvAuditRecord, export_prov_jsonld};
use gap_sec::authz::CompiledPolicySet;
use gap_sec::vault::Redactor;
use gap_server::embed_wiring::{
    ConfiguredEmbedders, build_configured_embedders, embedding_provider_label,
    is_embedding_policy_error,
};
use gap_server::enrich_wiring::{ConfiguredEnricher, build_configured_enricher};
use gap_server::{
    EXIT_CONFIG_ERROR as SERVER_EXIT_CONFIG, EXIT_OK as SERVER_EXIT_OK,
    EXIT_RUNTIME_ERROR as SERVER_EXIT_RUNTIME, ServerFile, derive_branch_uid, run_server_from_path,
};
use gap_snapshot::diff::diff_snapshots;
use gap_store::audit::{
    AuditChain, AuditLog, AuditVerifyReport, SqliteAuditConfig, SqliteAuditLog, hex_encode_32,
};
use gap_store::tasks::sqlite::SqliteTaskStore;
use gap_store::tasks::{TaskQueryFilter, TaskStatus, TaskStore, TaskTransitionRequest};
use gap_store::{ContextMaintenance, PurgePolicy, SqliteConfig, SqliteContextStore};
use serde_json::{Map as JsonMap, Value, json};

use self::doctor_full::{DoctorOptions, run_doctor_full};

/// Successful execution (`0`).
pub const EXIT_OK: i32 = SERVER_EXIT_OK;
/// Runtime, I/O, storage, or ingestion execution failure (`1`).
pub const EXIT_RUNTIME_ERROR: i32 = SERVER_EXIT_RUNTIME;
/// CLI usage, config syntax, schema validation, or `doctor` failure (`2`).
pub const EXIT_CONFIG_ERROR: i32 = SERVER_EXIT_CONFIG;
/// Security, Cedar policy, SHA-256 integrity, or audit chain verification failure (`3`).
pub const EXIT_SECURITY_DENIED: i32 = 3;
/// Requested resource, task ID, model ID, or artifact not found (`4`).
pub const EXIT_NOT_FOUND: i32 = 4;

/// Top-level `gap` CLI parser covering every `OPS-044` command plus shell completions.
#[derive(Debug, Parser)]
#[command(
    name = "gap",
    version,
    about = "Graph Agent Protocol gateway and administrative CLI (OPS-044)",
    after_help = "Exit codes: 0=ok, 1=runtime error, 2=config/usage error, 3=policy/integrity error, 4=not found"
)]
pub struct FullCli {
    /// Emit machine-readable JSON output where supported (`OPS-044`).
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: FullCommand,
}

/// Complete `OPS-044` subcommand tree.
#[derive(Debug, Subcommand)]
pub enum FullCommand {
    /// Start the GAP gateway server (`OPS-044`, `OPS-001`, `RUN-090`).
    Serve(ServeCmdArgs),
    /// Scaffold a starter GAP project (`gap.toml`, OpenAPI spec, fixtures).
    Init(InitCmdArgs),
    /// Run full configuration, sandbox, egress, allow-list, vault, policy, and model checks.
    Doctor(DoctorCmdArgs),
    /// Inspect the `gap.toml` JSON Schema or validate a configuration file.
    Config(ConfigCmdArgs),
    /// Manage pinned S1 / embedding model artifacts (`SEC-102`).
    Models(ModelsCmdArgs),
    /// Review and act on schema/join/description ingestion proposals.
    Proposals {
        /// Arguments forwarded to the proposals CLI engine (`list`, `show`, `approve`, `deny`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect, diff, or roll back supergraph snapshots (`RUN-007`, `ING-052`).
    Snapshot(SnapshotCmdArgs),
    /// Validate and atomically hot-reload Cedar authorization policies (`SEC-020`).
    Policy(PolicyCmdArgs),
    /// Verify BLAKE3 hash chains and export W3C PROV-O audit logs (`SEC-092`, `SEC-093`).
    Audit(AuditCmdArgs),
    /// Verify W3C VC v2.0 execution receipts and export receipt signing public keys (`REC-010`).
    Receipt(receipt::ReceiptCmdArgs),
    /// Calibrate routing temperature and conformal abstention thresholds (`RTE-068`).
    Calibrate {
        /// Arguments forwarded to the calibration CLI engine.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run deterministic local micro-benchmarks and inspect benchmark workspace (`ADR-021`).
    Bench(BenchCmdArgs),
    /// Execute deterministic ingestion extraction pipelines (`ING-010`, `ING-070`).
    Ingest(IngestCmdArgs),
    /// Inspect and manage durable A2A tasks (`RUN-080`..`RUN-086`).
    Tasks(TasksCmdArgs),
    /// Hard-delete expired ephemeral and retention-past task context nodes (`ING-066`).
    Purge(PurgeCmdArgs),
    /// Execute a GraphQL GAP-QL document via local IPC, offline LAN, HTTPS, or `--no-daemon` (`OPS-053`).
    Exec(exec::ExecCmdArgs),
    /// List visible supergraph branches and operation counts (`OPS-053` wrapper).
    Ls(exec::LsCmdArgs),
    /// Search indexed branches and operations via `Query.__search` (`OPS-053` wrapper).
    Search(exec::SearchCmdArgs),
    /// Project GraphQL SDL / type schema via `__schema` or `__type` (`OPS-053` wrapper).
    Schema(exec::SchemaCmdArgs),
    /// Evaluate calibrated System-1 choices, scores, or Noul judgements via `Query.gap.decide` (`OPS-053`).
    Decide(exec::DecideCmdArgs),
    /// Manage local hub daemon, status probe, idle hibernation, and LAN peer pairing (`OPS-053`, `FED-024`).
    Hub(hub::HubCmdArgs),
    /// Generate shell completion scripts for `bash`, `zsh`, `fish`, or `powershell`.
    Completions(CompletionsCmdArgs),
}

/// Arguments for `gap serve`.
#[derive(Debug, Args)]
pub struct ServeCmdArgs {
    /// Path to `gap.toml`.
    #[arg(long, default_value = "gap.toml")]
    pub config: PathBuf,
    /// Serve MCP over newline-delimited stdio (`SEC-004`).
    #[arg(long)]
    pub stdio: bool,
    /// Validate configuration and OpenAPI documents without binding sockets.
    #[arg(long)]
    pub check_only: bool,
}

/// Arguments for `gap init`.
#[derive(Debug, Args)]
pub struct InitCmdArgs {
    /// Target workspace directory (defaults to `.`).
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Overwrite existing scaffold files (still refuses symlink escapes).
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `gap doctor`.
#[derive(Debug, Args)]
pub struct DoctorCmdArgs {
    /// Path to `gap.toml`.
    #[arg(long, default_value = "gap.toml")]
    pub config: PathBuf,
    /// Optional path to `models/manifest.toml`.
    #[arg(long)]
    pub models_manifest: Option<PathBuf>,
    /// Optional local model cache directory.
    #[arg(long)]
    pub models_cache: Option<PathBuf>,
}

/// Arguments for `gap config`.
#[derive(Debug, Args)]
pub struct ConfigCmdArgs {
    /// Config action (`schema` or `check`).
    #[command(subcommand)]
    pub sub: ConfigSubCmd,
}

/// Subcommands of `gap config`.
#[derive(Debug, Subcommand)]
pub enum ConfigSubCmd {
    /// Print the generated `gap.toml` JSON Schema.
    Schema {
        /// Optional file path to write the schema instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Validate `gap.toml`, env overrides, and referenced OpenAPI documents.
    Check {
        /// Path to `gap.toml`.
        #[arg(default_value = "gap.toml")]
        file: PathBuf,
    },
}

/// Arguments for `gap models`.
#[derive(Debug, Args)]
pub struct ModelsCmdArgs {
    /// Models action (`pull` or `verify`).
    #[command(subcommand)]
    pub sub: ModelsSubCmd,
}

/// Subcommands of `gap models`.
#[derive(Debug, Subcommand)]
pub enum ModelsSubCmd {
    /// Verify local cache or enforce fail-closed offline pull semantics (`SEC-102`).
    Pull {
        /// Path to `models/manifest.toml`.
        #[arg(long, default_value = "models/manifest.toml")]
        manifest: PathBuf,
        /// Local model cache directory.
        #[arg(long, default_value = ".gap/models")]
        cache: PathBuf,
        /// Optional specific model identifier; pulls/checks all entries when omitted.
        #[arg(long)]
        id: Option<String>,
        /// Fail closed without attempting network access.
        #[arg(long, default_value_t = true)]
        offline: bool,
    },
    /// Verify cached model artifact SHA-256 digests and sizes (`SEC-102`).
    Verify {
        /// Path to `models/manifest.toml`.
        #[arg(long, default_value = "models/manifest.toml")]
        manifest: PathBuf,
        /// Local model cache directory.
        #[arg(long, default_value = ".gap/models")]
        cache: PathBuf,
        /// Optional specific model identifier; verifies all entries when omitted.
        #[arg(long)]
        id: Option<String>,
    },
}

/// Arguments for `gap snapshot`.
#[derive(Debug, Args)]
pub struct SnapshotCmdArgs {
    /// Snapshot action (`show`, `diff`, or `rollback`).
    #[command(subcommand)]
    pub sub: SnapshotSubCmd,
}

/// Subcommands of `gap snapshot`.
#[derive(Debug, Subcommand)]
pub enum SnapshotSubCmd {
    /// Summarize branches and operations derived from `gap.toml` or a snapshot JSON file.
    Show {
        /// Path to `gap.toml` or snapshot JSON descriptor.
        #[arg(long, default_value = "gap.toml")]
        config: PathBuf,
    },
    /// Diff two `gap.toml` configs or snapshot JSON descriptors (`ING-052`, `RUN-009`).
    Diff {
        /// Before `gap.toml` or snapshot JSON descriptor path.
        #[arg(long)]
        before: PathBuf,
        /// After `gap.toml` or snapshot JSON descriptor path.
        #[arg(long)]
        after: PathBuf,
    },
    /// Roll back an active snapshot ring to `to` generation and mark `before` bad (`RUN-007`).
    Rollback {
        /// Retained target generation to restore.
        #[arg(long)]
        to: u64,
        /// Faulty generation to quarantine/mark bad (defaults to `to + 1`).
        #[arg(long)]
        before: Option<u64>,
        /// Operator reason recorded on the rollback audit entry.
        #[arg(long, default_value = "operator CLI rollback")]
        reason: String,
        /// Allow rolling back to a generation previously marked bad.
        #[arg(long)]
        force: bool,
    },
}

/// Arguments for `gap policy`.
#[derive(Debug, Args)]
pub struct PolicyCmdArgs {
    /// Policy action (`check` or `reload`).
    #[command(subcommand)]
    pub sub: PolicySubCmd,
}

/// Subcommands of `gap policy`.
#[derive(Debug, Subcommand)]
pub enum PolicySubCmd {
    /// Compile and validate Cedar schema + policy files (`SEC-020`).
    Check {
        /// Policy directory containing `schema.cedarschema` and `*.cedar` files.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Explicit `.cedarschema` file path.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Explicit `.cedar` policy files (uses built-in defaults if empty and no `--dir`).
        #[arg(long)]
        policy: Vec<PathBuf>,
    },
    /// Compile and atomically publish Cedar policies into `PolicyStore` (`SEC-020`, `INV-02`).
    Reload {
        /// Policy directory containing `schema.cedarschema` and `*.cedar` files.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Explicit `.cedarschema` file path.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Explicit `.cedar` policy files (uses built-in defaults if empty and no `--dir`).
        #[arg(long)]
        policy: Vec<PathBuf>,
    },
}

/// Arguments for `gap audit`.
#[derive(Debug, Args)]
pub struct AuditCmdArgs {
    /// Audit action (`verify` or `export`).
    #[command(subcommand)]
    pub sub: AuditSubCmd,
}

/// Subcommands of `gap audit`.
#[derive(Debug, Subcommand)]
pub enum AuditSubCmd {
    /// Recompute BLAKE3 hash chains and report first integrity break if any (`SEC-092`).
    Verify {
        /// Path to SQLite audit database.
        #[arg(long, default_value = ".gap/audit.db")]
        db: PathBuf,
        /// Chain selector: `system` or `tenant:<id>`.
        #[arg(long, default_value = "system")]
        chain: String,
        /// Restrict verification to last N records (`None` = full chain).
        #[arg(long)]
        last_n: Option<u64>,
        /// Verify every stored chain (`system` + all tenant chains).
        #[arg(long)]
        nightly: bool,
    },
    /// Export hash-chained audit records as W3C `PROV-O` JSON-LD or JSON (`SEC-093`).
    Export {
        /// Path to SQLite audit database.
        #[arg(long, default_value = ".gap/audit.db")]
        db: PathBuf,
        /// Chain selector: `system` or `tenant:<id>`.
        #[arg(long, default_value = "system")]
        chain: String,
        /// Export format (`prov-jsonld` or `json`).
        #[arg(long, default_value = "prov-jsonld")]
        format: AuditExportFormat,
        /// Starting sequence number (1-based).
        #[arg(long, default_value_t = 1)]
        from_seq: u64,
        /// Maximum records to export.
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        /// Optional output file path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Supported export formats for `gap audit export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditExportFormat {
    /// W3C PROV-O JSON-LD (`SEC-093`).
    #[value(name = "prov-jsonld")]
    ProvJsonLd,
    /// Structured JSON record array.
    Json,
}

/// Arguments for `gap bench`.
#[derive(Debug, Args)]
pub struct BenchCmdArgs {
    /// Benchmark suite to exercise locally (`extract`, `diff`, `all`).
    #[arg(long, default_value = "all")]
    pub suite: String,
    /// Iterations per micro-benchmark.
    #[arg(long, default_value_t = 10)]
    pub iterations: usize,
    /// Optional output directory to write `cli-microbench.json`.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Arguments for `gap ingest`.
#[derive(Debug, Args)]
pub struct IngestCmdArgs {
    /// Ingestion action (`run` or `once`).
    #[command(subcommand)]
    pub sub: IngestSubCmd,
}

/// Supported SQL dialect overrides for `gap ingest prisma` (`GQLX-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PrismaDialectArg {
    /// SQLite 3.x (`"sqlite"`).
    Sqlite,
    /// PostgreSQL 12+ (`"postgres"`).
    Postgres,
}

impl From<PrismaDialectArg> for PrismaSqlDialect {
    fn from(value: PrismaDialectArg) -> Self {
        match value {
            PrismaDialectArg::Sqlite => Self::Sqlite,
            PrismaDialectArg::Postgres => Self::Postgres,
        }
    }
}

/// CLI arguments for `gap ingest prisma --schema <PATH>` (`GQLX-008`).
#[derive(Debug, Clone, Args)]
pub struct PrismaIngestArgs {
    /// Path to a Prisma Schema Language (`.prisma`) file (`GQLX-008`).
    #[arg(long)]
    pub schema: PathBuf,
    /// Optional target GAP branch slug (`[a-z][a-z0-9_-]*`).
    #[arg(long)]
    pub branch: Option<String>,
    /// Optional tenant identifier scoping extracted operations (`tenant_id`).
    #[arg(long)]
    pub tenant: Option<String>,
    /// Optional SQL dialect override (`sqlite` or `postgres`).
    #[arg(long, value_enum)]
    pub dialect: Option<PrismaDialectArg>,
}

/// Subcommands of `gap ingest`.
#[derive(Debug, Subcommand)]
pub enum IngestSubCmd {
    /// Run ingestion worker pool once across configured OpenAPI branches.
    Run {
        /// Path to `gap.toml`.
        #[arg(long, default_value = "gap.toml")]
        config: PathBuf,
        /// Tenant identifier scoping worker concurrency (`ING-071`).
        #[arg(long, default_value = "default")]
        tenant: String,
    },
    /// Execute a single deterministic extraction pass over `--spec` or `gap.toml`.
    Once {
        /// Path to `gap.toml` (used if `--spec` omitted).
        #[arg(long, default_value = "gap.toml")]
        config: PathBuf,
        /// Optional direct OpenAPI JSON spec file path.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Tenant identifier scoping worker isolation (`ING-070`).
        #[arg(long, default_value = "default")]
        tenant: String,
    },
    /// Extract a pure-Rust Prisma PSL schema into `SqlConfig` tables and FK `CandidateJoin`s (`GQLX-008`).
    Prisma(PrismaIngestArgs),
}

/// Arguments for `gap tasks`.
#[derive(Debug, Args)]
pub struct TasksCmdArgs {
    /// Tasks action (`list`, `show`, or `cancel`).
    #[command(subcommand)]
    pub sub: TasksSubCmd,
}

/// Subcommands of `gap tasks`.
#[derive(Debug, Subcommand)]
pub enum TasksSubCmd {
    /// List persisted tasks for `tenant` (`RUN-080`).
    List {
        /// SQLite task database path.
        #[arg(long, default_value = ".gap/tasks.db")]
        db: PathBuf,
        /// Tenant identifier (`INV-09`).
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Optional status filter (`SUBMITTED`, `WORKING`, `COMPLETED`, `CANCELED`, etc.).
        #[arg(long)]
        status: Option<String>,
        /// Maximum tasks returned.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Inspect a single persisted task and its sequence events (`RUN-080`).
    Show {
        /// UUIDv7 task ID.
        id: String,
        /// SQLite task database path.
        #[arg(long, default_value = ".gap/tasks.db")]
        db: PathBuf,
        /// Tenant identifier (`INV-09`).
        #[arg(long, default_value = "default")]
        tenant: String,
    },
    /// Transition a non-terminal task to `CANCELED` (`RUN-084`).
    Cancel {
        /// UUIDv7 task ID.
        id: String,
        /// SQLite task database path.
        #[arg(long, default_value = ".gap/tasks.db")]
        db: PathBuf,
        /// Tenant identifier (`INV-09`).
        #[arg(long, default_value = "default")]
        tenant: String,
        /// Operator cancellation reason recorded in event payload.
        #[arg(long, default_value = "canceled by operator CLI")]
        reason: String,
    },
}

/// Arguments for `gap purge`.
#[derive(Debug, Args)]
pub struct PurgeCmdArgs {
    /// SQLite context store database path.
    #[arg(long, default_value = ".gap/state.db")]
    pub db: PathBuf,
    /// Minimum retention age in seconds before tombstoned `Task` nodes are purged (`ING-066`).
    #[arg(long, default_value_t = 7 * 86_400)]
    pub retention_secs: u64,
}

/// Arguments for `gap completions`.
#[derive(Debug, Args)]
pub struct CompletionsCmdArgs {
    /// Target shell for completion script generation.
    pub shell: ShellKind,
}

/// Shells supported by `gap completions` (`OPS-044`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellKind {
    /// GNU Bash completions.
    Bash,
    /// Zsh `compdef` script.
    Zsh,
    /// Fish `complete` definitions.
    Fish,
    /// PowerShell `Register-ArgumentCompleter` script.
    #[value(name = "powershell")]
    PowerShell,
}

/// Executes the `OPS-044` CLI using process arguments and stdio.
pub async fn run_from_env() -> i32 {
    let mut out = io::stdout();
    let mut err = io::stderr();
    run_with_io(std::env::args_os(), &mut out, &mut err).await
}

/// Parses `args` and executes the matching `OPS-044` command against `stdout` and `stderr`.
pub async fn run_with_io<I, T>(args: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let parsed = match FullCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = write!(stdout, "{err}");
                    return EXIT_OK;
                }
                _ => {
                    let _ = write!(stderr, "{err}");
                    return EXIT_CONFIG_ERROR;
                }
            }
        }
    };

    let json_mode = parsed.json;
    match parsed.command {
        FullCommand::Serve(cmd) => Box::pin(handle_serve(cmd, json_mode, stdout, stderr)).await,
        FullCommand::Init(cmd) => handle_init(cmd, json_mode, stdout, stderr),
        FullCommand::Doctor(cmd) => {
            let mut opts = DoctorOptions::new(cmd.config);
            opts.models_manifest = cmd.models_manifest;
            opts.models_cache = cmd.models_cache;
            opts.json = json_mode;
            run_doctor_full(&opts, stdout, stderr)
        }
        FullCommand::Config(cmd) => handle_config(cmd, json_mode, stdout, stderr),
        FullCommand::Models(cmd) => handle_models(cmd, json_mode, stdout, stderr),
        FullCommand::Proposals { args } => {
            let mut forwarded = Vec::with_capacity(args.len() + usize::from(json_mode) + 1);
            forwarded.push("gap-proposals".to_owned());
            if json_mode && !args.iter().any(|a| a == "--json") {
                forwarded.push("--json".to_owned());
            }
            forwarded.extend(args);
            i32::from(crate::proposals::run_proposals_cli(
                forwarded, stdout, stderr,
            ))
        }
        FullCommand::Snapshot(cmd) => handle_snapshot(cmd, json_mode, stdout, stderr),
        FullCommand::Policy(cmd) => handle_policy(cmd, json_mode, stdout, stderr),
        FullCommand::Audit(cmd) => handle_audit(cmd, json_mode, stdout, stderr),
        FullCommand::Receipt(cmd) => receipt::handle_receipt(cmd, json_mode, stdout, stderr),
        FullCommand::Calibrate { args } => {
            let mut out_buf = Vec::new();
            let mut err_buf = Vec::new();
            let code = i32::from(crate::calibrate::run_calibrate_with_io(
                &args,
                &mut out_buf,
                &mut err_buf,
            ));
            let _ = stdout.write_all(&out_buf);
            let _ = stderr.write_all(&err_buf);
            code
        }
        FullCommand::Bench(cmd) => handle_bench(cmd, json_mode, stdout, stderr),
        FullCommand::Ingest(cmd) => Box::pin(handle_ingest(cmd, json_mode, stdout, stderr)).await,
        FullCommand::Tasks(cmd) => handle_tasks(cmd, json_mode, stdout, stderr),
        FullCommand::Purge(cmd) => handle_purge(cmd, json_mode, stdout, stderr),
        FullCommand::Exec(cmd) => Box::pin(exec::handle_exec(cmd, json_mode, stdout, stderr)).await,
        FullCommand::Ls(cmd) => Box::pin(exec::handle_ls(cmd, json_mode, stdout, stderr)).await,
        FullCommand::Search(cmd) => {
            Box::pin(exec::handle_search(cmd, json_mode, stdout, stderr)).await
        }
        FullCommand::Schema(cmd) => {
            Box::pin(exec::handle_schema(cmd, json_mode, stdout, stderr)).await
        }
        FullCommand::Decide(cmd) => {
            Box::pin(exec::handle_decide(cmd, json_mode, stdout, stderr)).await
        }
        FullCommand::Hub(cmd) => Box::pin(hub::handle_hub(cmd, json_mode, stdout, stderr)).await,
        FullCommand::Completions(cmd) => handle_completions(cmd, json_mode, stdout, stderr),
    }
}

fn emit_json(stdout: &mut dyn Write, stderr: &mut dyn Write, value: &Value) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            let _ = writeln!(stdout, "{text}");
            EXIT_OK
        }
        Err(err) => {
            let _ = writeln!(stderr, "error: failed to serialize JSON output: {err}");
            EXIT_RUNTIME_ERROR
        }
    }
}

fn emit_err(stderr: &mut dyn Write, json_mode: bool, code: i32, msg: &str) -> i32 {
    if json_mode {
        let payload = json!({
            "ok": false,
            "exit_code": code,
            "error": msg,
        });
        let _ = writeln!(stderr, "{payload}");
    } else {
        let _ = writeln!(stderr, "error: {msg}");
    }
    code
}

async fn handle_serve(
    cmd: ServeCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if cmd.check_only {
        match ServerFile::load(&cmd.config) {
            Ok(sf) => {
                if json_mode {
                    emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "ok": true,
                            "check_only": true,
                            "config_path": sf.config_path().display().to_string(),
                            "branches": sf.config().branches.len(),
                            "profile": format!("{:?}", sf.config().profile),
                        }),
                    )
                } else {
                    let _ = writeln!(
                        stdout,
                        "ok: `{}` ready ({} branches)",
                        sf.config_path().display(),
                        sf.config().branches.len()
                    );
                    EXIT_OK
                }
            }
            Err(err) => emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        }
    } else {
        run_server_from_path(&cmd.config, cmd.stdio).await
    }
}

fn handle_init(
    cmd: InitCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if !json_mode {
        return crate::init::run_init(&cmd.dir, cmd.force, stdout, stderr);
    }
    let mut text_out = Vec::new();
    let mut text_err = Vec::new();
    let code = crate::init::run_init(&cmd.dir, cmd.force, &mut text_out, &mut text_err);
    if code == EXIT_OK {
        emit_json(
            stdout,
            stderr,
            &json!({
                "ok": true,
                "dir": cmd.dir.display().to_string(),
                "force": cmd.force,
                "message": String::from_utf8_lossy(&text_out).trim(),
            }),
        )
    } else {
        emit_err(
            stderr,
            true,
            code,
            String::from_utf8_lossy(&text_err).trim(),
        )
    }
}

fn handle_config(
    cmd: ConfigCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        ConfigSubCmd::Schema { out } => match GapConfig::json_schema_pretty() {
            Ok(schema) => {
                if let Some(dest) = out {
                    if let Some(parent) = dest.parent()
                        && !parent.as_os_str().is_empty()
                        && let Err(err) = fs::create_dir_all(parent)
                    {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &format!("failed creating `{}`: {err}", parent.display()),
                        );
                    }
                    if let Err(err) = fs::write(&dest, &schema) {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &format!("failed writing `{}`: {err}", dest.display()),
                        );
                    }
                    if json_mode {
                        emit_json(
                            stdout,
                            stderr,
                            &json!({ "ok": true, "path": dest.display().to_string(), "bytes": schema.len() }),
                        )
                    } else {
                        let _ = writeln!(
                            stdout,
                            "wrote schema to `{}` ({} bytes)",
                            dest.display(),
                            schema.len()
                        );
                        EXIT_OK
                    }
                } else {
                    let _ = write!(stdout, "{schema}");
                    EXIT_OK
                }
            }
            Err(err) => emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
        },
        ConfigSubCmd::Check { file } => match ServerFile::load(&file) {
            Ok(sf) => {
                if json_mode {
                    emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "ok": true,
                            "path": sf.config_path().display().to_string(),
                            "profile": format!("{:?}", sf.config().profile),
                            "branches": sf.config().branches.len(),
                        }),
                    )
                } else {
                    let _ = writeln!(
                        stdout,
                        "ok: `{}` valid ({} branches)",
                        sf.config_path().display(),
                        sf.config().branches.len()
                    );
                    EXIT_OK
                }
            }
            Err(err) => emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        },
    }
}

fn handle_models(
    cmd: ModelsCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (manifest_path, cache_dir, target_id, is_pull, offline) = match cmd.sub {
        ModelsSubCmd::Pull {
            manifest,
            cache,
            id,
            offline,
        } => (manifest, cache, id, true, offline),
        ModelsSubCmd::Verify {
            manifest,
            cache,
            id,
        } => (manifest, cache, id, false, true),
    };

    if !manifest_path.is_file() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_NOT_FOUND,
            &format!("model manifest `{}` not found", manifest_path.display()),
        );
    }

    let manifest = match ModelManifest::load_from_path(&manifest_path) {
        Ok(m) => m,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
    };

    let manager = ModelManager::new(manifest.clone(), &cache_dir, offline);
    let ids: Vec<String> = match target_id {
        Some(ref id) => {
            if manifest.get(id).is_none() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("model `{id}` not listed in `{}`", manifest_path.display()),
                );
            }
            vec![id.clone()]
        }
        None => manifest.entries().iter().map(|m| m.id.clone()).collect(),
    };

    let mut results = Vec::with_capacity(ids.len());
    let mut failed = false;
    for id in &ids {
        let outcome = if is_pull {
            manager.pull_offline_only(id)
        } else {
            manager.verify(id)
        };
        match outcome {
            Ok(path) => results.push(json!({
                "id": id,
                "verified": true,
                "path": path.display().to_string(),
            })),
            Err(err) => {
                failed = true;
                results.push(json!({
                    "id": id,
                    "verified": false,
                    "error": err.to_string(),
                }));
            }
        }
    }

    if json_mode {
        let _ = emit_json(
            stdout,
            stderr,
            &json!({
                "ok": !failed,
                "action": if is_pull { "pull" } else { "verify" },
                "offline": offline,
                "cache_dir": cache_dir.display().to_string(),
                "models": results,
            }),
        );
    } else {
        for item in &results {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            if item.get("verified").and_then(Value::as_bool) == Some(true) {
                let p = item.get("path").and_then(Value::as_str).unwrap_or("");
                let _ = writeln!(stdout, "[ok] {id}: verified ({p})");
            } else {
                let msg = item
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unverified");
                let _ = writeln!(stderr, "[fail] {id}: {msg}");
            }
        }
    }

    if failed {
        EXIT_SECURITY_DENIED
    } else {
        EXIT_OK
    }
}

const MAX_CLI_INPUT_BYTES: u64 = 64 * 1024 * 1024;

fn read_bounded_cli_file(path: &Path, label: &str) -> Result<Vec<u8>, (i32, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            EXIT_NOT_FOUND
        } else {
            EXIT_CONFIG_ERROR
        };
        (
            code,
            format!("failed inspecting {label} `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err((
            EXIT_CONFIG_ERROR,
            format!(
                "{label} `{}` must be a regular non-symlink file",
                path.display()
            ),
        ));
    }
    if meta.len() > MAX_CLI_INPUT_BYTES {
        return Err((
            EXIT_CONFIG_ERROR,
            format!(
                "{label} `{}` exceeds maximum allowed input size ({MAX_CLI_INPUT_BYTES} bytes)",
                path.display()
            ),
        ));
    }
    fs::read(path).map_err(|e| {
        (
            EXIT_RUNTIME_ERROR,
            format!("failed reading {label} `{}`: {e}", path.display()),
        )
    })
}

fn load_snapshot_from_path(path: &Path) -> Result<Snapshot, (i32, String)> {
    if !path.is_file() {
        return Err((
            EXIT_NOT_FOUND,
            format!("snapshot/config file `{}` not found", path.display()),
        ));
    }

    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        let raw_bytes = read_bounded_cli_file(path, "snapshot JSON file")?;
        let raw = String::from_utf8(raw_bytes).map_err(|e| {
            (
                EXIT_CONFIG_ERROR,
                format!("snapshot JSON `{}` is not valid UTF-8: {e}", path.display()),
            )
        })?;
        let val: Value = serde_json::from_str(&raw).map_err(|e| {
            (
                EXIT_CONFIG_ERROR,
                format!("invalid JSON in `{}`: {e}", path.display()),
            )
        })?;
        return snapshot_from_json_descriptor(&val).map_err(|msg| (EXIT_CONFIG_ERROR, msg));
    }

    let sf = ServerFile::load(path).map_err(|e| {
        (
            EXIT_CONFIG_ERROR,
            format!("failed loading config `{}`: {e}", path.display()),
        )
    })?;
    let mut snap = Snapshot::empty(1);
    let extractor = OpenApiExtractor::new();
    let limits = ExtractLimits::default();
    for branch in &sf.config().branches {
        let uid = branch.uid.unwrap_or_else(|| derive_branch_uid(&branch.id));
        let mut ops = Vec::new();
        let (protocol, uri, transport, spec_hash) = match branch.protocol {
            BranchProtocol::Openapi => {
                let mut h = [0u8; 32];
                let mut url = String::new();
                if let Some(ref oa) = branch.openapi {
                    url.clone_from(&oa.base_url);
                    if let Some(bytes) = sf.openapi_document(&branch.id) {
                        h = gap_sec::authn::crypto::blake3_hash(bytes);
                        if let Ok(handle) =
                            SourceHandle::new(Protocol::Rest, &oa.spec, bytes.to_vec(), &limits)
                            && let Ok(cisg) = extractor.extract(&handle, &limits)
                        {
                            for op in &cisg.operations {
                                if let Ok(op_id) = OperationId::from_parts(&branch.id, &op.name) {
                                    ops.push(Arc::new(OperationDescriptor {
                                        id: op_id,
                                        group: GroupId::from_bytes([0x11; 16]),
                                        kind: op.kind,
                                        side_effect: SideEffect {
                                            level: op.side_effect,
                                            verified: true,
                                            requires_approval: op.side_effect
                                                == SideEffectLevel::Irreversible,
                                        },
                                        idempotent: op.side_effect == SideEffectLevel::None,
                                        cost: CostHint::default(),
                                        desc_hash: [0u8; 32],
                                        sdl: Arc::from(format!("{}(): JSON", op.name)),
                                        examples: Vec::new(),
                                    }));
                                }
                            }
                        }
                    }
                }
                (Protocol::Rest, url, "http".to_owned(), h)
            }
            BranchProtocol::Mcp => {
                let (url, tr) = match &branch.mcp {
                    Some(m) => (
                        m.url
                            .clone()
                            .or_else(|| m.command.clone())
                            .unwrap_or_default(),
                        format!("{:?}", m.transport).to_ascii_lowercase(),
                    ),
                    None => (String::new(), "http".to_owned()),
                };
                (Protocol::Mcp, url, tr, [0u8; 32])
            }
            BranchProtocol::A2a => (
                Protocol::A2a,
                branch
                    .a2a
                    .as_ref()
                    .map_or_else(String::new, |a| a.url.clone()),
                "http".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Vector => (
                Protocol::Custom,
                branch
                    .vector
                    .as_ref()
                    .map_or_else(String::new, |v| v.endpoint.clone()),
                "vector".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Peer => (
                Protocol::Custom,
                branch
                    .peer
                    .as_ref()
                    .map_or_else(String::new, |p| p.endpoint.clone()),
                branch.peer.as_ref().map_or_else(
                    || "grpc".to_owned(),
                    |p| format!("{:?}", p.transport).to_ascii_lowercase(),
                ),
                [0u8; 32],
            ),
            BranchProtocol::Graphql => (
                Protocol::Graphql,
                branch
                    .graphql
                    .as_ref()
                    .map_or_else(String::new, |g| g.endpoint.clone()),
                "http".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Sql => (
                Protocol::Sql,
                branch
                    .sql
                    .as_ref()
                    .map_or_else(String::new, |s| s.dsn.clone()),
                branch.sql.as_ref().map_or_else(
                    || "sqlite".to_owned(),
                    |s| format!("{:?}", s.dialect).to_ascii_lowercase(),
                ),
                [0u8; 32],
            ),
            BranchProtocol::Grpc => (
                Protocol::Grpc,
                branch
                    .grpc
                    .as_ref()
                    .map_or_else(String::new, |g| g.endpoint.clone()),
                "grpc".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Cli => (
                Protocol::Cli,
                branch
                    .cli
                    .as_ref()
                    .map_or_else(String::new, |c| c.command.clone()),
                "stdio".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Code => (
                Protocol::CodeGraph,
                branch
                    .code
                    .as_ref()
                    .map_or_else(String::new, |c| c.root_dir.clone()),
                "local".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Ndc => (
                Protocol::Custom,
                branch
                    .ndc
                    .as_ref()
                    .map_or_else(String::new, |n| n.endpoint.clone()),
                "ndc".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Olap => (
                Protocol::Custom,
                branch
                    .olap
                    .as_ref()
                    .map_or_else(String::new, |o| o.endpoint.clone()),
                "olap".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Surreal => (
                Protocol::Custom,
                branch
                    .surreal
                    .as_ref()
                    .map_or_else(String::new, |s| s.endpoint.clone()),
                "surreal".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Browser => (
                Protocol::Custom,
                branch
                    .browser
                    .as_ref()
                    .map_or_else(String::new, |b| b.cdp_endpoint.clone()),
                "browser".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Computer => (
                Protocol::Custom,
                branch
                    .computer
                    .as_ref()
                    .and_then(|c| c.sandbox_endpoint.clone())
                    .unwrap_or_default(),
                "computer".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Lsp => (
                Protocol::Custom,
                branch
                    .lsp
                    .as_ref()
                    .map_or_else(String::new, |l| l.root_dir.clone()),
                "lsp".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Docs => (
                Protocol::Custom,
                branch
                    .docs
                    .as_ref()
                    .map_or_else(String::new, |d| d.root_dir.clone()),
                "docs".to_owned(),
                [0u8; 32],
            ),
            BranchProtocol::Media => (
                Protocol::Custom,
                branch
                    .media
                    .as_ref()
                    .map_or_else(String::new, |m| m.workspace_dir.clone()),
                "media".to_owned(),
                [0u8; 32],
            ),
        };

        let desc = Arc::new(BranchDescriptor {
            uid,
            id: branch.id.clone(),
            protocol,
            trust: branch.trust_tier(),
            endpoint: Endpoint { uri, transport },
            spec_hash,
            pinned_desc_hash: [0u8; 32],
            capabilities: Capabilities::default(),
            limits: BranchLimits::default(),
            synopsis: branch.id.as_str().to_owned(),
            operations: ops,
            status: BranchStatus::Active,
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            subgraph_query: false,
        });
        snap.branches.insert(uid, desc);
    }
    Ok(snap)
}

fn snapshot_from_json_descriptor(val: &Value) -> Result<Snapshot, String> {
    let generation = val.get("generation").and_then(Value::as_u64).unwrap_or(0);
    let mut snap = Snapshot::empty(generation);
    let Some(branches) = val.get("branches").and_then(Value::as_array) else {
        return Ok(snap);
    };
    for br_val in branches {
        let id_str = br_val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "branch entry missing `id` string".to_owned())?;
        let branch_id = BranchId::new(id_str).map_err(|e| e.to_string())?;
        let uid = derive_branch_uid(&branch_id);
        let protocol = match br_val.get("protocol").and_then(Value::as_str) {
            Some("MCP") => Protocol::Mcp,
            Some("GRPC") => Protocol::Grpc,
            Some("SQL") => Protocol::Sql,
            _ => Protocol::Rest,
        };
        let trust = match br_val.get("trust").and_then(Value::as_str) {
            Some("T0") => TrustTier::T0,
            Some("T2") => TrustTier::T2,
            _ => TrustTier::T1,
        };
        let status = match br_val.get("status").and_then(Value::as_str) {
            Some("DRIFT") => BranchStatus::Drift,
            Some("QUARANTINED") => BranchStatus::Quarantined,
            Some("DISABLED") => BranchStatus::Disabled,
            _ => BranchStatus::Active,
        };
        let spec_str = br_val
            .get("spec_hash")
            .and_then(Value::as_str)
            .unwrap_or(id_str);
        let spec_hash = gap_sec::authn::crypto::blake3_hash(spec_str.as_bytes());

        let mut operations = Vec::new();
        if let Some(op_arr) = br_val.get("operations").and_then(Value::as_array) {
            for op_val in op_arr {
                let op_name = op_val
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "operation entry missing `name`".to_owned())?;
                let op_id =
                    OperationId::from_parts(&branch_id, op_name).map_err(|e| e.to_string())?;
                let sdl = op_val
                    .get("sdl")
                    .and_then(Value::as_str)
                    .unwrap_or("op: String");
                let side_effect = match op_val.get("side_effect").and_then(Value::as_str) {
                    Some("REVERSIBLE") => SideEffectLevel::Reversible,
                    Some("IRREVERSIBLE") => SideEffectLevel::Irreversible,
                    Some("UNKNOWN") => SideEffectLevel::Unknown,
                    _ => SideEffectLevel::None,
                };
                let desc_seed = op_val
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or(sdl);
                operations.push(Arc::new(OperationDescriptor {
                    id: op_id,
                    group: GroupId::from_bytes([0x22; 16]),
                    kind: OpKind::Query,
                    side_effect: SideEffect {
                        level: side_effect,
                        verified: true,
                        requires_approval: side_effect == SideEffectLevel::Irreversible,
                    },
                    idempotent: side_effect == SideEffectLevel::None,
                    cost: CostHint::default(),
                    desc_hash: gap_sec::authn::crypto::blake3_hash(desc_seed.as_bytes()),
                    sdl: Arc::from(sdl.to_owned()),
                    examples: Vec::new(),
                }));
            }
        }

        let desc = Arc::new(BranchDescriptor {
            uid,
            id: branch_id,
            protocol,
            trust,
            endpoint: Endpoint {
                uri: br_val
                    .get("uri")
                    .and_then(Value::as_str)
                    .unwrap_or("https://localhost")
                    .to_owned(),
                transport: "http".to_owned(),
            },
            spec_hash,
            pinned_desc_hash: spec_hash,
            capabilities: Capabilities::default(),
            limits: BranchLimits::default(),
            synopsis: id_str.to_owned(),
            operations,
            status,
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            subgraph_query: false,
        });
        snap.branches.insert(uid, desc);
    }
    Ok(snap)
}

fn handle_snapshot(
    cmd: SnapshotCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        SnapshotSubCmd::Show { config } => match load_snapshot_from_path(&config) {
            Ok(snap) => {
                let op_count: usize = snap.branches.values().map(|b| b.operations.len()).sum();
                if json_mode {
                    let branches: Vec<Value> = snap
                        .branches
                        .values()
                        .map(|b| {
                            json!({
                                "id": b.id.as_str(),
                                "uid": b.uid.to_string(),
                                "protocol": format!("{:?}", b.protocol),
                                "trust": format!("{:?}", b.trust),
                                "status": format!("{:?}", b.status),
                                "operations": b.operations.len(),
                            })
                        })
                        .collect();
                    emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "generation": snap.generation,
                            "format_version": snap.format_version,
                            "tenant_id": snap.tenant_id.as_str(),
                            "branch_count": snap.branches.len(),
                            "operation_count": op_count,
                            "policy_version": snap.policy_version,
                            "branches": branches,
                        }),
                    )
                } else {
                    let _ = writeln!(
                        stdout,
                        "snapshot g{} format=v{} tenant={} branches={} operations={}",
                        snap.generation,
                        snap.format_version,
                        snap.tenant_id.as_str(),
                        snap.branches.len(),
                        op_count
                    );
                    for b in snap.branches.values() {
                        let _ = writeln!(
                            stdout,
                            "  branch {} ({:?}, {:?}, {} ops)",
                            b.id.as_str(),
                            b.protocol,
                            b.trust,
                            b.operations.len()
                        );
                    }
                    EXIT_OK
                }
            }
            Err((code, msg)) => emit_err(stderr, json_mode, code, &msg),
        },
        SnapshotSubCmd::Diff { before, after } => {
            let before_snap = match load_snapshot_from_path(&before) {
                Ok(s) => s,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            let after_snap = match load_snapshot_from_path(&after) {
                Ok(s) => s,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            let diff = diff_snapshots(&before_snap, &after_snap);
            if json_mode {
                emit_json(stdout, stderr, &diff.to_json_value())
            } else {
                let _ = write!(stdout, "{}", diff.render_text());
                EXIT_OK
            }
        }
        SnapshotSubCmd::Rollback {
            to,
            before,
            reason: _,
            force: _,
        } => {
            let bad_gen = before.unwrap_or_else(|| to.saturating_add(1));
            emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!(
                    "offline snapshot rollback (to=g{to}, before=g{bad_gen}) is not supported without a live gateway admin endpoint; refusing no-op rollback"
                ),
            )
        }
    }
}

fn load_compiled_policy_from_args(
    dir: Option<PathBuf>,
    schema: Option<PathBuf>,
    policies: Vec<PathBuf>,
) -> Result<CompiledPolicySet, (i32, String)> {
    if let Some(dir_path) = dir {
        if !dir_path.is_dir() {
            return Err((
                EXIT_NOT_FOUND,
                format!("policy directory `{}` not found", dir_path.display()),
            ));
        }
        let schema_path = schema.unwrap_or_else(|| dir_path.join("schema.cedarschema"));
        if !schema_path.is_file() {
            return Err((
                EXIT_NOT_FOUND,
                format!("schema file `{}` not found", schema_path.display()),
            ));
        }
        let schema_src = fs::read_to_string(&schema_path).map_err(|e| {
            (
                EXIT_RUNTIME_ERROR,
                format!("failed reading `{}`: {e}", schema_path.display()),
            )
        })?;
        let mut policy_files = policies;
        if policy_files.is_empty() {
            let entries = fs::read_dir(&dir_path).map_err(|e| {
                (
                    EXIT_RUNTIME_ERROR,
                    format!("failed reading `{}`: {e}", dir_path.display()),
                )
            })?;
            for ent in entries.filter_map(Result::ok) {
                let p = ent.path();
                if p.extension().is_some_and(|ext| ext == "cedar") {
                    policy_files.push(p);
                }
            }
            policy_files.sort();
        }
        let mut policy_srcs = Vec::with_capacity(policy_files.len());
        for p in &policy_files {
            if !p.is_file() {
                return Err((
                    EXIT_NOT_FOUND,
                    format!("policy file `{}` not found", p.display()),
                ));
            }
            policy_srcs.push(fs::read_to_string(p).map_err(|e| {
                (
                    EXIT_RUNTIME_ERROR,
                    format!("failed reading `{}`: {e}", p.display()),
                )
            })?);
        }
        let refs: Vec<&str> = policy_srcs.iter().map(String::as_str).collect();
        CompiledPolicySet::compile(&schema_src, &refs)
            .map_err(|e| (EXIT_SECURITY_DENIED, e.to_string()))
    } else if let Some(schema_path) = schema {
        if !schema_path.is_file() {
            return Err((
                EXIT_NOT_FOUND,
                format!("schema file `{}` not found", schema_path.display()),
            ));
        }
        let schema_src = fs::read_to_string(&schema_path).map_err(|e| {
            (
                EXIT_RUNTIME_ERROR,
                format!("failed reading `{}`: {e}", schema_path.display()),
            )
        })?;
        let mut policy_srcs = Vec::with_capacity(policies.len());
        for p in &policies {
            if !p.is_file() {
                return Err((
                    EXIT_NOT_FOUND,
                    format!("policy file `{}` not found", p.display()),
                ));
            }
            policy_srcs.push(fs::read_to_string(p).map_err(|e| {
                (
                    EXIT_RUNTIME_ERROR,
                    format!("failed reading `{}`: {e}", p.display()),
                )
            })?);
        }
        let refs: Vec<&str> = policy_srcs.iter().map(String::as_str).collect();
        CompiledPolicySet::compile(&schema_src, &refs)
            .map_err(|e| (EXIT_SECURITY_DENIED, e.to_string()))
    } else {
        CompiledPolicySet::default_builtin().map_err(|e| (EXIT_SECURITY_DENIED, e.to_string()))
    }
}

fn handle_policy(
    cmd: PolicyCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        PolicySubCmd::Check {
            dir,
            schema,
            policy,
        } => match load_compiled_policy_from_args(dir, schema, policy) {
            Ok(compiled) => {
                if json_mode {
                    emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "ok": true,
                            "action": "check",
                            "policy_count": compiled.policy_count(),
                            "policy_version_hex": compiled.policy_version_hex(),
                            "policy_version_u64": compiled.policy_version_u64(),
                        }),
                    )
                } else {
                    let _ = writeln!(
                        stdout,
                        "ok: compiled {} Cedar policies (version {})",
                        compiled.policy_count(),
                        compiled.policy_version_hex()
                    );
                    EXIT_OK
                }
            }
            Err((code, msg)) => emit_err(stderr, json_mode, code, &msg),
        },
        PolicySubCmd::Reload {
            dir,
            schema,
            policy,
        } => match load_compiled_policy_from_args(dir, schema, policy) {
            Ok(compiled) => emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!(
                    "compiled {} Cedar policies (version {}) locally, but `gap policy reload` requires a live gateway admin endpoint; refusing no-op reload (use `gap policy check` for offline validation)",
                    compiled.policy_count(),
                    compiled.policy_version_hex()
                ),
            ),
            Err((code, msg)) => emit_err(stderr, json_mode, code, &msg),
        },
    }
}

fn parse_audit_chain(spec: &str) -> Result<(AuditChain, String), String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("system") {
        return Ok((AuditChain::System, "system".to_owned()));
    }
    if let Some(raw_tenant) = trimmed.strip_prefix("tenant:") {
        let tid = TenantId::new(raw_tenant).map_err(|e| e.to_string())?;
        let label = format!("tenant:{}", tid.as_str());
        return Ok((AuditChain::Tenant(tid.scope()), label));
    }
    Err(format!(
        "invalid audit chain `{spec}` (expected `system` or `tenant:<id>`)"
    ))
}

fn verify_report_json(chain_id: &str, report: &AuditVerifyReport) -> (Value, bool) {
    match report {
        AuditVerifyReport::Intact {
            head_seq,
            head_hash,
        } => (
            json!({
                "chain": chain_id,
                "status": "intact",
                "head_seq": head_seq,
                "head_hash": hex_encode_32(head_hash),
            }),
            true,
        ),
        AuditVerifyReport::Inconsistent { seq, reason } => (
            json!({
                "chain": chain_id,
                "status": "inconsistent",
                "seq": seq,
                "reason": reason,
            }),
            false,
        ),
    }
}

fn handle_audit(
    cmd: AuditCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        AuditSubCmd::Verify {
            db,
            chain,
            last_n,
            nightly,
        } => {
            if !db.is_file() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("audit database `{}` not found", db.display()),
                );
            }
            let log = match SqliteAuditLog::open(SqliteAuditConfig::file(&db)) {
                Ok(l) => l,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };

            if nightly {
                let results = match log.verify_nightly_all() {
                    Ok(r) => r,
                    Err(err) => {
                        return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                    }
                };
                let mut all_ok = true;
                let mut json_entries = Vec::with_capacity(results.len());
                for (cid, rep) in &results {
                    let (v, ok) = verify_report_json(cid, rep);
                    all_ok &= ok;
                    json_entries.push(v);
                }
                if json_mode {
                    let _ = emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "ok": all_ok,
                            "nightly": true,
                            "chains": json_entries,
                        }),
                    );
                } else {
                    for (cid, rep) in &results {
                        match rep {
                            AuditVerifyReport::Intact {
                                head_seq,
                                head_hash,
                            } => {
                                let _ = writeln!(
                                    stdout,
                                    "[ok] {cid}: intact head_seq={head_seq} hash={}...",
                                    &hex_encode_32(head_hash)[..12]
                                );
                            }
                            AuditVerifyReport::Inconsistent { seq, reason } => {
                                let _ = writeln!(
                                    stderr,
                                    "[fail] {cid}: inconsistent at seq={seq} ({reason})"
                                );
                            }
                        }
                    }
                }
                return if all_ok {
                    EXIT_OK
                } else {
                    EXIT_SECURITY_DENIED
                };
            }

            let (parsed_chain, label) = match parse_audit_chain(&chain) {
                Ok(v) => v,
                Err(msg) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &msg),
            };
            let rep = match log.verify_chain(&parsed_chain, last_n) {
                Ok(r) => r,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let (val, intact) = verify_report_json(&label, &rep);
            if json_mode {
                let _ = emit_json(stdout, stderr, &val);
            } else {
                match &rep {
                    AuditVerifyReport::Intact {
                        head_seq,
                        head_hash,
                    } => {
                        let _ = writeln!(
                            stdout,
                            "ok: chain `{label}` intact head_seq={head_seq} hash={}",
                            hex_encode_32(head_hash)
                        );
                    }
                    AuditVerifyReport::Inconsistent { seq, reason } => {
                        let _ = writeln!(
                            stderr,
                            "fail: chain `{label}` inconsistent at seq={seq}: {reason}"
                        );
                    }
                }
            }
            if intact {
                EXIT_OK
            } else {
                EXIT_SECURITY_DENIED
            }
        }
        AuditSubCmd::Export {
            db,
            chain,
            format,
            from_seq,
            limit,
            out,
        } => {
            if !db.is_file() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("audit database `{}` not found", db.display()),
                );
            }
            let (parsed_chain, label) = match parse_audit_chain(&chain) {
                Ok(v) => v,
                Err(msg) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &msg),
            };
            let log = match SqliteAuditLog::open(SqliteAuditConfig::file(&db)) {
                Ok(l) => l,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let records = match log.list_records(&parsed_chain, from_seq, limit) {
                Ok(r) => r,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };

            let rendered = match format {
                AuditExportFormat::ProvJsonLd => {
                    let prov_records: Vec<ProvAuditRecord> = records
                        .iter()
                        .map(|r| {
                            let details_digest = gap_sec::authn::crypto::blake3_hash(
                                r.entry.details_json.as_bytes(),
                            );
                            ProvAuditRecord {
                                chain_id: label.clone(),
                                seq: r.seq,
                                ts: r.entry.ts,
                                actor_chain: r.entry.actor_chain.clone(),
                                action: r.entry.action.clone(),
                                resource: r.entry.resource.clone(),
                                decision: r.entry.decision.clone(),
                                entity_hash_hex: hex_encode_32(&details_digest),
                                record_hash_hex: hex_encode_32(&r.hash),
                            }
                        })
                        .collect();
                    export_prov_jsonld(&prov_records)
                }
                AuditExportFormat::Json => {
                    let arr: Vec<Value> = records
                        .iter()
                        .map(|r| {
                            json!({
                                "chain": label,
                                "seq": r.seq,
                                "ts": r.entry.ts.to_string(),
                                "actor_chain": r.entry.actor_chain,
                                "action": r.entry.action,
                                "resource": r.entry.resource,
                                "decision": r.entry.decision,
                                "details_json": r.entry.details_json,
                                "prev_hash": hex_encode_32(&r.prev_hash),
                                "hash": hex_encode_32(&r.hash),
                            })
                        })
                        .collect();
                    match serde_json::to_string_pretty(&arr) {
                        Ok(s) => s,
                        Err(err) => {
                            return emit_err(
                                stderr,
                                json_mode,
                                EXIT_RUNTIME_ERROR,
                                &err.to_string(),
                            );
                        }
                    }
                }
            };

            if let Some(dest) = out {
                if let Some(parent) = dest.parent()
                    && !parent.as_os_str().is_empty()
                    && let Err(err) = fs::create_dir_all(parent)
                {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                let mut file = match opts.open(&dest) {
                    Ok(f) => f,
                    Err(err) => {
                        return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                    }
                };
                if let Err(err) = file.write_all(rendered.as_bytes()) {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
                if json_mode {
                    emit_json(
                        stdout,
                        stderr,
                        &json!({
                            "ok": true,
                            "chain": label,
                            "records": records.len(),
                            "path": dest.display().to_string(),
                        }),
                    )
                } else {
                    let _ = writeln!(
                        stdout,
                        "exported {} audit records to `{}`",
                        records.len(),
                        dest.display()
                    );
                    EXIT_OK
                }
            } else {
                let _ = writeln!(stdout, "{rendered}");
                EXIT_OK
            }
        }
    }
}

fn handle_bench(
    cmd: BenchCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if cmd.iterations == 0 {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "`--iterations` must be >= 1",
        );
    }
    let sample_openapi = br#"{"openapi":"3.0.3","info":{"title":"bench","version":"1.0"},"paths":{"/items":{"get":{"operationId":"listItems","responses":{"200":{"description":"ok"}}}}}}"#;
    let extractor = OpenApiExtractor::new();
    let limits = ExtractLimits::default();

    let run_extract = matches!(cmd.suite.as_str(), "all" | "extract");
    let run_diff = matches!(cmd.suite.as_str(), "all" | "diff");
    if !run_extract && !run_diff {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            &format!(
                "unknown bench suite `{}` (expected `all`, `extract`, or `diff`)",
                cmd.suite
            ),
        );
    }

    let mut measurements = JsonMap::new();
    if run_extract {
        let start = Instant::now();
        let mut ops_total = 0usize;
        for _ in 0..cmd.iterations {
            if let Ok(h) = SourceHandle::new(
                Protocol::Rest,
                "bench.openapi.json",
                sample_openapi.to_vec(),
                &limits,
            ) && let Ok(cisg) = extractor.extract(&h, &limits)
            {
                ops_total += cisg.operations.len();
            }
        }
        let elapsed_us = start.elapsed().as_micros();
        measurements.insert(
            "extract".to_owned(),
            json!({
                "iterations": cmd.iterations,
                "operations_extracted": ops_total,
                "total_elapsed_us": elapsed_us,
                "mean_us": elapsed_us / u128::try_from(cmd.iterations).unwrap_or(1),
            }),
        );
    }

    if run_diff {
        let s0 = Snapshot::empty(0);
        let s1 = Snapshot::empty(1);
        let start = Instant::now();
        for _ in 0..cmd.iterations {
            let d = diff_snapshots(&s0, &s1);
            let _ = d.is_empty();
        }
        let elapsed_us = start.elapsed().as_micros();
        measurements.insert(
            "diff".to_owned(),
            json!({
                "iterations": cmd.iterations,
                "total_elapsed_us": elapsed_us,
                "mean_us": elapsed_us / u128::try_from(cmd.iterations).unwrap_or(1),
            }),
        );
    }

    let payload = json!({
        "ok": true,
        "suite": cmd.suite,
        "measurements": Value::Object(measurements),
        "note": "in-process CLI micro-measurement; run `cargo run --release -p gapbench` for full GAP-Bench",
    });

    if let Some(out_dir) = cmd.out {
        if let Err(err) = fs::create_dir_all(&out_dir) {
            return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
        }
        let dest = out_dir.join("cli-microbench.json");
        let pretty = match serde_json::to_string_pretty(&payload) {
            Ok(s) => s,
            Err(err) => return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
        };
        if let Err(err) = fs::write(&dest, pretty) {
            return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
        }
    }

    if json_mode {
        emit_json(stdout, stderr, &payload)
    } else {
        let _ = writeln!(
            stdout,
            "bench suite={} iterations={}",
            cmd.suite, cmd.iterations
        );
        if let Some(obj) = payload.get("measurements").and_then(Value::as_object) {
            for (k, v) in obj {
                let mean = v.get("mean_us").and_then(Value::as_u64).unwrap_or(0);
                let _ = writeln!(stdout, "  {k}: mean={mean} us");
            }
        }
        EXIT_OK
    }
}

const fn enricher_provider_label(provider: EnricherProviderKind) -> &'static str {
    match provider {
        EnricherProviderKind::Null => "null",
        EnricherProviderKind::Heuristic => "heuristic",
        EnricherProviderKind::OpenaiCompatible => "openai_compatible",
        EnricherProviderKind::Anthropic => "anthropic",
    }
}

const fn enrichment_status_label(status: EnrichmentStatus) -> &'static str {
    match status {
        EnrichmentStatus::NullPassthrough => "null_passthrough",
        EnrichmentStatus::Complete => "complete",
        EnrichmentStatus::Degraded => "degraded",
    }
}

async fn handle_ingest(
    cmd: IngestCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (config_path, spec_override, tenant_raw) = match cmd.sub {
        IngestSubCmd::Run { config, tenant } => (config, None, tenant),
        IngestSubCmd::Once {
            config,
            spec,
            tenant,
        } => (config, spec, tenant),
        IngestSubCmd::Prisma(prisma_args) => {
            return run_ingest_prisma(prisma_args, json_mode, stdout, stderr);
        }
    };

    let tenant_id = match TenantId::new(&tenant_raw) {
        Ok(t) => t,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
    };

    let cache = Arc::new(EnrichmentCache::new());
    let mut items: Vec<(String, Vec<u8>)> = Vec::new();
    let (enricher, embedders, embed_batch_size, redactor) = if let Some(spec_path) = spec_override {
        if !spec_path.is_file() {
            return emit_err(
                stderr,
                json_mode,
                EXIT_NOT_FOUND,
                &format!("spec file `{}` not found", spec_path.display()),
            );
        }
        let bytes = match read_bounded_cli_file(&spec_path, "spec file") {
            Ok(b) => b,
            Err((_, msg)) => return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &msg),
        };
        items.push((spec_path.display().to_string(), bytes));
        if config_path.is_file() {
            let sf = match ServerFile::load(&config_path) {
                Ok(s) => s,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let built = match build_configured_enricher(&sf, Some(cache)) {
                Ok(e) => Arc::new(e),
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let emb = match build_configured_embedders(&sf) {
                Ok(e) => e,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            (
                built,
                emb,
                sf.config().embeddings.batch_size,
                Arc::clone(sf.secret_redactor()),
            )
        } else if config_path == Path::new("gap.toml") {
            (
                Arc::new(ConfiguredEnricher::Null {
                    config: EnrichmentConfig::default(),
                }),
                ConfiguredEmbedders::disabled(),
                64,
                Arc::new(Redactor::new()),
            )
        } else {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!("config file `{}` not found", config_path.display()),
            );
        }
    } else {
        let sf = match ServerFile::load(&config_path) {
            Ok(s) => s,
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        };
        for br in &sf.config().branches {
            if let Some(bytes) = sf.openapi_document(&br.id) {
                items.push((br.id.as_str().to_owned(), bytes.to_vec()));
            }
        }
        let built = match build_configured_enricher(&sf, Some(cache)) {
            Ok(e) => Arc::new(e),
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        };
        let emb = match build_configured_embedders(&sf) {
            Ok(e) => e,
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        };
        (
            built,
            emb,
            sf.config().embeddings.batch_size,
            Arc::clone(sf.secret_redactor()),
        )
    };

    let provider_label = enricher_provider_label(enricher.provider());
    let emb_provider_label = embedding_provider_label(embedders.provider);
    let tenant_for_worker = tenant_id.clone();
    let enricher_for_worker = Arc::clone(&enricher);
    let redactor_for_worker = Arc::clone(&redactor);

    let extracted_with_passages = match tokio::task::spawn_blocking(move || {
        let pool = WorkerPool::new(WorkerPoolConfig::default());
        let limits = ExtractLimits::default();
        let mut rows: Vec<(JsonMap<String, Value>, Vec<String>)> = Vec::with_capacity(items.len());
        for (name, bytes) in items {
            let label = name.clone();
            let outcome = pool.run_isolated(&tenant_for_worker, None, move || {
                let extractor = OpenApiExtractor::new();
                let handle = SourceHandle::new(Protocol::Rest, &label, bytes, &limits)
                    .map_err(|e| e.to_string())?;
                extractor
                    .extract(&handle, &limits)
                    .map_err(|e| e.to_string())
            });
            let cisg = match outcome {
                WorkerOutcome::Succeeded { value, .. } => value,
                WorkerOutcome::Failed { report } => {
                    return Err((
                        EXIT_RUNTIME_ERROR,
                        format!("worker failed on `{name}`: {:?}", report.failure),
                    ));
                }
            };
            let enriched = match enricher_for_worker.enrich(&cisg) {
                Ok(out) => out,
                Err(EnrichError::CloudEnrichmentDisabled) => {
                    return Err((
                        EXIT_CONFIG_ERROR,
                        EnrichError::CloudEnrichmentDisabled.to_string(),
                    ));
                }
                Err(err) => {
                    return Err((
                        EXIT_RUNTIME_ERROR,
                        redactor_for_worker.redact_error_message(&err.to_string()),
                    ));
                }
            };
            let hash = enriched
                .cisg
                .cisg_hash()
                .map_err(|e| (EXIT_RUNTIME_ERROR, e.to_string()))?;
            let passages: Vec<String> = enriched
                .cisg
                .operations
                .iter()
                .map(|op| {
                    let desc = op.description.sanitized();
                    let raw = if desc.is_empty() {
                        op.name.clone()
                    } else {
                        format!("{} — {desc}", op.name)
                    };
                    let cleaned = sanitize(&raw, DEFAULT_MAX_QUERY_CHARS);
                    if cleaned.is_empty() {
                        op.name.clone()
                    } else {
                        cleaned
                    }
                })
                .collect();
            let mut row = JsonMap::new();
            row.insert("source".to_owned(), json!(name));
            row.insert("types".to_owned(), json!(enriched.cisg.types.len()));
            row.insert(
                "operations".to_owned(),
                json!(enriched.cisg.operations.len()),
            );
            row.insert(
                "candidate_joins".to_owned(),
                json!(enriched.cisg.candidate_joins.len()),
            );
            row.insert("cisg_sha256".to_owned(), json!(hash));
            row.insert("enrichment_provider".to_owned(), json!(provider_label));
            row.insert(
                "enrichment_status".to_owned(),
                json!(enrichment_status_label(enriched.status)),
            );
            row.insert(
                "enrichment_label".to_owned(),
                json!(enriched.enrichment_label),
            );
            row.insert(
                "synopses_count".to_owned(),
                json!(enriched.operation_synopses.len()),
            );
            row.insert(
                "semantic_joins_count".to_owned(),
                json!(enriched.semantic_joins.len()),
            );
            row.insert(
                "auto_activate_allowed".to_owned(),
                json!(enriched.auto_activate_allowed),
            );
            row.insert("enrichment_warnings".to_owned(), json!(enriched.warnings));
            rows.push((row, passages));
        }
        Ok::<Vec<(JsonMap<String, Value>, Vec<String>)>, (i32, String)>(rows)
    })
    .await
    {
        Ok(Ok(rows)) => rows,
        Ok(Err((code, msg))) => return emit_err(stderr, json_mode, code, &msg),
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &format!("ingest worker join failure: {err}"),
            );
        }
    };

    let emb_model_id = embedders.batch.as_ref().map(|e| e.model_id().to_owned());
    let emb_dim = embedders.batch.as_ref().map(|e| e.dimension());
    let mut total_embedded_vectors = 0_usize;
    let mut any_emb_degraded = false;
    let mut extracted = Vec::with_capacity(extracted_with_passages.len());

    for (mut row, passages) in extracted_with_passages {
        row.insert("embedding_provider".to_owned(), json!(emb_provider_label));
        row.insert("embedding_model".to_owned(), json!(emb_model_id));
        row.insert("embedding_dimension".to_owned(), json!(emb_dim));
        if let Some(ref embedder) = embedders.batch {
            let mut embedded_count = 0_usize;
            let mut emb_warning: Option<String> = None;
            for chunk in passages.chunks(embed_batch_size.clamp(1, 512)) {
                let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
                match embedder.embed(&refs).await {
                    Ok(vecs) if vecs.len() == chunk.len() => {
                        embedded_count = embedded_count.saturating_add(vecs.len());
                    }
                    Ok(vecs) => {
                        any_emb_degraded = true;
                        embedded_count = 0;
                        emb_warning = Some(format!(
                            "embedding count mismatch (expected {}, got {}); degraded to BM25-only (INV-17)",
                            chunk.len(),
                            vecs.len()
                        ));
                        break;
                    }
                    Err(err) => {
                        let scrubbed = redactor.redact_error_message(err.message());
                        if is_embedding_policy_error(&err) {
                            return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &scrubbed);
                        }
                        any_emb_degraded = true;
                        embedded_count = 0;
                        emb_warning = Some(scrubbed);
                        break;
                    }
                }
            }
            total_embedded_vectors = total_embedded_vectors.saturating_add(embedded_count);
            row.insert(
                "embedding_status".to_owned(),
                json!(if emb_warning.is_some() {
                    "degraded"
                } else {
                    "active"
                }),
            );
            row.insert("embedded_vectors".to_owned(), json!(embedded_count));
            if let Some(w) = emb_warning {
                row.insert("embedding_warning".to_owned(), json!(w));
            }
        } else {
            row.insert("embedding_status".to_owned(), json!("disabled"));
            row.insert("embedded_vectors".to_owned(), json!(0));
        }
        extracted.push(Value::Object(row));
    }

    let overall_emb_status = if embedders.batch.is_none() {
        "disabled"
    } else if any_emb_degraded {
        "degraded"
    } else {
        "active"
    };

    if json_mode {
        emit_json(
            stdout,
            stderr,
            &json!({
                "ok": true,
                "tenant": tenant_id.as_str(),
                "enrichment_provider": provider_label,
                "embedding_provider": emb_provider_label,
                "embedding_model": emb_model_id,
                "embedding_dimension": emb_dim,
                "embedding_status": overall_emb_status,
                "embedded_vectors": total_embedded_vectors,
                "extracted": extracted,
            }),
        )
    } else {
        for item in &extracted {
            let src = item.get("source").and_then(Value::as_str).unwrap_or("");
            let ops = item.get("operations").and_then(Value::as_u64).unwrap_or(0);
            let types = item.get("types").and_then(Value::as_u64).unwrap_or(0);
            let hash = item
                .get("cisg_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            let prov = item
                .get("enrichment_provider")
                .and_then(Value::as_str)
                .unwrap_or("");
            let st = item
                .get("enrichment_status")
                .and_then(Value::as_str)
                .unwrap_or("");
            let lbl = item
                .get("enrichment_label")
                .and_then(Value::as_str)
                .unwrap_or("");
            let syn = item
                .get("synopses_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sjoins = item
                .get("semantic_joins_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let auto_act = item
                .get("auto_activate_allowed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let emb_prov = item
                .get("embedding_provider")
                .and_then(Value::as_str)
                .unwrap_or("disabled");
            let emb_st = item
                .get("embedding_status")
                .and_then(Value::as_str)
                .unwrap_or("disabled");
            let emb_vecs = item
                .get("embedded_vectors")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let emb_model_note = item
                .get("embedding_model")
                .and_then(Value::as_str)
                .map_or_else(String::new, |m| format!(" embedding_model={m}"));
            let _ = writeln!(
                stdout,
                "ingested `{src}`: types={types} operations={ops} cisg_sha256={}... enrichment_provider={prov} enrichment_status={st} enrichment_label={lbl} synopses_count={syn} semantic_joins_count={sjoins} auto_activate_allowed={auto_act} embedding_provider={emb_prov}{emb_model_note} embedding_status={emb_st} embedded_vectors={emb_vecs}",
                &hash[..12.min(hash.len())]
            );
            if let Some(warnings) = item.get("enrichment_warnings").and_then(Value::as_array)
                && !warnings.is_empty()
            {
                let rendered: Vec<&str> = warnings.iter().filter_map(Value::as_str).collect();
                let _ = writeln!(stdout, "  enrichment_warnings: {}", rendered.join("; "));
            }
            if let Some(emb_warn) = item.get("embedding_warning").and_then(Value::as_str) {
                let _ = writeln!(stdout, "  embedding_warning: {emb_warn}");
            }
        }
        EXIT_OK
    }
}

/// Executes `gap ingest prisma --schema <path>` cleanly across both CLI dispatchers (`GQLX-008`).
pub(crate) fn run_ingest_prisma(
    args: PrismaIngestArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let branch_id = match args.branch {
        Some(raw) => match BranchId::new(&raw) {
            Ok(id) => Some(id),
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        },
        None => None,
    };

    let tenant_id = match args.tenant {
        Some(raw) => match TenantId::new(&raw) {
            Ok(id) => Some(id.as_str().to_owned()),
            Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
        },
        None => None,
    };

    if !args.schema.exists() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_NOT_FOUND,
            &format!("Prisma schema file `{}` not found", args.schema.display()),
        );
    }
    if !args.schema.is_file() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            &format!(
                "Prisma schema path `{}` is not a regular file",
                args.schema.display()
            ),
        );
    }

    let bytes = match read_bounded_cli_file(&args.schema, "Prisma schema file") {
        Ok(b) => b,
        Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
    };

    let canonical = fs::canonicalize(&args.schema).unwrap_or_else(|_| args.schema.clone());
    let location = format!("file://{}", canonical.display());
    let limits = ExtractLimits::default();

    let src = match SourceHandle::new(Protocol::Sql, &location, bytes, &limits) {
        Ok(handle) => handle,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
    };

    let options = PrismaExtractOptions {
        branch_id,
        tenant_id,
        dialect_override: args.dialect.map(PrismaSqlDialect::from),
    };

    let extraction = match extract_prisma_schema(&src, &limits, &options) {
        Ok(ext) => ext,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
    };

    let cisg_hash = match extraction.cisg.cisg_hash() {
        Ok(h) => h,
        Err(err) => return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string()),
    };

    if json_mode {
        let summary_json = match extraction.to_canonical_json() {
            Ok(s) => s,
            Err(err) => return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
        };
        let mut obj = match serde_json::from_str::<Value>(&summary_json) {
            Ok(Value::Object(map)) => map,
            Ok(_) | Err(_) => JsonMap::new(),
        };
        obj.insert("ok".to_owned(), Value::Bool(true));
        obj.insert(
            "schema".to_owned(),
            Value::String(args.schema.display().to_string()),
        );
        obj.insert("cisg_sha256".to_owned(), Value::String(cisg_hash));
        return emit_json(stdout, stderr, &Value::Object(obj));
    }

    let _ = writeln!(
        stdout,
        "prisma `{}`: branch={} dialect={} dsn={} tables={} ops={} candidate_joins={} cisg_sha256={}",
        args.schema.display(),
        extraction.branch_proposal.branch_id.as_str(),
        extraction.sql_config.dialect.as_str(),
        extraction.sql_config.dsn,
        extraction.tables.len(),
        extraction.sql_config.operations.len(),
        extraction.candidate_joins.len(),
        cisg_hash,
    );
    for tbl in &extraction.tables {
        let tenant_note = tbl
            .tenant_column
            .as_deref()
            .map(|c| format!(" tenant_col={c}"))
            .unwrap_or_default();
        let _ = writeln!(
            stdout,
            "  table `{}` (model={}, cols={}, pk=[{}]{tenant_note})",
            tbl.table_name,
            tbl.model_name,
            tbl.columns.len(),
            tbl.primary_key.join(", "),
        );
    }
    for join in &extraction.candidate_joins {
        let _ = writeln!(
            stdout,
            "  join {}.{} -> {}.{} ({:?}, {:?})",
            join.from.type_name,
            join.from.field_path,
            join.to.type_name,
            join.to.field_path,
            join.cardinality,
            join.evidence,
        );
    }
    EXIT_OK
}

fn handle_tasks(
    cmd: TasksCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        TasksSubCmd::List {
            db,
            tenant,
            status,
            limit,
        } => {
            if !db.is_file() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("task database `{}` not found", db.display()),
                );
            }
            let tid = match TenantId::new(&tenant) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let parsed_status = match status {
                Some(ref raw) => {
                    match TaskStatus::from_wire_str(&raw.trim().to_ascii_uppercase()) {
                        Some(st) => Some(st),
                        None => {
                            return emit_err(
                                stderr,
                                json_mode,
                                EXIT_CONFIG_ERROR,
                                &format!("invalid task status `{raw}`"),
                            );
                        }
                    }
                }
                None => None,
            };
            let store = match SqliteTaskStore::open(&db) {
                Ok(s) => s,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let filter = TaskQueryFilter {
                status: parsed_status,
                limit: Some(limit),
            };
            let tasks = match store.list_tasks(&tid.scope(), &filter) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            if json_mode {
                let rows: Vec<Value> = tasks
                    .iter()
                    .map(|t| {
                        json!({
                            "task_id": t.task_id.to_string(),
                            "status": t.status.as_wire_str(),
                            "lease_owner": t.lease_owner,
                            "updated_at": t.updated_at.to_string(),
                        })
                    })
                    .collect();
                emit_json(
                    stdout,
                    stderr,
                    &json!({ "tenant": tid.as_str(), "tasks": rows }),
                )
            } else {
                for t in &tasks {
                    let _ = writeln!(
                        stdout,
                        "{}\t{}\t{}",
                        t.task_id,
                        t.status.as_wire_str(),
                        t.updated_at
                    );
                }
                EXIT_OK
            }
        }
        TasksSubCmd::Show { id, db, tenant } => {
            if !db.is_file() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("task database `{}` not found", db.display()),
                );
            }
            let tid = match TenantId::new(&tenant) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let task_id = match gap_core::ids::TaskId::parse(&id) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let store = match SqliteTaskStore::open(&db) {
                Ok(s) => s,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let scope = tid.scope();
            let rec = match store.get_task(&scope, task_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_NOT_FOUND,
                        &format!("task `{task_id}` not found for tenant `{}`", tid.as_str()),
                    );
                }
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let events = store.events_from(&scope, task_id, 1).unwrap_or_default();
            if json_mode {
                let ev_json: Vec<Value> = events
                    .iter()
                    .map(|e| {
                        json!({
                            "seq": e.seq,
                            "status": e.status.as_wire_str(),
                            "emitted_at": e.emitted_at.to_string(),
                            "payload_json": e.payload_json,
                        })
                    })
                    .collect();
                emit_json(
                    stdout,
                    stderr,
                    &json!({
                        "task_id": rec.task_id.to_string(),
                        "status": rec.status.as_wire_str(),
                        "lease_owner": rec.lease_owner,
                        "updated_at": rec.updated_at.to_string(),
                        "payload_json": rec.payload_json,
                        "events": ev_json,
                    }),
                )
            } else {
                let _ = writeln!(
                    stdout,
                    "task={} status={} updated_at={} events={}",
                    rec.task_id,
                    rec.status.as_wire_str(),
                    rec.updated_at,
                    events.len()
                );
                EXIT_OK
            }
        }
        TasksSubCmd::Cancel {
            id,
            db,
            tenant,
            reason,
        } => {
            if !db.is_file() {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("task database `{}` not found", db.display()),
                );
            }
            let tid = match TenantId::new(&tenant) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let task_id = match gap_core::ids::TaskId::parse(&id) {
                Ok(t) => t,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let store = match SqliteTaskStore::open(&db) {
                Ok(s) => s,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string());
                }
            };
            let scope = tid.scope();
            let now: Timestamp = SystemClock.now_timestamp();
            let req = TaskTransitionRequest {
                task_id,
                to_status: TaskStatus::Canceled,
                payload_json: None,
                lease_owner: Some(None),
                lease_expires_at: Some(None),
                event_payload_json: json!({ "reason": reason }).to_string(),
                now,
            };
            match store.transition_task(&scope, &req) {
                Ok((rec, ev)) => {
                    if json_mode {
                        emit_json(
                            stdout,
                            stderr,
                            &json!({
                                "ok": true,
                                "task_id": rec.task_id.to_string(),
                                "status": rec.status.as_wire_str(),
                                "seq": ev.seq,
                            }),
                        )
                    } else {
                        let _ = writeln!(stdout, "canceled task {} at seq={}", rec.task_id, ev.seq);
                        EXIT_OK
                    }
                }
                Err(err) => emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
            }
        }
    }
}

fn handle_purge(
    cmd: PurgeCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if !cmd.db.is_file() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_NOT_FOUND,
            &format!("context database `{}` not found", cmd.db.display()),
        );
    }
    let clock = Arc::new(SystemClock);
    let store = match SqliteContextStore::open(SqliteConfig::new(&cmd.db), clock) {
        Ok(s) => s,
        Err(err) => return emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
    };
    let policy = PurgePolicy {
        task_retention: Duration::from_secs(cmd.retention_secs),
    };
    match store.purge_expired(&policy) {
        Ok(report) => {
            if json_mode {
                emit_json(
                    stdout,
                    stderr,
                    &json!({
                        "ok": true,
                        "purged_ephemeral_nodes": report.purged_ephemeral_nodes,
                        "purged_task_nodes": report.purged_task_nodes,
                        "purged_edges": report.purged_edges,
                    }),
                )
            } else {
                let _ = writeln!(
                    stdout,
                    "purged ephemeral_nodes={} task_nodes={} edges={}",
                    report.purged_ephemeral_nodes, report.purged_task_nodes, report.purged_edges
                );
                EXIT_OK
            }
        }
        Err(err) => emit_err(stderr, json_mode, EXIT_RUNTIME_ERROR, &err.to_string()),
    }
}

fn handle_completions(
    cmd: CompletionsCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let command = FullCli::command();
    let script = render_completions(&command, cmd.shell);
    if json_mode {
        emit_json(
            stdout,
            stderr,
            &json!({
                "shell": format!("{:?}", cmd.shell).to_ascii_lowercase(),
                "script": script,
            }),
        )
    } else {
        let _ = write!(stdout, "{script}");
        EXIT_OK
    }
}

/// Generates shell completion scripts from the live `clap::Command` definition (`OPS-044`).
#[must_use]
pub fn render_completions(cmd: &Command, shell: ShellKind) -> String {
    let bin = cmd.get_name();
    let top_subs: Vec<&str> = cmd
        .get_subcommands()
        .map(Command::get_name)
        .filter(|n| *n != "help")
        .collect();
    let joined = top_subs.join(" ");
    let mut out = String::new();

    match shell {
        ShellKind::Bash => {
            let _ = writeln!(out, "# bash completion for {bin}");
            let _ = writeln!(out, "_{bin}_completions() {{");
            let _ = writeln!(out, "  local cur prev");
            let _ = writeln!(out, "  cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
            let _ = writeln!(out, "  prev=\"${{COMP_WORDS[1]}}\"");
            let _ = writeln!(out, "  if [[ $COMP_CWORD -eq 1 ]]; then");
            let _ = writeln!(
                out,
                "    COMPREPLY=( $(compgen -W \"{joined} --json --help --version\" -- \"$cur\") )"
            );
            let _ = writeln!(out, "    return 0");
            let _ = writeln!(out, "  fi");
            let _ = writeln!(out, "  case \"$prev\" in");
            for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
                let sub_words: Vec<String> = sub
                    .get_subcommands()
                    .map(|s| s.get_name().to_owned())
                    .chain(
                        sub.get_arguments()
                            .filter_map(|a| a.get_long().map(|l| format!("--{l}"))),
                    )
                    .collect();
                let _ = writeln!(
                    out,
                    "    {}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ) ;;",
                    sub.get_name(),
                    sub_words.join(" ")
                );
            }
            let _ = writeln!(out, "  esac");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "complete -F _{bin}_completions {bin}");
        }
        ShellKind::Zsh => {
            let _ = writeln!(out, "#compdef {bin}");
            let _ = writeln!(out, "_{bin}() {{");
            let _ = writeln!(out, "  local -a commands");
            let _ = writeln!(out, "  commands=(");
            for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
                let desc = sub
                    .get_about()
                    .map(|s| s.to_string().replace('\'', "''"))
                    .unwrap_or_default();
                let _ = writeln!(out, "    '{}:{}'", sub.get_name(), desc);
            }
            let _ = writeln!(out, "  )");
            let _ = writeln!(out, "  _describe 'command' commands");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "_{bin} \"$@\"");
        }
        ShellKind::Fish => {
            let _ = writeln!(out, "# fish completion for {bin}");
            let _ = writeln!(out, "complete -c {bin} -l json -d 'Emit JSON output'");
            for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
                let desc = sub
                    .get_about()
                    .map(|s| s.to_string().replace('\'', "\\'"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "complete -c {bin} -f -n '__fish_use_subcommand' -a '{}' -d '{}'",
                    sub.get_name(),
                    desc
                );
                for nested in sub.get_subcommands() {
                    let _ = writeln!(
                        out,
                        "complete -c {bin} -f -n '__fish_seen_subcommand_from {}' -a '{}'",
                        sub.get_name(),
                        nested.get_name()
                    );
                }
            }
        }
        ShellKind::PowerShell => {
            let _ = writeln!(out, "# PowerShell completion for {bin}");
            let _ = writeln!(
                out,
                "Register-ArgumentCompleter -Native -CommandName '{bin}' -ScriptBlock {{"
            );
            let _ = writeln!(
                out,
                "  param($wordToComplete, $commandAst, $cursorPosition)"
            );
            let _ = writeln!(
                out,
                "  @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}",
                top_subs
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = writeln!(out, "}}");
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_ops053;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests_version {
    use super::*;

    /// spec: OPS-044
    #[test]
    fn ops_044_full_cli_exposes_package_version() {
        let err = FullCli::try_parse_from(["gap", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        let rendered = err.to_string();
        assert!(
            rendered.contains(env!("CARGO_PKG_VERSION")),
            "expected version {} in {rendered:?}",
            env!("CARGO_PKG_VERSION")
        );
    }
}
