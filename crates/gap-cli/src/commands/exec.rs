//! Standard GraphQL execution CLI (`gap exec`) and ergonomic GAP-QL wrappers (`gap ls`,
//! `gap search`, `gap schema`, `gap decide`) (`OPS-053`, `OPS-054`, `INV-15`).
//!
//! All subcommands validate `--socket`/`--target` via [`EndpointUri`](gap_core::transport_mode::EndpointUri),
//! auto-connect to `~/.gap/run/hub.sock` by default, support single-shot `--no-daemon` serverless
//! execution over `gap.toml` + `SnapshotCache`, redact secrets (`INV-15`), and emit deterministic
//! `--json` payloads with `OPS-044` exit codes.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

use clap::{Args, ValueEnum};
use gap_core::traits::GraphqlRequest;
use serde_json::{Map as JsonMap, Value, json};

#[cfg(unix)]
use super::peer::classify_graphql_exit_code;
use super::peer::{
    CliExecError, ExecTargetArgs, ExecutionOutcome, FramingMode, ResolvedTarget,
    build_cli_redactor, execute_graphql_target_with_framing, read_bounded_regular_file,
    redact_json_value, resolve_api_key, resolve_target,
};
use super::{EXIT_CONFIG_ERROR, EXIT_OK, EXIT_RUNTIME_ERROR, emit_err, emit_json};

#[cfg(unix)]
use gap_server::local_ipc::LocalIpcClient;

const MAX_GRAPHQL_DOC_BYTES: usize = 4 * 1024 * 1024;
const MAX_NDJSON_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Arguments for `gap exec` (`OPS-053`).
#[derive(Debug, Args)]
pub struct ExecCmdArgs {
    /// Positional GraphQL query document (mutually exclusive with `--file`, `--stdin`, `--ndjson`).
    pub query: Option<String>,

    /// Read GraphQL query document from a regular local file (`-f`).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,

    /// Read full GraphQL query document from `stdin`.
    #[arg(long)]
    pub stdin: bool,

    /// Stream newline-delimited GraphQL JSON objects (`{"query":...}`) from `stdin`.
    #[arg(long)]
    pub ndjson: bool,

    /// Coerced JSON object of GraphQL variables (`-v`).
    #[arg(long, short = 'v', default_value = "{}")]
    pub variables: String,

    /// Selected GraphQL operation name (`-n`).
    #[arg(long, short = 'n')]
    pub operation_name: Option<String>,

    /// Execution target flags (`--socket`, `--target`, `--config`, `--no-daemon`, etc.).
    #[command(flatten)]
    pub target: ExecTargetArgs,
}

/// Arguments for `gap ls` (`OPS-053` wrapper over `__metaGraph` + `__schema`).
#[derive(Debug, Args)]
pub struct LsCmdArgs {
    /// Optional branch identifier filter.
    #[arg(long)]
    pub branch: Option<String>,

    /// Include full root operation field names alongside branch graph counts.
    #[arg(long)]
    pub operations: bool,

    /// Execution target flags (`--socket`, `--target`, `--config`, `--no-daemon`, etc.).
    #[command(flatten)]
    pub target: ExecTargetArgs,
}

/// Arguments for `gap search` (`OPS-053` wrapper over `Query.__search`).
#[derive(Debug, Args)]
pub struct SearchCmdArgs {
    /// Natural-language or symbol discovery query.
    pub query: String,

    /// Maximum number of ranked hits to return (`1..=50`).
    #[arg(long, default_value_t = 10)]
    pub first: usize,

    /// Execution target flags (`--socket`, `--target`, `--config`, `--no-daemon`, etc.).
    #[command(flatten)]
    pub target: ExecTargetArgs,
}

/// Arguments for `gap schema` (`OPS-053` wrapper over GraphQL `__schema` / `__type`).
#[derive(Debug, Args)]
pub struct SchemaCmdArgs {
    /// Optional GraphQL type name to inspect (`__type(name: $name)`).
    #[arg(long)]
    pub type_name: Option<String>,

    /// Execution target flags (`--socket`, `--target`, `--config`, `--no-daemon`, etc.).
    #[command(flatten)]
    pub target: ExecTargetArgs,
}

/// Question evaluation kind for `gap decide` (`OPS-053`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DecideKindArg {
    /// Calibrated multi-choice classification (`CHOICE`).
    Choice,
    /// Calibrated ordinal rubric scoring `1..=5` (`SCORE`).
    Score,
    /// Calibrated binary Noul judgement (`NOUL`).
    Noul,
}

impl DecideKindArg {
    const fn as_graphql_enum(self) -> &'static str {
        match self {
            Self::Choice => "CHOICE",
            Self::Score => "SCORE",
            Self::Noul => "NOUL",
        }
    }
}

/// Arguments for `gap decide` (`OPS-053` wrapper over `Query.gap.decide`).
#[derive(Debug, Args)]
pub struct DecideCmdArgs {
    /// Decision question or instruction prompt.
    #[arg(long)]
    pub question: String,

    /// Candidate criteria keys (`--candidate a --candidate b` or comma-separated values).
    #[arg(long = "candidate", value_delimiter = ',')]
    pub candidates: Vec<String>,

    /// Decision rubric kind (`choice`, `score`, or `noul`).
    #[arg(long, value_enum, default_value_t = DecideKindArg::Choice)]
    pub kind: DecideKindArg,

    /// Optional branch context hint passed in `state`.
    #[arg(long)]
    pub branch: Option<String>,

    /// Optional operation context hint passed in `state`.
    #[arg(long)]
    pub op: Option<String>,

    /// Execution target flags (`--socket`, `--target`, `--config`, `--no-daemon`, etc.).
    #[command(flatten)]
    pub target: ExecTargetArgs,
}

/// Executes `gap exec` reading `--stdin` / `--ndjson` from process standard input.
pub async fn handle_exec(
    cmd: ExecCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut stdin_reader = io::BufReader::new(io::stdin());
    handle_exec_with_reader(cmd, json_mode, &mut stdin_reader, stdout, stderr).await
}

/// Executes `gap exec` reading `--stdin` / `--ndjson` from `reader` (deterministic test entrypoint).
pub async fn handle_exec_with_reader(
    cmd: ExecCmdArgs,
    json_mode: bool,
    reader: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let api_key = resolve_api_key(&cmd.target);
    let redactor = build_cli_redactor(api_key.as_deref());

    let source_count = usize::from(cmd.query.is_some())
        + usize::from(cmd.file.is_some())
        + usize::from(cmd.stdin)
        + usize::from(cmd.ndjson);
    if source_count != 1 {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "provide exactly one query source: positional QUERY, `--file`, `--stdin`, or `--ndjson`",
        );
    }

    let target = match resolve_target(&cmd.target) {
        Ok(t) => t,
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                err.exit_code,
                &redactor.redact_text(&err.message),
            );
        }
    };

    if cmd.ndjson {
        return handle_exec_ndjson(
            &target,
            api_key.as_deref(),
            cmd.target.timeout_ms,
            cmd.target.framing,
            json_mode,
            reader,
            stdout,
            stderr,
            &redactor,
        )
        .await;
    }

    let variables = match parse_variables_object(&cmd.variables) {
        Ok(v) => v,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };

    let query_doc = if let Some(q) = cmd.query {
        q
    } else if let Some(ref path) = cmd.file {
        match read_bounded_regular_file(path, MAX_GRAPHQL_DOC_BYTES) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!("file `{}` is not valid UTF-8", path.display()),
                    );
                }
            },
            Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
        }
    } else {
        let mut buf = String::new();
        if let Err(err) = reader.read_to_string(&mut buf) {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &format!("failed reading query from stdin: {err}"),
            );
        }
        buf
    };

    if query_doc.trim().is_empty() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "GraphQL query document cannot be empty",
        );
    }

    let request = GraphqlRequest {
        query: Some(query_doc),
        operation_name: cmd.operation_name,
        variables,
        extensions: JsonMap::new(),
    };

    run_and_emit(
        &target,
        &request,
        api_key.as_deref(),
        cmd.target.timeout_ms,
        cmd.target.framing,
        json_mode,
        stdout,
        stderr,
        &redactor,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_exec_ndjson(
    target: &ResolvedTarget,
    api_key: Option<&str>,
    timeout_ms: u64,
    framing: FramingMode,
    json_mode: bool,
    reader: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    redactor: &std::sync::Arc<gap_sec::vault::Redactor>,
) -> i32 {
    #[cfg(unix)]
    let mut persistent_uds = if let ResolvedTarget::UnixSocket { socket_path, .. } = target {
        match LocalIpcClient::connect_unix(socket_path).await {
            Ok(client) => Some(client),
            Err(err) => {
                let kind_code = if err.kind() == io::ErrorKind::NotFound {
                    super::EXIT_NOT_FOUND
                } else if err.kind() == io::ErrorKind::PermissionDenied {
                    super::EXIT_SECURITY_DENIED
                } else {
                    EXIT_RUNTIME_ERROR
                };
                return emit_err(
                    stderr,
                    json_mode,
                    kind_code,
                    &redactor.redact_text(&format!(
                        "connect UDS `{}` for NDJSON: {err}",
                        socket_path.display()
                    )),
                );
            }
        }
    } else {
        None
    };

    let mut line_num: usize = 0;
    let mut worst_code = EXIT_OK;
    let mut buf = String::new();
    #[cfg(unix)]
    let timeout = Duration::from_millis(timeout_ms.max(1));

    loop {
        buf.clear();
        let read_n = match reader.read_line(&mut buf) {
            Ok(n) => n,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_RUNTIME_ERROR,
                    &format!("failed reading NDJSON stdin: {err}"),
                );
            }
        };
        if read_n == 0 {
            break;
        }
        line_num = line_num.saturating_add(1);
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_NDJSON_LINE_BYTES {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!("NDJSON line {line_num} exceeds {MAX_NDJSON_LINE_BYTES}-byte limit"),
            );
        }

        let req_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &format!("invalid JSON on NDJSON line {line_num}: {err}"),
                );
            }
        };

        #[cfg(unix)]
        if let Some(ref mut uds) = persistent_uds {
            let mut req_val = req_val;
            let resp = if framing == FramingMode::Binary {
                let gql_req: GraphqlRequest = match serde_json::from_value(req_val) {
                    Ok(r) => r,
                    Err(err) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_CONFIG_ERROR,
                            &format!("invalid GraphQL object on NDJSON line {line_num}: {err}"),
                        );
                    }
                };
                let mut headers = Vec::new();
                if let Some(token) = api_key {
                    headers.push(gap_server::proto_wire::GapWireHeader {
                        key: "authorization".to_owned(),
                        value: format!("Bearer {token}"),
                    });
                }
                match tokio::time::timeout(
                    timeout,
                    uds.execute_binary_with_headers(&gql_req, headers, None),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(err)) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &redactor.redact_text(&err.to_string()),
                        );
                    }
                    Err(_) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &format!(
                                "NDJSON binary line {line_num} timed out after {timeout_ms}ms"
                            ),
                        );
                    }
                }
            } else {
                if let Some(token) = api_key
                    && let Value::Object(ref mut map) = req_val
                    && !map.contains_key("authorization")
                {
                    map.insert(
                        "authorization".to_owned(),
                        Value::String(format!("Bearer {token}")),
                    );
                }
                let raw_line = match serde_json::to_string(&req_val) {
                    Ok(s) => s,
                    Err(err) => {
                        return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                    }
                };
                match tokio::time::timeout(timeout, uds.execute_raw_json(&raw_line)).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(err)) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &redactor.redact_text(&err.to_string()),
                        );
                    }
                    Err(_) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_RUNTIME_ERROR,
                            &format!("NDJSON line {line_num} timed out after {timeout_ms}ms"),
                        );
                    }
                }
            };
            let code = classify_graphql_exit_code(&resp);
            if worst_code == EXIT_OK && code != EXIT_OK {
                worst_code = code;
            }
            let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            redact_json_value(redactor, &mut val);
            let compact = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
            let _ = writeln!(stdout, "{compact}");
            continue;
        }

        let gql_req: GraphqlRequest = match serde_json::from_value(req_val) {
            Ok(r) => r,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &format!("invalid GraphQL object on NDJSON line {line_num}: {err}"),
                );
            }
        };
        let outcome = match execute_graphql_target_with_framing(
            target, &gql_req, api_key, timeout_ms, framing, redactor,
        )
        .await
        {
            Ok(o) => o,
            Err(err) => {
                return emit_err(stderr, json_mode, err.exit_code, &err.message);
            }
        };
        if worst_code == EXIT_OK && outcome.exit_code != EXIT_OK {
            worst_code = outcome.exit_code;
        }
        let mut val = serde_json::to_value(&outcome.response).unwrap_or_else(|_| json!({}));
        redact_json_value(redactor, &mut val);
        let compact = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
        let _ = writeln!(stdout, "{compact}");
    }

    if line_num == 0 {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "`--ndjson` received no GraphQL request lines on stdin",
        );
    }

    worst_code
}

/// Compiles `gap ls` to standard GAP-QL `{ __metaGraph ... }` + optional `{ __schema ... }` (`OPS-053`).
#[must_use]
pub fn compile_ls_query(include_operations: bool) -> GraphqlRequest {
    let query = if include_operations {
        "{ __metaGraph { generation branches { id status operationCount readOnlyCount mutatingCount } } __schema { queryType { fields { name description } } mutationType { fields { name description } } } }"
    } else {
        "{ __metaGraph { generation branches { id status operationCount readOnlyCount mutatingCount } } }"
    };
    GraphqlRequest {
        query: Some(query.to_owned()),
        operation_name: None,
        variables: JsonMap::new(),
        extensions: JsonMap::new(),
    }
}

/// Executes `gap ls` (`OPS-053`).
pub async fn handle_ls(
    cmd: LsCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let api_key = resolve_api_key(&cmd.target);
    let redactor = build_cli_redactor(api_key.as_deref());
    let target = match resolve_target(&cmd.target) {
        Ok(t) => t,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };
    let req = compile_ls_query(cmd.operations);
    let branch_filter = cmd.branch;
    run_and_emit(
        &target,
        &req,
        api_key.as_deref(),
        cmd.target.timeout_ms,
        cmd.target.framing,
        json_mode,
        stdout,
        stderr,
        &redactor,
        Some(Box::new(move |resp_val| {
            if let Some(ref branch) = branch_filter
                && let Some(branches) = resp_val
                    .pointer_mut("/data/__metaGraph/branches")
                    .and_then(Value::as_array_mut)
            {
                branches.retain(|b| b.get("id").and_then(Value::as_str) == Some(branch.as_str()));
            }
        })),
    )
    .await
}

/// Compiles `gap search` cleanly to standard GAP-QL `Query.__search` (`OPS-053`).
#[must_use]
pub fn compile_search_query(query: &str, first: usize) -> GraphqlRequest {
    let mut vars = JsonMap::new();
    vars.insert("query".to_owned(), Value::String(query.to_owned()));
    vars.insert(
        "first".to_owned(),
        Value::Number(serde_json::Number::from(first.clamp(1, 50))),
    );
    GraphqlRequest {
        query: Some(
            "query GapCliSearch($query: String!, $first: Int) { __search(query: $query, first: $first) { tokensEstimate abstained hits { score kind name path branch group description sdl sideEffect trust } } }"
                .to_owned(),
        ),
        operation_name: Some("GapCliSearch".to_owned()),
        variables: vars,
        extensions: JsonMap::new(),
    }
}

/// Executes `gap search` (`OPS-053`).
pub async fn handle_search(
    cmd: SearchCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if cmd.query.trim().is_empty() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "search query cannot be empty",
        );
    }
    let api_key = resolve_api_key(&cmd.target);
    let redactor = build_cli_redactor(api_key.as_deref());
    let target = match resolve_target(&cmd.target) {
        Ok(t) => t,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };
    let req = compile_search_query(&cmd.query, cmd.first);
    run_and_emit(
        &target,
        &req,
        api_key.as_deref(),
        cmd.target.timeout_ms,
        cmd.target.framing,
        json_mode,
        stdout,
        stderr,
        &redactor,
        None,
    )
    .await
}

/// Compiles `gap schema` cleanly to standard GraphQL introspection (`__type` or `__schema`, `OPS-053`).
#[must_use]
pub fn compile_schema_query(type_name: Option<&str>) -> GraphqlRequest {
    match type_name {
        Some(name) => {
            let mut vars = JsonMap::new();
            vars.insert("name".to_owned(), Value::String(name.to_owned()));
            GraphqlRequest {
                query: Some(
                    "query GapCliSchemaType($name: String!) { __type(name: $name) { name kind description fields { name description type { name kind ofType { name kind } } } } }"
                        .to_owned(),
                ),
                operation_name: Some("GapCliSchemaType".to_owned()),
                variables: vars,
                extensions: JsonMap::new(),
            }
        }
        None => GraphqlRequest {
            query: Some(
                "{ __schema { queryType { name fields { name description } } mutationType { name fields { name description } } types { name kind description } } }"
                    .to_owned(),
            ),
            operation_name: None,
            variables: JsonMap::new(),
            extensions: JsonMap::new(),
        },
    }
}

/// Executes `gap schema` (`OPS-053`).
pub async fn handle_schema(
    cmd: SchemaCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let api_key = resolve_api_key(&cmd.target);
    let redactor = build_cli_redactor(api_key.as_deref());
    let target = match resolve_target(&cmd.target) {
        Ok(t) => t,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };
    let req = compile_schema_query(cmd.type_name.as_deref());
    run_and_emit(
        &target,
        &req,
        api_key.as_deref(),
        cmd.target.timeout_ms,
        cmd.target.framing,
        json_mode,
        stdout,
        stderr,
        &redactor,
        None,
    )
    .await
}

/// Compiles `gap decide` cleanly to standard GAP-QL `Query.gap.decide` (`OPS-053`, `GQL-025`).
///
/// # Errors
///
/// Returns [`CliExecError`] if `candidates` is empty for `CHOICE`/`SCORE`.
pub fn compile_decide_query(cmd: &DecideCmdArgs) -> Result<GraphqlRequest, CliExecError> {
    if cmd.question.trim().is_empty() {
        return Err(CliExecError::config("`--question` cannot be empty"));
    }
    if cmd.kind != DecideKindArg::Noul && cmd.candidates.is_empty() {
        return Err(CliExecError::config(
            "provide at least one `--candidate` for `choice` or `score` decisions",
        ));
    }

    let criteria_graphql: Vec<String> = cmd
        .candidates
        .iter()
        .map(|c| {
            let trimmed = c.trim();
            let key_lit = graphql_string_literal(trimmed);
            let desc_lit = graphql_string_literal(&format!("Candidate {trimmed}"));
            format!("{{ key: {key_lit}, description: {desc_lit} }}")
        })
        .collect();

    let mut state_fields = Vec::new();
    if let Some(ref b) = cmd.branch {
        state_fields.push(format!("branch: {}", graphql_string_literal(b)));
    }
    if let Some(ref o) = cmd.op {
        state_fields.push(format!("op: {}", graphql_string_literal(o)));
    }
    let state_arg = if state_fields.is_empty() {
        "{}".to_owned()
    } else {
        format!("{{ {} }}", state_fields.join(", "))
    };

    let criteria_section = if criteria_graphql.is_empty() {
        String::new()
    } else {
        format!(" criteria: [{}]", criteria_graphql.join(", "))
    };
    let instr_lit = graphql_string_literal(cmd.question.trim());
    let kind_enum = cmd.kind.as_graphql_enum();

    let query = format!(
        "{{ gap {{ decide(input: {{ state: {state_arg}, questions: [{{ key: \"q1\", kind: {kind_enum}, instructions: {instr_lit}{criteria_section} }}] }}) {{ status outputTokens inputTokens answers {{ key kind choice score noul yes probabilities {{ key probability }} }} }} }} }}"
    );
    Ok(GraphqlRequest {
        query: Some(query),
        operation_name: None,
        variables: JsonMap::new(),
        extensions: JsonMap::new(),
    })
}

/// Executes `gap decide` (`OPS-053`).
pub async fn handle_decide(
    cmd: DecideCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let req = match compile_decide_query(&cmd) {
        Ok(r) => r,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };
    let api_key = resolve_api_key(&cmd.target);
    let redactor = build_cli_redactor(api_key.as_deref());
    let target = match resolve_target(&cmd.target) {
        Ok(t) => t,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };
    run_and_emit(
        &target,
        &req,
        api_key.as_deref(),
        cmd.target.timeout_ms,
        cmd.target.framing,
        json_mode,
        stdout,
        stderr,
        &redactor,
        None,
    )
    .await
}

type PostProcessHook = Box<dyn FnOnce(&mut Value) + Send>;

#[allow(clippy::too_many_arguments)]
async fn run_and_emit(
    target: &ResolvedTarget,
    req: &GraphqlRequest,
    api_key: Option<&str>,
    timeout_ms: u64,
    framing: FramingMode,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    redactor: &std::sync::Arc<gap_sec::vault::Redactor>,
    post_process: Option<PostProcessHook>,
) -> i32 {
    let outcome: ExecutionOutcome = match execute_graphql_target_with_framing(
        target, req, api_key, timeout_ms, framing, redactor,
    )
    .await
    {
        Ok(o) => o,
        Err(err) => return emit_err(stderr, json_mode, err.exit_code, &err.message),
    };

    let mut payload = serde_json::to_value(&outcome.response).unwrap_or_else(|_| json!({}));
    if let Some(hook) = post_process {
        hook(&mut payload);
    }
    if let Some(cache_hit) = outcome.snapshot_cache_hit
        && json_mode
        && let Value::Object(ref mut map) = payload
    {
        map.insert("snapshot_cache_hit".to_owned(), Value::Bool(cache_hit));
    }
    redact_json_value(redactor, &mut payload);

    if json_mode {
        let emit_code = emit_json(stdout, stderr, &payload);
        if emit_code != EXIT_OK {
            return emit_code;
        }
        return outcome.exit_code;
    }

    match serde_json::to_string_pretty(&payload) {
        Ok(pretty) => {
            let _ = writeln!(stdout, "{pretty}");
        }
        Err(err) => return emit_err(stderr, false, EXIT_RUNTIME_ERROR, &err.to_string()),
    }
    outcome.exit_code
}

fn parse_variables_object(raw: &str) -> Result<JsonMap<String, Value>, CliExecError> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|err| CliExecError::config(format!("invalid `--variables` JSON: {err}")))?;
    match parsed {
        Value::Object(map) => Ok(map),
        Value::Null => Ok(JsonMap::new()),
        _ => Err(CliExecError::config(
            "`--variables` must be a JSON object or null",
        )),
    }
}

fn graphql_string_literal(raw: &str) -> String {
    // serde_json string quoting escapes quotes, backslashes, and control characters safely (`FED-022`).
    serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_owned())
}
