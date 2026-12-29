//! Production builders for extended branch protocols (`Graphql`, `Sql`, `Grpc`,
//! `Cli`, `Code`, `Ndc`, `Olap`, `Surreal`, `Browser`, `Computer`, `Lsp`, `Docs`, `Media`) wiring
//! `RedactingVault` + shared `Arc<Redactor>` and `wrap_connector_with_redactor`
//! (`DATA-012`, `DATA-013`, `SEC-041`, `SEC-075`, `INV-15`, `ADR-061`..`ADR-064`).

#[allow(unused_imports)]
use std::collections::{BTreeMap, BTreeSet};
#[allow(unused_imports)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[allow(unused_imports)]
use std::time::Duration;

#[allow(unused_imports)]
use super::resolve_state_dir;
#[allow(unused_imports)]
use super::vault_and_branches::ServerFileVaultAdapter;
#[allow(unused_imports)]
use crate::assemble::{BranchBuildError, BranchRuntime, ServerFile, wrap_connector_with_redactor};
#[allow(unused_imports)]
use gap_core::clock::SystemClock;
#[allow(unused_imports)]
use gap_core::config::{
    BranchAuthKind, BranchAuthSpec, BrowserBranchSpec, CliBranchSpec, CliOpKind, CliSideEffectKind,
    CodeBranchSpec, ComputerBranchSpec, DocsBranchSpec, GraphqlAuthBranchKind, GraphqlBatchKind,
    GraphqlBranchSpec, GrpcBranchSpec, HasuraJwtAlgSpec, LspBranchSpec, MediaBranchSpec,
    NdcBranchSpec, OlapAuthBranchKind, OlapBranchSpec, OlapScalarBranchKind, Profile,
    SqlBranchSpec, SqlColumnTypeKind, SqlDialectKind, SqlOpKind, SurrealAuthBranchKind,
    SurrealBranchSpec, SurrealSqlEndpointModeConfig,
};
#[allow(unused_imports)]
use gap_core::ids::{BranchId, TenantId, TenantScope};
#[allow(unused_imports)]
use gap_core::secret::Secret;
use gap_core::snapshot::TrustTier;
#[allow(unused_imports)]
use gap_net::TlsClientConfig;
#[cfg(feature = "adapter-cli")]
use gap_ngc_cli::{
    ArgConstraint, ArgvTemplate, CliConnector, CliConnectorConfig, CliGatewayAuth,
    CliOperationSpec, TemplateToken,
};
#[cfg(feature = "adapter-code")]
use gap_ngc_code::{CodeGraphConnector, CodeIndexConfig, CodeIndexer};
#[cfg(feature = "adapter-docs")]
use gap_ngc_docs::{
    DEFAULT_UNO_TIMEOUT, DocsConnector, DocsIndexer, DocsIndexerConfig, LibreOfficeBridge,
    LibreOfficeConfig, LiveLibreOfficeClient, LiveLibreOfficeConfig,
};
#[cfg(feature = "adapter-graphql")]
use gap_ngc_graphql::{
    BatchStrategy, GraphqlAuthStrategy, GraphqlConfig, GraphqlConnector, HasuraJwtAlgorithm,
    UpstreamSchemaSource,
};
#[cfg(feature = "adapter-grpc")]
use gap_ngc_grpc::{
    AdminClassificationPolicy, DescriptorSource, GrpcConfig, GrpcConnector, GrpcCredential,
    TrustTier as GrpcTrustTier,
};
#[cfg(feature = "adapter-lsp")]
use gap_ngc_lsp::LspConnector;
#[cfg(feature = "adapter-media")]
use gap_ngc_media::{MediaConnector, MediaConnectorConfig, ProviderAuth, ProviderRuntimeConfig};
#[cfg(feature = "adapter-ndc")]
use gap_ngc_ndc::{NdcAuthConfig, NdcConfig, NdcConnector};
#[cfg(feature = "adapter-olap")]
use gap_ngc_olap::{
    DEFAULT_MAX_BYTES_TO_READ, DEFAULT_MAX_ROWS_TO_READ, GapNetOlapTransport, OlapAuthConfig,
    OlapColumnSpec, OlapConfig, OlapConnector, OlapEngine, OlapScalarType, OlapTableSpec,
};
#[cfg(feature = "adapter-sql")]
use gap_ngc_sql::{
    ColumnDef, Dialect, OperationConfig, OperationKind, SqlConfig, SqlConnector, SqlType,
    SqliteDriver,
};
#[cfg(feature = "adapter-surreal")]
use gap_ngc_surreal::{SurrealAuthConfig, SurrealConfig, SurrealConnector, SurrealSqlEndpointMode};
#[allow(unused_imports)]
use gap_proto::ngc::v1::{OpKind as ProtoOpKind, SideEffectHint};
#[allow(unused_imports)]
use gap_sec::egress::EgressPolicy;
#[cfg(feature = "adapter-cli")]
use gap_sec::manifest::ExecAllowList;
#[cfg(feature = "adapter-cli")]
use gap_sec::sandbox::{SandboxLauncher, SandboxProfile};
#[allow(unused_imports)]
use gap_sec::vault::{RedactingVault, Redactor, Vault};
#[cfg(any(feature = "adapter-code", feature = "adapter-docs"))]
use gap_store::{Caller, SqliteConfig, SqliteContextStore};

#[allow(dead_code)]
fn redacting_vault(server_file: &ServerFile) -> (Arc<Redactor>, Arc<dyn Vault>) {
    let redactor = Arc::clone(server_file.secret_redactor());
    let vault: Arc<dyn Vault> = Arc::new(RedactingVault::new(
        Arc::new(ServerFileVaultAdapter::new(server_file)),
        Arc::clone(&redactor),
    ));
    (redactor, vault)
}

#[allow(dead_code)]
fn init_err(branch_id: &BranchId, redactor: &Redactor, msg: impl AsRef<str>) -> BranchBuildError {
    BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: redactor.redact_error_message(msg.as_ref()),
    }
}

#[allow(dead_code)]
fn resolve_rel_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

#[allow(dead_code)]
fn build_optional_tls_from_refs(
    server_file: &ServerFile,
    field_prefix: &str,
    ca_ref: Option<&gap_core::config::SecretRef>,
    cert_ref: Option<&gap_core::config::SecretRef>,
    key_ref: Option<&gap_core::config::SecretRef>,
    branch_id: &BranchId,
    redactor: &Redactor,
) -> Result<Option<TlsClientConfig>, BranchBuildError> {
    let Some(ca) = ca_ref else {
        if cert_ref.is_some() || key_ref.is_some() {
            return Err(init_err(
                branch_id,
                redactor,
                format!(
                    "{field_prefix} client mTLS credentials (`tls_cert_secret`/`tls_key_secret`) require `tls_ca_secret` (SEC-075, DATA-012)"
                ),
            ));
        }
        return Ok(None);
    };
    if cert_ref.is_some() != key_ref.is_some() {
        return Err(init_err(
            branch_id,
            redactor,
            format!(
                "{field_prefix} requires both `tls_cert_secret` and `tls_key_secret` when configuring client mTLS (SEC-075, DATA-012)"
            ),
        ));
    }
    let ca_secret = server_file.resolve_secret(ca, &format!("{field_prefix}.tls_ca_secret"))?;
    let cert_secret = match cert_ref {
        Some(c) => Some(server_file.resolve_secret(c, &format!("{field_prefix}.tls_cert_secret"))?),
        None => None,
    };
    let key_secret = match key_ref {
        Some(k) => Some(server_file.resolve_secret(k, &format!("{field_prefix}.tls_key_secret"))?),
        None => None,
    };
    let tls = TlsClientConfig::from_pem(
        ca_secret.expose_secret().as_bytes(),
        cert_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
        key_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
    )
    .map_err(|e| init_err(branch_id, redactor, e.to_string()))?;
    Ok(Some(tls))
}

#[allow(dead_code)]
fn require_tls_for_https(
    endpoint: &str,
    tls: &Option<TlsClientConfig>,
    field_prefix: &str,
    branch_id: &BranchId,
    redactor: &Redactor,
) -> Result<(), BranchBuildError> {
    if endpoint.starts_with("https://") && tls.is_none() {
        return Err(init_err(
            branch_id,
            redactor,
            format!("{field_prefix} https:// endpoint requires `tls_ca_secret` (SEC-075, ADR-033)"),
        ));
    }
    Ok(())
}

/// Builds an upstream GraphQL branch (`protocol = "graphql"`) with shared [`Redactor`] and
/// [`RedactingVault`] (`DATA-012`, `DATA-013`, `GQLX-001`..`GQLX-004`).
#[cfg(feature = "adapter-graphql")]
pub async fn build_default_graphql_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &GraphqlBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    let schema_source = if let Some(ref rel) = spec.schema_sdl_path {
        let full = resolve_rel_path(server_file.base_dir(), rel);
        let sdl = fs::read_to_string(&full).map_err(|e| {
            init_err(
                branch_id,
                &redactor,
                format!("branches[{branch_index}].graphql.schema_sdl_path read failed: {e}"),
            )
        })?;
        UpstreamSchemaSource::Sdl(sdl)
    } else if spec.federation_v2_discovery {
        UpstreamSchemaSource::FederationServiceSdl
    } else {
        UpstreamSchemaSource::LiveIntrospection
    };

    let auth_strategy = match spec.auth.kind {
        GraphqlAuthBranchKind::None => GraphqlAuthStrategy::Static {
            bearer_secret_ref: None,
            header_secret_refs: BTreeMap::new(),
        },
        GraphqlAuthBranchKind::Bearer => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].graphql.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].graphql.auth.secret"),
            )?;
            GraphqlAuthStrategy::Static {
                bearer_secret_ref: Some(sref.to_string()),
                header_secret_refs: BTreeMap::new(),
            }
        }
        GraphqlAuthBranchKind::ApiKey => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].graphql.auth.secret"),
                )
            })?;
            let hdr = spec.auth.name.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].graphql.auth.name"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].graphql.auth.secret"),
            )?;
            GraphqlAuthStrategy::Static {
                bearer_secret_ref: None,
                header_secret_refs: BTreeMap::from([(hdr.clone(), sref.to_string())]),
            }
        }
        GraphqlAuthBranchKind::HasuraClaims => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].graphql.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].graphql.auth.secret"),
            )?;
            let default_role = spec
                .auth
                .default_role
                .clone()
                .unwrap_or_else(|| "user".to_owned());
            let allowed_roles = if spec.auth.allowed_roles.is_empty() {
                vec![default_role.clone()]
            } else {
                spec.auth.allowed_roles.clone()
            };
            GraphqlAuthStrategy::HasuraClaims {
                algorithm: match spec.auth.algorithm.unwrap_or_default() {
                    HasuraJwtAlgSpec::EdDsa => HasuraJwtAlgorithm::EdDsa,
                    HasuraJwtAlgSpec::Hs256 => HasuraJwtAlgorithm::Hs256,
                },
                signing_key_secret: sref.to_string(),
                issuer: spec.auth.issuer.clone().unwrap_or_default(),
                default_role,
                allowed_roles,
                user_id_claim_key: "x-hasura-user-id".to_owned(),
                tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
                ttl_secs: spec.auth.ttl_secs.unwrap_or(30),
            }
        }
        GraphqlAuthBranchKind::TokenExchange => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].graphql.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].graphql.auth.secret"),
            )?;
            GraphqlAuthStrategy::TokenExchange {
                endpoint: spec.auth.token_endpoint.clone().unwrap_or_default(),
                client_id: spec.auth.client_id.clone().unwrap_or_default(),
                client_secret_ref: sref.to_string(),
                audience: spec.auth.audience.clone().unwrap_or_default(),
                target_scope: spec.auth.scope.clone(),
                allow_insecure: spec.allow_insecure,
            }
        }
    };

    let batch_strategy = match spec.batch_strategy {
        GraphqlBatchKind::Entities => BatchStrategy::Entities,
        GraphqlBatchKind::HasuraInFilter => BatchStrategy::HasuraInFilter {
            query_field: spec.hasura_query_field.clone().unwrap_or_default(),
            filter_arg: spec
                .hasura_filter_arg
                .clone()
                .unwrap_or_else(|| "where".to_owned()),
            key_field: spec
                .hasura_key_field
                .clone()
                .unwrap_or_else(|| "id".to_owned()),
            max_batch_size: spec.max_batch_size.unwrap_or(64),
        },
    };

    let field_prefix = format!("branches[{branch_index}].graphql");
    let tls = build_optional_tls_from_refs(
        server_file,
        &field_prefix,
        spec.tls_ca_secret.as_ref(),
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
        branch_id,
        &redactor,
    )?;
    require_tls_for_https(&spec.endpoint, &tls, &field_prefix, branch_id, &redactor)?;
    if let GraphqlAuthStrategy::TokenExchange { ref endpoint, .. } = auth_strategy {
        require_tls_for_https(
            endpoint,
            &tls,
            &format!("{field_prefix}.auth.token_endpoint"),
            branch_id,
            &redactor,
        )?;
    }

    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let gcfg = GraphqlConfig {
        connector_id: branch_id.to_string(),
        branch_namespace: branch_id.to_string(),
        endpoint: spec.endpoint.clone(),
        schema_source,
        auth_strategy,
        allow_insecure_non_loopback: spec.allow_insecure,
        allow_insecure: spec.allow_insecure,
        egress_allow: spec.egress_allow.clone(),
        read_only: spec.read_only,
        prefer_federation_entities: spec.prefer_federation_entities,
        federation_v2_discovery: spec.federation_v2_discovery,
        batch_strategy,
        default_timeout_ms: spec.default_timeout_ms.unwrap_or(10_000),
        max_batch_size: spec.max_batch_size.unwrap_or(64),
        max_in_flight: spec.max_in_flight.unwrap_or(8),
        max_page_size: spec.max_page_size.unwrap_or(100),
        max_response_bytes: server_file.config().limits.max_response_body_bytes,
        tls,
        approval_verifying_key: Some(approval_vk),
        ..GraphqlConfig::default()
    };

    let connector = GraphqlConnector::connect_with_security(gcfg, vault, Arc::clone(&redactor))
        .await
        .map_err(|e| init_err(branch_id, &redactor, e.message()))?;
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Builds a parameterized SQLite/SQL branch (`protocol = "sql"`) (`DATA-012`, `DATA-013`).
#[cfg(feature = "adapter-sql")]
pub async fn build_default_sql_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &SqlBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = server_file.secret_redactor();
    if let Some(ref pwd_ref) = spec.password_secret {
        let _ = server_file.resolve_secret(
            pwd_ref,
            &format!("branches[{branch_index}].sql.password_secret"),
        )?;
    }
    if spec.dialect == SqlDialectKind::Postgres {
        return Err(init_err(
            branch_id,
            redactor,
            "branches Postgres SQL driver requires programmatic driver injection outside offline gap.toml defaults",
        ));
    }
    let operations = spec
        .operations
        .iter()
        .map(|op| OperationConfig {
            name: op.name.clone(),
            kind: match op.kind {
                SqlOpKind::GetByKey => OperationKind::GetByKey,
                SqlOpKind::List => OperationKind::List,
            },
            table: op.table.clone(),
            columns: op
                .columns
                .iter()
                .map(|c| ColumnDef {
                    name: c.name.clone(),
                    sql_type: match c.sql_type {
                        SqlColumnTypeKind::Text => SqlType::Text,
                        SqlColumnTypeKind::Integer => SqlType::Integer,
                        SqlColumnTypeKind::Float => SqlType::Float,
                        SqlColumnTypeKind::Boolean => SqlType::Boolean,
                        SqlColumnTypeKind::Uuid => SqlType::Uuid,
                        SqlColumnTypeKind::Timestamp => SqlType::Timestamp,
                        SqlColumnTypeKind::Json => SqlType::Json,
                        SqlColumnTypeKind::Bytes => SqlType::Bytes,
                    },
                    nullable: c.nullable,
                })
                .collect(),
            key_columns: op.key_columns.clone(),
            row_cap: op.row_cap.unwrap_or(100),
            statement_timeout_ms: op.statement_timeout_ms.unwrap_or(5_000),
            simulated_latency_ms: 0,
        })
        .collect();

    let scfg = SqlConfig {
        connector_id: branch_id.to_string(),
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        dialect: Dialect::Sqlite,
        dsn: spec.dsn.clone(),
        max_in_flight: spec.max_in_flight.unwrap_or(8),
        max_batch_size: spec.max_batch_size.unwrap_or(1000),
        max_page_size: spec.max_page_size.unwrap_or(1000),
        max_response_bytes: server_file.config().limits.max_response_body_bytes,
        operations,
    };

    let resolved_dsn = if spec.dsn == ":memory:" {
        ":memory:".to_owned()
    } else {
        resolve_rel_path(server_file.base_dir(), &spec.dsn)
            .display()
            .to_string()
    };
    let driver = SqliteDriver::open(&resolved_dsn)
        .map_err(|e| init_err(branch_id, redactor, e.to_string()))?;
    let connector =
        SqlConnector::new(scfg, driver).map_err(|e| init_err(branch_id, redactor, e))?;
    wrap_connector_with_redactor(branch_id, connector, redactor).await
}

#[cfg(feature = "adapter-grpc")]
fn resolve_grpc_credentials(
    server_file: &ServerFile,
    field_prefix: &str,
    branch_id: &BranchId,
    auth: &BranchAuthSpec,
) -> Result<Vec<GrpcCredential>, BranchBuildError> {
    let redactor = server_file.secret_redactor();
    match auth.kind {
        BranchAuthKind::None => Ok(Vec::new()),
        BranchAuthKind::Bearer => {
            let sref = auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    redactor,
                    format!("missing `{field_prefix}.auth.secret`"),
                )
            })?;
            let sec = server_file.resolve_secret(sref, &format!("{field_prefix}.auth.secret"))?;
            Ok(vec![GrpcCredential::Bearer {
                token: Secret::new(sec.expose_secret().to_owned()),
            }])
        }
        BranchAuthKind::ApiKey => {
            let sref = auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    redactor,
                    format!("missing `{field_prefix}.auth.secret`"),
                )
            })?;
            let key = auth.name.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    redactor,
                    format!("missing `{field_prefix}.auth.name`"),
                )
            })?;
            let sec = server_file.resolve_secret(sref, &format!("{field_prefix}.auth.secret"))?;
            Ok(vec![GrpcCredential::AsciiHeader {
                key: key.clone(),
                value: Secret::new(sec.expose_secret().to_owned()),
            }])
        }
    }
}

/// Builds a dynamic Protobuf/gRPC branch (`protocol = "grpc"`) (`DATA-012`, `DATA-013`).
#[cfg(feature = "adapter-grpc")]
pub async fn build_default_grpc_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &GrpcBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = server_file.secret_redactor();
    let source = if let Some(ref desc_path) = spec.descriptor_set_path {
        let full = resolve_rel_path(server_file.base_dir(), desc_path);
        let bytes = fs::read(&full).map_err(|e| {
            init_err(
                branch_id,
                redactor,
                format!("branches[{branch_index}].grpc.descriptor_set_path read failed: {e}"),
            )
        })?;
        DescriptorSource::FileDescriptorSet(bytes)
    } else if !spec.proto_files.is_empty() {
        DescriptorSource::ProtoFiles {
            files: spec
                .proto_files
                .iter()
                .map(|p| resolve_rel_path(server_file.base_dir(), p))
                .collect(),
            include_dirs: spec
                .include_dirs
                .iter()
                .map(|d| resolve_rel_path(server_file.base_dir(), d))
                .collect(),
        }
    } else {
        DescriptorSource::ServerReflection {
            services: spec.reflection_services.clone(),
        }
    };

    let credentials = resolve_grpc_credentials(
        server_file,
        &format!("branches[{branch_index}].grpc"),
        branch_id,
        &spec.auth,
    )?;
    let grpc_tier = match trust_tier {
        TrustTier::T0 => GrpcTrustTier::T0,
        TrustTier::T1 => GrpcTrustTier::T1,
        TrustTier::T2 => GrpcTrustTier::T2,
    };
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, redactor)?;
    let gcfg = GrpcConfig {
        connector_id: branch_id.to_string(),
        endpoint: spec.endpoint.clone(),
        source,
        trust_tier: grpc_tier,
        admin_policy: AdminClassificationPolicy {
            accept_idempotency_options: spec.accept_idempotency_options,
            approved_query_methods: spec.approved_query_methods.iter().cloned().collect(),
            approved_side_effects: BTreeMap::new(),
        },
        credentials,
        allow_insecure_non_loopback: spec.allow_insecure,
        allow_insecure: spec.allow_insecure,
        egress_allow: spec.egress_allow.clone(),
        default_timeout_ms: spec.default_timeout_ms.unwrap_or(10_000),
        max_batch_size: spec.max_batch_size.unwrap_or(64),
        max_in_flight: spec.max_in_flight.unwrap_or(8),
        max_page_size: spec.max_page_size.unwrap_or(256),
        max_response_bytes: server_file.config().limits.max_response_body_bytes,
        approval_verifying_key: Some(approval_vk),
        ..GrpcConfig::default()
    };

    let connector = GrpcConnector::connect(gcfg)
        .await
        .map_err(|e| init_err(branch_id, redactor, e.message()))?;
    wrap_connector_with_redactor(branch_id, connector, redactor).await
}

#[cfg(feature = "adapter-cli")]
fn parse_cli_argv_template(raw_args: &[String]) -> ArgvTemplate {
    let tokens = raw_args
        .iter()
        .map(|tok| {
            if let Some(inner) = tok.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                && !inner.is_empty()
            {
                TemplateToken::BoundArg {
                    flag: None,
                    arg_name: inner.to_owned(),
                    constraint: ArgConstraint::SafeText {
                        max_len: 1024,
                        allow_leading_dash: false,
                    },
                    required: false,
                }
            } else {
                TemplateToken::Literal(tok.clone())
            }
        })
        .collect();
    ArgvTemplate::new(tokens)
}

/// Builds a sandboxed sha256-pinned CLI branch (`protocol = "cli"`) (`DATA-012`, `DATA-013`).
#[cfg(feature = "adapter-cli")]
pub async fn build_default_cli_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &CliBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = server_file.secret_redactor();
    let binary_path = PathBuf::from(&spec.command);
    let mut allow_list = ExecAllowList::new();
    allow_list
        .register(&binary_path, Some(&spec.sha256))
        .map_err(|e| {
            init_err(
                branch_id,
                redactor,
                format!("branches[{branch_index}].cli allowlist check failed: {e}"),
            )
        })?;
    let launcher = Arc::new(SandboxLauncher::new(allow_list));

    let auth = match spec.gateway_auth_secret.as_ref() {
        Some(sref) => {
            let sec = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].cli.gateway_auth_secret"),
            )?;
            CliGatewayAuth::RequireBearerToken {
                expected_token: sec.expose_secret().to_owned(),
            }
        }
        None => CliGatewayAuth::AllowLocalStdioUnauthenticated,
    };

    let schema_sdl = if let Some(ref sdl) = spec.schema_sdl {
        sdl.clone()
    } else if let Some(ref rel) = spec.schema_sdl_path {
        let full = resolve_rel_path(server_file.base_dir(), rel);
        fs::read_to_string(&full).map_err(|e| {
            init_err(
                branch_id,
                redactor,
                format!("branches[{branch_index}].cli.schema_sdl_path read failed: {e}"),
            )
        })?
    } else {
        let mut q = String::new();
        let mut m = String::new();
        for op in &spec.operations {
            match op.kind {
                CliOpKind::Query => q.push_str(&format!("  {}: JSON\n", op.name)),
                CliOpKind::Mutation => m.push_str(&format!("  {}: JSON\n", op.name)),
            }
        }
        let mut out = String::new();
        if !q.is_empty() {
            out.push_str(&format!("type Query {{\n{q}}}\n"));
        }
        if !m.is_empty() {
            out.push_str(&format!("type Mutation {{\n{m}}}\n"));
        }
        out
    };

    let env_overrides = server_file.env_overrides_clone();
    let mut env_source = BTreeMap::new();
    for key in &spec.env_allowlist {
        let val = env_overrides
            .as_ref()
            .and_then(|m| m.get(key).cloned())
            .or_else(|| std::env::var(key).ok());
        if let Some(v) = val {
            env_source.insert(key.clone(), v);
        }
    }
    let work_dir = resolve_state_dir(server_file)
        .join("cli-work")
        .join(branch_id.as_str());
    let _ = fs::create_dir_all(&work_dir);

    let mut operations = BTreeMap::new();
    for op in &spec.operations {
        let mut profile = SandboxProfile::restricted(trust_tier, work_dir.clone());
        profile.env_allowlist = spec.env_allowlist.clone();
        if let Some(ms) = op.timeout_ms {
            profile.timeout = Duration::from_millis(ms);
        }
        operations.insert(
            op.name.clone(),
            CliOperationSpec {
                name: op.name.clone(),
                kind: match op.kind {
                    CliOpKind::Query => ProtoOpKind::Query,
                    CliOpKind::Mutation => ProtoOpKind::Mutation,
                },
                description: op
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("CLI operation {}", op.name)),
                side_effect: match op.side_effect {
                    CliSideEffectKind::None => SideEffectHint::SeNone,
                    CliSideEffectKind::Reversible => SideEffectHint::SeReversible,
                    CliSideEffectKind::Irreversible => SideEffectHint::SeIrreversible,
                },
                idempotent: op.idempotent,
                supports_dry_run: op.supports_dry_run,
                binary_path: binary_path.clone(),
                template: parse_cli_argv_template(&op.args),
                sandbox_profile: profile,
                env_source: env_source.clone(),
            },
        );
    }

    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, redactor)?;
    let ccfg = CliConnectorConfig {
        connector_id: branch_id.to_string(),
        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
        schema_sdl,
        launcher,
        auth,
        operations,
    };
    wrap_connector_with_redactor(
        branch_id,
        CliConnector::new(ccfg).with_approval_verifying_key(approval_vk),
        redactor,
    )
    .await
}

/// Builds a repository code/documentation graph branch (`protocol = "code"`) (`DATA-012`).
#[cfg(feature = "adapter-code")]
pub async fn build_default_code_branch(
    server_file: &ServerFile,
    branch_id: &BranchId,
    spec: &CodeBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = server_file.secret_redactor();
    let db_path = resolve_state_dir(server_file).join(format!("code-{branch_id}.db"));
    let store = Arc::new(
        SqliteContextStore::open(SqliteConfig::new(&db_path), Arc::new(SystemClock))
            .map_err(|e| init_err(branch_id, redactor, format!("code store open failed: {e}")))?,
    );
    let default_tenant: TenantScope = server_file.config().gateway.default_tenant.scope();
    let caller = Caller::new("gap-server");
    let root_dir = resolve_rel_path(server_file.base_dir(), &spec.root_dir);
    let mut idx_cfg =
        CodeIndexConfig::new(&spec.repo_id, root_dir).with_retrieval_mode(spec.retrieval_mode);
    if !spec.scip_paths.is_empty() {
        idx_cfg = idx_cfg.with_scip_paths(
            spec.scip_paths
                .iter()
                .map(|p| resolve_rel_path(server_file.base_dir(), p))
                .collect(),
        );
    }
    if let Some(debounce) = spec.debounce_ms {
        idx_cfg = idx_cfg.with_debounce_ms(debounce);
    }
    if !spec.enabled_languages.is_empty() {
        idx_cfg = idx_cfg.with_enabled_languages(spec.enabled_languages.clone());
    }
    if !spec.external_grammar_plugins.is_empty() {
        idx_cfg = idx_cfg.with_external_grammar_plugins(spec.external_grammar_plugins.clone());
    }
    if !spec.wasm_grammar_plugins.is_empty() {
        idx_cfg = idx_cfg.with_wasm_grammar_plugins(spec.wasm_grammar_plugins.clone());
    }
    let mut indexer = CodeIndexer::new(
        idx_cfg,
        Arc::clone(&store),
        default_tenant.clone(),
        caller.clone(),
    );
    if spec.index_on_startup {
        indexer
            .reindex_full()
            .map_err(|e| init_err(branch_id, redactor, format!("code index failed: {e}")))?;
    }
    let connector = CodeGraphConnector::from_indexer(branch_id.as_str(), &indexer)
        .with_retrieval_mode(spec.retrieval_mode);
    wrap_connector_with_redactor(branch_id, connector, redactor).await
}

/// Builds a Hasura v3 OpenDD / NDC v0.2 branch (`protocol = "ndc"`) with shared [`RedactingVault`]
/// (`DATA-012`, `DATA-013`, `NDC-001`..`NDC-008`).
#[cfg(feature = "adapter-ndc")]
pub async fn build_default_ndc_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &NdcBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    let auth = match spec.auth.kind {
        BranchAuthKind::None => NdcAuthConfig::None,
        BranchAuthKind::Bearer => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].ndc.auth.secret"),
                )
            })?;
            let _ = server_file
                .resolve_secret(sref, &format!("branches[{branch_index}].ndc.auth.secret"))?;
            NdcAuthConfig::BearerSecretRef {
                secret_ref: sref.to_string(),
            }
        }
        BranchAuthKind::ApiKey => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].ndc.auth.secret"),
                )
            })?;
            let hdr = spec.auth.name.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].ndc.auth.name"),
                )
            })?;
            let _ = server_file
                .resolve_secret(sref, &format!("branches[{branch_index}].ndc.auth.secret"))?;
            NdcAuthConfig::HeaderSecretRef {
                header_name: hdr.clone(),
                secret_ref: sref.to_string(),
            }
        }
    };
    let tls = build_optional_tls_from_refs(
        server_file,
        &format!("branches[{branch_index}].ndc"),
        spec.tls_ca_secret.as_ref(),
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
        branch_id,
        &redactor,
    )?;
    require_tls_for_https(
        &spec.endpoint,
        &tls,
        &format!("branches[{branch_index}].ndc"),
        branch_id,
        &redactor,
    )?;
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let mut ncfg = NdcConfig::new(branch_id.as_str(), &spec.endpoint)
        .with_auth(auth)
        .with_tenant_column(&spec.tenant_column)
        .with_global_read_only_collections(
            spec.global_read_only_collections
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
        )
        .with_read_only(spec.read_only)
        .with_allow_insecure_http(spec.allow_insecure)
        .with_egress_allow(spec.egress_allow.clone())
        .with_max_rows(spec.max_rows.unwrap_or(1_000))
        .with_max_batch_size(spec.max_batch_size.unwrap_or(64))
        .with_max_in_flight(spec.max_in_flight.unwrap_or(64))
        .with_max_response_bytes(server_file.config().limits.max_response_body_bytes)
        .with_approval_verifying_key(approval_vk);
    if let Some(ms) = spec.timeout_ms {
        ncfg = ncfg.with_timeout(Duration::from_millis(ms));
    }
    if let Some(tls_cfg) = tls {
        ncfg = ncfg.with_tls(tls_cfg);
    }

    let connector = NdcConnector::from_config(ncfg, &*vault, Arc::clone(&redactor))
        .map_err(|e| init_err(branch_id, &redactor, e.message()))?;
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Builds a guarded ClickHouse HTTP analytical OLAP branch (`protocol = "olap"`) (`DATA-001`..`DATA-006`,
/// `DATA-012`, `DATA-013`, `ADR-039`).
#[cfg(feature = "adapter-olap")]
pub async fn build_default_olap_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    spec: &OlapBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    let egress_policy =
        EgressPolicy::for_branch(&spec.endpoint, spec.allow_insecure, &spec.egress_allow)
            .map_err(|e| init_err(branch_id, &redactor, e.to_string()))?;
    let auth = match spec.auth.kind {
        OlapAuthBranchKind::None => OlapAuthConfig::None,
        OlapAuthBranchKind::ClickhouseHeaders => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].olap.auth.secret"),
                )
            })?;
            let user = spec.auth.user.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].olap.auth.user"),
                )
            })?;
            let _ = server_file
                .resolve_secret(sref, &format!("branches[{branch_index}].olap.auth.secret"))?;
            OlapAuthConfig::ClickHouseHeadersSecretRef {
                user: user.clone(),
                key_secret: sref.to_string(),
            }
        }
        OlapAuthBranchKind::Header => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].olap.auth.secret"),
                )
            })?;
            let hdr = spec.auth.name.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].olap.auth.name"),
                )
            })?;
            let _ = server_file
                .resolve_secret(sref, &format!("branches[{branch_index}].olap.auth.secret"))?;
            OlapAuthConfig::HeaderSecretRef {
                header: hdr.clone(),
                secret_ref: sref.to_string(),
            }
        }
    };

    let tables = spec
        .tables
        .iter()
        .map(|tbl| OlapTableSpec {
            name: tbl.name.clone(),
            database: tbl.database.clone(),
            tenant_column: tbl
                .tenant_column
                .clone()
                .unwrap_or_else(|| "tenant_id".to_owned()),
            global_small_lookup: tbl.global_small_lookup,
            partition_keys: tbl.partition_keys.clone(),
            columns: tbl
                .columns
                .iter()
                .map(|c| OlapColumnSpec {
                    name: c.name.clone(),
                    scalar_type: match c.scalar_type {
                        OlapScalarBranchKind::String => OlapScalarType::String,
                        OlapScalarBranchKind::Int64 => OlapScalarType::Int64,
                        OlapScalarBranchKind::Float64 => OlapScalarType::Float64,
                        OlapScalarBranchKind::Bool => OlapScalarType::Bool,
                        OlapScalarBranchKind::Date => OlapScalarType::Date,
                        OlapScalarBranchKind::DateTime => OlapScalarType::DateTime,
                        OlapScalarBranchKind::Json => OlapScalarType::Json,
                    },
                    nullable: c.nullable,
                    pii: c.pii,
                })
                .collect(),
            description: tbl.description.clone(),
        })
        .collect();

    let mut ocfg = OlapConfig::new(branch_id.as_str(), &spec.endpoint, tables);
    ocfg.database = spec.database.clone();
    ocfg.engine = OlapEngine::ClickHouseHttp;
    ocfg.read_only = spec.read_only;
    ocfg.allow_append_insert = spec.allow_append_insert;
    ocfg.writable_tables = spec.writable_tables.iter().cloned().collect();
    if let Some(v) = spec.max_insert_batch_rows {
        ocfg.max_insert_batch_rows = v;
    }
    ocfg.max_rows_to_read = spec.max_rows_to_read.unwrap_or(DEFAULT_MAX_ROWS_TO_READ);
    ocfg.max_bytes_to_read = spec.max_bytes_to_read.unwrap_or(DEFAULT_MAX_BYTES_TO_READ);
    if let Some(v) = spec.max_result_rows {
        ocfg.max_result_rows = v;
    }
    if let Some(v) = spec.max_batch_keys {
        ocfg.max_batch_keys = v;
    }
    ocfg.max_response_bytes =
        usize::try_from(server_file.config().limits.max_response_body_bytes).unwrap_or(usize::MAX);
    ocfg.allow_insecure_http = spec.allow_insecure;
    ocfg.egress_policy = egress_policy;
    if let Some(ms) = spec.timeout_ms {
        ocfg.timeout = Duration::from_millis(ms);
    }
    ocfg.auth = auth;
    let olap_prefix = format!("branches[{branch_index}].olap");
    let olap_tls = build_optional_tls_from_refs(
        server_file,
        &olap_prefix,
        spec.tls_ca_secret.as_ref(),
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
        branch_id,
        &redactor,
    )?;
    require_tls_for_https(
        &spec.endpoint,
        &olap_tls,
        &olap_prefix,
        branch_id,
        &redactor,
    )?;
    ocfg.tls = olap_tls;

    let transport = GapNetOlapTransport::from_config(&ocfg, &*vault, Arc::clone(&redactor))
        .map_err(|e| init_err(branch_id, &redactor, e.message()))?;
    let connector = OlapConnector::new(ocfg, transport)
        .map_err(|e| init_err(branch_id, &redactor, e.message()))?;
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Builds a BSL-free SurrealDB 3.x HTTP `/sql` branch (`protocol = "surreal"`) (`DATA-007`..`DATA-013`,
/// `ADR-040`).
#[cfg(feature = "adapter-surreal")]
pub async fn build_default_surreal_branch(
    server_file: &ServerFile,
    branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &SurrealBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    let auth = match spec.auth.kind {
        SurrealAuthBranchKind::None => SurrealAuthConfig::None,
        SurrealAuthBranchKind::Basic => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].surreal.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].surreal.auth.secret"),
            )?;
            let username_secret = if let Some(ref uref) = spec.auth.username_secret {
                let _ = server_file.resolve_secret(
                    uref,
                    &format!("branches[{branch_index}].surreal.auth.username_secret"),
                )?;
                Some(uref.to_string())
            } else {
                None
            };
            SurrealAuthConfig::Basic {
                username: spec.auth.username.clone(),
                username_secret,
                password_secret: sref.to_string(),
            }
        }
        SurrealAuthBranchKind::Bearer => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].surreal.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].surreal.auth.secret"),
            )?;
            SurrealAuthConfig::Bearer {
                token_secret: sref.to_string(),
            }
        }
        SurrealAuthBranchKind::Jwt => {
            let sref = spec.auth.secret.as_ref().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!("missing branches[{branch_index}].surreal.auth.secret"),
                )
            })?;
            let _ = server_file.resolve_secret(
                sref,
                &format!("branches[{branch_index}].surreal.auth.secret"),
            )?;
            SurrealAuthConfig::Jwt {
                token_secret: sref.to_string(),
            }
        }
    };

    let endpoint_mode = match spec.sql_endpoint_mode {
        SurrealSqlEndpointModeConfig::HeaderScoped => SurrealSqlEndpointMode::HeaderScoped,
        SurrealSqlEndpointModeConfig::PathScopedV4 => SurrealSqlEndpointMode::PathScopedV4,
    };
    let mut scfg = SurrealConfig::new(
        branch_id.as_str(),
        &spec.endpoint,
        &spec.namespace,
        &spec.database,
    )
    .with_auth(auth)
    .with_tenant_field(&spec.tenant_field)
    .with_read_only(spec.read_only)
    .with_sql_endpoint_mode(endpoint_mode)
    .with_read_only_strict(spec.read_only_strict);
    if let Some(ref compat) = spec.compatibility_version {
        scfg = scfg.with_compatibility_version(compat);
    }
    if let Some(max_stale) = spec.read_only_max_staleness_ms {
        scfg = scfg.with_read_only_max_staleness_ms(max_stale);
    }
    if let Some(r) = spec.max_rows {
        scfg = scfg.with_max_rows(r);
    }
    if let Some(d) = spec.max_depth {
        scfg = scfg.with_max_depth(d);
    }
    if let Some(b) = spec.max_batch_size {
        scfg.max_batch_size = b;
    }
    if let Some(i) = spec.max_in_flight {
        scfg.max_in_flight = i;
    }
    if let Some(ms) = spec.timeout_ms {
        scfg.request_timeout = Duration::from_millis(ms);
    }
    scfg.max_response_bytes = server_file.config().limits.max_response_body_bytes;
    scfg.allow_insecure_http = spec.allow_insecure;
    scfg.egress_allow = spec.egress_allow.clone();
    scfg.trust_tier = trust_tier;
    let surreal_prefix = format!("branches[{branch_index}].surreal");
    let surreal_tls = build_optional_tls_from_refs(
        server_file,
        &surreal_prefix,
        spec.tls_ca_secret.as_ref(),
        spec.tls_cert_secret.as_ref(),
        spec.tls_key_secret.as_ref(),
        branch_id,
        &redactor,
    )?;
    require_tls_for_https(
        &spec.endpoint,
        &surreal_tls,
        &surreal_prefix,
        branch_id,
        &redactor,
    )?;
    scfg.tls = surreal_tls;

    let connector = SurrealConnector::connect(scfg, &*vault, Arc::clone(&redactor))
        .map_err(|e| init_err(branch_id, &redactor, e.message()))?;
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-graphql` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-graphql"))]
pub async fn build_default_graphql_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _spec: &GraphqlBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason:
            "branch protocol `graphql` requires `gap-server` feature `adapter-graphql` (`FED-014`)"
                .to_owned(),
    })
}

/// Stub error constructor when `adapter-sql` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-sql"))]
pub async fn build_default_sql_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _spec: &SqlBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `sql` requires `gap-server` feature `adapter-sql` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-grpc` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-grpc"))]
pub async fn build_default_grpc_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &GrpcBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `grpc` requires `gap-server` feature `adapter-grpc` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-cli` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-cli"))]
pub async fn build_default_cli_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &CliBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `cli` requires `gap-server` feature `adapter-cli` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-code` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-code"))]
pub async fn build_default_code_branch(
    _server_file: &ServerFile,
    branch_id: &BranchId,
    _spec: &CodeBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `code` requires `gap-server` feature `adapter-code` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-ndc` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-ndc"))]
pub async fn build_default_ndc_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _spec: &NdcBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `ndc` requires `gap-server` feature `adapter-ndc` (`FED-014`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-olap` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-olap"))]
pub async fn build_default_olap_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _spec: &OlapBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `olap` requires `gap-server` feature `adapter-olap` (`FED-014`)"
            .to_owned(),
    })
}

/// Builds a semantic-first `gap-ngc-browser` branch (`CUA-001`..`CUA-014`).
#[cfg(feature = "adapter-browser")]
pub async fn build_default_browser_branch(
    server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &BrowserBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    if trust_tier != TrustTier::T2 {
        return Err(init_err(
            branch_id,
            &redactor,
            "browser branches must remain TrustTier::T2 (external web content is untrusted, CUA-002)",
        ));
    }
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let policy = gap_ngc_browser::BrowserPolicy::from_spec(spec.clone())
        .with_vault(vault)
        .with_redactor(Arc::clone(&redactor))
        .with_approval_verifying_key(approval_vk);
    let driver = Arc::new(gap_ngc_browser::CdpBrowserDriver::new(policy.clone()));
    let connector = gap_ngc_browser::BrowserConnector::new(branch_id.as_str(), policy, driver);
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-browser` feature is disabled (`CUA-001`).
#[cfg(not(feature = "adapter-browser"))]
pub async fn build_default_browser_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &BrowserBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason:
            "branch protocol `browser` requires `gap-server` feature `adapter-browser` (`CUA-001`)"
                .to_owned(),
    })
}

/// Builds a sandboxed `gap-ngc-computer` branch (`CUA-001`..`CUA-014`).
#[cfg(feature = "adapter-computer")]
pub async fn build_default_computer_branch(
    server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &ComputerBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let (redactor, vault) = redacting_vault(server_file);
    let cfg = gap_ngc_computer::ComputerConnectorConfig {
        connector_id: branch_id.as_str().to_owned(),
        connector_version: "0.1.0".to_owned(),
        spec: spec.clone(),
        profile: server_file.config().profile,
        trust_tier: Some(trust_tier),
        driver: None,
        vault: Some(vault),
        redactor: Arc::clone(&redactor),
        kill_switch: gap_ngc_computer::KillSwitch::new(),
        snapshot_generation: 1,
    };
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let connector = gap_ngc_computer::ComputerConnector::new(cfg)
        .map_err(|e| init_err(branch_id, &redactor, e.to_string()))?
        .with_approval_verifying_key(approval_vk);
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-computer` feature is disabled (`CUA-001`).
#[cfg(not(feature = "adapter-computer"))]
pub async fn build_default_computer_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &ComputerBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `computer` requires `gap-server` feature `adapter-computer` (`CUA-001`)"
            .to_owned(),
    })
}

/// Stub error constructor when `adapter-surreal` feature is disabled (`FED-014`).
#[cfg(not(feature = "adapter-surreal"))]
pub async fn build_default_surreal_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &SurrealBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason:
            "branch protocol `surreal` requires `gap-server` feature `adapter-surreal` (`FED-014`)"
                .to_owned(),
    })
}

/// Builds a lazy sandboxed `gap-ngc-lsp` bridge branch (`LSP-001`..`LSP-008`, `ADR-062`).
#[cfg(feature = "adapter-lsp")]
pub async fn build_default_lsp_branch(
    server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    spec: &LspBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = Arc::clone(server_file.secret_redactor());
    if server_file.config().profile == Profile::Prod && spec.allow_unpinned_dev {
        return Err(init_err(
            branch_id,
            &redactor,
            "lsp `allow_unpinned_dev = true` is forbidden in `prod` profile (LSP-003)",
        ));
    }
    let mut connector =
        LspConnector::from_branch_spec(branch_id.as_str(), spec, server_file.base_dir())
            .map_err(|e| init_err(branch_id, &redactor, e.to_string()))?
            .with_default_tenant(server_file.config().gateway.default_tenant.as_str())
            .with_strict_tenant(true);
    if spec.allow_writes {
        let approval_vk = super::vault_and_branches::load_approval_verifying_key(
            server_file,
            branch_id,
            &redactor,
        )?;
        connector = connector.with_approval_verifying_key(approval_vk);
    }
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-lsp` feature is disabled (`LSP-001`).
#[cfg(not(feature = "adapter-lsp"))]
pub async fn build_default_lsp_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &LspBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `lsp` requires `gap-server` feature `adapter-lsp` (`LSP-001`)"
            .to_owned(),
    })
}

/// Builds a universal vectorless `gap-ngc-docs` branch (`DOC-001`..`DOC-012`, `ADR-063`).
#[cfg(feature = "adapter-docs")]
pub async fn build_default_docs_branch(
    server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &DocsBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = Arc::clone(server_file.secret_redactor());
    let is_prod = server_file.config().profile == Profile::Prod;
    if is_prod && spec.libreoffice_bin.is_some() && !spec.libreoffice_sandbox {
        return Err(init_err(
            branch_id,
            &redactor,
            "docs `libreoffice_sandbox = false` is forbidden in `prod` profile when `libreoffice_bin` is set (DOC-005, SEC-070)",
        ));
    }
    let root_dir = resolve_rel_path(server_file.base_dir(), &spec.root_dir);
    let db_path = resolve_state_dir(server_file).join(format!("docs-{branch_id}.db"));
    let store = Arc::new(
        SqliteContextStore::open(SqliteConfig::new(&db_path), Arc::new(SystemClock))
            .map_err(|e| init_err(branch_id, &redactor, format!("docs store open failed: {e}")))?,
    );
    let default_tenant: TenantScope = server_file.config().gateway.default_tenant.scope();
    let caller = Caller::new("gap-server");
    let mut dcfg = DocsIndexerConfig::new(branch_id.as_str(), spec.kind, root_dir);
    dcfg.retrieval_mode = spec.retrieval_mode;
    dcfg.denied_globs = spec.denied_globs.clone();
    dcfg.denied_tags = spec.denied_tags.clone();
    dcfg.allow_office_write = spec.allow_office_write;
    dcfg.trust_tier = trust_tier;
    if let Some(max_bytes) = spec.max_file_bytes {
        dcfg.max_file_bytes = max_bytes;
    }
    if let Some(max_ratio) = spec.max_zip_ratio {
        dcfg.max_zip_ratio = max_ratio;
    }
    let libreoffice = spec.libreoffice_bin.as_ref().map(|bin| {
        let lo_cfg = LibreOfficeConfig {
            bin_path: Some(PathBuf::from(bin)),
            sandbox_enabled: spec.libreoffice_sandbox,
            is_prod,
            allow_unsandboxed_dev: !is_prod && !spec.libreoffice_sandbox,
            ..LibreOfficeConfig::default()
        };
        dcfg.libreoffice = Some(lo_cfg.clone());
        Arc::new(LibreOfficeBridge::new(lo_cfg))
    });
    let indexer = Arc::new(
        DocsIndexer::new(dcfg, store, default_tenant, caller)
            .map_err(|e| init_err(branch_id, &redactor, e.message()))?,
    );
    indexer.index_all().map_err(|e| {
        init_err(
            branch_id,
            &redactor,
            format!("docs index failed: {}", e.message()),
        )
    })?;
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let mut connector = DocsConnector::new(branch_id.as_str(), indexer)
        .with_strict_tenant(true)
        .with_approval_verifying_key(approval_vk);
    if let Some(lo) = libreoffice {
        connector = connector.with_libreoffice(lo);
    }
    if let Some(ref uno) = spec.uno_bridge {
        let secret = server_file.resolve_secret(
            &uno.auth_secret,
            &format!("branches.{branch_id}.docs.uno_bridge.auth_secret"),
        )?;
        let token = secret.expose_secret().to_owned();
        redactor.register_secret(&gap_sec::vault::SecretString::from_slice(&token));
        let uno_cfg = LiveLibreOfficeConfig {
            endpoint: uno.endpoint.clone(),
            auth_token: token,
            allow_live_write: uno.allow_live_write && spec.allow_office_write,
            allow_loopback_http: uno.allow_loopback_http,
            timeout: uno
                .timeout_ms
                .map(Duration::from_millis)
                .unwrap_or(DEFAULT_UNO_TIMEOUT),
            redactor: Arc::clone(&redactor),
            ..LiveLibreOfficeConfig::new(&uno.endpoint, "placeholder")
        };
        let uno_client = LiveLibreOfficeClient::new(uno_cfg).map_err(|e| {
            init_err(
                branch_id,
                &redactor,
                format!("UNO client init failed: {}", e.message()),
            )
        })?;
        connector = connector.with_uno_client(Arc::new(uno_client));
    }
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-docs` feature is disabled (`DOC-001`).
#[cfg(not(feature = "adapter-docs"))]
pub async fn build_default_docs_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &DocsBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `docs` requires `gap-server` feature `adapter-docs` (`DOC-001`)"
            .to_owned(),
    })
}

/// Builds a cost-capped, `ArtifactRef`-backed `gap-ngc-media` branch (`MED-001`..`MED-008`, `ADR-064`).
#[cfg(feature = "adapter-media")]
pub async fn build_default_media_branch(
    server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    trust_tier: TrustTier,
    spec: &MediaBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    let redactor = Arc::clone(server_file.secret_redactor());
    let workspace_root = resolve_rel_path(server_file.base_dir(), &spec.workspace_dir);
    let approval_vk =
        super::vault_and_branches::load_approval_verifying_key(server_file, branch_id, &redactor)?;
    let mut mcfg =
        MediaConnectorConfig::from_branch_spec(branch_id.as_str(), workspace_root, spec.clone());
    mcfg.trust_tier = trust_tier;
    mcfg.approval_verifying_key = Some(approval_vk);
    mcfg.redactor = Arc::clone(&redactor);
    for (idx, prov) in spec.providers.iter().enumerate() {
        let field_prefix = format!("branches.{branch_id}.media.providers[{idx}]");
        let auth = match prov.auth.kind {
            BranchAuthKind::None => ProviderAuth::None,
            BranchAuthKind::Bearer => {
                let sref = prov.auth.secret.as_ref().ok_or_else(|| {
                    init_err(
                        branch_id,
                        &redactor,
                        format!("missing {field_prefix}.auth.secret"),
                    )
                })?;
                let sec =
                    server_file.resolve_secret(sref, &format!("{field_prefix}.auth.secret"))?;
                let val = sec.expose_secret().to_owned();
                redactor.register_secret(&gap_sec::vault::SecretString::from_slice(&val));
                ProviderAuth::Bearer(val)
            }
            BranchAuthKind::ApiKey => {
                let sref = prov.auth.secret.as_ref().ok_or_else(|| {
                    init_err(
                        branch_id,
                        &redactor,
                        format!("missing {field_prefix}.auth.secret"),
                    )
                })?;
                let hdr = prov.auth.name.as_ref().ok_or_else(|| {
                    init_err(
                        branch_id,
                        &redactor,
                        format!("missing {field_prefix}.auth.name"),
                    )
                })?;
                let sec =
                    server_file.resolve_secret(sref, &format!("{field_prefix}.auth.secret"))?;
                let val = sec.expose_secret().to_owned();
                redactor.register_secret(&gap_sec::vault::SecretString::from_slice(&val));
                ProviderAuth::ApiKey {
                    name: hdr.clone(),
                    value: val,
                }
            }
        };
        let tls = if prov.tls_ca_secret.is_some()
            || prov.tls_cert_secret.is_some()
            || prov.tls_key_secret.is_some()
        {
            build_optional_tls_from_refs(
                server_file,
                &field_prefix,
                prov.tls_ca_secret.as_ref(),
                prov.tls_cert_secret.as_ref(),
                prov.tls_key_secret.as_ref(),
                branch_id,
                &redactor,
            )?
        } else if prov.endpoint.len() >= 8 && prov.endpoint[..8].eq_ignore_ascii_case("https://") {
            let pem = crate::enrich_wiring::resolve_system_ca_bundle_pem().ok_or_else(|| {
                init_err(
                    branch_id,
                    &redactor,
                    format!(
                        "{field_prefix} https:// endpoint requires `tls_ca_secret` or a readable system CA bundle (SEC-075, MED-010)"
                    ),
                )
            })?;
            Some(
                TlsClientConfig::from_pem(&pem, None, None)
                    .map_err(|e| init_err(branch_id, &redactor, e.to_string()))?,
            )
        } else {
            None
        };
        mcfg.providers.push(ProviderRuntimeConfig {
            spec: prov.clone(),
            auth,
            tls,
            redactor: Arc::clone(&redactor),
            max_artifact_bytes: mcfg.max_artifact_bytes,
        });
    }
    let connector =
        MediaConnector::new(mcfg).map_err(|e| init_err(branch_id, &redactor, e.to_string()))?;
    wrap_connector_with_redactor(branch_id, connector, &redactor).await
}

/// Stub error constructor when `adapter-media` feature is disabled (`MED-001`).
#[cfg(not(feature = "adapter-media"))]
pub async fn build_default_media_branch(
    _server_file: &ServerFile,
    _branch_index: usize,
    branch_id: &BranchId,
    _trust_tier: TrustTier,
    _spec: &MediaBranchSpec,
) -> Result<BranchRuntime, BranchBuildError> {
    Err(BranchBuildError::ConnectorInit {
        branch_id: branch_id.clone(),
        reason: "branch protocol `media` requires `gap-server` feature `adapter-media` (`MED-001`)"
            .to_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tls_tests {
    use super::*;
    use gap_core::config::{GapConfig, SecretRef};
    use std::collections::BTreeMap;

    // spec: SEC-075, DATA-012
    #[test]
    fn build_optional_tls_from_refs_fails_closed_on_incomplete_mtls() {
        let sf = ServerFile::from_config_in_dir_with_env(
            GapConfig::default(),
            PathBuf::from("."),
            BTreeMap::from([("CLIENT_CERT".to_owned(), "dummy-cert".to_owned())]),
        )
        .expect("server file");
        let branch_id = BranchId::new("ndc_b").expect("branch id");
        let redactor = Redactor::default();
        let cert_ref: SecretRef = "env://CLIENT_CERT".parse().expect("secret ref");
        let ca_ref: SecretRef = "env://CLIENT_CERT".parse().expect("ca ref");

        assert!(
            build_optional_tls_from_refs(&sf, "ndc", None, None, None, &branch_id, &redactor)
                .expect("no tls configured")
                .is_none()
        );
        let err_missing_ca = build_optional_tls_from_refs(
            &sf,
            "ndc",
            None,
            Some(&cert_ref),
            None,
            &branch_id,
            &redactor,
        )
        .expect_err("cert without ca must fail closed");
        assert!(err_missing_ca.to_string().contains("tls_ca_secret"));

        let err_half_pair = build_optional_tls_from_refs(
            &sf,
            "ndc",
            Some(&ca_ref),
            Some(&cert_ref),
            None,
            &branch_id,
            &redactor,
        )
        .expect_err("cert without key must fail closed");
        assert!(
            err_half_pair
                .to_string()
                .contains("both `tls_cert_secret` and `tls_key_secret`")
        );
    }
}
