//! Configuration, credentials, and schema source options for `gap-ngc-graphql` (`spec/09-compat.md` §5.4, `SEC-011`, `INV-15`, `ADR-023`).

use std::collections::BTreeMap;
use std::fmt;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::is_allowed_graphql_identifier;
use gap_core::secret::{REDACTED_MARKER, Secret};
use gap_net::TlsClientConfig;
use gap_sec::crypto::Ed25519VerifyingKey;
use http::{HeaderName, HeaderValue};
use serde_json::Value;
use url::{Host, Url};

/// Default hard cap on upstream GraphQL HTTP response body bytes (`16 MiB`).
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default hard cap on a single inbound `graphql-sse` event frame buffer (`1 MiB`, `GQLX-005`).
pub const DEFAULT_MAX_SSE_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum permitted lifetime (in seconds) for gateway-minted Hasura JWTs (`GQLX-001`, `GQLX-002`).
pub const MAX_HASURA_JWT_TTL_SECS: u64 = 60;

/// Default maximum accepted age for a signed `ApprovalProof` (`24 h`, `NGC-032`).
pub const DEFAULT_MAX_APPROVAL_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Forbidden HTTP headers that static credential config must never override.
const FORBIDDEN_AUTH_HEADERS: &[&str] =
    &["host", "content-length", "transfer-encoding", "connection"];

/// Source of the upstream GraphQL schema (`spec/09-compat.md` §5.4, `GQLX-003`).
#[derive(Debug, Clone)]
pub enum UpstreamSchemaSource {
    /// Upstream GraphQL SDL document.
    Sdl(String),
    /// Upstream GraphQL introspection JSON (`{ "__schema": ... }` or `{ "data": { "__schema": ... } }`).
    IntrospectionJson(Value),
    /// Query the live upstream endpoint with standard GraphQL `__schema` introspection
    /// (falling back to `{ _service { sdl } }` when standard introspection is disabled or
    /// `federation_v2_discovery` is enabled).
    LiveIntrospection,
    /// Query the live upstream Federation v2 subgraph via `{ _service { sdl } }` (`GQLX-003`).
    FederationServiceSdl,
}

/// Signing algorithm for gateway-minted Hasura JWT credentials (`GQLX-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HasuraJwtAlgorithm {
    /// Ed25519 asymmetric JWS (`EdDSA`, `RFC 8037`) via `gap_sec::crypto::Ed25519SigningKey`.
    EdDsa,
    /// HMAC-SHA256 symmetric JWS (`HS256`, `RFC 7518`) via `gap_sec::crypto::hmac_sha256`.
    Hs256,
}

/// Outbound upstream GraphQL authentication strategy (`GQLX-001`, `GQLX-002`, `SEC-011`).
///
/// Inbound caller bearer tokens carried in `CallScope::metadata` are NEVER forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphqlAuthStrategy {
    /// Static header / bearer secret lookup from `Vault` (plus backwards-compatible
    /// `GraphqlConfig::credentials`).
    Static {
        /// Optional `Vault` secret key or `SecretRef` for `Authorization: Bearer <token>`.
        bearer_secret_ref: Option<String>,
        /// Optional custom header name -> `Vault` secret key or `SecretRef` entries.
        header_secret_refs: BTreeMap<String, String>,
    },
    /// Gateway-minted short-lived (`1 <= ttl_secs <= 60`) Hasura JWT embedding
    /// `https://hasura.io/jwt/claims` derived from `CallScope` (`GQLX-001`, `GQLX-002`).
    HasuraClaims {
        /// JWS signing algorithm (`EdDsa` or `Hs256`).
        algorithm: HasuraJwtAlgorithm,
        /// `Vault` secret key or `SecretRef` holding the Ed25519 seed/PEM or HS256 secret.
        signing_key_secret: String,
        /// JWT `iss` claim (omitted if empty).
        issuer: String,
        /// Default role placed in `x-hasura-default-role`.
        default_role: String,
        /// Allowed roles placed in `x-hasura-allowed-roles` (defaults to `[default_role]` if empty).
        allowed_roles: Vec<String>,
        /// Claim key inside `https://hasura.io/jwt/claims` for the caller user id (defaults to `"x-hasura-user-id"`).
        user_id_claim_key: String,
        /// Claim key inside `https://hasura.io/jwt/claims` for the caller tenant id (defaults to `"x-hasura-tenant-id"`).
        tenant_id_claim_key: String,
        /// Token lifetime in seconds (`1..=60`).
        ttl_secs: u64,
    },
    /// RFC 8693 OAuth 2.0 Token Exchange executed via `gap_sec::authn::exchange::TokenExchangeClient`
    /// over `gap_net::HttpClient` (`GQLX-001`, `GQLX-002`, `ADR-033`, `SEC-011`).
    TokenExchange {
        /// Authorization server token endpoint (`https://...` or loopback `http://...`).
        endpoint: String,
        /// OAuth 2.0 client identifier.
        client_id: String,
        /// `Vault` secret key or `SecretRef` for the OAuth client secret / gateway assertion.
        client_secret_ref: String,
        /// Target RFC 8707 audience / resource URI.
        audience: String,
        /// Optional attenuated OAuth scope string.
        target_scope: Option<String>,
        /// Explicit dev/test override permitting cleartext `http://` token exchange endpoints.
        allow_insecure: bool,
    },
}

impl Default for GraphqlAuthStrategy {
    fn default() -> Self {
        Self::Static {
            bearer_secret_ref: None,
            header_secret_refs: BTreeMap::new(),
        }
    }
}

impl GraphqlAuthStrategy {
    /// Returns `true` when this strategy emits sensitive outbound credentials that require
    /// HTTPS (or explicit loopback / `allow_insecure_non_loopback`) on the GraphQL endpoint.
    #[must_use]
    pub fn sends_credentials(&self) -> bool {
        match self {
            Self::Static {
                bearer_secret_ref,
                header_secret_refs,
            } => bearer_secret_ref.is_some() || !header_secret_refs.is_empty(),
            Self::HasuraClaims { .. } | Self::TokenExchange { .. } => true,
        }
    }
}

/// Strategy used to batch `QueryRequest.foreach` join lookups (`GQLX-004`, `NGC-020`, `INV-18`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BatchStrategy {
    /// Existing behavior: Apollo Federation `_entities(representations: $reps)` when enabled and
    /// applicable, otherwise aliased root fields (`_b0`, `_b1`, ...).
    #[default]
    Entities,
    /// Hasura GraphQL Engine `{ <filter_arg>: { <key_field>: { _in: [...] } } }` filter batching
    /// streamed strictly via `SlotRows` and `ForeachRun::into_bounded_query_stream` (`GQLX-004`, `ADR-035`).
    HasuraInFilter {
        /// Upstream root Query field supporting `<filter_arg>` (defaults to requested operation if empty).
        query_field: String,
        /// Filter argument name on `query_field` (e.g. `"where"`).
        filter_arg: String,
        /// Join key field inside `<filter_arg>` and returned objects (e.g. `"id"`).
        key_field: String,
        /// Maximum distinct join keys packed into one `_in` batch (`>= 1`).
        max_batch_size: u32,
    },
}

/// Outbound HTTP authentication configured on the connector (`SEC-011`, `INV-15`).
///
/// Caller bearer tokens carried in incoming `CallScope::metadata` are NEVER forwarded.
#[derive(Clone)]
pub enum GraphqlCredential {
    /// Sends `authorization: Bearer <token>`.
    Bearer { token: Secret<String> },
    /// Sends a custom header (`<name>: <value>`).
    Header { name: String, value: Secret<String> },
}

impl fmt::Debug for GraphqlCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer { .. } => f
                .debug_struct("Bearer")
                .field("token", &REDACTED_MARKER)
                .finish(),
            Self::Header { name, .. } => f
                .debug_struct("Header")
                .field("name", name)
                .field("value", &REDACTED_MARKER)
                .finish(),
        }
    }
}

/// Admin side-effect classification override for upstream GraphQL mutations (`ADR-015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationSideEffectOverride {
    Reversible,
    Irreversible,
}

/// Entity key mapping enabling `_entities(representations: $reps)` batching for an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityBatchMapping {
    /// Upstream GraphQL `__typename` (e.g., `"Product"`).
    pub upstream_typename: String,
    /// Ordered argument/key field names mapped from operation arguments/`foreach` variables into representation objects.
    pub key_fields: Vec<String>,
}

/// Configuration for [`crate::GraphqlConnector`] (`spec/09-compat.md` §5.4, `ADR-023`).
#[derive(Debug, Clone)]
pub struct GraphqlConfig {
    /// Connector identifier advertised in `ConnectorDescription.connector_id`.
    pub connector_id: String,
    /// Connector version advertised in `ConnectorDescription.connector_version`.
    pub connector_version: String,
    /// Branch namespace prefix prepended as `<ns>_<Type>` in generated `schema_sdl` (`spec/09-compat.md` §5.4, `GQL-004`).
    pub branch_namespace: String,
    /// Upstream GraphQL HTTP endpoint URL (`POST`, `application/graphql-response+json`).
    pub endpoint: String,
    /// Schema source driving operation extraction and SDL normalization.
    pub schema_source: UpstreamSchemaSource,
    /// Static connector credentials (never caller bearer passthrough).
    pub credentials: Vec<GraphqlCredential>,
    /// Outbound GraphQL authentication strategy (`Static`, `HasuraClaims`, `TokenExchange`; `GQLX-001`).
    pub auth_strategy: GraphqlAuthStrategy,
    /// Explicit dev/test override permitting credentials over non-loopback `http://`.
    pub allow_insecure_non_loopback: bool,
    /// Explicit local-dev override permitting cleartext `http://` (and loopback when endpoint is
    /// loopback) under `EgressPolicy::for_branch` (`SEC-075`). Defaults to `false` (fail closed).
    pub allow_insecure: bool,
    /// Explicit per-branch `egress.allow[]` host or CIDR overrides (`SEC-075`).
    pub egress_allow: Vec<String>,
    /// Reject mutation execution (`read_only = true` hides/blocks `Mutate`).
    pub read_only: bool,
    /// Prefer Apollo Federation `_entities(representations: $reps)` for `foreach` when upstream advertises it and mapping matches.
    pub prefer_federation_entities: bool,
    /// Enable Apollo Federation v2 `{ _service { sdl } }` discovery when connecting (`GQLX-003`).
    pub federation_v2_discovery: bool,
    /// Join `foreach` batching strategy (`Entities` vs `HasuraInFilter`; `GQLX-004`).
    pub batch_strategy: BatchStrategy,
    /// Optional explicit entity representation mappings keyed by operation name.
    pub entity_mappings: BTreeMap<String, EntityBatchMapping>,
    /// Optional admin overrides for mutation side-effect hints (`ADR-015`).
    pub mutation_side_effects: BTreeMap<String, MutationSideEffectOverride>,
    /// Default request timeout in milliseconds (`NGC-025`).
    pub default_timeout_ms: u32,
    /// Maximum distinct `foreach` keys grouped into one upstream GraphQL request (`NGC-020`).
    pub max_batch_size: u32,
    /// Maximum concurrent upstream HTTP calls (`NGC-071`, `NGC-096`).
    pub max_in_flight: u32,
    /// Maximum Relay / offset page size advertised in `Limits`.
    pub max_page_size: u32,
    /// Maximum encoded NGC response bytes (`Limits.max_response_bytes`).
    pub max_response_bytes: u64,
    /// Maximum raw HTTP response bytes buffered from upstream (`16 MiB` default).
    pub max_upstream_body_bytes: usize,
    /// Maximum buffered byte length of a single inbound `graphql-sse` event frame (`1 MiB` default, `GQLX-005`).
    pub max_sse_frame_bytes: usize,
    /// Allow `MutateRequest.dry_run = true` simulation without issuing upstream GraphQL mutations.
    pub supports_dry_run: bool,
    /// Optional rustls client TLS/mTLS configuration for `https://` upstream endpoints (`ADR-033`, `SEC-075`).
    pub tls: Option<TlsClientConfig>,
    /// Optional gateway Ed25519 verifying key required to execute `SeIrreversible` mutations (`NGC-032`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Maximum accepted age (ms) for signed `ApprovalProof.decided_at` timestamps (`NGC-032`).
    pub max_approval_ttl_ms: i64,
}

impl Default for GraphqlConfig {
    fn default() -> Self {
        Self {
            connector_id: "gap-ngc-graphql".to_owned(),
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            branch_namespace: "upstream".to_owned(),
            endpoint: "http://127.0.0.1:4000/graphql".to_owned(),
            schema_source: UpstreamSchemaSource::LiveIntrospection,
            credentials: Vec::new(),
            auth_strategy: GraphqlAuthStrategy::default(),
            allow_insecure_non_loopback: false,
            allow_insecure: false,
            egress_allow: Vec::new(),
            read_only: false,
            prefer_federation_entities: true,
            federation_v2_discovery: false,
            batch_strategy: BatchStrategy::default(),
            entity_mappings: BTreeMap::new(),
            mutation_side_effects: BTreeMap::new(),
            default_timeout_ms: 10_000,
            max_batch_size: 64,
            max_in_flight: 8,
            max_page_size: 100,
            max_response_bytes: 4 * 1024 * 1024,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            max_sse_frame_bytes: DEFAULT_MAX_SSE_FRAME_BYTES,
            supports_dry_run: true,
            tls: None,
            approval_verifying_key: None,
            max_approval_ttl_ms: DEFAULT_MAX_APPROVAL_TTL_MS,
        }
    }
}

/// Validates a custom auth HTTP header name, rejecting framing overrides (`INV-15`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if `name` is a forbidden framing header or invalid HTTP header syntax.
pub fn validate_auth_header_name(name: &str) -> Result<HeaderName, NgcErrorInfo> {
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_AUTH_HEADERS.contains(&lower.as_str()) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("auth header `{lower}` cannot override transport framing header"),
        ));
    }
    HeaderName::from_bytes(lower.as_bytes()).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid HTTP header name `{lower}`"),
        )
    })
}

/// Validates [`GraphqlAuthStrategy`] invariants (`GQLX-001`, `GQLX-002`, `ADR-033`, `SEC-011`).
///
/// Rejects:
/// - `HasuraClaims` with `ttl_secs == 0` or `ttl_secs > 60`, empty `signing_key_secret`, or empty `default_role`
/// - `Static` with empty secret reference strings or forbidden/invalid header names
/// - `TokenExchange` with empty `endpoint`, `client_id`, `client_secret_ref`, `audience`, or non-loopback plain-HTTP `endpoint` without `allow_insecure`
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` or `FAILED_PRECONDITION` when any validation rule fails.
pub fn validate_auth_strategy(
    strategy: &GraphqlAuthStrategy,
    graphql_endpoint: &str,
    allow_insecure_non_loopback: bool,
) -> Result<(), NgcErrorInfo> {
    match strategy {
        GraphqlAuthStrategy::Static {
            bearer_secret_ref,
            header_secret_refs,
        } => {
            if let Some(sref) = bearer_secret_ref
                && sref.trim().is_empty()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "GraphqlAuthStrategy::Static bearer_secret_ref must not be empty",
                ));
            }
            for (hdr, sref) in header_secret_refs {
                validate_auth_header_name(hdr)?;
                if sref.trim().is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "GraphqlAuthStrategy::Static secret reference for header `{hdr}` must not be empty"
                        ),
                    ));
                }
            }
            validate_endpoint(
                graphql_endpoint,
                strategy.sends_credentials(),
                allow_insecure_non_loopback,
            )?;
            Ok(())
        }
        GraphqlAuthStrategy::HasuraClaims {
            signing_key_secret,
            default_role,
            ttl_secs,
            ..
        } => {
            if signing_key_secret.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "HasuraClaims signing_key_secret must not be empty",
                ));
            }
            if *ttl_secs == 0 || *ttl_secs > MAX_HASURA_JWT_TTL_SECS {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "HasuraClaims ttl_secs must be in 1..={MAX_HASURA_JWT_TTL_SECS}, got {ttl_secs}"
                    ),
                ));
            }
            if default_role.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "HasuraClaims default_role must not be empty",
                ));
            }
            validate_endpoint(graphql_endpoint, true, allow_insecure_non_loopback)?;
            Ok(())
        }
        GraphqlAuthStrategy::TokenExchange {
            endpoint,
            client_id,
            client_secret_ref,
            audience,
            allow_insecure,
            ..
        } => {
            if endpoint.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "TokenExchange endpoint must not be empty",
                ));
            }
            validate_endpoint(endpoint, true, *allow_insecure)?;
            if client_secret_ref.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "TokenExchange client_secret_ref must not be empty",
                ));
            }
            if client_id.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "TokenExchange client_id must not be empty",
                ));
            }
            if audience.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "TokenExchange audience must not be empty",
                ));
            }
            validate_endpoint(graphql_endpoint, true, allow_insecure_non_loopback)?;
            Ok(())
        }
    }
}

/// Validates [`BatchStrategy`] settings (`GQLX-004`, `NGC-015`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` when `HasuraInFilter` fields are empty, invalid GraphQL identifiers,
/// or `max_batch_size == 0`.
pub fn validate_batch_strategy(strategy: &BatchStrategy) -> Result<(), NgcErrorInfo> {
    match strategy {
        BatchStrategy::Entities => Ok(()),
        BatchStrategy::HasuraInFilter {
            query_field,
            filter_arg,
            key_field,
            max_batch_size,
        } => {
            if *max_batch_size == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "BatchStrategy::HasuraInFilter max_batch_size must be >= 1",
                ));
            }
            let qf = query_field.trim();
            if !qf.is_empty() && !is_allowed_graphql_identifier(qf) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid HasuraInFilter query_field `{query_field}`"),
                ));
            }
            let fa = filter_arg.trim();
            if fa.is_empty() || !is_allowed_graphql_identifier(fa) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid HasuraInFilter filter_arg `{filter_arg}`"),
                ));
            }
            let kf = key_field.trim();
            if kf.is_empty() || !is_allowed_graphql_identifier(kf) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid HasuraInFilter key_field `{key_field}`"),
                ));
            }
            Ok(())
        }
    }
}

/// Validates and parses the configured endpoint URL (`SEC-011`, `INV-15`).
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` for invalid URL syntax or unsupported scheme, and `FAILED_PRECONDITION`
/// if credentials would travel over cleartext `http://` to a non-loopback host without
/// `allow_insecure_non_loopback`.
pub fn validate_endpoint(
    endpoint: &str,
    has_credentials: bool,
    allow_insecure_non_loopback: bool,
) -> Result<Url, NgcErrorInfo> {
    let url = Url::parse(endpoint).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("invalid upstream GraphQL URL: {err}"),
        )
    })?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "upstream GraphQL endpoint URL must not carry userinfo or fragments",
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            if !has_credentials || allow_insecure_non_loopback || is_loopback_host(url.host()) {
                Ok(url)
            } else {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "refusing to send GraphQL credentials over cleartext http to non-loopback host without allow_insecure_non_loopback",
                ))
            }
        }
        other => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unsupported upstream GraphQL URL scheme `{other}`"),
        )),
    }
}

fn is_loopback_host(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Resolves static [`GraphqlCredential`] entries into validated HTTP header pairs (`INV-15`).
///
/// Error messages never include secret values.
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if header names are forbidden/invalid or secret bytes cannot form HTTP header values.
pub fn resolve_auth_headers(
    credentials: &[GraphqlCredential],
    endpoint: &str,
    allow_insecure_non_loopback: bool,
) -> Result<Vec<(HeaderName, HeaderValue)>, NgcErrorInfo> {
    validate_endpoint(
        endpoint,
        !credentials.is_empty(),
        allow_insecure_non_loopback,
    )?;

    let mut headers = Vec::with_capacity(credentials.len());
    for cred in credentials {
        match cred {
            GraphqlCredential::Bearer { token } => {
                let raw = format!("Bearer {}", token.expose_secret());
                let mut val = HeaderValue::from_str(&raw).map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "configured GraphQL bearer token contains invalid HTTP header bytes",
                    )
                })?;
                val.set_sensitive(true);
                headers.push((http::header::AUTHORIZATION, val));
            }
            GraphqlCredential::Header { name, value } => {
                let hdr_name = validate_auth_header_name(name)?;
                let mut hdr_val = HeaderValue::from_str(value.expose_secret()).map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "secret value for HTTP header `{}` contains invalid header bytes",
                            hdr_name.as_str()
                        ),
                    )
                })?;
                hdr_val.set_sensitive(true);
                headers.push((hdr_name, hdr_val));
            }
        }
    }
    Ok(headers)
}
