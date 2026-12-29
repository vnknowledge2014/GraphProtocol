//! `[[branches]]` and `[[api_keys]]` of `gap.toml`: the branch inventory a gateway is assembled from and the
//! API keys it accepts (`spec/00-conventions.md` §8, `OPS-001`, `SEC-001`, `SEC-010`, `INV-15`).
//!
//! The model lives in `gap-core` so every front end (`gap-server`, `gap-cli doctor/config`) reads one
//! definition and one JSON Schema. Secrets are references ([`SecretRef`]) and API keys are stored as
//! `blake3` digests, never as literals (`INV-15`).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ConfigError, SecretRef};
use crate::ids::{BranchId, BranchUid, TenantId};
use crate::snapshot::{Protocol, TrustTier};
use crate::transport_mode::{EndpointScheme, EndpointUri};

#[path = "branches_cua.rs"]
mod branches_cua;
#[path = "branches_m22.rs"]
mod branches_m22;
#[path = "branches_v12.rs"]
mod branches_v12;
pub(super) use branches_cua::is_remote_cleartext_cua_url;
pub use branches_cua::{
    BrowserBranchSpec, CUA_FORBIDDEN_SCHEMES, ComputerBranchSpec, ComputerDriverKind,
    CuaIsolationMode, DEFAULT_CUA_DENIED_APPS, DEFAULT_CUA_MAX_ACTIONS_PER_SESSION,
    DEFAULT_CUA_MAX_SCREENSHOT_BYTES, DEFAULT_CUA_SESSION_TIMEOUT_MS,
    MAX_CUA_MAX_ACTIONS_PER_SESSION, MAX_CUA_MAX_SCREENSHOT_BYTES, MAX_CUA_SESSION_TIMEOUT_MS,
    MIN_CUA_SESSION_TIMEOUT_MS, has_forbidden_cua_scheme,
};
use branches_cua::{check_browser, check_computer};
pub use branches_m22::{
    A2aRuntimeProfile, A2aSectionConfig, DocsBranchKind, DocsBranchSpec, ExternalGrammarPluginSpec,
    FleetIntrospectionConfig, LibreOfficeUnoConfigSpec, LspBranchSpec, LspServerSpec,
    MAX_DOCS_FILE_BYTES, MAX_DOCS_ZIP_RATIO, MAX_LSP_FRAME_BYTES, MAX_WASM_GRAMMAR_FUEL,
    MAX_WASM_GRAMMAR_MEMORY_BYTES, MIN_WASM_GRAMMAR_FUEL, MIN_WASM_GRAMMAR_MEMORY_BYTES,
    MediaBranchSpec, MediaProviderKind, MediaProviderSpec, RetrievalMode, WasmGrammarPluginSpec,
};
use branches_m22::{
    check_docs, check_external_grammar_plugins, check_lsp, check_media, check_wasm_grammar_plugins,
};
pub use branches_v12::{
    CliBranchSpec, CliOpKind, CliOperationBranchSpec, CliSideEffectKind, CodeBranchSpec,
    GraphqlAuthBranchKind, GraphqlAuthBranchSpec, GraphqlBatchKind, GraphqlBranchSpec,
    GrpcBranchSpec, HasuraJwtAlgSpec, NdcBranchSpec, OlapAuthBranchKind, OlapAuthBranchSpec,
    OlapBranchSpec, OlapColumnBranchSpec, OlapEngineKind, OlapScalarBranchKind,
    OlapTableBranchSpec, SqlBranchSpec, SqlColumnSpec, SqlColumnTypeKind, SqlDialectKind,
    SqlOpKind, SqlOperationSpec, SurrealAuthBranchKind, SurrealAuthBranchSpec, SurrealBranchSpec,
    SurrealSqlEndpointModeConfig,
};
use branches_v12::{
    check_cli, check_code, check_graphql, check_grpc, check_ndc, check_olap, check_sql,
    check_surreal,
};

/// Wire protocol of a configured branch (`DATA-012`, `CMP-024`, `CUA-001`, `LSP-001`, `DOC-001`, `MED-006`: 18 runtime protocols).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BranchProtocol {
    /// An OpenAPI 3.x REST service (`gap-ngc-openapi`).
    Openapi,
    /// A Model Context Protocol server (`gap-mcp` outbound).
    Mcp,
    /// An A2A v1.0 remote peer agent (`gap-a2a`, `CMP-024`).
    A2a,
    /// An external vector store (`gap-ngc-vector`, `VEC-001`).
    Vector,
    /// A federated peer GAP node (`gap-ngc-peer`, `FED-002`).
    Peer,
    /// An upstream GraphQL API (`gap-ngc-graphql`, `GQLX-001`..`GQLX-010`).
    Graphql,
    /// A parameterized relational SQL database (`gap-ngc-sql`, `CMP-050`).
    Sql,
    /// A dynamic Protobuf/gRPC service (`gap-ngc-grpc`).
    Grpc,
    /// A sandboxed sha256-pinned local CLI executable (`gap-ngc-cli`, `CMP-060`).
    Cli,
    /// A repository source & documentation code graph (`gap-ngc-code`, `ING-060`).
    Code,
    /// A Hasura v3 OpenDD / Native Data Connector v0.2 (`gap-ngc-ndc`, `NDC-001`..`NDC-008`).
    Ndc,
    /// A guarded analytical OLAP engine (`gap-ngc-olap`, `DATA-001`..`DATA-006`).
    Olap,
    /// A BSL-free SurrealDB 3.x HTTP/SQL endpoint (`gap-ngc-surreal`, `DATA-007`..`DATA-011`).
    Surreal,
    /// A semantic-first browser AXTree & W3C WebMCP adapter (`gap-ngc-browser`, `CUA-001`..`CUA-016`).
    Browser,
    /// A sandboxed desktop accessibility adapter (`gap-ngc-computer`, `CUA-001`..`CUA-016`).
    Computer,
    /// A lazy sandboxed LSP bridge (`gap-ngc-lsp`, `LSP-001`..`LSP-008`).
    Lsp,
    /// A universal vectorless docs, Obsidian, PDF & Office adapter (`gap-ngc-docs`, `DOC-001`..`DOC-012`).
    Docs,
    /// An `ArtifactRef` & cost-capped timeline media adapter (`gap-ngc-media`, `MED-001`..`MED-008`).
    Media,
}

impl BranchProtocol {
    /// Canonical TOML sub-table key corresponding to this protocol (`[branches.<name>]`).
    #[must_use]
    pub const fn table_name(self) -> &'static str {
        match self {
            Self::Openapi => "openapi",
            Self::Mcp => "mcp",
            Self::A2a => "a2a",
            Self::Vector => "vector",
            Self::Peer => "peer",
            Self::Graphql => "graphql",
            Self::Sql => "sql",
            Self::Grpc => "grpc",
            Self::Cli => "cli",
            Self::Code => "code",
            Self::Ndc => "ndc",
            Self::Olap => "olap",
            Self::Surreal => "surreal",
            Self::Browser => "browser",
            Self::Computer => "computer",
            Self::Lsp => "lsp",
            Self::Docs => "docs",
            Self::Media => "media",
        }
    }

    /// Maps a configured [`BranchProtocol`] to the snapshot [`Protocol`] and optional canonical
    /// `custom_protocol_name` when serialized under `Protocol::Custom` (`DATA-012`).
    #[must_use]
    pub const fn snapshot_protocol(self) -> (Protocol, Option<&'static str>) {
        match self {
            Self::Openapi => (Protocol::Rest, None),
            Self::Mcp => (Protocol::Mcp, None),
            Self::A2a => (Protocol::A2a, None),
            Self::Graphql => (Protocol::Graphql, None),
            Self::Sql => (Protocol::Sql, None),
            Self::Grpc => (Protocol::Grpc, None),
            Self::Cli => (Protocol::Cli, None),
            Self::Code => (Protocol::CodeGraph, None),
            Self::Vector => (Protocol::Custom, Some("vector")),
            Self::Peer => (Protocol::Custom, Some("peer")),
            Self::Ndc => (Protocol::Custom, Some("ndc")),
            Self::Olap => (Protocol::Custom, Some("olap")),
            Self::Surreal => (Protocol::Custom, Some("surreal")),
            Self::Browser => (Protocol::Custom, Some("browser")),
            Self::Computer => (Protocol::Custom, Some("computer")),
            Self::Lsp => (Protocol::Custom, Some("lsp")),
            Self::Docs => (Protocol::Custom, Some("docs")),
            Self::Media => (Protocol::Custom, Some("media")),
        }
    }
}

/// How a branch authenticates to its upstream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BranchAuthKind {
    /// No upstream credentials.
    #[default]
    None,
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// An API key sent in the header or query parameter named by `name`.
    ApiKey,
}

/// Upstream authentication of a branch; the credential is only ever a [`SecretRef`] (`INV-15`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BranchAuthSpec {
    /// Authentication scheme.
    pub kind: BranchAuthKind,
    /// Reference to the credential (`env://NAME`, `file:///abs/path`, `secret://vault/name`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretRef>,
    /// Header or query-parameter name for [`BranchAuthKind::ApiKey`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// `[branches.openapi]`: an OpenAPI 3.x REST upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenApiBranchSpec {
    /// OpenAPI document path, relative to the directory of `gap.toml` (no `..`, not absolute).
    pub spec: String,
    /// Upstream origin and optional base path (`http://` or `https://`).
    pub base_url: String,
    /// Permit cleartext `http://` credentials to a non-loopback host.
    #[serde(default)]
    pub allow_insecure_upstream: bool,
    /// Connector-enforced concurrent in-flight RPC cap (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Largest page the connector advertises (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    /// Upstream authentication.
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

/// Transport of an MCP branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum McpTransportKind {
    /// Streamable HTTP at `url`.
    Http,
    /// A child process speaking newline-delimited JSON-RPC (allow-listed, hash-pinned).
    Stdio,
}

/// `[branches.mcp]`: an MCP server upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpBranchSpec {
    /// Transport.
    pub transport: McpTransportKind,
    /// Endpoint for [`McpTransportKind::Http`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Absolute executable path for [`McpTransportKind::Stdio`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Arguments of the child process.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Pinned `sha256` (64 hex characters) of the executable; required for stdio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Permit cleartext `http://` to a non-loopback host.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Upstream authentication (HTTP only).
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

/// Supported external vector store backend implementations (`VEC-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum VectorBackendKind {
    /// Qdrant vector database (gRPC / HTTP).
    Qdrant,
    /// PostgreSQL `pgvector` extension.
    Pgvector,
    /// Chroma HTTP vector store.
    Chroma,
}

/// `[branches.vector]`: an external vector store branch (`VEC-001`..`VEC-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VectorBranchSpec {
    /// Vector backend implementation (`qdrant`, `pgvector`, or `chroma`).
    pub backend: VectorBackendKind,
    /// Backend endpoint URL or DSN without inline credentials (`INV-15`).
    pub endpoint: String,
    /// Permit cleartext `http://` to a non-loopback host.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Explicit outbound egress allow-list (`VEC-010`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Connector-enforced concurrent in-flight RPC cap (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Largest search page the connector advertises (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    /// Maximum `foreach` batch size (`>= 1`, `VEC-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Upstream authentication (`SecretRef` only, `INV-15`).
    #[serde(default)]
    pub auth: BranchAuthSpec,
    /// Optional TLS CA certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional client TLS certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client TLS private key secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
}

/// Wire transport for an outbound federated GAP peer node (`FED-002`, `FED-020`..`FED-022`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PeerTransportKind {
    /// Native `gap.ngc.v1.Connector` over mTLS gRPC (`NGC-001`).
    #[default]
    Grpc,
    /// HTTP/2 `POST /gap/ngc/v1/{rpc}` transport (`FED-002`).
    Http,
    /// Local Unix Domain Socket transport (`unix:///path/to.sock`, `FED-020`).
    Unix,
    /// Sandboxed local child process speaking NDJSON-RPC 2.0 over stdio (`stdio://` or `exec://`, `FED-021`).
    Stdio,
    /// Fixed-argv SSH tunnel speaking NDJSON-RPC 2.0 over stdio (`ssh://`, `FED-022`).
    Ssh,
}

/// `[branches.peer]`: an outbound federated peer GAP node (`FED-001`..`FED-012`, `FED-020`..`FED-022`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PeerBranchSpec {
    /// Transport protocol (`grpc`, `http`, `unix`, `stdio`, or `ssh`).
    #[serde(default)]
    pub transport: PeerTransportKind,
    /// Peer endpoint (`http://`, `https://`, `unix://`, `stdio://`, `exec://`, or `ssh://`, without inline credentials).
    pub endpoint: String,
    /// Permit cleartext `http://` to a non-loopback host.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Obtain scoped RFC 8693 exchanged token instead of service-only identity (`FED-008`).
    #[serde(default)]
    pub needs_end_user_delegation: bool,
    /// RFC 8707 audience/resource indicator for token exchange (`FED-008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_indicator: Option<String>,
    /// Connector-enforced concurrent in-flight RPC cap (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
    /// Maximum `foreach` batch size (`>= 1`, `FED-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u32>,
    /// Optional mTLS CA certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional mTLS client certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional mTLS client private key secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
    /// Pinned SPIFFE workload identity expected on the peer's mTLS certificate (`FED-008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_spiffe_id: Option<String>,
    /// Fixed command-line arguments for `stdio` (`FED-021`) or `ssh` (`FED-022`) transports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Pinned `sha256` digest (64 hex characters) of the executable; required for `stdio` (`FED-021`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Idle worker reap TTL in milliseconds (`1_000..=86_400_000`) for `stdio` and `ssh` (`FED-021`, `FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_ms: Option<u64>,
    /// Optional absolute SSH identity key file path for `ssh` (`FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity_file: Option<String>,
    /// Optional absolute SSH `UserKnownHostsFile` path for `ssh` (`FED-022`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_known_hosts_file: Option<String>,
}

const fn default_a2a_timeout_ms() -> u64 {
    10_000
}

const fn default_a2a_max_hops() -> u32 {
    4
}

/// `[branches.a2a]`: an outbound A2A v1.0 remote peer agent branch (`CMP-022`, `CMP-024`, `ADR-046`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct A2aBranchSpec {
    /// Target agent endpoint (`https://...` off-loopback, or `http://` loopback when `allow_loopback = true`).
    pub url: String,
    /// Optional explicit AgentCard URL; defaults to `<origin>/.well-known/agent-card.json` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_card_url: Option<String>,
    /// Per-call HTTP timeout in milliseconds (`>= 1`, default `10_000`).
    #[serde(default = "default_a2a_timeout_ms")]
    pub timeout_ms: u64,
    /// Permit `http://` loopback destinations (`127.0.0.1`, `::1`, `localhost`; default `false`).
    #[serde(default)]
    pub allow_loopback: bool,
    /// Maximum A2A delegation hops (`1..=16`, default `4`, `INV-20`).
    #[serde(default = "default_a2a_max_hops")]
    pub max_hops: u32,
    /// Optional TLS CA certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_secret: Option<SecretRef>,
    /// Optional client mTLS certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional client mTLS private key secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
    /// Optional Post-Quantum TLS 1.3 mode override (`SEC-112`, `ADR-041`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_tls_mode: Option<crate::config::PqcTlsMode>,
    /// Optional pinned static `AgentCard` JSON overriding startup HTTP discovery (`offline`/pinned mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_agent_card_json: Option<String>,
    /// Optional service-level outbound authentication (`SecretRef` only; caller bearer tokens are never forwarded, `INV-15`).
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

/// One `[[branches]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BranchSpec {
    /// Unique branch slug.
    pub id: BranchId,
    /// Wire protocol; selects which protocol sub-table (`[branches.<protocol>]`) must be present.
    pub protocol: BranchProtocol,
    /// Trust tier (`ADR-013`); `T2` for `peer` (`FED-005`) and `T1` otherwise when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustTier>,
    /// Explicit stable branch UUIDv7; derived from `id` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<BranchUid>,
    /// OpenAPI settings (`protocol = "openapi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openapi: Option<OpenApiBranchSpec>,
    /// MCP settings (`protocol = "mcp"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpBranchSpec>,
    /// Outbound A2A peer-agent settings (`protocol = "a2a"`, `CMP-024`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2a: Option<A2aBranchSpec>,
    /// Vector store settings (`protocol = "vector"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<VectorBranchSpec>,
    /// Federated GAP peer settings (`protocol = "peer"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerBranchSpec>,
    /// Upstream GraphQL settings (`protocol = "graphql"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<GraphqlBranchSpec>,
    /// Parameterized SQL settings (`protocol = "sql"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<SqlBranchSpec>,
    /// Dynamic gRPC settings (`protocol = "grpc"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc: Option<GrpcBranchSpec>,
    /// Sandboxed CLI binary settings (`protocol = "cli"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<CliBranchSpec>,
    /// Repository code/doc graph settings (`protocol = "code"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<CodeBranchSpec>,
    /// Hasura v3 OpenDD / NDC v0.2 settings (`protocol = "ndc"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ndc: Option<NdcBranchSpec>,
    /// Guarded analytical OLAP settings (`protocol = "olap"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub olap: Option<OlapBranchSpec>,
    /// BSL-free SurrealDB 3.x HTTP/SQL settings (`protocol = "surreal"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surreal: Option<SurrealBranchSpec>,
    /// Semantic-first browser AXTree & W3C WebMCP settings (`protocol = "browser"`, `CUA-001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserBranchSpec>,
    /// Sandboxed desktop accessibility settings (`protocol = "computer"`, `CUA-001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<ComputerBranchSpec>,
    /// Lazy sandboxed LSP bridge settings (`protocol = "lsp"`, `LSP-001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsp: Option<LspBranchSpec>,
    /// Universal vectorless docs, Obsidian, PDF & Office settings (`protocol = "docs"`, `DOC-001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs: Option<DocsBranchSpec>,
    /// `ArtifactRef` & cost-capped media pipeline settings (`protocol = "media"`, `MED-006`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaBranchSpec>,
}

impl BranchSpec {
    /// Effective trust tier (`T2` by default for `peer`, `a2a`, `browser`, and `computer` per `FED-005`/`CUA-002`; `T1` otherwise when unset).
    #[must_use]
    pub fn trust_tier(&self) -> TrustTier {
        self.trust.unwrap_or(match self.protocol {
            BranchProtocol::Peer
            | BranchProtocol::A2a
            | BranchProtocol::Browser
            | BranchProtocol::Computer => TrustTier::T2,
            BranchProtocol::Openapi
            | BranchProtocol::Mcp
            | BranchProtocol::Vector
            | BranchProtocol::Graphql
            | BranchProtocol::Sql
            | BranchProtocol::Grpc
            | BranchProtocol::Cli
            | BranchProtocol::Code
            | BranchProtocol::Ndc
            | BranchProtocol::Olap
            | BranchProtocol::Surreal
            | BranchProtocol::Lsp
            | BranchProtocol::Docs
            | BranchProtocol::Media => TrustTier::T1,
        })
    }

    fn present_tables(&self) -> [(&'static str, bool); 18] {
        [
            ("openapi", self.openapi.is_some()),
            ("mcp", self.mcp.is_some()),
            ("a2a", self.a2a.is_some()),
            ("vector", self.vector.is_some()),
            ("peer", self.peer.is_some()),
            ("graphql", self.graphql.is_some()),
            ("sql", self.sql.is_some()),
            ("grpc", self.grpc.is_some()),
            ("cli", self.cli.is_some()),
            ("code", self.code.is_some()),
            ("ndc", self.ndc.is_some()),
            ("olap", self.olap.is_some()),
            ("surreal", self.surreal.is_some()),
            ("browser", self.browser.is_some()),
            ("computer", self.computer.is_some()),
            ("lsp", self.lsp.is_some()),
            ("docs", self.docs.is_some()),
            ("media", self.media.is_some()),
        ]
    }
}

/// One `[[api_keys]]` entry: the `blake3` digest of a key, never the key (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiKeySpec {
    /// Stable non-secret identifier (becomes the principal id).
    pub id: String,
    /// 64 hex characters: `blake3-256` of the raw key.
    pub key_hash: String,
    /// Tenant the key is bound to (`SEC-010`); the default tenant when absent.
    #[serde(default = "TenantId::default_tenant")]
    pub tenant: TenantId,
    /// Authorization scopes granted to the key.
    #[serde(default)]
    pub scopes: Vec<String>,
}

fn invalid(path: impl Into<String>, reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidEntry {
        path: path.into(),
        reason: reason.into(),
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn is_http_url(text: &str) -> bool {
    let rest = if text
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        Some(&text[7..])
    } else if text
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        Some(&text[8..])
    } else {
        None
    };
    rest.is_some_and(|r| {
        if r.is_empty()
            || r.starts_with('/')
            || r.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return false;
        }
        let authority = r.split(['/', '?', '#']).next().unwrap_or("");
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        !host.is_empty()
    })
}

pub(super) fn is_cleartext_http_url(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

pub(super) fn has_embedded_userinfo(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.contains('@')
}

fn is_postgres_url(text: &str) -> bool {
    let rest = text
        .strip_prefix("postgres://")
        .or_else(|| text.strip_prefix("postgresql://"));
    rest.is_some_and(|r| {
        !r.is_empty() && !r.starts_with('/') && !r.chars().any(char::is_whitespace)
    })
}

pub(super) fn check_http_header_name(field_path: &str, name: &str) -> Result<(), ConfigError> {
    let trimmed = name.trim();
    let is_token = !trimmed.is_empty()
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        });
    if !is_token || trimmed != name {
        return Err(invalid(
            field_path,
            "header name must be a non-empty RFC 9110 HTTP token without surrounding whitespace",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authorization"
    ) {
        return Err(invalid(
            field_path,
            format!("forbidden HTTP framing or hop-by-hop header name `{trimmed}`"),
        ));
    }
    Ok(())
}

pub(super) fn check_auth(path: &str, auth: &BranchAuthSpec) -> Result<(), ConfigError> {
    match (auth.kind, auth.secret.is_some()) {
        (BranchAuthKind::None, true) => Err(invalid(
            format!("{path}.auth.secret"),
            "a secret is set but auth.kind is \"none\"",
        )),
        (BranchAuthKind::Bearer | BranchAuthKind::ApiKey, false) => Err(invalid(
            format!("{path}.auth.secret"),
            "auth.kind needs a secret reference (env://NAME, file:///path or secret://vault/name)",
        )),
        _ => match (auth.kind, auth.name.as_deref()) {
            (BranchAuthKind::ApiKey, None | Some("")) => Err(invalid(
                format!("{path}.auth.name"),
                "auth.kind = \"api_key\" needs the header or query parameter name",
            )),
            (BranchAuthKind::ApiKey, Some(name)) => {
                check_http_header_name(&format!("{path}.auth.name"), name)
            }
            (BranchAuthKind::None | BranchAuthKind::Bearer, Some(_)) => Err(invalid(
                format!("{path}.auth.name"),
                "auth.name only applies to auth.kind = \"api_key\"",
            )),
            _ => Ok(()),
        },
    }
}

fn check_openapi(path: &str, spec: &OpenApiBranchSpec) -> Result<(), ConfigError> {
    let doc = spec.spec.as_str();
    if doc.is_empty()
        || doc.starts_with('/')
        || doc.contains('\\')
        || doc.contains('\0')
        || doc.split('/').any(|segment| segment == "..")
    {
        return Err(invalid(
            format!("{path}.spec"),
            "must be a non-empty relative path without `..` or NUL bytes (relative to the directory of gap.toml)",
        ));
    }
    if !is_http_url(&spec.base_url) || has_embedded_userinfo(&spec.base_url) {
        return Err(invalid(
            format!("{path}.base_url"),
            "must be an http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    for (field, value) in [
        ("max_in_flight", spec.max_in_flight),
        ("max_page_size", spec.max_page_size),
    ] {
        if value == Some(0) {
            return Err(invalid(format!("{path}.{field}"), "must be at least 1"));
        }
    }
    check_auth(path, &spec.auth)
}

fn check_mcp(path: &str, spec: &McpBranchSpec) -> Result<(), ConfigError> {
    match spec.transport {
        McpTransportKind::Http => {
            if !spec
                .url
                .as_deref()
                .is_some_and(|u| is_http_url(u) && !has_embedded_userinfo(u))
            {
                return Err(invalid(
                    format!("{path}.url"),
                    "transport = \"http\" needs an http:// or https:// url without embedded credentials (INV-15)",
                ));
            }
            for (field, present) in [
                ("command", spec.command.is_some()),
                ("args", !spec.args.is_empty()),
                ("sha256", spec.sha256.is_some()),
            ] {
                if present {
                    return Err(invalid(
                        format!("{path}.{field}"),
                        "only applies to transport = \"stdio\"",
                    ));
                }
            }
            check_auth(path, &spec.auth)
        }
        McpTransportKind::Stdio => {
            if !spec
                .command
                .as_deref()
                .is_some_and(|c| c.starts_with('/') && !c.contains('\0'))
            {
                return Err(invalid(
                    format!("{path}.command"),
                    "transport = \"stdio\" needs an absolute executable path",
                ));
            }
            if !spec.sha256.as_deref().is_some_and(is_hex64) {
                return Err(invalid(
                    format!("{path}.sha256"),
                    "transport = \"stdio\" needs the pinned sha256 of the executable (64 hex characters)",
                ));
            }
            if spec.url.is_some() {
                return Err(invalid(
                    format!("{path}.url"),
                    "only applies to transport = \"http\"",
                ));
            }
            if spec.auth != BranchAuthSpec::default() {
                return Err(invalid(
                    format!("{path}.auth"),
                    "upstream authentication does not apply to a stdio child process",
                ));
            }
            Ok(())
        }
    }
}

fn check_vector(path: &str, spec: &VectorBranchSpec) -> Result<(), ConfigError> {
    let endpoint_ok = match spec.backend {
        VectorBackendKind::Qdrant | VectorBackendKind::Chroma => is_http_url(&spec.endpoint),
        VectorBackendKind::Pgvector => {
            is_postgres_url(&spec.endpoint) || is_http_url(&spec.endpoint)
        }
    };
    if !endpoint_ok || has_embedded_userinfo(&spec.endpoint) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be a valid vector backend URL without embedded credentials (INV-15)",
        ));
    }
    for (field, value) in [
        ("max_in_flight", spec.max_in_flight),
        ("max_page_size", spec.max_page_size),
        ("max_batch_size", spec.max_batch_size),
    ] {
        if value == Some(0) {
            return Err(invalid(format!("{path}.{field}"), "must be at least 1"));
        }
    }
    if spec.tls_cert_secret.is_some() != spec.tls_key_secret.is_some() {
        return Err(invalid(
            format!("{path}.tls_cert_secret"),
            "tls_cert_secret and tls_key_secret must either both be set or both omitted (INV-15)",
        ));
    }
    if spec
        .egress_allow
        .iter()
        .any(|h| h.trim().is_empty() || h.chars().any(char::is_whitespace))
    {
        return Err(invalid(
            format!("{path}.egress_allow"),
            "egress_allow entries must be non-empty host[:port] values without whitespace",
        ));
    }
    check_auth(path, &spec.auth)
}

pub(super) fn is_loopback_url(url: &str) -> bool {
    let rest = if url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &url[7..]
    } else if url
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &url[8..]
    } else if url
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("ws://"))
    {
        &url[5..]
    } else if url
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("wss://"))
    {
        &url[6..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost")
        || normalized.eq_ignore_ascii_case("127.0.0.1")
        || normalized == "::1"
    {
        return true;
    }
    normalized
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_http_url(url: &str) -> bool {
    is_cleartext_http_url(url) && is_loopback_url(url)
}

fn check_a2a(path: &str, spec: &A2aBranchSpec) -> Result<(), ConfigError> {
    if !is_http_url(&spec.url) || has_embedded_userinfo(&spec.url) {
        return Err(invalid(
            format!("{path}.url"),
            "must be a non-empty http:// or https:// URL without embedded credentials (INV-15)",
        ));
    }
    if spec.url.starts_with("http://") && (!spec.allow_loopback || !is_loopback_http_url(&spec.url))
    {
        return Err(invalid(
            format!("{path}.url"),
            "non-loopback A2A endpoints require https:// (cleartext http:// is allowed only for loopback with allow_loopback = true)",
        ));
    }
    if let Some(ref card_url) = spec.agent_card_url {
        if !is_http_url(card_url) || has_embedded_userinfo(card_url) {
            return Err(invalid(
                format!("{path}.agent_card_url"),
                "must be an http:// or https:// URL without embedded credentials (INV-15)",
            ));
        }
        if card_url.starts_with("http://")
            && (!spec.allow_loopback || !is_loopback_http_url(card_url))
        {
            return Err(invalid(
                format!("{path}.agent_card_url"),
                "non-loopback agent_card_url requires https:// (cleartext http:// requires allow_loopback = true on loopback)",
            ));
        }
    }
    if spec.timeout_ms == 0 {
        return Err(invalid(format!("{path}.timeout_ms"), "must be at least 1"));
    }
    if !(1..=16).contains(&spec.max_hops) {
        return Err(invalid(
            format!("{path}.max_hops"),
            "must be within 1..=16 (INV-20)",
        ));
    }
    if spec.tls_cert_secret.is_some() != spec.tls_key_secret.is_some() {
        return Err(invalid(
            format!("{path}.tls_cert_secret"),
            "tls_cert_secret and tls_key_secret must either both be set or both omitted (INV-15)",
        ));
    }
    check_auth(path, &spec.auth)
}

const MIN_PEER_IDLE_TTL_MS: u64 = 1_000;
const MAX_PEER_IDLE_TTL_MS: u64 = 86_400_000;
const SSH_SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '*', '?', '[', ']', '{', '}',
    '~', '!',
];

/// Borrowed view over peer transport fields shared between `[branches.peer]` and
/// `[[federation.peers]]` validation (`FED-002`, `FED-020`..`FED-022`, `OPS-052`, `TM-08`, `INV-15`).
pub(crate) struct PeerTransportFields<'a> {
    pub(crate) transport: PeerTransportKind,
    pub(crate) endpoint: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) sha256: Option<&'a str>,
    pub(crate) idle_ttl_ms: Option<u64>,
    pub(crate) ssh_identity_file: Option<&'a str>,
    pub(crate) ssh_known_hosts_file: Option<&'a str>,
    pub(crate) needs_end_user_delegation: bool,
    pub(crate) resource_indicator: Option<&'a str>,
    pub(crate) max_in_flight: Option<u32>,
    pub(crate) max_batch_size: Option<u32>,
    pub(crate) has_tls_ca_secret: bool,
    pub(crate) has_tls_cert_secret: bool,
    pub(crate) has_tls_key_secret: bool,
    pub(crate) pinned_spiffe_id: Option<&'a str>,
}

fn reject_unsupported_peer_fields(
    path: &str,
    transport_label: &str,
    fields: &[(&str, bool)],
) -> Result<(), ConfigError> {
    for &(field, present) in fields {
        if present {
            return Err(invalid(
                format!("{path}.{field}"),
                format!("{field} is not supported for transport = \"{transport_label}\""),
            ));
        }
    }
    Ok(())
}

fn check_peer_idle_ttl_ms(path: &str, idle_ttl_ms: Option<u64>) -> Result<(), ConfigError> {
    if let Some(ms) = idle_ttl_ms
        && !(MIN_PEER_IDLE_TTL_MS..=MAX_PEER_IDLE_TTL_MS).contains(&ms)
    {
        return Err(invalid(
            format!("{path}.idle_ttl_ms"),
            format!("must be within {MIN_PEER_IDLE_TTL_MS}..={MAX_PEER_IDLE_TTL_MS}"),
        ));
    }
    Ok(())
}

fn check_ssh_file_path(
    path: &str,
    field: &str,
    value: &str,
    forbid_comma: bool,
) -> Result<(), ConfigError> {
    if !value.starts_with('/')
        || value.starts_with('-')
        || value.split('/').any(|seg| seg == "..")
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || (forbid_comma && value.contains(','))
    {
        let reason = if forbid_comma {
            "must be an absolute path without leading `-`, `..` segments, whitespace, control characters, or `,` (FED-022, TM-08)"
        } else {
            "must be an absolute path without leading `-`, `..` segments, whitespace, or control characters (FED-022, TM-08)"
        };
        return Err(invalid(format!("{path}.{field}"), reason));
    }
    Ok(())
}

pub(crate) fn validate_peer_transport_fields(
    path: &str,
    fields: &PeerTransportFields<'_>,
) -> Result<(), ConfigError> {
    for (field, value) in [
        ("max_in_flight", fields.max_in_flight),
        ("max_batch_size", fields.max_batch_size),
    ] {
        if value == Some(0) {
            return Err(invalid(format!("{path}.{field}"), "must be at least 1"));
        }
    }
    if fields.needs_end_user_delegation
        && fields
            .resource_indicator
            .is_none_or(|r| r.trim().is_empty())
    {
        return Err(invalid(
            format!("{path}.resource_indicator"),
            "needs_end_user_delegation = true requires a non-empty RFC 8707 resource_indicator",
        ));
    }
    if fields.has_tls_cert_secret != fields.has_tls_key_secret {
        return Err(invalid(
            format!("{path}.tls_cert_secret"),
            "tls_cert_secret and tls_key_secret must either both be set or both omitted (INV-15)",
        ));
    }
    if let Some(spiffe) = fields.pinned_spiffe_id
        && (spiffe.trim().is_empty() || spiffe.chars().any(char::is_whitespace))
    {
        return Err(invalid(
            format!("{path}.pinned_spiffe_id"),
            "pinned_spiffe_id must be a non-empty URI without whitespace",
        ));
    }

    match fields.transport {
        PeerTransportKind::Grpc | PeerTransportKind::Http => {
            if !is_http_url(fields.endpoint) || has_embedded_userinfo(fields.endpoint) {
                return Err(invalid(
                    format!("{path}.endpoint"),
                    "must be an http:// or https:// URL without embedded credentials (INV-15)",
                ));
            }
            let label = if fields.transport == PeerTransportKind::Grpc {
                "grpc"
            } else {
                "http"
            };
            reject_unsupported_peer_fields(
                path,
                label,
                &[
                    ("args", !fields.args.is_empty()),
                    ("sha256", fields.sha256.is_some()),
                    ("idle_ttl_ms", fields.idle_ttl_ms.is_some()),
                    ("ssh_identity_file", fields.ssh_identity_file.is_some()),
                    (
                        "ssh_known_hosts_file",
                        fields.ssh_known_hosts_file.is_some(),
                    ),
                ],
            )
        }
        PeerTransportKind::Unix => {
            let parsed = EndpointUri::parse(fields.endpoint)
                .map_err(|err| invalid(format!("{path}.endpoint"), err.reason))?;
            if parsed.scheme() != EndpointScheme::Unix {
                return Err(invalid(
                    format!("{path}.endpoint"),
                    "transport = \"unix\" requires a unix:///path/to.sock endpoint (FED-020)",
                ));
            }
            reject_unsupported_peer_fields(
                path,
                "unix",
                &[
                    ("tls_ca_secret", fields.has_tls_ca_secret),
                    ("tls_cert_secret", fields.has_tls_cert_secret),
                    ("tls_key_secret", fields.has_tls_key_secret),
                    ("pinned_spiffe_id", fields.pinned_spiffe_id.is_some()),
                    ("sha256", fields.sha256.is_some()),
                    ("ssh_identity_file", fields.ssh_identity_file.is_some()),
                    (
                        "ssh_known_hosts_file",
                        fields.ssh_known_hosts_file.is_some(),
                    ),
                    ("idle_ttl_ms", fields.idle_ttl_ms.is_some()),
                    ("args", !fields.args.is_empty()),
                ],
            )
        }
        PeerTransportKind::Stdio => {
            let parsed = EndpointUri::parse(fields.endpoint)
                .map_err(|err| invalid(format!("{path}.endpoint"), err.reason))?;
            if !matches!(
                parsed.scheme(),
                EndpointScheme::Stdio | EndpointScheme::Exec
            ) || parsed.host().is_some()
                || !parsed.path().is_some_and(|p| p.starts_with('/'))
            {
                return Err(invalid(
                    format!("{path}.endpoint"),
                    "transport = \"stdio\" requires a stdio:///abs/path or exec:///abs/path endpoint (FED-021)",
                ));
            }
            if !fields.sha256.is_some_and(is_hex64) {
                return Err(invalid(
                    format!("{path}.sha256"),
                    "transport = \"stdio\" requires the pinned sha256 of the executable (64 hex characters) (FED-021)",
                ));
            }
            for (idx, arg) in fields.args.iter().enumerate() {
                if arg.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
                    return Err(invalid(
                        format!("{path}.args[{idx}]"),
                        "stdio argument must not contain NUL, CR, or LF bytes (FED-021)",
                    ));
                }
            }
            check_peer_idle_ttl_ms(path, fields.idle_ttl_ms)?;
            reject_unsupported_peer_fields(
                path,
                "stdio",
                &[
                    ("tls_ca_secret", fields.has_tls_ca_secret),
                    ("tls_cert_secret", fields.has_tls_cert_secret),
                    ("tls_key_secret", fields.has_tls_key_secret),
                    ("pinned_spiffe_id", fields.pinned_spiffe_id.is_some()),
                    ("ssh_identity_file", fields.ssh_identity_file.is_some()),
                    (
                        "ssh_known_hosts_file",
                        fields.ssh_known_hosts_file.is_some(),
                    ),
                ],
            )
        }
        PeerTransportKind::Ssh => {
            let parsed = EndpointUri::parse(fields.endpoint)
                .map_err(|err| invalid(format!("{path}.endpoint"), err.reason))?;
            if parsed.scheme() != EndpointScheme::Ssh {
                return Err(invalid(
                    format!("{path}.endpoint"),
                    "transport = \"ssh\" requires an ssh://[user@]host[:port][/path] endpoint (FED-022)",
                ));
            }
            if parsed.path().is_none() && fields.args.is_empty() {
                return Err(invalid(
                    format!("{path}.args"),
                    "transport = \"ssh\" requires either an endpoint path executable or non-empty args (FED-022)",
                ));
            }
            for (idx, arg) in fields.args.iter().enumerate() {
                if arg.is_empty()
                    || arg.contains("..")
                    || arg.chars().any(|c| {
                        c.is_whitespace() || c.is_control() || SSH_SHELL_METACHARS.contains(&c)
                    })
                {
                    return Err(invalid(
                        format!("{path}.args[{idx}]"),
                        "ssh argument must be non-empty without whitespace, control characters, shell metacharacters, or `..` (FED-022, TM-08)",
                    ));
                }
                if parsed.path().is_none() && idx == 0 && arg.starts_with('-') {
                    return Err(invalid(
                        format!("{path}.args[0]"),
                        "leading '-' option injection is forbidden when endpoint omits a path (FED-022, TM-08)",
                    ));
                }
            }
            check_peer_idle_ttl_ms(path, fields.idle_ttl_ms)?;
            if let Some(id_file) = fields.ssh_identity_file {
                check_ssh_file_path(path, "ssh_identity_file", id_file, false)?;
            }
            if let Some(kh_file) = fields.ssh_known_hosts_file {
                check_ssh_file_path(path, "ssh_known_hosts_file", kh_file, true)?;
            }
            reject_unsupported_peer_fields(
                path,
                "ssh",
                &[
                    ("tls_ca_secret", fields.has_tls_ca_secret),
                    ("tls_cert_secret", fields.has_tls_cert_secret),
                    ("tls_key_secret", fields.has_tls_key_secret),
                    ("pinned_spiffe_id", fields.pinned_spiffe_id.is_some()),
                    ("sha256", fields.sha256.is_some()),
                ],
            )
        }
    }
}

fn check_peer(path: &str, spec: &PeerBranchSpec) -> Result<(), ConfigError> {
    validate_peer_transport_fields(
        path,
        &PeerTransportFields {
            transport: spec.transport,
            endpoint: &spec.endpoint,
            args: &spec.args,
            sha256: spec.sha256.as_deref(),
            idle_ttl_ms: spec.idle_ttl_ms,
            ssh_identity_file: spec.ssh_identity_file.as_deref(),
            ssh_known_hosts_file: spec.ssh_known_hosts_file.as_deref(),
            needs_end_user_delegation: spec.needs_end_user_delegation,
            resource_indicator: spec.resource_indicator.as_deref(),
            max_in_flight: spec.max_in_flight,
            max_batch_size: spec.max_batch_size,
            has_tls_ca_secret: spec.tls_ca_secret.is_some(),
            has_tls_cert_secret: spec.tls_cert_secret.is_some(),
            has_tls_key_secret: spec.tls_key_secret.is_some(),
            pinned_spiffe_id: spec.pinned_spiffe_id.as_deref(),
        },
    )
}

/// Validates the branch inventory and the API keys (cross-entry and per-entry rules).
///
/// # Errors
///
/// Returns [`ConfigError::InvalidEntry`] naming the offending key path (for example
/// `branches[1].openapi.spec`); the message never contains a secret value.
pub fn validate_branches_and_keys(
    branches: &[BranchSpec],
    api_keys: &[ApiKeySpec],
) -> Result<(), ConfigError> {
    let mut ids = BTreeSet::new();
    let mut uids = BTreeSet::new();
    for (i, branch) in branches.iter().enumerate() {
        let path = format!("branches[{i}]");
        if !ids.insert(branch.id.to_string()) {
            return Err(invalid(format!("{path}.id"), "duplicate branch id"));
        }
        if let Some(uid) = branch.uid
            && !uids.insert(uid)
        {
            return Err(invalid(format!("{path}.uid"), "duplicate branch uid"));
        }
        let expected_table = branch.protocol.table_name();
        for (other, present) in branch.present_tables() {
            if other != expected_table && present {
                return Err(invalid(
                    format!("{path}.{other}"),
                    format!(
                        "protocol = \"{expected_table}\" must not carry a [branches.{other}] table"
                    ),
                ));
            }
        }
        let missing = |table: &str| {
            invalid(
                format!("{path}.{table}"),
                format!("protocol = \"{table}\" needs a [branches.{table}] table"),
            )
        };
        match branch.protocol {
            BranchProtocol::Openapi => {
                check_openapi(
                    &format!("{path}.openapi"),
                    branch.openapi.as_ref().ok_or_else(|| missing("openapi"))?,
                )?;
            }
            BranchProtocol::Mcp => {
                check_mcp(
                    &format!("{path}.mcp"),
                    branch.mcp.as_ref().ok_or_else(|| missing("mcp"))?,
                )?;
            }
            BranchProtocol::A2a => {
                check_a2a(
                    &format!("{path}.a2a"),
                    branch.a2a.as_ref().ok_or_else(|| missing("a2a"))?,
                )?;
            }
            BranchProtocol::Vector => {
                check_vector(
                    &format!("{path}.vector"),
                    branch.vector.as_ref().ok_or_else(|| missing("vector"))?,
                )?;
            }
            BranchProtocol::Peer => {
                check_peer(
                    &format!("{path}.peer"),
                    branch.peer.as_ref().ok_or_else(|| missing("peer"))?,
                )?;
            }
            BranchProtocol::Graphql => {
                check_graphql(
                    &format!("{path}.graphql"),
                    branch.graphql.as_ref().ok_or_else(|| missing("graphql"))?,
                )?;
            }
            BranchProtocol::Sql => {
                check_sql(
                    &format!("{path}.sql"),
                    branch.sql.as_ref().ok_or_else(|| missing("sql"))?,
                )?;
            }
            BranchProtocol::Grpc => {
                check_grpc(
                    &format!("{path}.grpc"),
                    branch.grpc.as_ref().ok_or_else(|| missing("grpc"))?,
                )?;
            }
            BranchProtocol::Cli => {
                check_cli(
                    &format!("{path}.cli"),
                    branch.cli.as_ref().ok_or_else(|| missing("cli"))?,
                )?;
            }
            BranchProtocol::Code => {
                check_code(
                    &format!("{path}.code"),
                    branch.code.as_ref().ok_or_else(|| missing("code"))?,
                )?;
            }
            BranchProtocol::Ndc => {
                check_ndc(
                    &format!("{path}.ndc"),
                    branch.ndc.as_ref().ok_or_else(|| missing("ndc"))?,
                )?;
            }
            BranchProtocol::Olap => {
                check_olap(
                    &format!("{path}.olap"),
                    branch.olap.as_ref().ok_or_else(|| missing("olap"))?,
                )?;
            }
            BranchProtocol::Surreal => {
                check_surreal(
                    &format!("{path}.surreal"),
                    branch.surreal.as_ref().ok_or_else(|| missing("surreal"))?,
                )?;
            }
            BranchProtocol::Browser => {
                check_browser(
                    &format!("{path}.browser"),
                    branch.browser.as_ref().ok_or_else(|| missing("browser"))?,
                )?;
            }
            BranchProtocol::Computer => {
                check_computer(
                    &format!("{path}.computer"),
                    branch
                        .computer
                        .as_ref()
                        .ok_or_else(|| missing("computer"))?,
                )?;
            }
            BranchProtocol::Lsp => {
                check_lsp(
                    &format!("{path}.lsp"),
                    branch.lsp.as_ref().ok_or_else(|| missing("lsp"))?,
                )?;
            }
            BranchProtocol::Docs => {
                check_docs(
                    &format!("{path}.docs"),
                    branch.docs.as_ref().ok_or_else(|| missing("docs"))?,
                )?;
            }
            BranchProtocol::Media => {
                check_media(
                    &format!("{path}.media"),
                    branch.media.as_ref().ok_or_else(|| missing("media"))?,
                )?;
            }
        }
    }

    let mut key_ids = BTreeSet::new();
    for (i, key) in api_keys.iter().enumerate() {
        let path = format!("api_keys[{i}]");
        let is_spiffe_uri = key.id.starts_with("spiffe://")
            && key.id.len() > "spiffe://".len()
            && key.id.len() <= 256
            && !key.id.chars().any(char::is_whitespace);
        let id_ok = is_spiffe_uri
            || (!key.id.is_empty()
                && key.id.len() <= 64
                && key
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')));
        if !id_ok {
            return Err(invalid(
                format!("{path}.id"),
                "must be 1..=64 characters of [A-Za-z0-9_.-] or a valid spiffe:// URI",
            ));
        }
        if !key_ids.insert(key.id.as_str()) {
            return Err(invalid(format!("{path}.id"), "duplicate api key id"));
        }
        if !is_hex64(&key.key_hash) {
            return Err(invalid(
                format!("{path}.key_hash"),
                "must be the 64-hex-character blake3 digest of the key (never the key itself)",
            ));
        }
        if key
            .scopes
            .iter()
            .any(|s| s.is_empty() || s.chars().any(char::is_whitespace))
        {
            return Err(invalid(
                format!("{path}.scopes"),
                "scopes must be non-empty and contain no whitespace",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::GapConfig;
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn parse(extra: &str) -> Result<GapConfig, ConfigError> {
        GapConfig::from_toml_str(extra)
    }

    fn path_of(result: Result<GapConfig, ConfigError>) -> String {
        match result.expect_err("must be refused") {
            ConfigError::InvalidEntry { path, .. } => path,
            other => panic!("unexpected error: {other}"),
        }
    }

    const FULL: &str = r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true
max_in_flight = 8
[branches.openapi.auth]
kind = "api_key"
secret = "env://SHOP_KEY"
name = "x-api-key"

[[branches]]
id = "notes"
protocol = "mcp"
[branches.mcp]
transport = "http"
url = "http://127.0.0.1:9102/mcp"

[[branches]]
id = "local"
protocol = "mcp"
trust = "T2"
[branches.mcp]
transport = "stdio"
command = "/usr/bin/python3"
args = ["server.py"]
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

[[api_keys]]
id = "agent-1"
key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
scopes = ["read"]
"#;

    // spec: OPS-001, INV-15
    #[test]
    fn a_full_branch_inventory_parses_and_round_trips() {
        let cfg = parse(FULL).expect("valid");
        assert_eq!(cfg.branches.len(), 3);
        assert_eq!(cfg.branches[0].trust_tier(), TrustTier::T0);
        assert_eq!(
            cfg.branches[1].trust_tier(),
            TrustTier::T1,
            "T1 unless configured"
        );
        assert_eq!(cfg.branches[2].trust_tier(), TrustTier::T2);
        assert_eq!(cfg.api_keys[0].tenant, TenantId::default_tenant());
        let text = toml::to_string(&cfg).expect("serialises");
        assert_eq!(parse(&text).expect("re-parses"), cfg);
        assert!(parse("").expect("empty file").branches.is_empty());
    }

    // spec: OPS-001
    #[test]
    fn every_invalid_entry_names_its_key_path() {
        let cases: &[(&str, String)] = &[
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n",
                "branches[0].openapi".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n",
                "branches[0].mcp".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"http://h\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"http://h\"\n",
                "branches[0].openapi".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"../s.json\"\nbase_url = \"http://h\"\n",
                "branches[0].openapi.spec".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"/etc/s.json\"\nbase_url = \"http://h\"\n",
                "branches[0].openapi.spec".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"ftp://h\"\n",
                "branches[0].openapi.base_url".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"http://h\"\nmax_in_flight = 0\n",
                "branches[0].openapi.max_in_flight".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"http://h\"\n[branches.openapi.auth]\nkind = \"bearer\"\n",
                "branches[0].openapi.auth.secret".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"http://h\"\n[branches.openapi.auth]\nkind = \"api_key\"\nsecret = \"env://K\"\n",
                "branches[0].openapi.auth.name".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"http\"\n",
                "branches[0].mcp.url".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"stdio\"\ncommand = \"relative/bin\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].mcp.command".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"stdio\"\ncommand = \"/bin/x\"\n",
                "branches[0].mcp.sha256".to_owned(),
            ),
            (
                "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"http://h\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].mcp.sha256".to_owned(),
            ),
            (
                "[[api_keys]]\nid = \"k\"\nkey_hash = \"short\"\n",
                "api_keys[0].key_hash".to_owned(),
            ),
            (
                "[[api_keys]]\nid = \"bad id\"\nkey_hash = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "api_keys[0].id".to_owned(),
            ),
            (
                "[[api_keys]]\nid = \"k\"\nkey_hash = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nscopes = [\"two words\"]\n",
                "api_keys[0].scopes".to_owned(),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(&path_of(parse(text)), expected, "{text}");
        }
    }

    // spec: OPS-001
    #[test]
    fn duplicates_are_refused_with_the_index_of_the_second_entry() {
        let two = format!(
            "{b}{b}",
            b = "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"http://h\"\n"
        );
        assert_eq!(path_of(parse(&two)), "branches[1].id");
        let keys = format!(
            "{k}{k}",
            k = format!("[[api_keys]]\nid = \"k\"\nkey_hash = \"{HASH}\"\n")
        );
        assert_eq!(path_of(parse(&keys)), "api_keys[1].id");
        let uid = "018bcfe5-6c01-7010-8101-010101010101";
        let uids = format!(
            "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\nuid = \"{uid}\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"http://h\"\n[[branches]]\nid = \"bb\"\nprotocol = \"mcp\"\nuid = \"{uid}\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"http://h\"\n"
        );
        assert_eq!(path_of(parse(&uids)), "branches[1].uid");
    }

    // spec: INV-15
    #[test]
    fn a_literal_secret_is_refused_and_never_echoed() {
        let canary = "sk-live-CANARY-0123456789";
        let text = format!(
            "[[branches]]\nid = \"aa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"http://h\"\n[branches.openapi.auth]\nkind = \"bearer\"\nsecret = \"{canary}\"\n"
        );
        let err = parse(&text)
            .expect_err("inline secrets are forbidden")
            .to_string();
        assert!(!err.contains(canary), "{err}");
        let key = format!("[[api_keys]]\nid = \"k\"\nkey_hash = \"{canary}\"\n");
        let err = parse(&key).expect_err("not a digest").to_string();
        assert!(!err.contains(canary), "{err}");
    }

    // spec: OPS-001
    #[test]
    fn unknown_keys_in_branch_tables_are_errors() {
        for text in [
            "[[branches]]\nid = \"aa\"\nprotocol = \"mcp\"\nextra = 1\n",
            "[[api_keys]]\nid = \"k\"\nkey_hash = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nextra = 1\n",
        ] {
            assert!(matches!(parse(text), Err(ConfigError::Parse(_))), "{text}");
        }
    }

    // spec: OPS-001, VEC-001, FED-002, FED-005, INV-15
    #[test]
    fn m8_vector_and_peer_branch_protocols_validate_and_redact_secrets() {
        let toml_text = r#"
profile = "dev"

[[branches]]
id = "vec-docs"
protocol = "vector"
[branches.vector]
backend = "qdrant"
endpoint = "https://qdrant.internal:6334"
egress_allow = ["qdrant.internal:6334"]
max_in_flight = 8
max_page_size = 50
max_batch_size = 64
[branches.vector.auth]
kind = "bearer"
secret = "env://QDRANT_KEY"

[[branches]]
id = "peer-eu"
protocol = "peer"
[branches.peer]
transport = "grpc"
endpoint = "https://peer-eu.internal:8443"
needs_end_user_delegation = true
resource_indicator = "https://peer-eu.internal"
max_in_flight = 16
max_batch_size = 128
pinned_spiffe_id = "spiffe://prod.gap/ns/eu"
"#;
        let cfg = parse(toml_text).expect("valid vector & peer branches");
        assert_eq!(cfg.branches.len(), 2);
        assert_eq!(cfg.branches[0].protocol, BranchProtocol::Vector);
        assert_eq!(cfg.branches[0].trust_tier(), TrustTier::T1);
        assert_eq!(cfg.branches[1].protocol, BranchProtocol::Peer);
        assert_eq!(cfg.branches[1].trust_tier(), TrustTier::T2);
        let serialized = toml::to_string(&cfg).expect("serializes");
        assert_eq!(parse(&serialized).expect("re-parses"), cfg);

        assert_eq!(
            path_of(parse("[[branches]]\nid = \"vv\"\nprotocol = \"vector\"\n")),
            "branches[0].vector"
        );
        assert_eq!(
            path_of(parse("[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n")),
            "branches[0].peer"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"vv\"\nprotocol = \"vector\"\n[branches.vector]\nbackend = \"chroma\"\nendpoint = \"http://127.0.0.1:8000\"\nmax_batch_size = 0\n"
            )),
            "branches[0].vector.max_batch_size"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\nneeds_end_user_delegation = true\n"
            )),
            "branches[0].peer.resource_indicator"
        );

        let canary = "pg-pass-CANARY-987654";
        let dsn_err = parse(&format!(
            "[[branches]]\nid = \"pg\"\nprotocol = \"vector\"\n[branches.vector]\nbackend = \"pgvector\"\nendpoint = \"postgres://app:{canary}@db.internal:5432/vec\"\n"
        ))
        .expect_err("embedded userinfo in vector endpoint must fail")
        .to_string();
        assert!(!dsn_err.contains(canary), "{dsn_err}");
    }

    // spec: DATA-012, DATA-002, DATA-006, DATA-011, INV-15
    #[test]
    fn v12_all_twelve_branch_protocols_validate_and_map_snapshot_protocol() {
        let toml_text = r#"
profile = "dev"

[[branches]]
id = "rest-oa"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.internal"

[[branches]]
id = "mcp-srv"
protocol = "mcp"
[branches.mcp]
transport = "http"
url = "https://mcp.internal/rpc"

[[branches]]
id = "vec-idx"
protocol = "vector"
[branches.vector]
backend = "qdrant"
endpoint = "https://qdrant.internal:6334"

[[branches]]
id = "peer-node"
protocol = "peer"
[branches.peer]
endpoint = "https://peer.internal:8443"

[[branches]]
id = "gql-api"
protocol = "graphql"
[branches.graphql]
endpoint = "https://hasura.internal/v1/graphql"
federation_v2_discovery = true
batch_strategy = "hasura_in_filter"
hasura_query_field = "orders"
hasura_filter_arg = "where"
hasura_key_field = "id"
[branches.graphql.auth]
kind = "hasura_claims"
secret = "env://HASURA_ED25519_KEY"
default_role = "reader"
ttl_secs = 30

[[branches]]
id = "pg-oltp"
protocol = "sql"
[branches.sql]
dialect = "sqlite"
dsn = ":memory:"
[[branches.sql.operations]]
name = "list_users"
table = "users"
key_columns = ["id"]
[[branches.sql.operations.columns]]
name = "id"
sql_type = "integer"

[[branches]]
id = "grpc-svc"
protocol = "grpc"
[branches.grpc]
endpoint = "https://grpc.internal:50051"
use_server_reflection = true

[[branches]]
id = "cli-tool"
protocol = "cli"
[branches.cli]
command = "/usr/local/bin/tool"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
[[branches.cli.operations]]
name = "run_status"
args = ["status"]

[[branches]]
id = "code-repo"
protocol = "code"
[branches.code]
repo_id = "gap-core"
root_dir = "."

[[branches]]
id = "ndc-pg"
protocol = "ndc"
[branches.ndc]
endpoint = "https://ndc.internal:8080"
[branches.ndc.auth]
kind = "api_key"
name = "x-hasura-ndc-key"
secret = "env://NDC_API_KEY"

[[branches]]
id = "ch-olap"
protocol = "olap"
[branches.olap]
endpoint = "https://clickhouse.internal:8443"
[[branches.olap.tables]]
name = "events"
partition_keys = ["event_date"]
[[branches.olap.tables.columns]]
name = "event_date"
scalar_type = "date"
[[branches.olap.tables.columns]]
name = "amount"
scalar_type = "int64"

[[branches]]
id = "surreal-kb"
protocol = "surreal"
[branches.surreal]
endpoint = "https://surreal.internal:8000"
namespace = "prod"
database = "gap"
max_depth = 8
"#;
        let cfg = parse(toml_text).expect("all 12 branch protocols validate cleanly");
        assert_eq!(cfg.branches.len(), 12);
        assert!(cfg.branches[10].olap.as_ref().unwrap().read_only);
        assert_eq!(
            cfg.branches[9].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("ndc"))
        );
        assert_eq!(
            cfg.branches[10].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("olap"))
        );
        assert_eq!(
            cfg.branches[11].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("surreal"))
        );
        assert_eq!(
            cfg.branches[4].protocol.snapshot_protocol(),
            (Protocol::Graphql, None)
        );
        let serialized = toml::to_string(&cfg).expect("serializes");
        assert_eq!(parse(&serialized).expect("re-parses"), cfg);

        // Fail-closed OLAP write guard & Surreal depth cap in gap.toml config validation
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"ch\"\nprotocol = \"olap\"\n[branches.olap]\nendpoint = \"https://ch.internal\"\nallow_append_insert = true\nwritable_tables = [\"events\"]\n[[branches.olap.tables]]\nname = \"events\"\n[[branches.olap.tables.columns]]\nname = \"id\"\nscalar_type = \"int64\"\n"
            )),
            "branches[0].olap.allow_append_insert"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"sr\"\nprotocol = \"surreal\"\n[branches.surreal]\nendpoint = \"https://sr.internal\"\nnamespace = \"n\"\ndatabase = \"d\"\nmax_depth = 17\n"
            )),
            "branches[0].surreal.max_depth"
        );

        // INV-15 / DATA-012: reject embedded URL userinfo on openapi/mcp and forbidden framing headers on api_key/header auth.
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"oa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"https://u:p@api.internal\"\n"
            )),
            "branches[0].openapi.base_url"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"mc\"\nprotocol = \"mcp\"\n[branches.mcp]\ntransport = \"http\"\nurl = \"https://u:p@mcp.internal\"\n"
            )),
            "branches[0].mcp.url"
        );
        for bad_hdr in ["Host", "Content-Length", "Transfer-Encoding", "bad header"] {
            assert_eq!(
                path_of(parse(&format!(
                    "[[branches]]\nid = \"oa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"s.json\"\nbase_url = \"https://api.internal\"\n[branches.openapi.auth]\nkind = \"api_key\"\nname = \"{bad_hdr}\"\nsecret = \"env://K\"\n"
                ))),
                "branches[0].openapi.auth.name"
            );
            assert_eq!(
                path_of(parse(&format!(
                    "[[branches]]\nid = \"gq\"\nprotocol = \"graphql\"\n[branches.graphql]\nendpoint = \"https://gql.internal/graphql\"\n[branches.graphql.auth]\nkind = \"api_key\"\nname = \"{bad_hdr}\"\nsecret = \"env://K\"\n"
                ))),
                "branches[0].graphql.auth.name"
            );
            assert_eq!(
                path_of(parse(&format!(
                    "[[branches]]\nid = \"ch\"\nprotocol = \"olap\"\n[branches.olap]\nendpoint = \"https://ch.internal:8443\"\n[branches.olap.auth]\nkind = \"header\"\nname = \"{bad_hdr}\"\nsecret = \"env://K\"\n[[branches.olap.tables]]\nname = \"events\"\n[[branches.olap.tables.columns]]\nname = \"tenant_id\"\nscalar_type = \"string\"\n"
                ))),
                "branches[0].olap.auth.name"
            );
        }
    }

    // spec: CMP-024, INV-15, INV-20
    #[test]
    fn a2a_branch_spec_validates_https_loopback_hops_and_defaults_to_t2() {
        let valid = parse(
            r#"
[[branches]]
id = "remote-agent"
protocol = "a2a"
[branches.a2a]
url = "https://agent.example.com/a2a"
ca_cert_secret = "file:///etc/gap/ca.pem"
"#,
        )
        .expect("valid https a2a config");
        assert_eq!(valid.branches[0].protocol, BranchProtocol::A2a);
        assert_eq!(valid.branches[0].trust_tier(), TrustTier::T2);
        assert_eq!(
            valid.branches[0].protocol.snapshot_protocol(),
            (Protocol::A2a, None)
        );
        let a2a = valid.branches[0].a2a.as_ref().expect("a2a");
        assert_eq!(a2a.timeout_ms, 10_000);
        assert_eq!(a2a.max_hops, 4);

        let loop_ok = parse(
            r#"
[[branches]]
id = "local-agent"
protocol = "a2a"
[branches.a2a]
url = "http://127.0.0.1:8090/a2a"
allow_loopback = true
max_hops = 6
"#,
        )
        .expect("loopback http a2a validates when allow_loopback = true");
        assert_eq!(loop_ok.branches[0].a2a.as_ref().expect("a2a").max_hops, 6);

        // Cleartext public http:// rejected even with allow_loopback = true; cleartext loopback rejected when allow_loopback = false.
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"a2a\"\n[branches.a2a]\nurl = \"http://127.0.0.1:8090/a2a\"\n"
            )),
            "branches[0].a2a.url"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"a2a\"\n[branches.a2a]\nurl = \"http://example.com/a2a\"\nallow_loopback = true\n"
            )),
            "branches[0].a2a.url"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"a2a\"\n[branches.a2a]\nurl = \"https://agent.example.com/a2a\"\nmax_hops = 17\n"
            )),
            "branches[0].a2a.max_hops"
        );
    }

    // spec: CUA-002, CUA-003, CUA-007, CUA-008, CUA-010
    #[test]
    fn cua_browser_and_computer_defaults_and_validation() {
        let ok = parse(
            r#"
[[branches]]
id = "web"
protocol = "browser"
[branches.browser]
cdp_endpoint = "ws://127.0.0.1:9222/devtools/browser/abc"
allowed_hosts = ["example.com:443"]

[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
allowed_apps = ["Notes", "Calculator"]
"#,
        )
        .expect("valid browser and computer branches");
        assert_eq!(ok.branches[0].trust_tier(), TrustTier::T2);
        assert_eq!(
            ok.branches[0].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("browser"))
        );
        let browser = ok.branches[0].browser.as_ref().expect("browser");
        assert!(browser.webmcp_enabled);
        assert!(!browser.allow_screenshots);
        assert!(browser.mask_sensitive_fields);
        assert!(browser.require_approval_for_destructive);
        assert_eq!(
            browser.max_actions_per_session,
            DEFAULT_CUA_MAX_ACTIONS_PER_SESSION
        );
        assert_eq!(
            browser.max_screenshot_bytes,
            DEFAULT_CUA_MAX_SCREENSHOT_BYTES
        );

        assert_eq!(ok.branches[1].trust_tier(), TrustTier::T2);
        assert_eq!(
            ok.branches[1].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("computer"))
        );
        let computer = ok.branches[1].computer.as_ref().expect("computer");
        assert_eq!(computer.isolation, CuaIsolationMode::Sandboxed);
        assert_eq!(computer.driver, ComputerDriverKind::Sandboxed);
        assert!(!computer.allow_local_desktop);
        assert!(!computer.allow_screenshots);

        for scheme in CUA_FORBIDDEN_SCHEMES {
            assert_eq!(
                path_of(parse(&format!(
                    "[[branches]]\nid = \"bad\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"{scheme}//x\"\n"
                ))),
                "branches[0].browser.cdp_endpoint"
            );
        }
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"wss://user:pw@example.com/cdp\"\n"
            )),
            "branches[0].browser.cdp_endpoint"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://127.0.0.1:9222\"\nmax_actions_per_session = 0\n"
            )),
            "branches[0].browser.max_actions_per_session"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://127.0.0.1:9222\"\nmax_screenshot_bytes = 0\n"
            )),
            "branches[0].browser.max_screenshot_bytes"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nallowed_apps = []\n"
            )),
            "branches[0].computer.allowed_apps"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nallowed_apps = [\"1Password.app\"]\ndenied_apps = []\n"
            )),
            "branches[0].computer.allowed_apps[0]"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nallowed_apps = [\"/bin/bash\"]\n"
            )),
            "branches[0].computer.allowed_apps[0]"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nisolation = \"local_desktop\"\nallowed_apps = [\"Notes\"]\n"
            )),
            "branches[0].computer.allow_local_desktop"
        );
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nisolation = \"local_desktop\"\nallow_local_desktop = true\nallowed_apps = [\"Notes\"]\n"
            )),
            "branches[0].computer.isolation"
        );
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nallow_local_desktop = true\nallowed_apps = [\"Notes\"]\n"
            )),
            "branches[0].computer.isolation"
        );

        // Trailing slashes, nested app bundles, executable suffixes, and empty normalized tokens.
        for bypassed in [
            "Terminal.app/",
            "Terminal.app\\\\",
            "/Applications/Terminal.app/Contents/MacOS/Terminal",
            "/usr/bin/bash.exe",
            "C:\\\\Tools\\\\1password.exe",
            "bash.sh",
            "terminal.cmd",
            "keepass.bat",
            "cmd.com",
            "///",
            ".app",
            ".exe/",
        ] {
            assert_eq!(
                path_of(parse(&format!(
                    "[[branches]]\nid = \"bad\"\nprotocol = \"computer\"\n[branches.computer]\nallowed_apps = [\"{bypassed}\"]\n"
                ))),
                "branches[0].computer.allowed_apps[0]",
                "expected `{bypassed}` to be rejected"
            );
        }
        parse(
            "[[branches]]\nid = \"ok\"\nprotocol = \"computer\"\n[branches.computer]\nallowed_apps = [\"/Applications/Notes.app/\"]\n",
        )
        .expect("benign app bundle with trailing slash stays allowed");

        // Remote cleartext CDP endpoint rejected in prod, allowed in dev; loopback allowed in prod.
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"web\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://cdp.example.com:9222/devtools\"\n"
            )),
            "branches[0].browser.cdp_endpoint"
        );
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"web\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"http://cdp.example.com:9222\"\n"
            )),
            "branches[0].browser.cdp_endpoint"
        );
        parse(
            "profile = \"dev\"\n[[branches]]\nid = \"web\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://cdp.example.com:9222/devtools\"\n",
        )
        .expect("dev permits remote ws:// cdp_endpoint");
        parse(
            "profile = \"prod\"\n[[branches]]\nid = \"web\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://[::1]:9222/devtools\"\n",
        )
        .expect("prod permits IPv6 loopback ws:// cdp_endpoint");
        parse(
            "profile = \"prod\"\n[[branches]]\nid = \"web\"\nprotocol = \"browser\"\n[branches.browser]\ncdp_endpoint = \"ws://localhost:9222/devtools\"\n",
        )
        .expect("prod permits localhost ws:// cdp_endpoint");

        // SQLite DSN path traversal & OpenAPI spec NUL rejection.
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"db\"\nprotocol = \"sql\"\n[branches.sql]\ndialect = \"sqlite\"\ndsn = \"../secret.db\"\n[[branches.sql.operations]]\nname = \"list_items\"\ntable = \"items\"\nkey_columns = [\"id\"]\n[[branches.sql.operations.columns]]\nname = \"id\"\nsql_type = \"integer\"\n"
            )),
            "branches[0].sql.dsn"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"db\"\nprotocol = \"sql\"\n[branches.sql]\ndialect = \"sqlite\"\ndsn = \"file:../secret.db?mode=ro\"\n[[branches.sql.operations]]\nname = \"list_items\"\ntable = \"items\"\nkey_columns = [\"id\"]\n[[branches.sql.operations.columns]]\nname = \"id\"\nsql_type = \"integer\"\n"
            )),
            "branches[0].sql.dsn"
        );
        parse(
            "[[branches]]\nid = \"db\"\nprotocol = \"sql\"\n[branches.sql]\ndialect = \"sqlite\"\ndsn = \"./data/app.db\"\n[[branches.sql.operations]]\nname = \"list_items\"\ntable = \"items\"\nkey_columns = [\"id\"]\n[[branches.sql.operations.columns]]\nname = \"id\"\nsql_type = \"integer\"\n",
        )
        .expect("relative SQLite path ./data/app.db stays allowed");
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"oa\"\nprotocol = \"openapi\"\n[branches.openapi]\nspec = \"a\\u0000b.json\"\nbase_url = \"https://api.example.com\"\n"
            )),
            "branches[0].openapi.spec"
        );
    }

    // spec: FED-020, FED-021, FED-022, OPS-052, SEC-062, TM-08, INV-15
    #[test]
    fn peer_local_ipc_stdio_and_ssh_transports_validate_strictly() {
        let valid_toml = format!(
            r#"
profile = "prod"

[[branches]]
id = "peer-grpc"
protocol = "peer"
[branches.peer]
endpoint = "https://peer-grpc.internal:8443"

[[branches]]
id = "peer-http"
protocol = "peer"
[branches.peer]
transport = "http"
endpoint = "https://peer-http.internal:8443"

[[branches]]
id = "peer-unix"
protocol = "peer"
[branches.peer]
transport = "unix"
endpoint = "unix:///run/gap/peer.sock"

[[branches]]
id = "peer-stdio"
protocol = "peer"
[branches.peer]
transport = "stdio"
endpoint = "stdio:///usr/local/bin/gap-peer"
args = ["--stdio", "--read-only"]
sha256 = "{HASH}"
idle_ttl_ms = 60000

[[branches]]
id = "peer-exec"
protocol = "peer"
[branches.peer]
transport = "stdio"
endpoint = "exec:///usr/local/bin/gap-peer"
sha256 = "{HASH}"
idle_ttl_ms = 1000

[[branches]]
id = "peer-ssh-path"
protocol = "peer"
[branches.peer]
transport = "ssh"
endpoint = "ssh://ops@peer.internal:2222/usr/local/bin/gap-ngc"
args = ["--mode", "stdio"]
idle_ttl_ms = 86400000
ssh_identity_file = "/home/ops/.ssh/id_ed25519"
ssh_known_hosts_file = "/home/ops/.ssh/known_hosts"

[[branches]]
id = "peer-ssh-args"
protocol = "peer"
[branches.peer]
transport = "ssh"
endpoint = "ssh://ops@peer.internal"
args = ["gap-ngc", "--stdio"]
ssh_identity_file = "/home/ops/.ssh/key,v1"

[[branches]]
id = "peer-ssh-path-only"
protocol = "peer"
[branches.peer]
transport = "ssh"
endpoint = "ssh://ops@peer.internal/usr/local/bin/gap-ngc"
"#
        );
        let cfg = parse(&valid_toml).expect("valid peer transports must parse");
        assert_eq!(cfg.branches.len(), 8);
        assert_eq!(
            cfg.branches[0].peer.as_ref().expect("grpc").transport,
            PeerTransportKind::Grpc
        );
        assert_eq!(cfg.branches[2].trust_tier(), TrustTier::T2);
        let serialized = toml::to_string(&cfg).expect("serializes");
        assert_eq!(parse(&serialized).expect("re-parses"), cfg);
        assert!(
            !serialized.contains("ssh_known_hosts_file = \"\""),
            "empty optional peer fields must stay omitted"
        );

        let invalid_cases: &[(&str, &str)] = &[
            // Backward-compat grpc/http reject local-only fields.
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\nargs = [\"x\"]\n",
                "branches[0].peer.args",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"http\"\nendpoint = \"https://peer.internal\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.sha256",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\nidle_ttl_ms = 5000\n",
                "branches[0].peer.idle_ttl_ms",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\nssh_identity_file = \"/etc/key\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\nssh_known_hosts_file = \"/etc/kh\"\n",
                "branches[0].peer.ssh_known_hosts_file",
            ),
            // Shared checks.
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/gap.sock\"\nmax_in_flight = 0\n",
                "branches[0].peer.max_in_flight",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/gap.sock\"\nmax_batch_size = 0\n",
                "branches[0].peer.max_batch_size",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/gap.sock\"\nneeds_end_user_delegation = true\n",
                "branches[0].peer.resource_indicator",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\ntls_cert_secret = \"file:///etc/c.pem\"\n",
                "branches[0].peer.tls_cert_secret",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\nendpoint = \"https://peer.internal\"\npinned_spiffe_id = \"spiffe://bad id\"\n",
                "branches[0].peer.pinned_spiffe_id",
            ),
            // Unix invalid cases.
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"https://peer.internal\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"stdio:///usr/bin/gap\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/../peer.sock\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\ntls_ca_secret = \"file:///etc/ca.pem\"\n",
                "branches[0].peer.tls_ca_secret",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\ntls_cert_secret = \"file:///etc/c.pem\"\ntls_key_secret = \"file:///etc/k.pem\"\n",
                "branches[0].peer.tls_cert_secret",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\npinned_spiffe_id = \"spiffe://prod/gap\"\n",
                "branches[0].peer.pinned_spiffe_id",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.sha256",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\nssh_identity_file = \"/etc/id\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\nssh_known_hosts_file = \"/etc/kh\"\n",
                "branches[0].peer.ssh_known_hosts_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\nidle_ttl_ms = 5000\n",
                "branches[0].peer.idle_ttl_ms",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"unix\"\nendpoint = \"unix:///run/peer.sock\"\nargs = [\"--foo\"]\n",
                "branches[0].peer.args",
            ),
            // Stdio invalid cases.
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"unix:///run/peer.sock\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio://gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio://gap-peer/sub\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\n",
                "branches[0].peer.sha256",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nargs = [\"ok\", \"bad\\narg\"]\n",
                "branches[0].peer.args[1]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nargs = [\"bad\\u0000arg\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nargs = [\"bad\\rarg\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nidle_ttl_ms = 999\n",
                "branches[0].peer.idle_ttl_ms",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nidle_ttl_ms = 86400001\n",
                "branches[0].peer.idle_ttl_ms",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\ntls_ca_secret = \"file:///etc/ca.pem\"\n",
                "branches[0].peer.tls_ca_secret",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap-peer\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nssh_identity_file = \"/etc/id\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            // SSH invalid cases.
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"unix:///run/peer.sock\"\nargs = [\"gap-ngc\"]\n",
                "branches[0].peer.endpoint",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\n",
                "branches[0].peer.args",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"-oProxyCommand=id\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"gap;id\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"gap|cat\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"gap arg\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"../gap\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal\"\nargs = [\"\"]\n",
                "branches[0].peer.args[0]",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nidle_ttl_ms = 500\n",
                "branches[0].peer.idle_ttl_ms",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_identity_file = \"relative/id\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_identity_file = \"/home/ops/../id\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_identity_file = \"/home/ops/my key\"\n",
                "branches[0].peer.ssh_identity_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_known_hosts_file = \"/home/ops/known_hosts,extra\"\n",
                "branches[0].peer.ssh_known_hosts_file",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nsha256 = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                "branches[0].peer.sha256",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\ntls_ca_secret = \"file:///etc/ca.pem\"\n",
                "branches[0].peer.tls_ca_secret",
            ),
            (
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\npinned_spiffe_id = \"spiffe://prod/gap\"\n",
                "branches[0].peer.pinned_spiffe_id",
            ),
        ];
        for &(toml_text, expected_path) in invalid_cases {
            assert_eq!(path_of(parse(toml_text)), expected_path, "{toml_text}");
        }

        // INV-15: secret canaries in rejected peer fields must never be echoed.
        let canary = "CANARY_SECRET_PEER_998877";
        for leaky_input in [
            format!(
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops:{canary}@peer.internal/usr/bin/gap\"\n"
            ),
            format!(
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"stdio\"\nendpoint = \"stdio:///usr/bin/gap\"\nsha256 = \"{canary}\"\n"
            ),
            format!(
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nssh_identity_file = \"relative/{canary}\"\n"
            ),
            format!(
                "[[branches]]\nid = \"pp\"\nprotocol = \"peer\"\n[branches.peer]\ntransport = \"ssh\"\nendpoint = \"ssh://ops@peer.internal/usr/bin/gap\"\nargs = [\"{canary};id\"]\n"
            ),
        ] {
            let err = parse(&leaky_input)
                .expect_err("canary input must be rejected")
                .to_string();
            assert!(!err.contains(canary), "error leaked canary: {err}");
        }
    }

    // spec: PROF-001, PROF-002, PROF-005, PROF-006, KGR-001, KGR-002, KGR-010, LSP-001, LSP-003, DOC-001, DOC-002, DOC-005, DOC-007, MED-005, MED-006
    #[test]
    fn m22_lsp_docs_media_and_a2a_profile_validate_strictly() {
        let valid_toml = format!(
            r#"
profile = "prod"

[a2a]
runtime_profile = "enterprise"
[a2a.fleet_introspection]
enabled = true
require_mtls_or_ipc = true
max_trust_tier = "T1"
max_entries = 128

[[branches]]
id = "repo-code"
protocol = "code"
[branches.code]
repo_id = "gap"
root_dir = "."
retrieval_mode = "vectorless"
enabled_languages = ["rust", "typescript"]
[[branches.code.external_grammar_plugins]]
language = "zig"
command = "/usr/local/bin/gap-zig-grammar"
sha256 = "{HASH}"

[[branches]]
id = "lsp-main"
protocol = "lsp"
[branches.lsp]
root_dir = "src"
[[branches.lsp.servers]]
language = "rust"
command = "/usr/local/bin/rust-analyzer"
sha256 = "{HASH}"

[[branches]]
id = "docs-brain"
protocol = "docs"
[branches.docs]
kind = "obsidian"
root_dir = "vault"
denied_globs = ["private/**"]
denied_tags = ["secret"]
max_file_bytes = 1048576
max_zip_ratio = 50

[[branches]]
id = "media-studio"
protocol = "media"
[branches.media]
workspace_dir = "media"
ffmpeg_bin = "/usr/local/bin/ffmpeg"
ffprobe_bin = "/usr/local/bin/ffprobe"
max_cost_micros = 1000000
require_approval_above_micros = 250000
"#
        );
        let cfg = parse(&valid_toml).expect("valid M22 config must parse");
        assert!(cfg.a2a.effective_fleet_introspection_enabled());
        assert_eq!(
            cfg.branches[0].code.as_ref().unwrap().retrieval_mode,
            RetrievalMode::Vectorless
        );
        assert_eq!(
            cfg.branches[1].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("lsp"))
        );
        assert_eq!(
            cfg.branches[2].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("docs"))
        );
        assert_eq!(
            cfg.branches[3].protocol.snapshot_protocol(),
            (Protocol::Custom, Some("media"))
        );
        assert_eq!(cfg.branches[1].trust_tier(), TrustTier::T1);
        assert_eq!(cfg.branches[2].trust_tier(), TrustTier::T1);
        assert_eq!(cfg.branches[3].trust_tier(), TrustTier::T1);
        let serialized = toml::to_string(&cfg).expect("serializes");
        assert_eq!(parse(&serialized).expect("re-parses"), cfg);

        // Lite profile keeps fleet introspection disabled even if flag is true (PROF-001).
        let lite =
            parse("[a2a]\nruntime_profile = \"lite\"\n[a2a.fleet_introspection]\nenabled = true\n")
                .expect("lite config parses");
        assert!(!lite.a2a.effective_fleet_introspection_enabled());

        // T2 ceiling rejected (PROF-006).
        assert!(parse("[a2a.fleet_introspection]\nmax_trust_tier = \"T2\"\n").is_err());

        // Prod rejects allow_unpinned_dev and unsandboxed LibreOffice (LSP-003, DOC-005).
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"ll\"\nprotocol = \"lsp\"\n[branches.lsp]\nroot_dir = \".\"\nallow_unpinned_dev = true\n"
            )),
            "branches[0].lsp.allow_unpinned_dev"
        );
        assert_eq!(
            path_of(parse(
                "profile = \"prod\"\n[[branches]]\nid = \"dd\"\nprotocol = \"docs\"\n[branches.docs]\nroot_dir = \".\"\nlibreoffice_bin = \"/usr/bin/soffice\"\nlibreoffice_sandbox = false\n"
            )),
            "branches[0].docs.libreoffice_sandbox"
        );
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"mm\"\nprotocol = \"media\"\n[branches.media]\nworkspace_dir = \"m\"\nmax_cost_micros = 100\nrequire_approval_above_micros = 200\n"
            )),
            "branches[0].media.require_approval_above_micros"
        );
    }

    // spec: DOC-013, MED-009, MED-010, KGR-014, KGR-015
    // (ADR-065, ADR-066, ADR-067)
    #[test]
    fn m23_config_validation_rules() {
        const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let valid = format!(
            r#"
[[branches]]
id = "code-m23"
protocol = "code"
[branches.code]
repo_id = "poly"
root_dir = "."
[[branches.code.wasm_grammar_plugins]]
language = "zig"
module_path = "/opt/gap/grammars/zig.wasm"
sha256 = "{HASH}"
max_fuel = 1000000
max_memory_bytes = 4194304

[[branches]]
id = "docs-live"
protocol = "docs"
[branches.docs]
kind = "office"
root_dir = "office"
[branches.docs.uno_bridge]
endpoint = "http://127.0.0.1:18765"
auth_secret = "env://GAP_UNO_TOKEN"
allow_loopback_http = true

[[branches]]
id = "media-ai"
protocol = "media"
[branches.media]
workspace_dir = "media"
[[branches.media.providers]]
id = "local-comfy"
kind = "comfyui"
endpoint = "http://127.0.0.1:8188"
allow_loopback = true
cost_per_second_micros = 5000
[[branches.media.providers]]
id = "cloud-veo"
kind = "veo"
endpoint = "https://generativelanguage.googleapis.com"
cost_per_second_micros = 25000
[branches.media.providers.auth]
kind = "bearer"
secret = "env://VEO_API_KEY"
"#
        );
        let cfg = parse(&valid).expect("valid M23 config parses");
        assert_eq!(
            cfg.branches[0]
                .code
                .as_ref()
                .unwrap()
                .wasm_grammar_plugins
                .len(),
            1
        );
        assert!(cfg.branches[1].docs.as_ref().unwrap().uno_bridge.is_some());
        assert_eq!(cfg.branches[2].media.as_ref().unwrap().providers.len(), 2);

        // Non-loopback HTTP UNO endpoint rejected (DOC-013).
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"dd\"\nprotocol = \"docs\"\n[branches.docs]\nroot_dir = \".\"\n[branches.docs.uno_bridge]\nendpoint = \"http://10.0.0.5:18765\"\nauth_secret = \"env://T\"\nallow_loopback_http = true\n"
            )),
            "branches[0].docs.uno_bridge.endpoint"
        );
        // Loopback HTTP UNO endpoint without explicit allow_loopback_http rejected (DOC-013).
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"dd\"\nprotocol = \"docs\"\n[branches.docs]\nroot_dir = \".\"\n[branches.docs.uno_bridge]\nendpoint = \"http://127.0.0.1:18765\"\nauth_secret = \"env://T\"\n"
            )),
            "branches[0].docs.uno_bridge.endpoint"
        );
        // Non-loopback cleartext media provider rejected (MED-010).
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"mm\"\nprotocol = \"media\"\n[branches.media]\nworkspace_dir = \".\"\n[[branches.media.providers]]\nid = \"bad\"\nkind = \"kling\"\nendpoint = \"http://api.kling.example\"\nallow_loopback = true\n"
            )),
            "branches[0].media.providers[0].endpoint"
        );
        // Duplicate provider IDs rejected (MED-009).
        assert_eq!(
            path_of(parse(
                "[[branches]]\nid = \"mm\"\nprotocol = \"media\"\n[branches.media]\nworkspace_dir = \".\"\n[[branches.media.providers]]\nid = \"dup\"\nkind = \"veo\"\nendpoint = \"https://a.example\"\n[[branches.media.providers]]\nid = \"dup\"\nkind = \"kling\"\nendpoint = \"https://b.example\"\n"
            )),
            "branches[0].media.providers[1].id"
        );
        // WASM fuel out of bounds rejected (KGR-015).
        assert_eq!(
            path_of(parse(&format!(
                "[[branches]]\nid = \"cc\"\nprotocol = \"code\"\n[branches.code]\nrepo_id = \"r\"\nroot_dir = \".\"\n[[branches.code.wasm_grammar_plugins]]\nlanguage = \"z\"\nmodule_path = \"/opt/z.wasm\"\nsha256 = \"{HASH}\"\nmax_fuel = 10\n"
            ))),
            "branches[0].code.wasm_grammar_plugins[0].max_fuel"
        );
    }
}
