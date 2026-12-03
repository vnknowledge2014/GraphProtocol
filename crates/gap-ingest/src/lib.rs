//! Control-plane ingestion pipeline: deterministic extractors (`CISG`), optional enrichment,
//! verification gates, drift detection, and proposals (`L2`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod cisg;
pub mod drift;
pub mod enrich;
pub mod extractors;
pub mod fetch;
pub mod gates;
pub mod lint;
pub mod proposals;
pub mod worker;

pub use cisg::{
    ArgDef, CandidateJoin, Cisg, CisgValue, DocBlob, ExtractError, ExtractLimits, Extractor,
    ExtractorInfo, FieldDef, FieldRef, JoinCardinality, JoinEvidence, KeyDef, LintStatus,
    OperationDef, Pagination, SourceHandle, SourceRef, TypeDef, TypeRef, UntrustedText, sha256_hex,
};
pub use extractors::graphql::{
    CrossSubgraphJoin, FederationFieldInfo, FederationKeyInfo, FederationLink, FederationTypeInfo,
    FederationV2Schema, GraphqlBranchProposal, SupergraphImportResult,
    import_apollo_supergraph_sdl, inspect_federation_v2_sdl,
};
pub use extractors::prisma::{
    PrismaBranchProposal, PrismaColumnDef, PrismaDatasource, PrismaEnumDef, PrismaExtractOptions,
    PrismaExtraction, PrismaRelationDef, PrismaSchemaExtractor, PrismaSqlConfig,
    PrismaSqlConfigColumn, PrismaSqlDialect, PrismaSqlOperationConfig, PrismaSqlType,
    PrismaTableDef, extract_prisma_from_str, extract_prisma_schema,
};
pub use fetch::{DenyAllSourceFetcher, FetchError, FetchLimits, FetchedSource, SourceFetcher};
pub use worker::{
    WorkerFailureKind, WorkerLimits, WorkerMetricsSnapshot, WorkerOutcome, WorkerPool,
    WorkerPoolConfig, WorkerReport,
};
