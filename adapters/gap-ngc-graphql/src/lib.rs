//! Upstream GraphQL endpoint `NativeGraphConnector` adapter (`L4`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod auth;
pub mod config;
pub mod connector;
pub mod rewrite;
pub mod schema;
pub mod transport;

pub use auth::{
    GraphqlAuthRuntime, GraphqlTokenExchanger, HasuraClaimsSigner, HttpTokenExchangeTransport,
    resolve_vault_secret,
};
pub use config::{
    BatchStrategy, DEFAULT_MAX_SSE_FRAME_BYTES, DEFAULT_MAX_UPSTREAM_BODY_BYTES,
    EntityBatchMapping, GraphqlAuthStrategy, GraphqlConfig, GraphqlCredential, HasuraJwtAlgorithm,
    MAX_HASURA_JWT_TTL_SECS, MutationSideEffectOverride, UpstreamSchemaSource,
    resolve_auth_headers, validate_auth_header_name, validate_auth_strategy,
    validate_batch_strategy, validate_endpoint,
};
pub use connector::GraphqlConnector;
pub use rewrite::{
    HasuraInBatchCall, PreparedGraphqlCall, build_aliased_batch_call, build_entities_batch_call,
    build_hasura_in_batch_call, build_single_call, extract_hasura_in_batch_rows,
    rewrite_executable_document_types,
};
pub use schema::{
    ExtractedGraphqlOp, FEDERATION_SERVICE_SDL_QUERY, FederationKeySpec, FederationMetadata,
    GraphqlArgDef, GraphqlSchemaBundle, INTROSPECTION_QUERY, RelayConnectionInfo,
    build_bundle_from_sdl, extract_graphql_schema, introspection_to_sdl,
};
pub use transport::{
    GraphqlHttpRequest, GraphqlSseFrame, GraphqlTransport, GraphqlWireResponse,
    ReqwestGraphqlTransport, TEXT_EVENT_STREAM, interpret_wire_response,
    map_graphql_errors_with_redactor,
};
