//! Inbound `A2A v1.0` binding (`HttpModule`) and outbound peer-agent `NGC` connector (`L4`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod card;
pub mod inbound;
pub mod outbound;
pub mod wire;

pub use card::{
    AgentCapabilities, AgentCard, AgentCardConfig, AgentCardSignature, AgentExtension,
    AgentInterface, AgentProtocolBinding, AgentSkill, CostTier, ExecutionClass,
    FORBIDDEN_PROFILE_KEYS, LocalityClass, RuntimeCapabilities, RuntimeProfile, build_agent_card,
    build_agent_card_with_filter, build_agent_card_with_profile,
    build_agent_card_with_profile_and_redactor, sanitize_runtime_profile,
    sanitize_runtime_profile_with_redactor, sign_agent_card, sign_agent_card_mldsa65,
    strip_fingerprints_from_json, strip_fingerprints_from_json_with_redactor,
    validate_no_fingerprint_json, validate_no_fingerprint_json_with_redactor,
    validate_public_agent_card, validate_public_agent_card_with_redactor,
    verify_agent_card_mldsa65_signatures, verify_agent_card_signatures,
};
pub use inbound::{
    A2aFacade, A2aFacadeConfig, A2aTaskBackend, BranchVisibilityPredicate, FleetAuthorizer,
    FleetHardwareLoad, FleetIntrospectionPolicy, FleetRuntimeDescriptor, FleetRuntimeProvider,
    InMemoryA2aBackend, InboundSendRequest, SamplingBounds, is_authenticated_mtls_or_ipc,
    spotlight_peer_text,
};
pub use outbound::{
    A2aOutboundEnvelope, A2aPeerConfig, A2aPeerConnector, A2aPeerTransport,
    DEFAULT_POLL_INITIAL_MS, DEFAULT_POLL_MAX_MS, SCOPE_HOP_HEADER, SCOPE_TRACE_PATH_HEADER,
};
pub use wire::{
    A2A_CONTENT_TYPE, A2A_EXTENSIONS_HEADER, A2A_PROTOCOL_VERSION, A2A_VERSION_HEADER, A2aArtifact,
    A2aMessage, A2aPart, A2aRole, A2aStreamEvent, A2aTask, A2aTaskState, A2aTaskStatus,
    DEFAULT_A2A_MAX_HOPS, FLEET_INSPECT_ACTION, FLEET_RUNTIME_PATH,
    GAP_FLEET_INTROSPECTION_EXT_URI, GAP_RUNTIME_PROFILE_EXT_URI, GAP_TRACE_EXT_URI,
    MAX_ARTIFACT_REF_URI_BYTES, MAX_INLINE_DATA_STRING_BYTES, TraceExtension,
    artifact_ref_from_json_value, artifact_ref_to_json_value, encode_http_sse_stream,
    encode_jsonrpc_sse_stream, media_stage_as_wire_str, media_stage_from_wire_str,
    validate_a2a_artifact_ref,
};

#[cfg(test)]
mod tests;
