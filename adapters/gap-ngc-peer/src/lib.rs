//! Outbound `NGC-042` peer GAP node supergraph federation adapter (`L4`, `FED-001`..`FED-010`, `ARC-002`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod config;
pub mod connector;
pub mod context;
pub mod error;
pub mod namespace;
pub mod provenance;
pub mod security;
pub mod stdio_transport;
pub mod transport;

pub use config::{
    DEFAULT_MAX_IN_FLIGHT, MAX_ALLOWED_HOPS, PeerConfig, PeerConfigError, PeerConnectorConfig,
};
pub use connector::PeerConnector;
pub use context::prepare_peer_call_context;
pub use error::{
    PERMISSION_DENIED_PUBLIC_MSG, drift_error, forbidden_error, hop_limit_error,
    loop_detected_error, map_http_status_error, prost_struct_to_json_map_strict, sanitize_message,
    sanitize_ngc_error, sanitize_proto_error,
};
pub use gap_core::context::DEFAULT_MAX_HOPS;
pub use namespace::{
    ANN_PEER_BRANCH_ID, ANN_PEER_DESC_HASH, ANN_PEER_NODE_ID, ANN_PEER_REMOTE_OP,
    ANN_PEER_SPEC_HASH, ANN_PEER_SUBGRAPH_QUERY, compute_description_desc_hash,
    compute_operation_desc_hash, enrich_and_validate_description, normalize_describe_payload,
    qualify_peer_name, validate_schema_sdl, verify_pinned_description_hashes, verify_pinned_hashes,
};
pub use provenance::{
    PeerTaintMetadata, build_peer_provenance, escape_spotlight_tags, spotlight_payload,
    tag_untrusted_payload, trust_tier_str,
};
pub use security::{
    EgressStsTransport, PeerMtlsMaterial, PeerTokenExchanger, build_egress_policy,
    egress_allows_localhost, resolve_vault_secret_bytes, resolve_vault_secret_str,
    sanitize_outbound_metadata, verify_peer_cert,
};
pub use stdio_transport::{
    SshPeerConfig, SshPeerTransport, StdioPeerConfig, StdioPeerTransport, UdsPeerConfig,
    UdsPeerTransport, app_socket_path_in_home, default_app_socket_path,
};
pub use transport::{GrpcPeerTransport, HttpPeerTransport, PeerTransport};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures_util::StreamExt;
    use gap_ngc_sdk::connector::{CallScope, Connector};
    use gap_ngc_sdk::core::{ServerConfig, ServerCore};
    use gap_ngc_sdk::mock::MockConnector;
    use gap_ngc_sdk::testing::in_memory_grpc;
    use gap_proto::NGC_WIRE_VERSION;
    use gap_proto::ngc::v1::{
        Capabilities, ConnectorDescription, DescribeRequest, DescribeResponse, MetaSummary,
        Protocol, QueryRequest,
    };
    use tokio::time::Instant;

    use super::*;

    #[tokio::test]
    async fn peer_adapter_skeleton_metadata_and_hop_ceiling()
    -> Result<(), Box<dyn std::error::Error>> {
        // spec: FED-002, ARC-001, ARC-002
        assert_eq!(DEFAULT_MAX_HOPS, 4);
        let mock = MockConnector::new()
            .on_describe(|_req, _scope| {
                Ok(DescribeResponse {
                    not_modified: false,
                    description: Some(ConnectorDescription {
                        connector_id: "peer-alpha".to_owned(),
                        connector_version: env!("CARGO_PKG_VERSION").to_owned(),
                        ngc_version: NGC_WIRE_VERSION.to_owned(),
                        protocol: Protocol::Custom as i32,
                        spec_hash: String::new(),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            sketch: true,
                            ..Capabilities::default()
                        }),
                        limits: None,
                        schema_sdl: String::new(),
                        operations: Vec::new(),
                        meta: Some(MetaSummary {
                            node_categories: vec!["gap_peer".to_owned()],
                            edge_predicates: Vec::new(),
                            synopsis_hint: "federated GAP peer node".to_owned(),
                        }),
                        auth: None,
                    }),
                })
            })
            .on_query(|_req, _scope| {
                Ok(Box::pin(futures_util::stream::iter(vec![Ok(
                    gap_proto::ngc::v1::QueryResponse {
                        chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Complete(
                            gap_proto::ngc::v1::Complete {
                                upstream_calls: 1,
                                ..gap_proto::ngc::v1::Complete::default()
                            },
                        )),
                    },
                )])))
            });
        let core = std::sync::Arc::new(ServerCore::new(mock, ServerConfig::default()));
        let (grpc_client, _handle) = in_memory_grpc(core);
        let cfg = PeerConnectorConfig::new("peer-alpha", "agg-node", "http://127.0.0.1:50051");
        let connector = PeerConnector::new(cfg, GrpcPeerTransport::new(grpc_client))?;
        assert_eq!(connector.connector_id(), "peer-alpha");

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        scope.tenant_id = "acme".to_owned();
        let desc = connector
            .describe(DescribeRequest::default(), scope.clone())
            .await
            .map_err(|e| format!("{e:?}"))?;
        let body = desc.description.ok_or("missing ConnectorDescription")?;
        assert_eq!(body.connector_id, "peer-alpha");
        assert_eq!(body.ngc_version, NGC_WIRE_VERSION);
        assert_eq!(body.protocol, Protocol::Custom as i32);
        let caps = body.capabilities.ok_or("missing Capabilities")?;
        assert!(caps.foreach_batch);
        assert!(caps.sketch);

        let mut stream = connector
            .query(QueryRequest::default(), scope)
            .await
            .map_err(|e| format!("{e:?}"))?;
        let first = stream
            .next()
            .await
            .transpose()
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(
            first.and_then(|r| r.chunk),
            Some(gap_proto::ngc::v1::query_response::Chunk::Complete(_))
        ));
        assert!(stream.next().await.is_none());
        Ok(())
    }
}
