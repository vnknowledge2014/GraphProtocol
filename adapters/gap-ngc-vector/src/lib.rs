//! Typed vector store `NativeGraphConnector` adapter (`L4`, `VEC-001`..`VEC-012`, `ARC-002`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod backend;
pub mod config;
pub mod connector;
pub mod error;
pub mod filter;
pub mod provenance;
pub mod sdl;
pub mod transport;
pub mod validate;

pub use backend::{ChromaBackend, PgVectorBackend, QdrantBackend, VectorBackend};
pub use config::{
    BackendKind, DistanceMetric, MetadataFieldType, SpaceConfig, VectorAuthConfig, VectorConfig,
    VectorConfigError,
};
pub use connector::VectorConnector;

/// Metadata annotation key advertising the configured vector backend (`VEC-003`).
pub const VECTOR_BACKEND_CATEGORY: &str = "vector_backend";

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures_util::StreamExt;
    use gap_core::error::NgcErrorCode;
    use gap_ngc_sdk::connector::{CallScope, Connector};
    use gap_proto::NGC_WIRE_VERSION;
    use gap_proto::ngc::v1::{DescribeRequest, Protocol, QueryRequest};
    use tokio::time::Instant;

    use super::*;

    #[tokio::test]
    async fn vector_adapter_skeleton_metadata_and_zero_ml_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        // spec: VEC-001, VEC-003, ARC-001, ARC-002
        let cfg = VectorConfig::new("vec-qdrant", BackendKind::Qdrant, "http://127.0.0.1:6333")
            .with_allow_insecure(true);
        let backend = QdrantBackend::from_config(&cfg).map_err(|e| format!("{e:?}"))?;
        let connector = VectorConnector::new(cfg, backend);
        assert_eq!(connector.connector_id(), "vec-qdrant");

        let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        let desc = connector
            .describe(DescribeRequest::default(), scope.clone())
            .await
            .map_err(|e| format!("{e:?}"))?;
        let body = desc.description.ok_or("missing ConnectorDescription")?;
        assert_eq!(body.connector_id, "vec-qdrant");
        assert_eq!(body.ngc_version, NGC_WIRE_VERSION);
        assert_eq!(body.protocol, Protocol::Custom as i32);
        let caps = body.capabilities.ok_or("missing Capabilities")?;
        assert!(caps.foreach_batch);
        let meta = body.meta.ok_or("missing MetaSummary")?;
        assert_eq!(
            meta.node_categories,
            vec![
                VECTOR_BACKEND_CATEGORY.to_owned(),
                "vector_backend:qdrant".to_owned()
            ]
        );

        let err = match connector.query(QueryRequest::default(), scope).await {
            Ok(mut stream) => match stream.next().await {
                Some(Err(e)) => e,
                other => {
                    return Err(
                        format!("expected NotFound on empty operation, got {other:?}").into(),
                    );
                }
            },
            Err(e) => e,
        };
        assert_eq!(err.code, NgcErrorCode::NotFound);
        Ok(())
    }
}
