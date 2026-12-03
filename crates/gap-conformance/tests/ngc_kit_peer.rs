//! Black-box NGC connector conformance kit run against `gap-ngc-peer` (`WP-M8-10`, `NGC-091`, `FED-001`..`FED-010`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use futures_util::stream;
use gap_conformance::ngc_kit::{CHECKS, Outcome, Profile, SkipReason, id, run_kit};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_ngc_peer::config::PeerConnectorConfig;
use gap_ngc_peer::connector::PeerConnector;
use gap_ngc_peer::transport::GrpcPeerTransport;
use gap_ngc_sdk::connector::{BoxStream, NgcResult};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::testing::in_memory_grpc;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol, QueryResponse, RowSetChunk,
    SideEffectHint, query_response,
};
use serde_json::{Map, Value, json};

const MAX_IN_FLIGHT: u32 = 8;
const MAX_RESPONSE_BYTES: u64 = 4_096;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn peer_profile() -> Profile {
    Profile::from_path(&repo_root().join("conformance/ngc/peer.kit.toml"))
        .expect("parse conformance/ngc/peer.kit.toml")
}

fn remote_peer_mock() -> MockConnector {
    let mut ops = Vec::new();
    for name in ["customer", "slow", "blobs"] {
        ops.push(OperationDescriptor {
            name: name.to_owned(),
            kind: OpKind::Query as i32,
            description: format!("remote peer op {name}"),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: vec!["id".to_owned()],
            annotations: HashMap::new(),
        });
    }
    ops.push(OperationDescriptor {
        name: "create_order".to_owned(),
        kind: OpKind::Mutation as i32,
        description: "remote peer mutation".to_owned(),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeReversible as i32,
        idempotent_hint: true,
        supports_dry_run: true,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    });

    let sdl = r#"
type Customer {
  id: Int!
  name: String!
}
type Blob {
  n: Int!
  pad: String!
}
type Order {
  id: ID!
  sku: String!
}
type Query {
  customer(id: Int!): Customer
  slow: String!
  blobs: [Blob!]!
}
type Mutation {
  create_order(sku: String!): Order!
}
"#;

    let mut desc = ConnectorDescription {
        connector_id: "remote-peer-node".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: Protocol::Grpc as i32,
        spec_hash: "aa".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            idempotency: true,
            dry_run: true,
            sketch: true,
            explain: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 50,
            max_in_flight: MAX_IN_FLIGHT,
            max_page_size: 100,
            default_timeout_ms: 5_000,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }),
        schema_sdl: sdl.to_owned(),
        operations: ops,
        meta: None,
        auth: None,
    };
    let hash_hex = hex_spec_hash(&desc);
    desc.spec_hash = hash_hex;

    type IdemMap = Arc<Mutex<HashMap<(String, String, String), MutateResponse>>>;
    let seen_idem: IdemMap = Arc::new(Mutex::new(HashMap::new()));

    MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(|req, _scope| -> NgcResult<BoxStream<QueryResponse>> {
            match req.operation.as_str() {
                "slow" => Ok(Box::pin(stream::pending())),
                "blobs" => {
                    let rows: Vec<_> = (0..40)
                        .map(|n| {
                            let mut m = Map::new();
                            m.insert("n".to_owned(), json!(n));
                            m.insert("pad".to_owned(), Value::String("x".repeat(400)));
                            json_map_to_prost_struct(&m)
                        })
                        .collect();
                    Ok(Box::pin(stream::iter(vec![
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows,
                                last_for_index: true,
                                error: None,
                            })),
                        }),
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        }),
                    ])))
                }
                "customer" => {
                    let as_int = |v: &Value| {
                        v.as_i64().or_else(|| {
                            v.as_f64()
                                .filter(|f| f.is_finite() && f.fract() == 0.0)
                                .map(|f| f as i64)
                        })
                    };
                    let mut chunks = Vec::new();
                    if req.foreach.is_empty() {
                        let args = req
                            .arguments
                            .as_ref()
                            .map(prost_struct_to_json_map)
                            .unwrap_or_default();
                        let Some(id_val) = args.get("id").and_then(as_int) else {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "id must be an integer",
                            ));
                        };
                        let rows = if (1..=12).contains(&id_val) {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), json!(id_val));
                            m.insert("name".to_owned(), Value::String(format!("c-{id_val}")));
                            vec![json_map_to_prost_struct(&m)]
                        } else {
                            Vec::new()
                        };
                        chunks.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows,
                                last_for_index: true,
                                error: None,
                            })),
                        }));
                    } else {
                        for vs in &req.foreach {
                            let vals = vs
                                .values
                                .as_ref()
                                .map(prost_struct_to_json_map)
                                .unwrap_or_default();
                            match vals.get("id").and_then(as_int) {
                                Some(id_val) if (1..=12).contains(&id_val) => {
                                    let mut m = Map::new();
                                    m.insert("id".to_owned(), json!(id_val));
                                    m.insert(
                                        "name".to_owned(),
                                        Value::String(format!("c-{id_val}")),
                                    );
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: vs.index,
                                            rows: vec![json_map_to_prost_struct(&m)],
                                            last_for_index: true,
                                            error: None,
                                        })),
                                    }));
                                }
                                Some(_) => {
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: vs.index,
                                            rows: Vec::new(),
                                            last_for_index: true,
                                            error: None,
                                        })),
                                    }));
                                }
                                None => {
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: vs.index,
                                            rows: Vec::new(),
                                            last_for_index: true,
                                            error: Some(gap_proto::ngc::v1::NgcError {
                                                code: gap_proto::ngc::v1::ErrorCode::InvalidArgument
                                                    as i32,
                                                message: "id must be an integer".to_owned(),
                                                retryable: false,
                                                retry_after_ms: 0,
                                                details: None,
                                            }),
                                        })),
                                    }));
                                }
                            }
                        }
                    }
                    chunks.push(Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(Complete {
                            upstream_calls: 1,
                            ..Complete::default()
                        })),
                    }));
                    Ok(Box::pin(stream::iter(chunks)))
                }
                other => Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("unknown op `{other}`"),
                )),
            }
        })
        .on_mutate(move |req, scope| {
            if req.operation != "create_order" {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("unknown mutation `{}`", req.operation),
                ));
            }
            let tenant = req
                .ctx
                .as_ref()
                .map(|c| c.tenant_id.as_str())
                .filter(|t| !t.is_empty())
                .unwrap_or(scope.tenant_id.as_str())
                .to_owned();
            let key = req
                .ctx
                .as_ref()
                .map(|c| c.idempotency_key.clone())
                .unwrap_or_default();
            if !req.dry_run && !key.is_empty() {
                let guard = seen_idem.lock().expect("idem lock");
                if let Some(prev) = guard.get(&(tenant.clone(), req.operation.clone(), key.clone()))
                {
                    let mut replayed = prev.clone();
                    replayed.was_replayed = true;
                    return Ok(replayed);
                }
            }
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
            m.insert("sku".to_owned(), Value::String("kit-sku-1".to_owned()));
            let resp = MutateResponse {
                outcome: if req.dry_run {
                    MutationOutcome::OutcomeDryRun as i32
                } else {
                    MutationOutcome::OutcomeApplied as i32
                },
                was_replayed: false,
                result: if req.dry_run {
                    None
                } else {
                    Some(json_map_to_prost_struct(&m))
                },
                dry_run_report: if req.dry_run {
                    Some(json_map_to_prost_struct(&m))
                } else {
                    None
                },
                compensation_token: String::new(),
                error: None,
            };
            if !req.dry_run && !key.is_empty() {
                let mut guard = seen_idem.lock().expect("idem lock");
                guard.insert((tenant, req.operation, key), resp.clone());
            }
            Ok(resp)
        })
}

fn hex_spec_hash(desc: &ConnectorDescription) -> String {
    let mut h = blake3::Hasher::new();
    h.update(desc.connector_id.as_bytes());
    h.update(desc.schema_sdl.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// spec: NGC-091, FED-002, FED-007, NGC-010, NGC-020, NGC-025, NGC-026, NGC-027, NGC-030, NGC-031, NGC-060, NGC-070, INV-12, INV-18
#[tokio::test(start_paused = true)]
async fn ngc_kit_peer_connector_is_compatible_with_zero_uncovered_checks() {
    let remote_core = Arc::new(ServerCore::new(
        remote_peer_mock(),
        ServerConfig::default().with_max_in_flight(MAX_IN_FLIGHT as usize),
    ));
    let (remote_client, _remote_handle) = in_memory_grpc(remote_core);

    let mut pcfg =
        PeerConnectorConfig::new("gap-ngc-peer-kit", "local-gw", "https://remote.peer.local");
    pcfg.trust_tier = TrustTier::T1;
    pcfg.max_in_flight = MAX_IN_FLIGHT;
    pcfg.max_response_bytes = MAX_RESPONSE_BYTES;
    pcfg.max_batch_size = 50;

    let peer_connector = PeerConnector::new(pcfg, GrpcPeerTransport::new(remote_client))
        .expect("build PeerConnector");
    let local_core = Arc::new(ServerCore::new(
        peer_connector,
        ServerConfig::default().with_max_in_flight(MAX_IN_FLIGHT as usize),
    ));
    let (client, _local_handle) = in_memory_grpc(local_core);

    let profile = peer_profile();
    let report = run_kit(&client, &profile).await;

    assert!(
        report.compatible(),
        "PeerConnector failed NGC kit:\n{}",
        report.render_text()
    );
    assert!(
        report.uncovered().is_empty(),
        "uncovered checks in report:\n{}",
        report.render_text()
    );
    assert_eq!(report.results.len(), CHECKS.len());

    for res in &report.results {
        let not_applicable = [id::PAGE_STABILITY, id::QUERY_ORDER].contains(&res.info.id);
        if not_applicable {
            assert!(
                matches!(res.outcome, Outcome::Skip(SkipReason::NotApplicable(_))),
                "{}: {:?}",
                res.info.id,
                res.outcome
            );
        } else {
            assert_eq!(
                res.outcome,
                Outcome::Pass,
                "{}: {:?} (notes: {:?})",
                res.info.id,
                res.outcome,
                res.notes
            );
        }
    }
}
