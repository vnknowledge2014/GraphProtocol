//! Unit and protocol conformance tests for `gap-ngc-ndc` (`NDC-001`..`NDC-008`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, Cmp, Complete, DescribeRequest, Expr, HealthRequest, MutateRequest,
    MutationOutcome, OpKind, OrderBy, Page, PredicateOp, Protocol, QueryRequest, Selection,
    SelectionField, ServingStatus, SideEffectHint, SketchRequest, VariableSet, expr,
    query_response,
};
use gap_sec::crypto::{Ed25519SigningKey, base64url_encode, hex_encode};
use gap_sec::egress::{EgressPolicy, SequenceResolver};
use gap_sec::vault::{EnvVault, REDACTED_TOKEN, Redactor, SecretString};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::config::{NdcAuthConfig, NdcConfig, NdcSideEffectLevel};
use crate::connector::{NdcConnector, compute_approval_args_hash_canonical};
use crate::error::{map_http_status_error, sanitize_message};
use crate::query::{
    NdcExplainResponse, NdcExpression, NdcMutationOperation, NdcMutationOperationResult,
    NdcMutationResponse, NdcRowSet,
};
use crate::schema::{
    NdcArgumentInfo, NdcCapabilities, NdcCapabilitiesResponse, NdcCollectionInfo,
    NdcComparisonOperatorDefinition, NdcForeignKeyConstraint, NdcFunctionInfo,
    NdcMutationCapabilities, NdcObjectField, NdcObjectType, NdcProcedureInfo, NdcQueryCapabilities,
    NdcRelationshipCapabilities, NdcScalarType, NdcSchemaResponse, NdcType, NdcTypeRepresentation,
    NdcUniquenessConstraint, build_ndc_schema,
};
use crate::transport::mock::{MockNdcTransport, RecordedNdcCall};
use crate::transport::{GapNetNdcTransport, NdcTransport};
use crate::{NDC_CUSTOM_PROTOCOL_NAME, ndc_adapter_protocol_name};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_scope(tenant_id: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = tenant_id.to_owned();
    scope.request_id = "req-ndc-01".to_owned();
    scope
}

fn sample_capabilities() -> NdcCapabilitiesResponse {
    NdcCapabilitiesResponse {
        version: "0.2.1".to_owned(),
        capabilities: NdcCapabilities {
            query: NdcQueryCapabilities {
                aggregates: Some(json!({})),
                variables: Some(json!({})),
                explain: Some(json!({})),
                exists: None,
                nested_fields: Some(json!({})),
            },
            mutation: Some(NdcMutationCapabilities {
                transactional: Some(json!({})),
                explain: None,
            }),
            relationships: Some(NdcRelationshipCapabilities {
                relation_comparisons: Some(json!({})),
                order_by_aggregate: None,
            }),
            explain: None,
        },
    }
}

fn eq_scalar(repr: &str, eq_name: &str) -> NdcScalarType {
    let mut ops = BTreeMap::new();
    ops.insert(
        eq_name.to_owned(),
        NdcComparisonOperatorDefinition {
            kind: "equal".to_owned(),
            argument_type: None,
        },
    );
    ops.insert(
        "_gt".to_owned(),
        NdcComparisonOperatorDefinition {
            kind: "custom".to_owned(),
            argument_type: None,
        },
    );
    ops.insert(
        "_in".to_owned(),
        NdcComparisonOperatorDefinition {
            kind: "in".to_owned(),
            argument_type: None,
        },
    );
    NdcScalarType {
        representation: Some(NdcTypeRepresentation {
            kind: repr.to_owned(),
            one_of: Vec::new(),
        }),
        aggregate_functions: BTreeMap::new(),
        comparison_operators: ops,
    }
}

fn field(ty: NdcType) -> NdcObjectField {
    NdcObjectField {
        description: None,
        field_type: ty,
        arguments: BTreeMap::new(),
    }
}

fn named(name: &str) -> NdcType {
    NdcType::Named {
        name: name.to_owned(),
    }
}

fn nullable(inner: NdcType) -> NdcType {
    NdcType::Nullable {
        underlying_type: Box::new(inner),
    }
}

fn array(inner: NdcType) -> NdcType {
    NdcType::Array {
        element_type: Box::new(inner),
    }
}

fn sample_schema() -> NdcSchemaResponse {
    let mut scalar_types = BTreeMap::new();
    scalar_types.insert("String".to_owned(), eq_scalar("string", "_eq"));
    scalar_types.insert("Int".to_owned(), eq_scalar("int64", "_eq"));
    scalar_types.insert("Float".to_owned(), eq_scalar("float64", "_eq"));

    let mut status_ops = BTreeMap::new();
    status_ops.insert(
        "==".to_owned(),
        NdcComparisonOperatorDefinition {
            kind: "equal".to_owned(),
            argument_type: None,
        },
    );
    scalar_types.insert(
        "OrderStatus".to_owned(),
        NdcScalarType {
            representation: Some(NdcTypeRepresentation {
                kind: "enum".to_owned(),
                one_of: vec!["OPEN".to_owned(), "CLOSED".to_owned()],
            }),
            aggregate_functions: BTreeMap::new(),
            comparison_operators: status_ops,
        },
    );

    let mut order_fields = BTreeMap::new();
    order_fields.insert("id".to_owned(), field(named("Int")));
    order_fields.insert("tenant_id".to_owned(), field(named("String")));
    order_fields.insert("customer_id".to_owned(), field(named("Int")));
    order_fields.insert("email".to_owned(), field(nullable(named("String"))));
    order_fields.insert("total".to_owned(), field(named("Float")));
    order_fields.insert("status".to_owned(), field(named("OrderStatus")));

    let mut country_fields = BTreeMap::new();
    country_fields.insert("code".to_owned(), field(named("String")));
    country_fields.insert("name".to_owned(), field(named("String")));

    let mut unisolated_fields = BTreeMap::new();
    unisolated_fields.insert("id".to_owned(), field(named("Int")));
    unisolated_fields.insert("secret_note".to_owned(), field(named("String")));

    let mut object_types = BTreeMap::new();
    object_types.insert(
        "Order".to_owned(),
        NdcObjectType {
            description: Some("Customer order".to_owned()),
            fields: order_fields,
            foreign_keys: BTreeMap::new(),
        },
    );
    object_types.insert(
        "Country".to_owned(),
        NdcObjectType {
            description: None,
            fields: country_fields,
            foreign_keys: BTreeMap::new(),
        },
    );
    object_types.insert(
        "LegacySecret".to_owned(),
        NdcObjectType {
            description: None,
            fields: unisolated_fields,
            foreign_keys: BTreeMap::new(),
        },
    );

    let mut order_pk = BTreeMap::new();
    order_pk.insert(
        "orders_pkey".to_owned(),
        NdcUniquenessConstraint {
            unique_columns: vec!["id".to_owned()],
        },
    );
    let mut order_fks = BTreeMap::new();
    let mut fk_map = BTreeMap::new();
    fk_map.insert("country_code".to_owned(), "code".to_owned());
    order_fks.insert(
        "orders_country_fk".to_owned(),
        NdcForeignKeyConstraint {
            foreign_collection: "countries".to_owned(),
            column_mapping: fk_map,
        },
    );

    let mut country_pk = BTreeMap::new();
    country_pk.insert(
        "countries_pkey".to_owned(),
        NdcUniquenessConstraint {
            unique_columns: vec!["code".to_owned()],
        },
    );

    let collections = vec![
        NdcCollectionInfo {
            name: "orders".to_owned(),
            description: Some("Tenant-scoped orders".to_owned()),
            arguments: BTreeMap::new(),
            collection_type: "Order".to_owned(),
            uniqueness_constraints: order_pk,
            foreign_keys: order_fks,
        },
        NdcCollectionInfo {
            name: "countries".to_owned(),
            description: Some("Global country lookup".to_owned()),
            arguments: BTreeMap::new(),
            collection_type: "Country".to_owned(),
            uniqueness_constraints: country_pk,
            foreign_keys: BTreeMap::new(),
        },
        NdcCollectionInfo {
            name: "legacy_secrets".to_owned(),
            description: Some("Unisolated legacy table".to_owned()),
            arguments: BTreeMap::new(),
            collection_type: "LegacySecret".to_owned(),
            uniqueness_constraints: BTreeMap::new(),
            foreign_keys: BTreeMap::new(),
        },
    ];

    let mut fn_args = BTreeMap::new();
    fn_args.insert(
        "min_total".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("Float"),
        },
    );
    let functions = vec![NdcFunctionInfo {
        name: "high_value_orders".to_owned(),
        description: None,
        arguments: fn_args,
        result_type: array(named("Order")),
    }];

    let mut proc_args = BTreeMap::new();
    proc_args.insert(
        "tenant_id".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("String"),
        },
    );
    proc_args.insert(
        "order_id".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("Int"),
        },
    );
    let mut rev_args = BTreeMap::new();
    rev_args.insert(
        "tenant_id".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("String"),
        },
    );
    rev_args.insert(
        "order_id".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("Int"),
        },
    );
    let mut unscoped_args = BTreeMap::new();
    unscoped_args.insert(
        "flag".to_owned(),
        NdcArgumentInfo {
            description: None,
            arg_type: named("String"),
        },
    );

    let procedures = vec![
        NdcProcedureInfo {
            name: "delete_order".to_owned(),
            description: None,
            arguments: proc_args,
            result_type: named("Order"),
        },
        NdcProcedureInfo {
            name: "archive_order".to_owned(),
            description: None,
            arguments: rev_args,
            result_type: named("Order"),
        },
        NdcProcedureInfo {
            name: "unscoped_reset".to_owned(),
            description: None,
            arguments: unscoped_args,
            result_type: named("String"),
        },
    ];

    NdcSchemaResponse {
        scalar_types,
        object_types,
        collections,
        functions,
        procedures,
    }
}

fn sign_test_approval(
    sk: &Ed25519SigningKey,
    approval_id: &str,
    decided_by: &str,
    operation: &str,
    args: &Value,
    idempotency_key: &str,
) -> TestResult<ApprovalProof> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_err(|e| format!("{e}"))?;
    let ts = prost_types::Timestamp {
        seconds: i64::try_from(now.as_secs()).unwrap_or(0),
        nanos: 123,
    };
    let args_hash = compute_approval_args_hash_canonical(operation, args);
    let args_hex = hex_encode(&args_hash);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"gap-approval-v1");
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&ts.seconds.to_le_bytes());
    msg.extend_from_slice(&ts.nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    let sig = sk.sign(&msg).map_err(|e| format!("{e:?}"))?;
    Ok(ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at: Some(ts),
        signature: base64url_encode(&sig),
    })
}

fn json_struct(val: Value) -> prost_types::Struct {
    match val {
        Value::Object(map) => json_map_to_prost_struct(&map),
        _ => prost_types::Struct::default(),
    }
}

async fn collect_query_stream(
    mut stream: gap_ngc_sdk::connector::BoxStream<gap_proto::ngc::v1::QueryResponse>,
) -> TestResult<(Vec<(u32, Vec<Map<String, Value>>)>, Complete)> {
    let mut chunks = Vec::new();
    let mut complete = None;
    while let Some(item) = stream.next().await {
        let resp = item.map_err(|e| format!("stream error: {e:?}"))?;
        match resp.chunk {
            Some(query_response::Chunk::Rows(rc)) => {
                if let Some(err) = rc.error {
                    return Err(format!("row chunk error {}: {}", err.code, err.message).into());
                }
                let rows = rc
                    .rows
                    .iter()
                    .map(gap_ngc_sdk::error::prost_struct_to_json_map)
                    .collect();
                chunks.push((rc.foreach_index, rows));
            }
            Some(query_response::Chunk::Complete(c)) => {
                complete = Some(c);
            }
            None => {}
        }
    }
    let comp = complete.ok_or("missing Complete chunk")?;
    Ok((chunks, comp))
}

// spec: NDC-001, NDC-006, NGC-050
#[tokio::test]
async fn ndc_001_and_006_discover_capabilities_schema_sdl_descriptors_and_digests() -> TestResult {
    assert_eq!(ndc_adapter_protocol_name(), NDC_CUSTOM_PROTOCOL_NAME);
    assert_eq!(NDC_CUSTOM_PROTOCOL_NAME, "ndc");

    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_global_read_only_collection("countries")
        .with_pii_field("Order.email", "EMAIL")
        .with_side_effect_override("archive_order", NdcSideEffectLevel::Reversible)
        .with_compensation("archive_order", "restore_order");

    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let connector = NdcConnector::try_new(cfg, mock.clone()).map_err(|e| format!("{e:?}"))?;

    let scope = test_scope("tenant-alpha");
    let desc_resp = connector
        .describe(DescribeRequest::default(), scope.clone())
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(!desc_resp.not_modified);
    let body = desc_resp
        .description
        .ok_or("missing ConnectorDescription")?;
    assert_eq!(body.connector_id, "ndc_sales");
    assert_eq!(body.ngc_version, NGC_WIRE_VERSION);
    assert_eq!(body.protocol, Protocol::Custom as i32);

    let caps = body.capabilities.ok_or("missing Capabilities")?;
    assert!(caps.foreach_batch);
    assert!(caps.order_by);
    assert!(caps.sketch);
    assert!(caps.explain);

    // Check SDL contains expected mappings, @key, @pii, @sideEffect, @cost, @compensate,
    // and does NOT redefine GAP built-ins (`GQL-004`).
    assert!(body.schema_sdl.contains("type Order @key(fields: \"id\")"));
    assert!(
        body.schema_sdl
            .contains("email: String @pii(kind: \"EMAIL\")")
    );
    assert!(body.schema_sdl.contains("enum OrderStatus"));
    assert!(body.schema_sdl.contains("orders("));
    assert!(body.schema_sdl.contains("high_value_orders("));
    assert!(body.schema_sdl.contains(
        "delete_order(order_id: String!, tenant_id: String!): Order! @sideEffect(level: IRREVERSIBLE"
    ));
    assert!(body.schema_sdl.contains(
        "archive_order(order_id: String!, tenant_id: String!): Order! @sideEffect(level: REVERSIBLE"
    ));
    assert!(
        body.schema_sdl
            .contains("@compensate(with: \"restore_order\")")
    );
    assert!(!body.schema_sdl.contains("scalar JSON"));
    assert!(!body.schema_sdl.contains("scalar DateTime"));

    // OperationDescriptors check
    let delete_op = body
        .operations
        .iter()
        .find(|o| o.name == "delete_order")
        .ok_or("missing delete_order op")?;
    assert_eq!(delete_op.kind, OpKind::Mutation as i32);
    assert_eq!(
        delete_op.side_effect_hint,
        SideEffectHint::SeIrreversible as i32
    );

    let orders_op = body
        .operations
        .iter()
        .find(|o| o.name == "orders")
        .ok_or("missing orders op")?;
    assert_eq!(orders_op.key_fields, vec!["id".to_owned()]);
    assert_eq!(
        orders_op
            .annotations
            .get("ndc_pii_fields")
            .map(String::as_str),
        Some("email:EMAIL")
    );

    // `known_spec_hash` returns `not_modified: true` (`NGC-010`).
    let not_mod = connector
        .describe(
            DescribeRequest {
                known_spec_hash: body.spec_hash.clone(),
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(not_mod.not_modified);
    assert!(not_mod.description.is_none());

    // Deterministic BLAKE3 digests & collection identifier Sketch (`NDC-006`).
    let cached = connector.cached_schema().ok_or("missing cached schema")?;
    assert_eq!(cached.capabilities_digest.len(), 64);
    assert_eq!(cached.schema_digest.len(), 64);
    assert_eq!(cached.collection_sketch.sample_count, 3);
    assert_eq!(cached.collection_sketch.distinct_estimate, 3);
    assert_eq!(cached.collection_sketch.bottom_k_hashes.len(), 3);
    assert!(
        cached
            .collection_sketch
            .bottom_k_hashes
            .windows(2)
            .all(|w| w[0] < w[1])
    );

    // Incompatible NDC version fails closed (`NDC-001`).
    mock.set_capabilities_result(Ok(NdcCapabilitiesResponse {
        version: "0.1.9".to_owned(),
        capabilities: NdcCapabilities::default(),
    }));
    let compat_err = connector
        .describe(DescribeRequest::default(), scope)
        .await
        .err()
        .ok_or("expected incompatible version error")?;
    assert_eq!(compat_err.code, NgcErrorCode::FailedPrecondition);

    Ok(())
}

// spec: NDC-006
#[test]
fn ndc_006_schema_digests_are_deterministic_across_collection_ordering() -> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com");
    let caps = sample_capabilities();
    let s1 = sample_schema();
    let mut s2 = sample_schema();
    s2.collections.reverse();
    s2.functions.reverse();
    s2.procedures.reverse();

    let built1 = build_ndc_schema(&cfg, caps.clone(), s1).map_err(|e| format!("{e:?}"))?;
    let built2 = build_ndc_schema(&cfg, caps, s2).map_err(|e| format!("{e:?}"))?;
    assert_eq!(built1.capabilities_digest, built2.capabilities_digest);
    assert_eq!(built1.schema_digest, built2.schema_digest);
    assert_eq!(built1.spec_hash, built2.spec_hash);
    assert_eq!(
        built1.collection_sketch.bottom_k_hashes,
        built2.collection_sketch.bottom_k_hashes
    );
    Ok(())
}

// spec: NDC-002, INV-09
#[tokio::test]
async fn ndc_002_mandatory_tenant_isolation_and_global_read_only_enforcement() -> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_global_read_only_collection("countries")
        .with_read_only(false);
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let connector = NdcConnector::with_preloaded_schema(
        cfg,
        mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;

    // 1. Empty tenant_id fails closed BEFORE egress.
    let empty_scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    let err = match connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            },
            empty_scope,
        )
        .await
    {
        Ok(_) => return Err("empty tenant_id must fail".into()),
        Err(e) => e,
    };
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(mock.query_call_count(), 0);

    // 2. Unisolated collection NOT in global_read_only_collections fails closed BEFORE egress.
    let scope = test_scope("tenant-42");
    let unisolated_err = match connector
        .query(
            QueryRequest {
                operation: "legacy_secrets".to_owned(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => return Err("unisolated collection must fail closed".into()),
        Err(e) => e,
    };
    assert_eq!(unisolated_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(mock.query_call_count(), 0);

    // 3. Caller attempting to spoof tenant_id in arguments or predicate fails BEFORE egress.
    let spoof_arg_err = match connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                arguments: Some(json_struct(json!({ "tenant_id": "tenant-evil" }))),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => return Err("spoofed tenant_id argument must fail".into()),
        Err(e) => e,
    };
    assert_eq!(spoof_arg_err.code, NgcErrorCode::PermissionDenied);

    let spoof_pred_err = match connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                predicate: Some(Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "tenant_id".to_owned(),
                        op: PredicateOp::PEq as i32,
                        value: Some(prost_types::Value {
                            kind: Some(prost_types::value::Kind::StringValue(
                                "tenant-evil".to_owned(),
                            )),
                        }),
                    })),
                }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => return Err("predicate targeting tenant_id must fail".into()),
        Err(e) => e,
    };
    assert_eq!(spoof_pred_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(mock.query_call_count(), 0);

    // 4. Isolated collection query injects mandatory top-level `binary_comparison_operator` (`tenant_id == "tenant-42"`).
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(vec![serde_json::from_value(
            json!({ "id": 1, "tenant_id": "tenant-42", "total": 99.5 }),
        )?]),
    }]));
    let stream = connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                predicate: Some(Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "total".to_owned(),
                        op: PredicateOp::PGt as i32,
                        value: Some(prost_types::Value {
                            kind: Some(prost_types::value::Kind::NumberValue(10.0)),
                        }),
                    })),
                }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let (chunks, complete) = collect_query_stream(stream).await?;
    assert_eq!(complete.rows_total, 1);
    assert_eq!(chunks[0].1.len(), 1);

    let calls = mock.recorded_calls();
    let Some(RecordedNdcCall::PostQuery(posted)) = calls.last() else {
        return Err("expected PostQuery call".into());
    };
    let Some(NdcExpression::And { ref expressions }) = posted.query.predicate else {
        return Err(format!(
            "expected top-level And predicate, got {:?}",
            posted.query.predicate
        )
        .into());
    };
    assert!(matches!(
        &expressions[0],
        NdcExpression::BinaryComparisonOperator {
            operator,
            value: crate::query::NdcComparisonValue::Scalar { value },
            ..
        } if operator == "_eq" && value == &json!("tenant-42")
    ));

    // 5. Explicitly allow-listed global read-only collection succeeds for reads.
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(vec![serde_json::from_value(
            json!({ "code": "US", "name": "United States" }),
        )?]),
    }]));
    let ro_stream = connector
        .query(
            QueryRequest {
                operation: "countries".to_owned(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let (_, ro_complete) = collect_query_stream(ro_stream).await?;
    assert_eq!(ro_complete.rows_total, 1);

    // 6. Unscoped mutation procedure fails closed prior to egress (`NDC-002`).
    let mut_err = connector
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "unscoped_reset".to_owned(),
                arguments: Some(json_struct(json!({ "flag": "all" }))),
                dry_run: true,
                ..MutateRequest::default()
            },
            scope,
        )
        .await
        .err()
        .ok_or("unscoped procedure must fail closed")?;
    assert_eq!(mut_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(mock.mutation_call_count(), 0);

    Ok(())
}

/// `ADR-035` batched `SlotRows` foreach contract.
// spec: NDC-003, NGC-020, NGC-027, INV-18
#[tokio::test]
async fn ndc_003_foreach_compiles_single_batched_variables_query_and_streams_slot_rows()
-> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_max_batch_size(4)
        .with_max_rows(20);
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let connector = NdcConnector::with_preloaded_schema(
        cfg,
        mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;

    // Duplicate keys at indices 0 and 2 -> deduplicated to 2 distinct variable bindings!
    mock.push_query_result(Ok(vec![
        NdcRowSet {
            aggregates: None,
            rows: Some(vec![serde_json::from_value(json!({
                "id": 100,
                "tenant_id": "t1",
                "customer_id": 7,
                "total": 42.0
            }))?]),
        },
        NdcRowSet {
            aggregates: None,
            rows: Some(vec![serde_json::from_value(json!({
                "id": 101,
                "tenant_id": "t1",
                "customer_id": 8,
                "total": 88.5
            }))?]),
        },
    ]));

    let scope = test_scope("t1");
    let stream = connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "total".to_owned(),
                        alias: String::new(),
                        args: None,
                        children: None,
                    }],
                }),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_struct(json!({ "customer_id": 7 }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_struct(json!({ "customer_id": 8 }))),
                    },
                    VariableSet {
                        index: 2,
                        values: Some(json_struct(json!({ "customer_id": 7 }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;

    let collected = ForeachCollector::new(3)
        .collect_stream(stream)
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        mock.query_call_count(),
        1,
        "must execute ZERO N+1 HTTP calls"
    );
    assert_eq!(collected.complete.upstream_calls, 1);
    assert_eq!(collected.complete.rows_total, 3);
    assert_eq!(
        collected.slots[0]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );
    assert_eq!(
        collected.slots[1]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );
    assert_eq!(
        collected.slots[2]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );

    let calls = mock.recorded_calls();
    let Some(RecordedNdcCall::PostQuery(posted)) = calls.first() else {
        return Err("expected PostQuery".into());
    };
    let vars = posted.variables.as_ref().ok_or("expected variables[]")?;
    assert_eq!(vars.len(), 2);

    // Byte-cap truncation (`NGC-027`) preserves closing chunks per index and marks `Complete.truncated = true`.
    let tiny_cfg =
        NdcConfig::new("ndc_sales", "https://ndc.example.com").with_max_response_bytes(1024);
    let tiny_mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    tiny_mock.push_query_result(Ok(vec![
        NdcRowSet {
            aggregates: None,
            rows: Some(vec![serde_json::from_value(json!({
                "id": 1,
                "tenant_id": "t1",
                "customer_id": 7,
                "email": "a".repeat(900),
                "total": 1.0,
                "status": "OPEN"
            }))?]),
        },
        NdcRowSet {
            aggregates: None,
            rows: Some(vec![serde_json::from_value(json!({
                "id": 2,
                "tenant_id": "t1",
                "customer_id": 8,
                "email": "b".repeat(900),
                "total": 2.0,
                "status": "OPEN"
            }))?]),
        },
    ]));
    let tiny_conn = NdcConnector::with_preloaded_schema(
        tiny_cfg,
        tiny_mock,
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let bounded_stream = tiny_conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_struct(json!({ "customer_id": 7 }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_struct(json!({ "customer_id": 8 }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let bounded_collected = ForeachCollector::new(2)
        .collect_stream(bounded_stream)
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(bounded_collected.complete.truncated);

    // Missing `query.variables` capability fails closed without N+1 fallback.
    let mut no_vars_caps = sample_capabilities();
    no_vars_caps.capabilities.query.variables = None;
    let no_vars_conn = NdcConnector::with_preloaded_schema(
        NdcConfig::new("ndc_sales", "https://ndc.example.com"),
        MockNdcTransport::new(no_vars_caps.clone(), sample_schema()),
        no_vars_caps,
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let no_vars_err = match no_vars_conn
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                foreach: vec![VariableSet {
                    index: 0,
                    values: Some(json_struct(json!({ "customer_id": 7 }))),
                }],
                ..QueryRequest::default()
            },
            scope,
        )
        .await
    {
        Ok(_) => return Err("foreach without variables capability must fail".into()),
        Err(e) => e,
    };
    assert_eq!(no_vars_err.code, NgcErrorCode::FailedPrecondition);

    Ok(())
}

// spec: NDC-005, GQL-040
#[tokio::test]
async fn ndc_005_clamps_limit_and_projects_only_requested_keys_and_tenant() -> TestResult {
    // Config rejects `max_rows == 0` or `max_rows > 1_000`.
    assert!(
        NdcConfig::new("ndc_sales", "https://ndc.example.com")
            .with_max_rows(0)
            .validate()
            .is_err()
    );
    assert!(
        NdcConfig::new("ndc_sales", "https://ndc.example.com")
            .with_max_rows(1_001)
            .validate()
            .is_err()
    );

    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com").with_max_rows(25);
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(vec![serde_json::from_value(json!({
            "id": 1,
            "tenant_id": "t1",
            "total": 55.0,
            "email": "should_not_appear@example.com"
        }))?]),
    }]));

    let connector = NdcConnector::with_preloaded_schema(
        cfg,
        mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;

    let stream = connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "total".to_owned(),
                        alias: String::new(),
                        args: None,
                        children: None,
                    }],
                }),
                order_by: vec![OrderBy {
                    path: "id".to_owned(),
                    descending: true,
                }],
                page: Some(Page {
                    limit: 5000,
                    cursor: String::new(),
                    offset: 10,
                }),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;

    let (chunks, _) = collect_query_stream(stream).await?;
    let row = &chunks[0].1[0];
    assert!(row.contains_key("total"));
    assert!(row.contains_key("id"));
    assert!(row.contains_key("tenant_id"));
    assert!(
        !row.contains_key("email"),
        "unrequested non-key column must be omitted"
    );

    let calls = mock.recorded_calls();
    let Some(RecordedNdcCall::PostQuery(posted)) = calls.first() else {
        return Err("expected PostQuery".into());
    };
    assert_eq!(posted.query.limit, Some(25));
    assert_eq!(posted.query.offset, Some(10));
    let fields = posted.query.fields.as_ref().ok_or("missing fields")?;
    assert_eq!(fields.len(), 3);
    assert!(fields.contains_key("total"));
    assert!(fields.contains_key("id"));
    assert!(fields.contains_key("tenant_id"));
    assert!(!fields.contains_key("email"));
    assert!(!fields.contains_key("status"));

    // Unadvertised predicate op fails INVALID_ARGUMENT (`NGC-023`).
    let bad_pred_err = match connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                predicate: Some(Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "status".to_owned(),
                        op: PredicateOp::PContains as i32,
                        value: Some(prost_types::Value {
                            kind: Some(prost_types::value::Kind::StringValue("OP".to_owned())),
                        }),
                    })),
                }),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
    {
        Ok(_) => return Err("unadvertised PredicateOp must fail".into()),
        Err(e) => e,
    };
    assert_eq!(bad_pred_err.code, NgcErrorCode::InvalidArgument);

    Ok(())
}

// spec: NDC-004, NGC-032, RUN-071
#[tokio::test]
async fn ndc_004_mutations_gate_read_only_and_verify_approval_proof() -> TestResult {
    let sk = Ed25519SigningKey::from_seed([7_u8; 32]).map_err(|e| format!("{e:?}"))?;
    let vk = sk.verifying_key().map_err(|e| format!("{e:?}"))?;

    let scope = test_scope("tenant-mut");

    // 1. `read_only = true` rejects writes before egress.
    let ro_cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_read_only(true)
        .with_approval_verifying_key(vk.clone());
    let ro_mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let ro_conn = NdcConnector::with_preloaded_schema(
        ro_cfg,
        ro_mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let ro_err = ro_conn
        .mutate(
            MutateRequest {
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .ok_or("read_only must reject mutation")?;
    assert_eq!(ro_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(ro_mock.mutation_call_count(), 0);

    // 2. Writable connector with `archive_order` = Reversible, `delete_order` = Irreversible.
    let rw_cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_read_only(false)
        .with_approval_verifying_key(vk)
        .with_side_effect_override("archive_order", NdcSideEffectLevel::Reversible);
    let rw_mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let rw_conn = NdcConnector::with_preloaded_schema(
        rw_cfg,
        rw_mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;

    // 2a. Non-reversible mutation without ApprovalProof fails closed prior to egress.
    let missing_proof = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .ok_or("missing ApprovalProof must fail")?;
    assert_eq!(missing_proof.code, NgcErrorCode::PermissionDenied);
    assert_eq!(rw_mock.mutation_call_count(), 0);

    // 2b. Tampered arguments fail ApprovalProof verification prior to egress.
    let valid_proof = sign_test_approval(
        &sk,
        "appr-1",
        "human-admin",
        "delete_order",
        &json!({ "order_id": 9 }),
        "idem-del-1",
    )?;
    let tampered_err = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 999 }))),
                approval: Some(valid_proof.clone()),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .ok_or("tampered args must fail ApprovalProof verification")?;
    assert_eq!(tampered_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(rw_mock.mutation_call_count(), 0);

    // 2c. dry_run succeeds without ApprovalProof and does not dispatch POST /mutation.
    let dry = rw_conn
        .mutate(
            MutateRequest {
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                dry_run: true,
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(dry.outcome, MutationOutcome::OutcomeDryRun as i32);
    assert!(dry.dry_run_report.is_some());
    assert_eq!(rw_mock.mutation_call_count(), 0);

    // 2d. Valid signed ApprovalProof dispatches POST /mutation with injected tenant_id.
    rw_mock.push_mutation_result(Ok(NdcMutationResponse {
        operation_results: vec![NdcMutationOperationResult::Procedure {
            result: json!({ "id": 9, "tenant_id": "tenant-mut", "status": "CLOSED" }),
        }],
    }));
    let applied = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                approval: Some(valid_proof.clone()),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(applied.outcome, MutationOutcome::OutcomeApplied as i32);
    assert!(!applied.was_replayed);
    assert_eq!(rw_mock.mutation_call_count(), 1);

    let calls = rw_mock.recorded_calls();
    let Some(RecordedNdcCall::PostMutation(mut_req)) = calls.last() else {
        return Err("expected PostMutation".into());
    };
    let NdcMutationOperation::Procedure { arguments, .. } = &mut_req.operations[0];
    assert_eq!(arguments.get("tenant_id"), Some(&json!("tenant-mut")));

    // 2e. Idempotent retry returns cached response (`was_replayed = true`) with 0 upstream calls.
    let replayed = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                approval: Some(valid_proof.clone()),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(replayed.was_replayed);
    assert_eq!(rw_mock.mutation_call_count(), 1);

    // 2f. Reusing same approval_id with a different idempotency_key is rejected as replay.
    let replay_proof = sign_test_approval(
        &sk,
        "appr-1",
        "human-admin",
        "delete_order",
        &json!({ "order_id": 9 }),
        "idem-del-2",
    )?;
    let replay_err = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-2".to_owned(),
                    ..CallContext::default()
                }),
                operation: "delete_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                approval: Some(replay_proof),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .ok_or("replayed approval_id must be rejected")?;
    assert_eq!(replay_err.code, NgcErrorCode::PermissionDenied);

    // 2g. Reversible mutation succeeds without ApprovalProof.
    rw_mock.push_mutation_result(Ok(NdcMutationResponse {
        operation_results: vec![NdcMutationOperationResult::Procedure {
            result: json!({ "id": 9, "tenant_id": "tenant-mut", "status": "CLOSED" }),
        }],
    }));
    let rev_ok = rw_conn
        .mutate(
            MutateRequest {
                operation: "archive_order".to_owned(),
                arguments: Some(json_struct(json!({ "order_id": 9 }))),
                ..MutateRequest::default()
            },
            scope,
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(rev_ok.outcome, MutationOutcome::OutcomeApplied as i32);

    Ok(())
}

// spec: NDC-006, NGC-050
#[tokio::test]
async fn ndc_006_sketch_computes_salted_blake3_bottom_k_without_raw_values() -> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com").with_max_rows(100);
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(vec![
            serde_json::from_value(json!({ "tenant_id": "t1", "email": "alice@example.com" }))?,
            serde_json::from_value(json!({ "tenant_id": "t1", "email": "bob@example.com" }))?,
            serde_json::from_value(json!({ "tenant_id": "t1", "email": "alice@example.com" }))?,
            serde_json::from_value(json!({ "tenant_id": "t1", "email": Value::Null }))?,
        ]),
    }]));

    let connector =
        NdcConnector::with_preloaded_schema(cfg, mock, sample_capabilities(), sample_schema())
            .map_err(|e| format!("{e:?}"))?;

    let sk = connector
        .sketch(
            SketchRequest {
                operation: "orders".to_owned(),
                field_path: "email".to_owned(),
                sample_size: 10,
                salt: b"tenant-a-salt".to_vec(),
                bottom_k: 2,
                ..SketchRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;

    assert!(sk.exact);
    assert_eq!(sk.sample_count, 4);
    assert_eq!(sk.distinct_estimate, 2);
    assert!((sk.null_ratio - 0.25).abs() < 1e-6);
    assert_eq!(sk.value_kind, "string");
    assert_eq!(sk.bottom_k_hashes.len(), 2);
    assert!(sk.bottom_k_hashes[0] < sk.bottom_k_hashes[1]);

    // Verify exact blake3(salt || value) hash derivation.
    let mut h = blake3::Hasher::new();
    h.update(b"tenant-a-salt");
    h.update(b"alice@example.com");
    let d = h.finalize();
    let expected_alice = u64::from_le_bytes(d.as_bytes()[..8].try_into()?);
    assert!(sk.bottom_k_hashes.contains(&expected_alice));

    // Rejects mutation procedure on Sketch (`NGC-050`).
    let proc_err = connector
        .sketch(
            SketchRequest {
                operation: "delete_order".to_owned(),
                field_path: "id".to_owned(),
                salt: b"salt".to_vec(),
                ..SketchRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .err()
        .ok_or("procedure in Sketch must fail")?;
    assert_eq!(proc_err.code, NgcErrorCode::InvalidArgument);

    Ok(())
}

// spec: NDC-007, SEC-041, GQL-072
#[tokio::test]
async fn ndc_007_explain_scrubs_secrets_and_blocks_mutations() -> TestResult {
    let redactor = Arc::new(Redactor::new());
    let registered_secret = SecretString::from_slice("super_secret_ndc_db_password_9911");
    redactor.register_secret(&registered_secret);

    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com");
    let mock = MockNdcTransport::with_redactor(
        sample_capabilities(),
        sample_schema(),
        Arc::clone(&redactor),
    );
    mock.push_explain_result(Ok(NdcExplainResponse {
        details: [
            (
                "SQL".to_owned(),
                json!("SELECT id FROM orders WHERE tenant_id = 't1' /* password=super_secret_ndc_db_password_9911 dsn=https://admin:hunter2@db.internal:5432/prod */"),
            ),
            (
                "auth_token".to_owned(),
                json!("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"),
            ),
        ]
        .into_iter()
        .collect(),
    }));

    let connector = NdcConnector::with_preloaded_schema(
        cfg,
        mock.clone(),
        sample_capabilities(),
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;

    let explain = connector
        .explain(
            QueryRequest {
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;

    assert!(
        !explain
            .native_query
            .contains("super_secret_ndc_db_password_9911")
    );
    assert!(!explain.native_query.contains("hunter2"));
    assert!(explain.native_query.contains(REDACTED_TOKEN));

    let details_struct = explain.details.ok_or("missing explain details")?;
    let details_json = gap_ngc_sdk::error::prost_struct_to_json_map(&details_struct);
    assert_eq!(
        details_json.get("auth_token"),
        Some(&Value::String(REDACTED_TOKEN.to_owned()))
    );

    // Explain MUST reject mutation procedures (`NDC-007`).
    let mut_explain_err = connector
        .explain(
            QueryRequest {
                operation: "delete_order".to_owned(),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .err()
        .ok_or("explain on mutation must fail")?;
    assert_eq!(mut_explain_err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(mock.mutation_call_count(), 0);

    // When /capabilities omits explain, Explain fails with Unimplemented.
    let mut no_exp_caps = sample_capabilities();
    no_exp_caps.capabilities.query.explain = None;
    let no_exp_conn = NdcConnector::with_preloaded_schema(
        NdcConfig::new("ndc_sales", "https://ndc.example.com"),
        MockNdcTransport::new(no_exp_caps.clone(), sample_schema()),
        no_exp_caps,
        sample_schema(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let unimpl = no_exp_conn
        .explain(
            QueryRequest {
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .err()
        .ok_or("missing explain capability must fail")?;
    assert_eq!(unimpl.code, NgcErrorCode::Unimplemented);

    Ok(())
}

/// `ADR-033` egress pinning and secret redaction.
// spec: NDC-008, SEC-075, SEC-041
#[tokio::test]
async fn ndc_008_gap_net_ssrf_blocking_vault_resolution_and_error_redaction() -> TestResult {
    // 1. Embedded credentials in endpoint URL rejected by config validation (`INV-15`).
    assert!(
        NdcConfig::new("ndc_sales", "https://user:pass@ndc.example.com")
            .validate()
            .is_err()
    );

    // 2. Vault credential resolution registers exact secret in shared Redactor (`SEC-041`).
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "GAP_SECRET_NDC_API_KEY".to_owned(),
        "ndc_live_secret_987654321".to_owned(),
    );
    let vault = EnvVault::from_map("GAP_SECRET_", env_map);
    let redactor = Arc::new(Redactor::new());

    // 3. SSRF metadata / private IP blocking via `GapNetNdcTransport` + `gap_net::HttpClient`.
    for blocked_url in [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/ndc",
        "https://[::ffff:169.254.169.254]/ndc",
        "http://example.com/ndc",
    ] {
        let cfg =
            NdcConfig::new("ndc_ssrf", blocked_url).with_auth(NdcAuthConfig::BearerSecretRef {
                secret_ref: "env://NDC_API_KEY".to_owned(),
            });
        let transport = GapNetNdcTransport::from_config(&cfg, &vault, Arc::clone(&redactor))
            .map_err(|e| format!("{e:?}"))?;
        let err = transport
            .get_capabilities(&test_scope("t1"))
            .await
            .err()
            .ok_or_else(|| format!("SSRF target `{blocked_url}` must be blocked"))?;
        assert!(
            matches!(
                err.code,
                NgcErrorCode::PermissionDenied | NgcErrorCode::FailedPrecondition
            ),
            "unexpected code {:?} for `{blocked_url}`",
            err.code
        );
    }

    // 4. Pinned metadata address via `pinned_addr` is ALSO blocked by `EgressGuard`.
    let pinned_meta_cfg = NdcConfig::new("ndc_pinned_ssrf", "http://ndc.example.com")
        .with_allow_insecure_http(true)
        .with_pinned_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        ));
    let pinned_meta_transport =
        GapNetNdcTransport::from_config(&pinned_meta_cfg, &vault, Arc::clone(&redactor))
            .map_err(|e| format!("{e:?}"))?;
    let pinned_err = pinned_meta_transport
        .get_capabilities(&test_scope("t1"))
        .await
        .err()
        .ok_or("pinned metadata IP must be blocked")?;
    assert_eq!(pinned_err.code, NgcErrorCode::PermissionDenied);

    // 5. DNS rebinding simulation via `SequenceResolver` is blocked by `EgressGuard`.
    let rebind_cfg =
        NdcConfig::new("ndc_rebind", "http://api.example.com").with_allow_insecure_http(true);
    let rebind_policy = EgressPolicy::for_branch("http://api.example.com", true, &[] as &[&str])
        .map_err(|e| format!("{e:?}"))?;
    let rebind_resolver = SequenceResolver::new(vec![vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        80,
    )]]);
    let rebind_transport = GapNetNdcTransport::with_resolver(
        &rebind_cfg,
        rebind_policy,
        rebind_resolver,
        Arc::clone(&redactor),
        None,
        false,
    )
    .map_err(|e| format!("{e:?}"))?;
    let rebind_err = rebind_transport
        .get_capabilities(&test_scope("t1"))
        .await
        .err()
        .ok_or("rebinding to loopback must be blocked")?;
    assert_eq!(rebind_err.code, NgcErrorCode::PermissionDenied);

    // 6. Secret redaction and 300-char error clamping (`SEC-041`, `GQL-072`).
    let long_raw = format!(
        "failed with token ndc_live_secret_987654321 at https://db-admin:pw123@10.0.0.5:8080/ndc {}",
        "x".repeat(500)
    );
    let sanitized = sanitize_message(&long_raw, &redactor, Some("https://ndc.example.com"));
    assert!(!sanitized.contains("ndc_live_secret_987654321"));
    assert!(!sanitized.contains("pw123"));
    assert!(!sanitized.contains("10.0.0.5"));
    assert!(sanitized.chars().count() <= 300);

    let mapped = map_http_status_error(
        429,
        r#"{"message":"rate limited ndc_live_secret_987654321"}"#,
        &redactor,
        Some("https://ndc.example.com"),
        Some(1500),
    );
    assert_eq!(mapped.code, NgcErrorCode::ResourceExhausted);
    assert!(mapped.retryable);
    assert_eq!(mapped.retry_after_ms, 1500);
    assert!(!mapped.message().contains("ndc_live_secret_987654321"));

    // 7. Health check through MockNdcTransport works cleanly.
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    let conn = NdcConnector::try_new(NdcConfig::new("ndc_sales", "https://ndc.example.com"), mock)
        .map_err(|e| format!("{e:?}"))?;
    let h = conn
        .health(HealthRequest::default(), test_scope("t1"))
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(h.status, ServingStatus::Serving as i32);

    Ok(())
}

// spec: NDC-002
#[tokio::test]
async fn ndc_002_supports_double_equals_operator_from_scalar_capabilities() -> TestResult {
    let cfg = NdcConfig::new("ndc_eq", "https://ndc.example.com");
    let mut schema = sample_schema();
    // Switch String scalar equality operator from `_eq` to `==`.
    schema
        .scalar_types
        .insert("String".to_owned(), eq_scalar("string", "=="));
    let mock = MockNdcTransport::new(sample_capabilities(), schema.clone());
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(Vec::new()),
    }]));

    let connector =
        NdcConnector::with_preloaded_schema(cfg, mock.clone(), sample_capabilities(), schema)
            .map_err(|e| format!("{e:?}"))?;

    let stream = connector
        .query(
            QueryRequest {
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            },
            test_scope("tenant-eq"),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let _ = collect_query_stream(stream).await?;

    let calls = mock.recorded_calls();
    let Some(RecordedNdcCall::PostQuery(posted)) = calls.last() else {
        return Err("expected PostQuery".into());
    };
    let Some(NdcExpression::BinaryComparisonOperator { ref operator, .. }) = posted.query.predicate
    else {
        return Err(format!(
            "expected BinaryComparisonOperator, got {:?}",
            posted.query.predicate
        )
        .into());
    };
    assert_eq!(operator, "==");
    Ok(())
}

// spec: NDC-003, INV-09
#[tokio::test]
async fn inv_09_ndc_sketch_rejects_cross_tenant_upstream_rows() -> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com").with_max_rows(100);
    let mock = MockNdcTransport::new(sample_capabilities(), sample_schema());
    mock.push_query_result(Ok(vec![NdcRowSet {
        aggregates: None,
        rows: Some(vec![serde_json::from_value(json!({
            "tenant_id": "other-tenant",
            "email": "leak@example.com"
        }))?]),
    }]));

    let connector =
        NdcConnector::with_preloaded_schema(cfg, mock, sample_capabilities(), sample_schema())
            .map_err(|e| format!("{e:?}"))?;

    let err = connector
        .sketch(
            SketchRequest {
                operation: "orders".to_owned(),
                field_path: "email".to_owned(),
                sample_size: 10,
                salt: b"salt-1".to_vec(),
                bottom_k: 4,
                ..SketchRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect_err("sketch must fail closed on cross-tenant upstream rows");
    assert_eq!(err.code, NgcErrorCode::PermissionDenied);
    Ok(())
}

// spec: NDC-003, INV-09
#[tokio::test]
async fn inv_09_ndc_foreach_batch_normalizes_trimmed_tenant_id_check() -> TestResult {
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com");
    let schema = build_ndc_schema(&cfg, sample_capabilities(), sample_schema())
        .map_err(|e| format!("{e:?}"))?;
    let trimmed_var: Map<String, Value> =
        serde_json::from_value(json!({ "tenant_id": "tenant-trim", "id": "ord-1" }))?;
    let conflicting_var: Map<String, Value> =
        serde_json::from_value(json!({ "tenant_id": "other-tenant", "id": "ord-2" }))?;

    let compiled = crate::query::compile_foreach_batch(
        &schema,
        &cfg,
        "orders",
        &Map::new(),
        None,
        None,
        &[],
        None,
        &[Ok(trimmed_var), Ok(conflicting_var)],
        &test_scope("  tenant-trim  "),
    )
    .map_err(|e| format!("{e:?}"))?;

    assert!(
        matches!(compiled.slot_plan.first(), Some(Ok(_))),
        "trimmed tenant_id var must match trimmed CallScope.tenant_id: {:?}",
        compiled.slot_plan
    );
    assert!(
        matches!(compiled.slot_plan.get(1), Some(Err(e)) if e.code == NgcErrorCode::PermissionDenied),
        "conflicting tenant_id var must be rejected: {:?}",
        compiled.slot_plan
    );
    Ok(())
}

// spec: NDC-001, NDC-004, NGC-032, INV-09
#[tokio::test]
async fn m20_ndc_hardening_where_int64_comp_ping_unknown_args_and_replay_ttl() -> TestResult<()> {
    // 1. `where` omitted from SDL and rejected as InvalidArgument.
    let cfg = NdcConfig::new("ndc_sales", "https://ndc.example.com");
    let mut raw = sample_schema();
    raw.scalar_types.insert(
        "UInt32".to_owned(),
        NdcScalarType {
            representation: Some(NdcTypeRepresentation {
                kind: "uint32".to_owned(),
                one_of: Vec::new(),
            }),
            aggregate_functions: BTreeMap::new(),
            comparison_operators: BTreeMap::new(),
        },
    );
    raw.scalar_types.insert(
        "Int64".to_owned(),
        NdcScalarType {
            representation: Some(NdcTypeRepresentation {
                kind: "int64".to_owned(),
                one_of: Vec::new(),
            }),
            aggregate_functions: BTreeMap::new(),
            comparison_operators: BTreeMap::new(),
        },
    );
    if let Some(order_obj) = raw.object_types.get_mut("Order") {
        order_obj.fields.insert(
            "big_id".to_owned(),
            NdcObjectField {
                description: None,
                field_type: NdcType::Named {
                    name: "Int64".to_owned(),
                },
                arguments: BTreeMap::new(),
            },
        );
        order_obj.fields.insert(
            "u_count".to_owned(),
            NdcObjectField {
                description: None,
                field_type: NdcType::Named {
                    name: "UInt32".to_owned(),
                },
                arguments: BTreeMap::new(),
            },
        );
    }
    let schema =
        build_ndc_schema(&cfg, sample_capabilities(), raw).map_err(|e| format!("{e:?}"))?;
    assert!(!schema.schema_sdl.contains("where: JSON"));
    assert!(schema.schema_sdl.contains("big_id: String!"));
    assert!(schema.schema_sdl.contains("u_count: String!"));

    let where_args: Map<String, Value> = serde_json::from_value(json!({ "where": { "id": "1" } }))?;
    let where_err = crate::query::compile_single_query(
        &schema,
        &cfg,
        &QueryRequest {
            operation: "orders".to_owned(),
            ..QueryRequest::default()
        },
        &where_args,
        &test_scope("t1"),
    )
    .expect_err("arguments.where must be rejected");
    assert_eq!(where_err.code, NgcErrorCode::InvalidArgument);

    // 2. Unknown arg rejected even when declared_args is empty.
    let extra_args: Map<String, Value> = serde_json::from_value(json!({ "bogus": 1 }))?;
    let extra_err = crate::query::compile_single_query(
        &schema,
        &cfg,
        &QueryRequest {
            operation: "orders".to_owned(),
            ..QueryRequest::default()
        },
        &extra_args,
        &test_scope("t1"),
    )
    .expect_err("unknown arg must fail even when declared_args is empty");
    assert_eq!(extra_err.code, NgcErrorCode::InvalidArgument);

    // 3. Invalid compensation identifier rejected in config validation.
    let bad_comp = NdcConfig::new("ndc_sales", "https://ndc.example.com")
        .with_compensation("create_order", "bad\") @evil(x: \"1");
    assert!(bad_comp.validate().is_err());

    // 4. `_ndcPing` returns 1 row `{ _ndcPing: true }` when schema has no collections/functions.
    let empty_schema = NdcSchemaResponse::default();
    let conn = NdcConnector::with_preloaded_schema(
        cfg,
        MockNdcTransport::new(sample_capabilities(), empty_schema.clone()),
        sample_capabilities(),
        empty_schema,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut ping_stream = conn
        .query(
            QueryRequest {
                operation: "_ndcPing".to_owned(),
                ..QueryRequest::default()
            },
            test_scope("t1"),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let first = ping_stream
        .next()
        .await
        .ok_or("missing _ndcPing chunk")?
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(
        first.chunk,
        Some(query_response::Chunk::Rows(ref rs)) if rs.rows.len() == 1
    ));

    // 5. Expired ApprovalProof rejected and replay tracker partitioned per tenant.
    let sk = Ed25519SigningKey::from_seed([11_u8; 32]).map_err(|e| format!("{e:?}"))?;
    let vk = sk.verifying_key().map_err(|e| format!("{e:?}"))?;
    let stale_ts = prost_types::Timestamp {
        seconds: 1_700_000_000,
        nanos: 0,
    };
    let mut stale_proof = sign_test_approval(&sk, "apr-old", "alice", "op", &json!({}), "k")?;
    stale_proof.decided_at = Some(stale_ts);
    let stale_err = crate::connector::verify_ndc_approval_proof(
        &vk,
        &stale_proof,
        "t1",
        "ndc_sales",
        "op",
        [0_u8; 32],
        [0_u8; 32],
        "k",
        crate::connector::current_unix_ms(),
    )
    .expect_err("expired proof must be rejected");
    assert_eq!(stale_err.code, NgcErrorCode::PermissionDenied);

    let mut tracker = crate::connector::ApprovalReplayTracker::default();
    let now_ms = crate::connector::current_unix_ms();
    assert!(tracker.consume_once("tenant-a", "apr-1", "k-1", now_ms));
    assert!(!tracker.consume_once("tenant-a", "apr-1", "k-1", now_ms));
    assert!(
        tracker.consume_once("tenant-b", "apr-1", "k-1", now_ms),
        "replay tracker must isolate tenants"
    );
    Ok(())
}
