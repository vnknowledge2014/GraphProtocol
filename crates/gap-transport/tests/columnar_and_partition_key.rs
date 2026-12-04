//! HTTP `/graphql` E2E verification for `@format(as: COLUMNAR)` (`GQL-073`) and
//! `GAP_PARTITION_KEY_REQUIRED` suggestion surfacing (`DATA-003`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestHarness, default_crm_mock, send_oneshot, stream_rows};
use gap_core::error::{ErrorCode, NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::mock::MockConnector;
use gap_transport::{Profile, TransportConfig};
use serde_json::{Map, Value, json};

// spec: GQL-073, DATA-005
#[tokio::test]
async fn e2e_graphql_columnar_format_compresses_tabular_payload_losslessly() {
    let shop = MockConnector::new().on_query(|req, _scope| match req.operation.as_str() {
        "orders" => {
            let rows: Vec<Value> = (0..16)
                .map(|idx| {
                    json!({
                        "id": format!("ord-{idx:04}"),
                        "sku": "SKU-ANALYTICAL-PRODUCT-CATALOG-ALPHA",
                        "totalCents": 1_000 + idx
                    })
                })
                .collect();
            Ok(stream_rows(rows))
        }
        other => panic!("unexpected shop op `{other}`"),
    });

    let harness = TestHarness::with_mocks(
        TransportConfig::for_profile(Profile::Dev),
        shop,
        default_crm_mock(),
        None,
        None,
    );
    assert!(harness.state.config.allow_columnar_format);

    let json_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": "query { orders { id sku totalCents } }"
            }))
            .unwrap(),
        ))
        .unwrap();
    let json_resp = send_oneshot(&harness.router, json_req).await;
    assert_eq!(json_resp.status, StatusCode::OK);

    let col_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": "query { orders @format(as: COLUMNAR) { id sku totalCents } }"
            }))
            .unwrap(),
        ))
        .unwrap();
    let col_resp = send_oneshot(&harness.router, col_req).await;
    assert_eq!(col_resp.status, StatusCode::OK);

    let json_payload = json_resp.json();
    let col_payload = col_resp.json();
    assert!(
        col_payload.get("errors").is_none(),
        "unexpected errors: {col_payload}"
    );

    let table = &col_payload["data"]["orders"];
    let columns = table["columns"].as_array().expect("columnar columns array");
    let rows = table["rows"].as_array().expect("columnar rows array");
    assert_eq!(
        columns,
        &vec![json!("id"), json!("sku"), json!("totalCents")]
    );
    assert_eq!(rows.len(), 16);
    assert_eq!(
        rows[0],
        json!(["ord-0000", "SKU-ANALYTICAL-PRODUCT-CATALOG-ALPHA", 1000])
    );

    let orig_rows = json_payload["data"]["orders"].as_array().unwrap();
    assert_eq!(orig_rows.len(), rows.len());

    // Measure payload compression ratio (`GQL-073` >= 20% smaller over wire bytes).
    let json_data_len = serde_json::to_vec(&json_payload["data"]).unwrap().len();
    let col_data_len = serde_json::to_vec(&col_payload["data"]).unwrap().len();
    assert!(
        col_data_len * 100 <= json_data_len * 80,
        "expected >=20% data payload reduction, got json={json_data_len} columnar={col_data_len}"
    );
}

// spec: DATA-003, GQL-072
#[tokio::test]
async fn e2e_graphql_partition_key_required_surfaces_code_and_suggestion() {
    let shop = MockConnector::new().on_query(|req, _scope| match req.operation.as_str() {
        "orders" => {
            let mut details = Map::new();
            details.insert(
                "gapCode".to_owned(),
                Value::String(ErrorCode::PartitionKeyRequired.as_str().to_owned()),
            );
            details.insert("partitionKeys".to_owned(), json!(["event_date", "region"]));
            Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "OLAP query on `events` requires a filter on partition key(s): event_date, region",
            )
            .with_details(details))
        }
        other => panic!("unexpected shop op `{other}`"),
    });

    let harness = TestHarness::with_mocks(
        TransportConfig::for_profile(Profile::Dev),
        shop,
        default_crm_mock(),
        None,
        None,
    );

    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": "query { strictOrders: orders { id } }"
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = send_oneshot(&harness.router, req).await;
    assert_eq!(resp.status, StatusCode::OK);
    let body = resp.json();
    let errs = body["errors"].as_array().expect("expected errors array");
    assert_eq!(errs.len(), 1);
    assert_eq!(
        errs[0]["extensions"]["code"],
        json!("GAP_PARTITION_KEY_REQUIRED")
    );
    assert_eq!(
        errs[0]["extensions"]["suggestion"]["missingArguments"],
        json!(["event_date", "region"])
    );
}
