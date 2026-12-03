//! Deterministic seeded property-matrix tests for pre-filter recall, injection immunity,
//! finite `f32` validation, and error redaction (`VEC-005`, `VEC-008`, `VEC-009`, `VEC-012`, `INV-05`, `INV-09`).

use std::collections::BTreeMap;

use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::error::prost_value_to_json;
use gap_ngc_vector::config::{DistanceMetric, MetadataFieldType, SpaceConfig};
use gap_ngc_vector::error::sanitize_upstream_error;
use gap_ngc_vector::filter::{
    FilterAst, FilterOp, FilterValue, compile_combined_filter, compile_metadata_filter,
    compile_proto_expr, to_chroma_where, to_pg_where, to_qdrant_filter,
};
use gap_ngc_vector::validate::{validate_f32_vector, validate_min_score, validate_top_k};
use gap_proto::ngc::v1::{Cmp, Expr, PredicateOp, expr};
use gap_sec::crypto::blake3_hash;
use gap_sec::vault::{Redactor, SecretString};
use serde_json::{Value, json};
use tokio::time::Instant;

struct SeededRng {
    state: [u8; 32],
    counter: u64,
}

impl SeededRng {
    fn new(seed: &[u8]) -> Self {
        Self {
            state: blake3_hash(seed),
            counter: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0_u8; 40];
        buf[..32].copy_from_slice(&self.state);
        buf[32..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        let digest = blake3_hash(&buf);
        u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    fn next_f32_unit(&mut self) -> f32 {
        let raw = (self.next_u64() & 0xffff) as f32 / 65535.0;
        (raw * 2.0) - 1.0
    }
}

fn sample_space() -> SpaceConfig {
    let mut schema = BTreeMap::new();
    schema.insert("category".to_owned(), MetadataFieldType::String);
    schema.insert("year".to_owned(), MetadataFieldType::Integer);
    schema.insert("score_hint".to_owned(), MetadataFieldType::Float);
    schema.insert("active".to_owned(), MetadataFieldType::Boolean);
    SpaceConfig::new("docs", 4, DistanceMetric::Cosine).with_metadata_schema(schema)
}

fn eval_ast_on_point(
    ast: &FilterAst,
    tenant: &str,
    payload: &serde_json::Map<String, Value>,
) -> bool {
    match ast {
        FilterAst::And(items) => items.iter().all(|c| eval_ast_on_point(c, tenant, payload)),
        FilterAst::Or(items) => items.iter().any(|c| eval_ast_on_point(c, tenant, payload)),
        FilterAst::Not(inner) => !eval_ast_on_point(inner, tenant, payload),
        FilterAst::Cmp { field, op, value } => {
            let actual = if field == "tenant_id" {
                Some(Value::String(tenant.to_owned()))
            } else {
                payload.get(field).cloned()
            };
            let Some(actual) = actual else {
                return false;
            };
            match (op, value) {
                (FilterOp::Eq, v) => actual == v.to_json(),
                (FilterOp::Ne, v) => actual != v.to_json(),
                (FilterOp::In, FilterValue::List(items)) => {
                    items.iter().any(|item| actual == item.to_json())
                }
                (FilterOp::Gt | FilterOp::Gte | FilterOp::Lt | FilterOp::Lte, v) => {
                    let (Some(a), Some(b)) = (actual.as_f64(), v.to_json().as_f64()) else {
                        return false;
                    };
                    match op {
                        FilterOp::Gt => a > b,
                        FilterOp::Gte => a >= b,
                        FilterOp::Lt => a < b,
                        FilterOp::Lte => a <= b,
                        _ => false,
                    }
                }
                _ => false,
            }
        }
    }
}

#[test]
fn property_prefilter_prevents_victim_dominance_and_cross_tenant_leaks() {
    // spec: INV-05, INV-09, VEC-008, VEC-009
    let space = sample_space();
    let mut rng = SeededRng::new(b"prefilter-recall-matrix");
    let categories = ["alpha", "beta", "gamma"];

    for trial in 0..64 {
        let target_cat = categories[(rng.next_u64() as usize) % categories.len()];
        let top_k = ((rng.next_u64() as usize) % 5) + 1;

        // 100 victim points with highest raw similarity (score 1.0)
        let mut corpus = Vec::new();
        for i in 0..100 {
            let mut payload = serde_json::Map::new();
            payload.insert("category".to_owned(), json!(target_cat));
            payload.insert("year".to_owned(), json!(2025));
            corpus.push((format!("victim-{i}"), "victim".to_owned(), 1.0_f64, payload));
        }
        // `top_k` authorized tenantA points with lower similarity (0.2..0.7)
        for i in 0..top_k {
            let mut payload = serde_json::Map::new();
            payload.insert("category".to_owned(), json!(target_cat));
            payload.insert("year".to_owned(), json!(2025));
            let score = 0.2 + ((i as f64) * 0.05);
            corpus.push((format!("auth-{i}"), "tenantA".to_owned(), score, payload));
        }

        let raw_filter = json!({
            "and": [
                { "eq": { "field": "category", "value": target_cat } },
                { "gte": { "field": "year", "value": 2024 } }
            ]
        });
        let ast = compile_combined_filter(&space, "tenantA", None, Some(&raw_filter))
            .expect("valid pre-filter");

        // Verify all 3 backend compilers succeed on this AST and carry tenantA.
        let qf = to_qdrant_filter(&ast).to_string();
        assert!(
            qf.contains("tenantA"),
            "trial {trial} qdrant filter missing tenant"
        );
        let cf = to_chroma_where(&ast).expect("chroma where").to_string();
        assert!(
            cf.contains("tenantA"),
            "trial {trial} chroma filter missing tenant"
        );
        let (pg_sql, pg_params) = to_pg_where(&ast, 2).expect("pg where");
        assert!(pg_sql.contains("tenant_id = $2"));
        assert!(!pg_params.is_empty());

        // Pre-filter BEFORE ANN top-K ranking returns all `top_k` authorized hits, 0 victim hits.
        let mut prefiltered: Vec<_> = corpus
            .into_iter()
            .filter(|(_, tenant, _, payload)| eval_ast_on_point(&ast, tenant, payload))
            .collect();
        prefiltered.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        prefiltered.truncate(top_k);

        assert_eq!(
            prefiltered.len(),
            top_k,
            "trial {trial}: pre-filter recall collapsed"
        );
        assert!(
            prefiltered.iter().all(|(_, t, _, _)| t == "tenantA"),
            "trial {trial}: cross-tenant leak detected"
        );
    }
}

#[test]
fn property_hostile_filters_and_unadvertised_ops_rejected_pre_backend() {
    // spec: VEC-008, VEC-009, NGC-023
    let space = sample_space();
    let hostile_fields = [
        "1=1; DROP TABLE docs",
        "tenant_id",
        "payload->>'category' OR 1=1",
        "category' --",
        "unknown_secret_field",
        "category; SELECT 1",
        "",
        "a b",
        "../etc/passwd",
    ];
    for bad in hostile_fields {
        let f = json!({ "eq": { "field": bad, "value": "x" } });
        let err = compile_metadata_filter(&space, &f, 0).expect_err("must reject hostile field");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }

    for raw_string_filter in [
        json!("category = 'alpha'"),
        json!("1=1"),
        json!(["eq", "category", "alpha"]),
    ] {
        let err = compile_metadata_filter(&space, &raw_string_filter, 0)
            .expect_err("raw filter string/array must be rejected");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }

    // Unadvertised PredicateOp (P_CONTAINS, P_STARTS_WITH, P_EXISTS) -> InvalidArgument
    for op in [
        PredicateOp::PContains,
        PredicateOp::PStartsWith,
        PredicateOp::PExists,
    ] {
        let expr_ast = Expr {
            node: Some(expr::Node::Cmp(Cmp {
                path: "category".to_owned(),
                op: op as i32,
                value: None,
            })),
        };
        let err = compile_proto_expr(&space, &expr_ast, 0)
            .expect_err("unadvertised PredicateOp must be rejected");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }

    // prefilter_supported = false -> FailedPrecondition (never post-filter)
    let no_prefilter = space.with_prefilter_supported(false);
    let err = compile_combined_filter(&no_prefilter, "tenantA", None, None)
        .expect_err("unfilterable space must fail closed");
    assert_eq!(err.code, NgcErrorCode::FailedPrecondition);
    let _ = prost_value_to_json;
    let _ = CallScope::for_test(Instant::now());
}

#[test]
fn property_f32_finite_narrowing_and_topk_bounds() {
    // spec: VEC-005
    let mut rng = SeededRng::new(b"f32-finite-matrix");
    for _ in 0..100 {
        let vec_json = [
            json!(rng.next_f32_unit()),
            json!(rng.next_f32_unit()),
            json!(rng.next_f32_unit()),
            json!(rng.next_f32_unit()),
        ];
        let parsed = validate_f32_vector(&vec_json, 4).expect("finite unit vector");
        assert_eq!(parsed.len(), 4);
        assert!(parsed.iter().all(|v| v.is_finite()));
    }

    for bad_num in [1e40_f64, -1e40_f64, 3.4028236e38_f64, 1e300_f64] {
        let vec_json = [json!(bad_num), json!(0.0), json!(0.0), json!(0.0)];
        let err = validate_f32_vector(&vec_json, 4).expect_err("f32 overflow must fail");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);

        let ms_err =
            validate_min_score(Some(&json!(bad_num))).expect_err("minScore overflow must fail");
        assert_eq!(ms_err.code, NgcErrorCode::InvalidArgument);
    }

    for bad_k in [-10, -1, 0, 101, 9999] {
        let err = validate_top_k(Some(&json!(bad_k)), 10, 100).expect_err("out of range topK");
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    }
}

#[test]
fn property_error_clamping_utf8_boundaries_and_secret_redaction() {
    // spec: VEC-012, INV-15
    let redactor = Redactor::new();
    let canary = "CANARY_VECTOR_SECRET_TOKEN_XYZ";
    redactor.register_secret(&SecretString::from_slice(canary));

    let patterns = [
        format!("ERR postgresql://admin:{canary}@10.20.30.40:5432/prod_vec "),
        format!("HTTP 500 Authorization: Bearer {canary} host=10.20.30.40:6333 "),
        format!("Chroma failure api_key=\"{canary}\" endpoint http://10.20.30.40:8000/v2 "),
    ];
    for (idx, prefix) in patterns.iter().enumerate() {
        let suffix = if idx % 2 == 0 {
            "🔒".repeat(450)
        } else {
            "X".repeat(1200)
        };
        let raw = format!("{prefix}{suffix}");
        let info = sanitize_upstream_error(
            NgcErrorCode::UpstreamError,
            &raw,
            &redactor,
            Some("10.20.30.40:5432"),
        );
        assert!(info.message().chars().count() <= 300);
        assert!(!info.message().contains(canary));
        assert!(!info.message().contains("postgresql://"));
        assert!(!info.message().contains("10.20.30.40"));
    }
}
