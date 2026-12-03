//! Black-box NGC connector conformance kit run against `gap-ngc-vector` (`WP-M8-10`, `NGC-091`, `VEC-001`..`VEC-012`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gap_conformance::ngc_kit::{CHECKS, Outcome, Profile, SkipReason, id, run_kit};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::testing::in_memory_grpc;
use gap_ngc_vector::backend::{
    BackendHit, BackendPoint, BatchSearchReq, DeleteOutcome, DeletePointsReq, GetPointsReq,
    SpaceIntrospection, TextSearchReq, UpsertOutcome, UpsertPointsReq, VectorBackend,
};
use gap_ngc_vector::config::{BackendKind, DistanceMetric, SpaceConfig, VectorConfig};
use gap_ngc_vector::connector::VectorConnector;
use serde_json::{Value, json};

const MAX_IN_FLIGHT: u32 = 8;
const MAX_RESPONSE_BYTES: u64 = 2_048;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vector_profile() -> Profile {
    Profile::from_path(&repo_root().join("conformance/ngc/vector.kit.toml"))
        .expect("parse conformance/ngc/vector.kit.toml")
}

type PointMap = Mutex<BTreeMap<(String, String), (Vec<f32>, Option<Value>)>>;

#[derive(Default)]
struct KitVectorBackend {
    points: PointMap,
    effects: Mutex<Vec<String>>,
}

impl VectorBackend for KitVectorBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Qdrant
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }

    async fn list_spaces(&self, _scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        Ok(vec![
            SpaceIntrospection {
                name: "docs".to_owned(),
                collection: "docs".to_owned(),
                dimension: Some(2),
                metric: DistanceMetric::Cosine,
                supports_text_search: false,
                metadata_schema: std::collections::BTreeMap::new(),
            },
            SpaceIntrospection {
                name: "slow".to_owned(),
                collection: "slow".to_owned(),
                dimension: Some(2),
                metric: DistanceMetric::Cosine,
                supports_text_search: false,
                metadata_schema: std::collections::BTreeMap::new(),
            },
            SpaceIntrospection {
                name: "big".to_owned(),
                collection: "big".to_owned(),
                dimension: Some(2),
                metric: DistanceMetric::Cosine,
                supports_text_search: false,
                metadata_schema: std::collections::BTreeMap::new(),
            },
            SpaceIntrospection {
                name: "effects".to_owned(),
                collection: "effects".to_owned(),
                dimension: Some(2),
                metric: DistanceMetric::Cosine,
                supports_text_search: false,
                metadata_schema: std::collections::BTreeMap::new(),
            },
        ])
    }

    async fn introspect_space(
        &self,
        space: &str,
        _scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        Ok(SpaceIntrospection {
            name: space.to_owned(),
            collection: space.to_owned(),
            dimension: Some(2),
            metric: DistanceMetric::Cosine,
            supports_text_search: false,
            metadata_schema: std::collections::BTreeMap::new(),
        })
    }

    async fn search_batch(
        &self,
        req: BatchSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<NgcResult<Vec<BackendHit>>>, u32)> {
        if req.space.name == "slow" {
            std::future::pending::<()>().await;
        }
        if req.space.name == "effects" {
            let guard = self.effects.lock().expect("effects lock");
            let hits: Vec<BackendHit> = guard
                .iter()
                .enumerate()
                .map(|(i, id)| BackendHit {
                    id: format!("effect-{i}-{id}"),
                    score: 1.0,
                    payload: Some(json!({"effect": i})),
                    vector: None,
                })
                .collect();
            return Ok((vec![Ok(hits); req.queries.len()], 1));
        }
        if req.space.name == "big" {
            let hits: Vec<BackendHit> = (0..30)
                .map(|i| BackendHit {
                    id: format!("big-{i:02}"),
                    score: 0.99 - f64::from(i) * 0.001,
                    payload: Some(json!({"pad": "x".repeat(250)})),
                    vector: None,
                })
                .collect();
            return Ok((vec![Ok(hits); req.queries.len()], 1));
        }
        let mut results = Vec::with_capacity(req.queries.len());
        for q in &req.queries {
            if q.vector[0] < 0.0 && q.vector[1] < 0.0 {
                results.push(Ok(Vec::new()));
            } else {
                results.push(Ok(vec![BackendHit {
                    id: format!("hit-{:.2}-{:.2}", q.vector[0], q.vector[1]),
                    score: 0.95,
                    payload: Some(json!({"title": "matched"})),
                    vector: None,
                }]));
            }
        }
        Ok((results, 1))
    }

    async fn search_by_text(
        &self,
        _req: TextSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<Vec<BackendHit>> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "searchByText disabled in kit",
        ))
    }

    async fn get_points(
        &self,
        req: GetPointsReq,
        _scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, u32)> {
        let guard = self.points.lock().expect("points lock");
        let mut out = Vec::new();
        for id in &req.ids {
            if let Some((vec_vals, payload)) = guard.get(&(req.tenant_id.clone(), id.clone())) {
                out.push(BackendPoint {
                    id: id.clone(),
                    payload: payload.clone(),
                    vector: if req.include_vector {
                        Some(vec_vals.clone())
                    } else {
                        None
                    },
                });
            }
        }
        Ok((out, 1))
    }

    async fn upsert_points(
        &self,
        req: UpsertPointsReq,
        dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<UpsertOutcome> {
        let mut ids = Vec::with_capacity(req.points.len());
        if !dry_run {
            let mut guard = self.points.lock().expect("points lock");
            let mut effects = self.effects.lock().expect("effects lock");
            for pt in &req.points {
                ids.push(pt.id.clone());
                guard.insert(
                    (req.tenant_id.clone(), pt.id.clone()),
                    (pt.vector.clone(), pt.payload.clone()),
                );
                effects.push(pt.id.clone());
            }
        } else {
            for pt in &req.points {
                ids.push(pt.id.clone());
            }
        }
        Ok(UpsertOutcome {
            upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
            ids,
            upstream_calls: 1,
        })
    }

    async fn delete_points(
        &self,
        req: DeletePointsReq,
        dry_run: bool,
        _scope: &CallScope,
    ) -> NgcResult<DeleteOutcome> {
        let count = req.ids.as_ref().map_or(0, Vec::len);
        if !dry_run && let Some(ids) = req.ids {
            let mut guard = self.points.lock().expect("points lock");
            for id in ids {
                guard.remove(&(req.tenant_id.clone(), id));
            }
        }
        Ok(DeleteOutcome {
            deleted: u64::try_from(count).unwrap_or(u64::MAX),
            upstream_calls: 1,
        })
    }
}

// spec: NGC-091, VEC-001, VEC-002, VEC-004, VEC-007, VEC-012, NGC-010, NGC-020, NGC-025, NGC-026, NGC-027, NGC-030, NGC-031, NGC-060, NGC-070, INV-12
#[tokio::test(start_paused = true)]
async fn ngc_kit_vector_connector_is_compatible_with_zero_uncovered_checks() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        "docs".to_owned(),
        SpaceConfig::new("docs", 2, DistanceMetric::Cosine),
    );
    spaces.insert(
        "slow".to_owned(),
        SpaceConfig::new("slow", 2, DistanceMetric::Cosine),
    );
    spaces.insert(
        "big".to_owned(),
        SpaceConfig::new("big", 2, DistanceMetric::Cosine),
    );
    spaces.insert(
        "effects".to_owned(),
        SpaceConfig::new("effects", 2, DistanceMetric::Cosine),
    );

    let mut cfg = VectorConfig::new(
        "gap-ngc-vector-kit",
        BackendKind::Qdrant,
        "http://127.0.0.1:6333",
    );
    cfg.allow_insecure = true;
    cfg.require_tenant_id = false;
    cfg.max_in_flight = MAX_IN_FLIGHT;
    cfg.max_response_bytes = MAX_RESPONSE_BYTES;
    cfg.spaces = spaces;

    let connector = VectorConnector::new(cfg, KitVectorBackend::default());
    let server_cfg = ServerConfig::default().with_max_in_flight(MAX_IN_FLIGHT as usize);
    let core = Arc::new(ServerCore::new(connector, server_cfg));
    let (client, _handle) = in_memory_grpc(core);

    let profile = vector_profile();
    let report = run_kit(&client, &profile).await;

    assert!(
        report.compatible(),
        "VectorConnector failed NGC kit:\n{}",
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
