//! Integration tests for discovery-plane query embedding asymmetry, model-lock enforcement,
//! and BM25 fallback degradation (`RTE-002`, `RTE-007`, `RTE-008`, `RTE-009`, `INV-17`).
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint, Example,
    OpKind, OperationDescriptor, Protocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_core::traits::{
    BoxFuture, DiscoveryOutcome, DiscoveryRequest, DiscoveryService, ElementKind, Embedder,
};
use gap_index::{ElementDoc, HybridElementIndex, HybridIndexConfig};
use gap_ql::with_gap_builtins;
use gap_route::{
    BaselineRouter, DISCOVERY_DEGRADED_WARNING, DiscoveryConfig, ResolveConstraints,
    RouteDiscoveryService, SearchRequest,
};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut boxed: Pin<Box<F>> = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected synchronous/ready test future to complete immediately"),
    }
}

fn make_group_id(tag: &str) -> GroupId {
    let mut bytes = [0u8; 16];
    for (idx, b) in tag.bytes().take(16).enumerate() {
        bytes[idx] = b;
    }
    GroupId::from_bytes(bytes)
}

fn make_op(
    branch: &BranchId,
    name: &str,
    group_tag: &str,
    sdl: &str,
    intent: &str,
) -> Arc<OperationDescriptor> {
    let id = OperationId::from_parts(branch, name).expect("valid operation id");
    Arc::new(OperationDescriptor {
        id,
        group: make_group_id(group_tag),
        kind: OpKind::Query,
        side_effect: SideEffect {
            level: SideEffectLevel::None,
            verified: true,
            requires_approval: false,
        },
        idempotent: true,
        cost: CostHint::default(),
        desc_hash: [1u8; 32],
        sdl: Arc::from(sdl),
        examples: vec![Example {
            intent: intent.to_owned(),
            positive: true,
            query_snippet: None,
        }],
    })
}

fn build_snapshot(embedding_model_id: Option<&str>, with_dense_vectors: bool) -> Arc<Snapshot> {
    let sdl = r#"
        type Invoice { id: ID! totalCents: Int! }
        type Shipment { id: ID! carrier: String! }
        type Query {
            findInvoice(id: ID!): Invoice
            trackShipment(id: ID!): Shipment
        }
    "#;
    let schema = with_gap_builtins(sdl).expect("valid schema");
    let br_id = BranchId::new("commerce").expect("valid branch id");
    let op_invoice = make_op(
        &br_id,
        "findInvoice",
        "grp-invoice",
        "findInvoice(id: ID!): Invoice",
        "Retrieve customer billing invoice statement",
    );
    let op_shipment = make_op(
        &br_id,
        "trackShipment",
        "grp-shipment",
        "trackShipment(id: ID!): Shipment",
        "Track outbound parcel delivery logistics",
    );

    let br_uid = BranchUid::new_v7();
    let branch = BranchDescriptor {
        uid: br_uid,
        id: br_id,
        protocol: Protocol::Rest,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://commerce.example.internal".to_owned(),
            transport: "http".to_owned(),
        },
        spec_hash: [2u8; 32],
        pinned_desc_hash: [2u8; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: "Commerce billing and shipment operations".to_owned(),
        operations: vec![Arc::clone(&op_invoice), Arc::clone(&op_shipment)],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    };

    let tenant = TenantId::default_tenant();
    let mut doc_invoice = ElementDoc::new(
        format!("op:{}", op_invoice.id.as_str()),
        ElementKind::Operation,
        "findInvoice",
    )
    .with_tenant(tenant.clone())
    .with_branch_uid(br_uid)
    .with_operation_id(op_invoice.id.clone())
    .with_path("Query.findInvoice")
    .with_text("Retrieve customer billing invoice statement")
    .with_examples(vec!["find invoice receipt".to_owned()]);

    let mut doc_shipment = ElementDoc::new(
        format!("op:{}", op_shipment.id.as_str()),
        ElementKind::Operation,
        "trackShipment",
    )
    .with_tenant(tenant)
    .with_branch_uid(br_uid)
    .with_operation_id(op_shipment.id.clone())
    .with_path("Query.trackShipment")
    .with_text("Track outbound parcel delivery logistics")
    .with_examples(vec!["track shipping parcel".to_owned()]);

    if with_dense_vectors {
        doc_invoice = doc_invoice.with_embedding(vec![1.0_f32, 0.0, 0.0, 0.0]);
        doc_shipment = doc_shipment.with_embedding(vec![0.0_f32, 1.0, 0.0, 0.0]);
    }

    let cfg = HybridIndexConfig {
        embedding_model_id: embedding_model_id.map(str::to_owned),
        ..HybridIndexConfig::default()
    };
    let idx = HybridElementIndex::build(vec![doc_invoice, doc_shipment], cfg).expect("valid index");

    let mut snap = Snapshot::empty(1);
    snap.schema = Arc::new(schema.into_inner());
    snap.index = Arc::new(idx);
    snap.branches.insert(br_uid, Arc::new(branch));
    Arc::new(snap)
}

fn make_ctx(snapshot: Arc<Snapshot>) -> RequestContext {
    let tenant = TenantId::default_tenant();
    let req_uuid = BranchUid::new_v7().as_uuid();
    RequestContext::try_new(
        req_uuid,
        tenant.clone(),
        Principal::new("agent-embed-test", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(30),
        Budget::new(10_000),
        TraceCtx::generate_root(false),
        0,
        None,
        snapshot,
    )
    .expect("valid request context")
}

#[derive(Debug)]
enum QueryBehavior {
    ReturnVec(Vec<f32>),
    ReturnBatch(Vec<Vec<f32>>),
    FailUpstream,
}

#[derive(Debug)]
struct SpyEmbedder {
    model_id: String,
    dim: usize,
    passage_vec: Vec<f32>,
    query_behavior: QueryBehavior,
    embed_calls: Arc<AtomicUsize>,
    embed_queries_calls: Arc<AtomicUsize>,
}

impl SpyEmbedder {
    fn new(model_id: &str, dim: usize, query_behavior: QueryBehavior) -> Self {
        Self {
            model_id: model_id.to_owned(),
            dim,
            passage_vec: vec![1.0_f32, 0.0, 0.0, 0.0],
            query_behavior,
            embed_calls: Arc::new(AtomicUsize::new(0)),
            embed_queries_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Embedder for SpyEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dimension(&self) -> usize {
        self.dim
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.embed_calls.fetch_add(1, Ordering::AcqRel);
        let vec = self.passage_vec.clone();
        Box::pin(async move { Ok(texts.iter().map(|_| vec.clone()).collect()) })
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.embed_queries_calls.fetch_add(1, Ordering::AcqRel);
        let out = match &self.query_behavior {
            QueryBehavior::ReturnVec(v) => Ok(queries.iter().map(|_| v.clone()).collect()),
            QueryBehavior::ReturnBatch(batch) => Ok(batch.clone()),
            QueryBehavior::FailUpstream => Err(GapError::new(
                ErrorCode::BranchTimeout,
                "simulated embedding backend timeout",
            )),
        };
        Box::pin(async move { out })
    }
}

// spec: RTE-007, RTE-008
#[test]
fn discovery_uses_asymmetric_embed_queries_not_passage_embed() {
    let snap = build_snapshot(Some("multilingual-e5-small@4"), true);
    let ctx = make_ctx(snap);

    // `embed_queries` returns vector aligned with `trackShipment` ([0,1,0,0]), whereas passage
    // `embed` would point to `findInvoice` ([1,0,0,0]).
    let spy = Arc::new(SpyEmbedder::new(
        "multilingual-e5-small@4",
        4,
        QueryBehavior::ReturnVec(vec![0.0_f32, 1.0, 0.0, 0.0]),
    ));
    let embed_calls = Arc::clone(&spy.embed_calls);
    let query_calls = Arc::clone(&spy.embed_queries_calls);

    let svc = RouteDiscoveryService::new(
        BaselineRouter::default(),
        Some(spy),
        DiscoveryConfig::default(),
    );

    // Lexically unrelated tokens prove dense vector from `embed_queries` drove retrieval.
    let search = poll_ready(svc.search(
        &ctx,
        SearchRequest {
            query: "zzz_semantic_only_intent".to_owned(),
            first: 2,
            ..SearchRequest::default()
        },
    ))
    .expect("search with matching model_id succeeds");
    assert!(search.warnings.is_empty());
    assert_eq!(
        search.hits.first().map(|h| h.name.as_str()),
        Some("trackShipment")
    );
    assert_eq!(embed_calls.load(Ordering::Acquire), 0);
    assert_eq!(query_calls.load(Ordering::Acquire), 1);

    let resolved =
        poll_ready(svc.resolve_detailed(&ctx, ResolveConstraints::default(), "track shipment"))
            .expect("resolve with matching model_id succeeds");
    assert!(
        !resolved
            .warnings
            .iter()
            .any(|w| w == DISCOVERY_DEGRADED_WARNING)
    );
    assert_eq!(
        resolved.candidates.first().map(|c| c.operation_id.as_str()),
        Some("commerce.trackShipment")
    );
    assert_eq!(embed_calls.load(Ordering::Acquire), 0);
    assert_eq!(query_calls.load(Ordering::Acquire), 2);
}

// spec: RTE-009
#[test]
fn snapshot_without_embedding_model_id_skips_embedder_with_zero_overhead() {
    let snap = build_snapshot(None, false);
    let ctx = make_ctx(snap);

    let spy = Arc::new(SpyEmbedder::new(
        "bge-small-en-v1.5@4",
        4,
        QueryBehavior::ReturnVec(vec![1.0_f32, 0.0, 0.0, 0.0]),
    ));
    let embed_calls = Arc::clone(&spy.embed_calls);
    let query_calls = Arc::clone(&spy.embed_queries_calls);

    let svc = RouteDiscoveryService::new(
        BaselineRouter::default(),
        Some(spy),
        DiscoveryConfig::default(),
    );

    let search = poll_ready(svc.search(
        &ctx,
        SearchRequest {
            query: "find invoice".to_owned(),
            first: 2,
            ..SearchRequest::default()
        },
    ))
    .expect("BM25-only search succeeds");
    assert!(!search.abstained);
    assert!(search.warnings.is_empty());
    assert_eq!(search.hits[0].name, "findInvoice");

    let resolved =
        poll_ready(svc.resolve_detailed(&ctx, ResolveConstraints::default(), "find invoice"))
            .expect("BM25-only resolve succeeds");
    assert!(!resolved.candidates.is_empty());
    assert!(
        !resolved
            .warnings
            .iter()
            .any(|w| w == DISCOVERY_DEGRADED_WARNING)
    );
    assert_eq!(embed_calls.load(Ordering::Acquire), 0);
    assert_eq!(query_calls.load(Ordering::Acquire), 0);
}

// spec: RTE-002, RTE-008, RTE-009, INV-17
#[test]
fn inv_17_model_id_mismatch_or_missing_embedder_degrades_safely_to_bm25() {
    let snap = build_snapshot(Some("bge-small-en-v1.5@4"), true);
    let ctx = make_ctx(snap);

    // (a) Different model family or different truncated dimension must NOT invoke embedder.
    for wrong_model in ["nomic-embed-text@4", "bge-small-en-v1.5@2"] {
        let spy = Arc::new(SpyEmbedder::new(
            wrong_model,
            4,
            QueryBehavior::ReturnVec(vec![0.0_f32, 1.0, 0.0, 0.0]),
        ));
        let embed_calls = Arc::clone(&spy.embed_calls);
        let query_calls = Arc::clone(&spy.embed_queries_calls);

        let svc = RouteDiscoveryService::new(
            BaselineRouter::default(),
            Some(spy),
            DiscoveryConfig::default(),
        );

        let search = poll_ready(svc.search(
            &ctx,
            SearchRequest {
                query: "find invoice".to_owned(),
                first: 2,
                ..SearchRequest::default()
            },
        ))
        .expect("mismatched model degrades cleanly to BM25 in __search");
        assert!(!search.hits.is_empty());
        assert_eq!(search.hits[0].name, "findInvoice");
        assert!(
            search
                .warnings
                .iter()
                .any(|w| w == DISCOVERY_DEGRADED_WARNING)
        );

        let resolved =
            poll_ready(svc.resolve_detailed(&ctx, ResolveConstraints::default(), "find invoice"))
                .expect("mismatched model degrades cleanly to BM25 in gap.resolve");
        assert!(!resolved.candidates.is_empty());
        assert!(
            resolved
                .warnings
                .iter()
                .any(|w| w == DISCOVERY_DEGRADED_WARNING)
        );
        assert_eq!(
            resolved.into_core_resolution().outcome,
            DiscoveryOutcome::Degraded
        );
        assert_eq!(embed_calls.load(Ordering::Acquire), 0);
        assert_eq!(query_calls.load(Ordering::Acquire), 0);
    }

    // (b) Missing embedder (`None`) against a dense-indexed snapshot degrades cleanly to BM25.
    let svc_none = RouteDiscoveryService::baseline(DiscoveryConfig::default());
    let search_none = poll_ready(svc_none.search(
        &ctx,
        SearchRequest {
            query: "track shipment".to_owned(),
            first: 2,
            ..SearchRequest::default()
        },
    ))
    .expect("missing embedder degrades cleanly to BM25 in __search");
    assert_eq!(search_none.hits[0].name, "trackShipment");
    assert!(
        search_none
            .warnings
            .iter()
            .any(|w| w == DISCOVERY_DEGRADED_WARNING)
    );

    let core_res = poll_ready(svc_none.resolve(
        &ctx,
        DiscoveryRequest {
            intent: "track shipment".to_owned(),
            top_k: 2,
            scopes: Vec::new(),
        },
    ))
    .expect("missing embedder degrades cleanly to BM25 in DiscoveryService::resolve");
    assert_eq!(core_res.outcome, DiscoveryOutcome::Degraded);
    assert!(!core_res.candidates.is_empty());
}

// spec: RTE-008, RTE-009, INV-17
#[test]
fn inv_17_embedder_error_nan_inf_and_wrong_dim_degrade_safely_to_bm25() {
    let snap = build_snapshot(Some("openai-text-embedding-3-small@4"), true);
    let ctx = make_ctx(snap);

    let cases: &[(&str, usize, QueryBehavior)] = &[
        ("upstream_error", 4, QueryBehavior::FailUpstream),
        (
            "nan_vector",
            4,
            QueryBehavior::ReturnVec(vec![f32::NAN, 0.0, 0.0, 0.0]),
        ),
        (
            "inf_vector",
            4,
            QueryBehavior::ReturnVec(vec![f32::INFINITY, 0.0, 0.0, 0.0]),
        ),
        (
            "wrong_vector_len",
            4,
            QueryBehavior::ReturnVec(vec![1.0_f32, 0.0]),
        ),
        ("empty_batch", 4, QueryBehavior::ReturnBatch(Vec::new())),
        (
            "oversized_batch",
            4,
            QueryBehavior::ReturnBatch(vec![
                vec![1.0_f32, 0.0, 0.0, 0.0],
                vec![0.0_f32, 1.0, 0.0, 0.0],
            ]),
        ),
        (
            "snapshot_dim_mismatch",
            8,
            QueryBehavior::ReturnVec(vec![1.0_f32; 8]),
        ),
    ];

    for (label, dim, behavior) in cases {
        let cloned_behavior = match behavior {
            QueryBehavior::ReturnVec(v) => QueryBehavior::ReturnVec(v.clone()),
            QueryBehavior::ReturnBatch(b) => QueryBehavior::ReturnBatch(b.clone()),
            QueryBehavior::FailUpstream => QueryBehavior::FailUpstream,
        };
        let spy = Arc::new(SpyEmbedder::new(
            "openai-text-embedding-3-small@4",
            *dim,
            cloned_behavior,
        ));
        let svc = RouteDiscoveryService::new(
            BaselineRouter::default(),
            Some(spy),
            DiscoveryConfig::default(),
        );

        let search = poll_ready(svc.search(
            &ctx,
            SearchRequest {
                query: "find invoice".to_owned(),
                first: 2,
                ..SearchRequest::default()
            },
        ))
        .unwrap_or_else(|e| panic!("case `{label}` search must degrade to BM25, got {e:?}"));
        assert!(
            !search.hits.is_empty(),
            "case `{label}` must return BM25 hits"
        );
        assert_eq!(search.hits[0].name, "findInvoice");
        assert!(
            search
                .warnings
                .iter()
                .any(|w| w == DISCOVERY_DEGRADED_WARNING),
            "case `{label}` must emit GAP_DISCOVERY_DEGRADED on __search, got {:?}",
            search.warnings
        );

        let resolved =
            poll_ready(svc.resolve_detailed(&ctx, ResolveConstraints::default(), "find invoice"))
                .unwrap_or_else(|e| {
                    panic!("case `{label}` resolve must degrade to BM25, got {e:?}")
                });
        assert!(
            !resolved.candidates.is_empty(),
            "case `{label}` must return BM25 candidates"
        );
        assert!(
            resolved
                .warnings
                .iter()
                .any(|w| w == DISCOVERY_DEGRADED_WARNING),
            "case `{label}` must emit GAP_DISCOVERY_DEGRADED on gap.resolve, got {:?}",
            resolved.warnings
        );
        assert_eq!(
            resolved.into_core_resolution().outcome,
            DiscoveryOutcome::Degraded,
            "case `{label}` must report DiscoveryOutcome::Degraded"
        );
    }

    // Even when BM25 produces zero hits after embedding failure, `GAP_DISCOVERY_DEGRADED` is
    // preserved alongside `Abstained(NoMatch)`.
    let spy_fail = Arc::new(SpyEmbedder::new(
        "openai-text-embedding-3-small@4",
        4,
        QueryBehavior::FailUpstream,
    ));
    let svc_fail = RouteDiscoveryService::new(
        BaselineRouter::default(),
        Some(spy_fail),
        DiscoveryConfig::default(),
    );
    let no_match = poll_ready(svc_fail.resolve_detailed(
        &ctx,
        ResolveConstraints::default(),
        "xylophone quantum flux",
    ))
    .expect("abstained degraded resolve succeeds");
    assert_eq!(no_match.outcome, DiscoveryOutcome::Abstained);
    assert!(
        no_match
            .warnings
            .iter()
            .any(|w| w == DISCOVERY_DEGRADED_WARNING)
    );
}
