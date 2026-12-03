pub(super) use std::path::PathBuf;
pub(super) use std::sync::Mutex;
pub(super) use std::sync::atomic::{AtomicU64, Ordering};

pub(super) use axum::http::header::{CONTENT_TYPE, LOCATION};
pub(super) use axum::http::{HeaderMap, HeaderValue, StatusCode};
pub(super) use futures_util::StreamExt;
pub(super) use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
pub(super) use gap_proto::ngc::v1::{
    Cmp, Expr, MutateRequest, OrderBy, Page, VariableSet, expr, query_response,
};
pub(super) use serde_json::{Value, json};
pub(super) use tokio::time::Instant;

pub(super) use super::*;
pub(super) use crate::auth::StaticCredentialSource;
pub(super) use crate::extract::extract_operations;
pub(super) use crate::fixture::{FIXTURE_BLOB_COUNT, FIXTURE_CUSTOMER_COUNT, FixtureService};
pub(super) use crate::upstream::UpstreamResponse;

pub(super) fn shop_bytes() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/openapi/shop.openapi.json");
    std::fs::read(path).expect("read shop.openapi.json")
}

pub(super) fn scope_in(dur: Duration) -> CallScope {
    let mut s = CallScope::for_test(Instant::now() + dur);
    s.tenant_id = "tenant-alpha".to_owned();
    s.request_id = "req-test-1".to_owned();
    s
}

pub(super) fn json_struct(val: &Value) -> prost_types::Struct {
    json_map_to_prost_struct(val.as_object().expect("json object"))
}

pub(super) async fn collect_stream(
    mut stream: BoxStream<QueryResponse>,
) -> Result<(Vec<RowSetChunk>, Complete), NgcErrorInfo> {
    let mut chunks = Vec::new();
    let mut complete = None;
    while let Some(item) = stream.next().await {
        let resp = item?;
        match resp.chunk {
            Some(query_response::Chunk::Rows(r)) => chunks.push(r),
            Some(query_response::Chunk::Complete(c)) => complete = Some(c),
            None => panic!("QueryResponse missing chunk"),
        }
    }
    Ok((chunks, complete.expect("stream must end with Complete")))
}

pub(super) struct LogCollector {
    next_id: AtomicU64,
    events: Arc<Mutex<Vec<String>>>,
}

pub(super) struct FieldVisitor(String);

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl tracing::Subscriber for LogCollector {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut v = FieldVisitor(String::new());
        span.values().record(&mut v);
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(v.0);
        tracing::span::Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut v = FieldVisitor(String::new());
        values.record(&mut v);
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(v.0);
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut v = FieldVisitor(String::new());
        event.record(&mut v);
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(v.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

mod core_tests;
mod mutate_and_foreach_tests;
mod pagination_tests;
mod retry_and_auth_tests;
