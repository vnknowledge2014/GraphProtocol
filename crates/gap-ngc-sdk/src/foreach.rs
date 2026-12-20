//! Unified `foreach` producer and consumer contract (`NGC-015`, `NGC-020`, `NGC-025`, `NGC-026`,
//! `NGC-027`, `NGC-096`, `CMP-050`, `FED-007`, `INV-18`, `ADR-035`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use futures_util::future::Either;
use futures_util::stream::{self, Stream, StreamExt};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_proto::ngc::v1::{Complete, QueryResponse, RowSetChunk, VariableSet, query_response};
use prost::Message as _;
use thiserror::Error;
use tokio::time::{Instant, Sleep, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::connector::{BoxStream, CallScope, NgcResult};
use crate::error::{MAX_PROTO_STRUCT_DEPTH, ngc_error_from_proto, ngc_error_to_proto};

/// Default maximum number of rows packed into a single [`RowSetChunk`] (`NGC-020`).
pub const DEFAULT_MAX_ROWS_PER_CHUNK: usize = 256;

/// Default maximum total rows buffered by a single [`ForeachCollector`] (`NGC-020`).
pub const DEFAULT_COLLECTOR_MAX_ROWS: u64 = 100_000;

/// Default maximum cumulative encoded row bytes buffered by a single [`ForeachCollector`] (`NGC-027`).
pub const DEFAULT_COLLECTOR_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum integer magnitude represented without precision loss in IEEE-754 `f64` (`2^53`).
const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;

/// Returns the exact protobuf wire-encoded byte length of a row [`prost_types::Struct`] (`NGC-027`).
#[must_use]
pub fn encoded_row_bytes(row: &prost_types::Struct) -> u64 {
    u64::try_from(row.encoded_len()).unwrap_or(u64::MAX)
}

/// Enforces the single `NGC-027` `max_response_bytes` cap on a row vector (`0` = unbounded).
///
/// Retains the longest prefix whose cumulative [`encoded_row_bytes`] does not exceed
/// `max_response_bytes` and returns `true` if any row was cut.
#[must_use]
pub fn truncate_rows_to_byte_cap(
    rows: &mut Vec<prost_types::Struct>,
    max_response_bytes: u64,
) -> bool {
    if max_response_bytes == 0 || rows.is_empty() {
        return false;
    }
    let mut acc_bytes: u64 = 0;
    for (keep_count, row) in rows.iter().enumerate() {
        let row_bytes = encoded_row_bytes(row);
        if acc_bytes.saturating_add(row_bytes) > max_response_bytes {
            rows.truncate(keep_count);
            return true;
        }
        acc_bytes = acc_bytes.saturating_add(row_bytes);
    }
    false
}

/// Per-slot rows returned by a `foreach` batch producer, carrying an explicit `truncated` flag so
/// connectors never need `Arc<AtomicBool>` side channels (`NGC-020`, `NGC-027`, `NGC-096`, `ADR-035`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SlotRows {
    /// Rows produced for this distinct variable set in upstream order.
    pub rows: Vec<prost_types::Struct>,
    /// `true` if this slot's rows were truncated by an upstream cap (e.g., SQL `row_cap`,
    /// OpenAPI `limit.maximum` without offset pagination, or item-level byte cap).
    pub truncated: bool,
}

impl SlotRows {
    /// Creates an untruncated [`SlotRows`].
    #[must_use]
    pub const fn new(rows: Vec<prost_types::Struct>) -> Self {
        Self {
            rows,
            truncated: false,
        }
    }

    /// Creates a truncated [`SlotRows`] (`truncated = true`).
    #[must_use]
    pub const fn truncated(rows: Vec<prost_types::Struct>) -> Self {
        Self {
            rows,
            truncated: true,
        }
    }

    /// Creates a [`SlotRows`] with an explicit `truncated` flag.
    #[must_use]
    pub const fn with_truncated(rows: Vec<prost_types::Struct>, truncated: bool) -> Self {
        Self { rows, truncated }
    }

    /// Creates an empty, untruncated [`SlotRows`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rows: Vec::new(),
            truncated: false,
        }
    }
}

impl From<Vec<prost_types::Struct>> for SlotRows {
    fn from(rows: Vec<prost_types::Struct>) -> Self {
        Self::new(rows)
    }
}

/// Policy controlling how [`partition_by_key`] handles per-slot row caps and upstream truncation
/// (`NGC-020`, `NGC-027`, `CMP-050`, `ADR-035`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PartitionOptions {
    /// Optional per-slot row cap. Slots exceeding `cap` are truncated to `cap` with
    /// `SlotRows::truncated = true`.
    pub per_slot_cap: Option<usize>,
    /// `true` when the upstream batch call hit a fetch/page/limit cap before draining every row.
    pub upstream_truncated: bool,
    /// When `true` alongside `upstream_truncated = true`, `per_slot_cap = Some(cap)`, and more
    /// than one distinct key in the batch, any slot with fewer than `cap` rows fails with
    /// `RESOURCE_EXHAUSTED` instead of returning a potentially false-empty trailing slot (`CMP-050`).
    pub fail_unverified_trailing_slots: bool,
}

/// Deterministically partitions a flat batch of upstream `rows` across `keys` into per-slot
/// [`SlotRows`] without silently dropping rows (`NGC-020`, `NGC-027`, `NGC-096`, `CMP-050`, `ADR-035`).
///
/// - Output length always equals `keys.len()`, aligned 1:1 with `keys`.
/// - Rows within each slot preserve upstream arrival order.
/// - Duplicate keys in `keys` receive identical row slices.
/// - Excess rows past `opts.per_slot_cap` are never silently dropped: the slot is truncated to
///   `cap` with `SlotRows::truncated = true`.
/// - When `opts.upstream_truncated` is `true`, slots either report `SlotRows::truncated = true`
///   or (when `opts.fail_unverified_trailing_slots` is enabled with `per_slot_cap` and `> 1`
///   distinct key) fail unverified trailing slots with `RESOURCE_EXHAUSTED`.
pub fn partition_by_key<K, Row, FK, FM>(
    keys: &[K],
    rows: Vec<Row>,
    row_key: FK,
    mut to_struct: FM,
    opts: PartitionOptions,
) -> Vec<NgcResult<SlotRows>>
where
    K: Ord,
    FK: Fn(&Row) -> Option<K>,
    FM: FnMut(Row) -> prost_types::Struct,
{
    if keys.is_empty() {
        return Vec::new();
    }

    let mut key_to_bucket: BTreeMap<&K, usize> = BTreeMap::new();
    let mut slot_bucket_idx: Vec<usize> = Vec::with_capacity(keys.len());
    let mut bucket_refcounts: Vec<usize> = Vec::new();

    for key in keys {
        if let Some(&bucket_idx) = key_to_bucket.get(key) {
            slot_bucket_idx.push(bucket_idx);
            bucket_refcounts[bucket_idx] = bucket_refcounts[bucket_idx].saturating_add(1);
        } else {
            let bucket_idx = bucket_refcounts.len();
            key_to_bucket.insert(key, bucket_idx);
            slot_bucket_idx.push(bucket_idx);
            bucket_refcounts.push(1);
        }
    }

    let distinct_key_count = bucket_refcounts.len();
    let mut buckets: Vec<Vec<prost_types::Struct>> = vec![Vec::new(); distinct_key_count];

    for row in rows {
        if let Some(k) = row_key(&row)
            && let Some(&bucket_idx) = key_to_bucket.get(&k)
        {
            buckets[bucket_idx].push(to_struct(row));
        }
    }

    let mut out = Vec::with_capacity(keys.len());
    for bucket_idx in slot_bucket_idx {
        let remaining_refs = bucket_refcounts[bucket_idx];
        bucket_refcounts[bucket_idx] = remaining_refs.saturating_sub(1);
        let mut matched = if remaining_refs <= 1 {
            std::mem::take(&mut buckets[bucket_idx])
        } else {
            buckets[bucket_idx].clone()
        };

        if let Some(cap) = opts.per_slot_cap
            && matched.len() > cap
        {
            matched.truncate(cap);
            out.push(Ok(SlotRows::truncated(matched)));
        } else if opts.upstream_truncated
            && opts.fail_unverified_trailing_slots
            && distinct_key_count > 1
            && opts.per_slot_cap.is_some_and(|cap| matched.len() < cap)
        {
            out.push(Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                "foreach batch exceeded total row_cap bound before all keys could be verified",
            )));
        } else {
            out.push(Ok(SlotRows::with_truncated(
                matched,
                opts.upstream_truncated,
            )));
        }
    }
    out
}

/// Canonical JSON/protobuf key supporting exact integer/float equality (`1 == 1.0`, `-0.0 == 0`)
/// and lexicographically sorted object keys (`NGC-096` (b), `ADR-035`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanonicalKey {
    /// JSON `null` or unset protobuf `Value`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer (including integer-valued floats in `[-2^53, 2^53]` and `-0.0`).
    Int(i64),
    /// Unsigned 64-bit integer strictly greater than `i64::MAX`.
    Uint(u64),
    /// Non-integer or out-of-range IEEE-754 `f64` bit pattern (`-0.0` normalized to `Int(0)`,
    /// `NaN` canonicalized to `f64::NAN.to_bits()`).
    FloatBits(u64),
    /// UTF-8 string value.
    String(String),
    /// Ordered array of canonical values.
    Array(Vec<CanonicalKey>),
    /// Lexicographically sorted object map.
    Object(BTreeMap<String, CanonicalKey>),
}

impl CanonicalKey {
    fn from_f64(n: f64) -> Self {
        if n == 0.0 {
            return Self::Int(0);
        }
        if n.is_nan() {
            return Self::FloatBits(f64::NAN.to_bits());
        }
        if n.is_finite()
            && n.fract() == 0.0
            && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&n)
        {
            #[allow(clippy::cast_possible_truncation)]
            return Self::Int(n as i64);
        }
        Self::FloatBits(n.to_bits())
    }

    /// Canonicalizes a [`prost_types::Value`] (depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
    #[must_use]
    pub fn from_prost_value(val: &prost_types::Value) -> Self {
        Self::from_prost_value_depth(val, 0)
    }

    fn from_prost_value_depth(val: &prost_types::Value, depth: usize) -> Self {
        if depth > MAX_PROTO_STRUCT_DEPTH {
            return Self::Null;
        }
        match &val.kind {
            None | Some(prost_types::value::Kind::NullValue(_)) => Self::Null,
            Some(prost_types::value::Kind::BoolValue(b)) => Self::Bool(*b),
            Some(prost_types::value::Kind::NumberValue(n)) => Self::from_f64(*n),
            Some(prost_types::value::Kind::StringValue(s)) => Self::String(s.clone()),
            Some(prost_types::value::Kind::ListValue(list)) => Self::Array(
                list.values
                    .iter()
                    .map(|v| Self::from_prost_value_depth(v, depth + 1))
                    .collect(),
            ),
            Some(prost_types::value::Kind::StructValue(st)) => {
                Self::from_prost_struct_depth(Some(st), depth + 1)
            }
        }
    }

    /// Canonicalizes an optional [`prost_types::Struct`] (`None` normalizes identically to `{}`,
    /// depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
    #[must_use]
    pub fn from_prost_struct(st: Option<&prost_types::Struct>) -> Self {
        Self::from_prost_struct_depth(st, 0)
    }

    fn from_prost_struct_depth(st: Option<&prost_types::Struct>, depth: usize) -> Self {
        if depth > MAX_PROTO_STRUCT_DEPTH {
            return Self::Null;
        }
        let mut map = BTreeMap::new();
        if let Some(s) = st {
            for (k, v) in &s.fields {
                map.insert(k.clone(), Self::from_prost_value_depth(v, depth + 1));
            }
        }
        Self::Object(map)
    }

    /// Strictly canonicalizes an optional [`prost_types::Struct`], rejecting nesting beyond
    /// [`MAX_PROTO_STRUCT_DEPTH`] with `INVALID_ARGUMENT`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::InvalidArgument`] if nesting exceeds [`MAX_PROTO_STRUCT_DEPTH`].
    pub fn try_from_prost_struct(st: Option<&prost_types::Struct>) -> NgcResult<Self> {
        Self::try_from_prost_struct_depth(st, 0)
    }

    fn try_from_prost_value_depth(val: &prost_types::Value, depth: usize) -> NgcResult<Self> {
        if depth > MAX_PROTO_STRUCT_DEPTH {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach variable nesting exceeds maximum depth",
            ));
        }
        match &val.kind {
            None | Some(prost_types::value::Kind::NullValue(_)) => Ok(Self::Null),
            Some(prost_types::value::Kind::BoolValue(b)) => Ok(Self::Bool(*b)),
            Some(prost_types::value::Kind::NumberValue(n)) => Ok(Self::from_f64(*n)),
            Some(prost_types::value::Kind::StringValue(s)) => Ok(Self::String(s.clone())),
            Some(prost_types::value::Kind::ListValue(list)) => {
                let mut items = Vec::with_capacity(list.values.len());
                for item in &list.values {
                    items.push(Self::try_from_prost_value_depth(item, depth + 1)?);
                }
                Ok(Self::Array(items))
            }
            Some(prost_types::value::Kind::StructValue(st)) => {
                Self::try_from_prost_struct_depth(Some(st), depth + 1)
            }
        }
    }

    fn try_from_prost_struct_depth(
        st: Option<&prost_types::Struct>,
        depth: usize,
    ) -> NgcResult<Self> {
        if depth > MAX_PROTO_STRUCT_DEPTH {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach variable nesting exceeds maximum depth",
            ));
        }
        let mut map = BTreeMap::new();
        if let Some(s) = st {
            for (k, v) in &s.fields {
                map.insert(k.clone(), Self::try_from_prost_value_depth(v, depth + 1)?);
            }
        }
        Ok(Self::Object(map))
    }

    /// Canonicalizes a [`serde_json::Value`] with exact integer equality (`1 == 1.0`, `-0.0 == 0`,
    /// depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
    #[must_use]
    pub fn from_json_value(val: &serde_json::Value) -> Self {
        Self::from_json_value_depth(val, 0)
    }

    fn from_json_value_depth(val: &serde_json::Value, depth: usize) -> Self {
        if depth > MAX_PROTO_STRUCT_DEPTH {
            return Self::Null;
        }
        match val {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = num.as_u64() {
                    i64::try_from(u).map_or(Self::Uint(u), Self::Int)
                } else if let Some(f) = num.as_f64() {
                    Self::from_f64(f)
                } else {
                    Self::String(num.to_string())
                }
            }
            serde_json::Value::String(s) => Self::String(s.clone()),
            serde_json::Value::Array(arr) => Self::Array(
                arr.iter()
                    .map(|v| Self::from_json_value_depth(v, depth + 1))
                    .collect(),
            ),
            serde_json::Value::Object(map) => {
                let mut sorted = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.clone(), Self::from_json_value_depth(v, depth + 1));
                }
                Self::Object(sorted)
            }
        }
    }
}

/// Configuration for [`foreach`] (`NGC-096`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeachConfig {
    /// Maximum distinct variable sets per upstream batch (`>= 1`; `0` is rejected per `NGC-015` / `NGC-096` (c)).
    pub max_batch_size: usize,
    /// Maximum upstream batch calls executing concurrently (`>= 1`; `NGC-096` (c)).
    pub max_in_flight: usize,
    /// Maximum rows carried in a single emitted [`RowSetChunk`] (`>= 1`).
    pub max_rows_per_chunk: usize,
}

impl ForeachConfig {
    /// Creates a [`ForeachConfig`] with [`DEFAULT_MAX_ROWS_PER_CHUNK`].
    #[must_use]
    pub const fn new(max_batch_size: usize, max_in_flight: usize) -> Self {
        Self {
            max_batch_size,
            max_in_flight,
            max_rows_per_chunk: DEFAULT_MAX_ROWS_PER_CHUNK,
        }
    }

    /// Overrides `max_rows_per_chunk` (clamped to `>= 1`).
    #[must_use]
    pub const fn with_max_rows_per_chunk(mut self, max_rows_per_chunk: usize) -> Self {
        self.max_rows_per_chunk = if max_rows_per_chunk == 0 {
            1
        } else {
            max_rows_per_chunk
        };
        self
    }
}

/// Shared atomic reader for the number of upstream batch invocations made by a [`ForeachRun`] (`NGC-026`, `NGC-096` (f)).
#[derive(Debug, Clone)]
pub struct UpstreamCallsHandle {
    counter: Arc<AtomicU32>,
}

impl UpstreamCallsHandle {
    /// Returns the number of upstream calls actually started so far.
    #[must_use]
    pub fn get(&self) -> u32 {
        self.counter.load(Ordering::Acquire)
    }
}

/// Running `foreach` evaluation exposing its [`RowSetChunk`] stream, honest `upstream_calls`
/// counter, per-slot truncation state, and canonical `NGC-027` bounded stream conversion (`NGC-096`, `ADR-035`).
pub struct ForeachRun {
    stream: BoxStream<RowSetChunk>,
    upstream_calls: UpstreamCallsHandle,
    slot_truncated: Arc<AtomicBool>,
    started: Instant,
}

impl std::fmt::Debug for ForeachRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForeachRun")
            .field("upstream_calls", &self.upstream_calls())
            .field("slot_truncated", &self.is_truncated())
            .finish_non_exhaustive()
    }
}

impl ForeachRun {
    /// Mutable borrow of the [`RowSetChunk`] stream.
    pub fn stream_mut(&mut self) -> &mut BoxStream<RowSetChunk> {
        &mut self.stream
    }

    /// Number of upstream batch calls actually made (`NGC-026`, `NGC-096` (f)).
    #[must_use]
    pub fn upstream_calls(&self) -> u32 {
        self.upstream_calls.get()
    }

    /// Returns `true` if any completed batch slot reported [`SlotRows::truncated`].
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.slot_truncated.load(Ordering::Acquire)
    }

    /// Overrides the `upstream_calls` counter reported in the terminal [`Complete`] frame when a
    /// connector tracks exact upstream attempts or multi-request sub-batches itself (`NGC-026`).
    #[must_use]
    pub fn with_upstream_calls(mut self, calls: Arc<AtomicU32>) -> Self {
        self.upstream_calls = UpstreamCallsHandle { counter: calls };
        self
    }

    /// Splits [`ForeachRun`] into its [`RowSetChunk`] stream and an [`UpstreamCallsHandle`].
    pub fn into_parts(self) -> (BoxStream<RowSetChunk>, UpstreamCallsHandle) {
        (self.stream, self.upstream_calls)
    }

    /// Converts [`ForeachRun`] into a full [`QueryResponse`] stream without an additional byte cap,
    /// still honoring per-slot [`SlotRows::truncated`] (`NGC-020`, `NGC-026`).
    pub fn into_query_stream(self) -> BoxStream<QueryResponse> {
        self.into_bounded_query_stream(0)
    }

    /// Converts [`ForeachRun`] into a [`QueryResponse`] stream enforcing the single `NGC-027`
    /// `max_response_bytes` cap (`0` = unbounded) and emitting the canonical terminal [`Complete`]
    /// frame (`NGC-020`, `NGC-026`, `NGC-027`, `ADR-035`).
    ///
    /// When the byte cap is reached mid-stream, excess rows are stripped while every remaining
    /// `foreach_index` still emits its closing `last_for_index = true` chunk (and any per-index
    /// error chunk is preserved untouched) before the final `Complete { truncated: true, .. }`.
    pub fn into_bounded_query_stream(self, max_response_bytes: u64) -> BoxStream<QueryResponse> {
        struct BoundedStreamState {
            chunk_stream: BoxStream<RowSetChunk>,
            calls_handle: UpstreamCallsHandle,
            slot_truncated: Arc<AtomicBool>,
            max_response_bytes: u64,
            acc_bytes: u64,
            byte_truncated: bool,
            rows_total: u64,
            started: Instant,
            finished: bool,
        }

        let init = BoundedStreamState {
            chunk_stream: self.stream,
            calls_handle: self.upstream_calls,
            slot_truncated: self.slot_truncated,
            max_response_bytes,
            acc_bytes: 0,
            byte_truncated: false,
            rows_total: 0,
            started: self.started,
            finished: false,
        };

        Box::pin(stream::unfold(init, |mut st| async move {
            if st.finished {
                return None;
            }
            loop {
                match st.chunk_stream.next().await {
                    Some(Ok(mut row_chunk)) => {
                        if row_chunk.error.is_none() {
                            if st.byte_truncated {
                                row_chunk.rows.clear();
                                if !row_chunk.last_for_index {
                                    continue;
                                }
                            } else if st.max_response_bytes > 0 && !row_chunk.rows.is_empty() {
                                let mut keep_count: usize = 0;
                                for row in &row_chunk.rows {
                                    let row_bytes = encoded_row_bytes(row);
                                    if st.acc_bytes.saturating_add(row_bytes)
                                        > st.max_response_bytes
                                    {
                                        st.byte_truncated = true;
                                        break;
                                    }
                                    st.acc_bytes = st.acc_bytes.saturating_add(row_bytes);
                                    keep_count += 1;
                                }
                                if st.byte_truncated {
                                    row_chunk.rows.truncate(keep_count);
                                    if !row_chunk.last_for_index && row_chunk.rows.is_empty() {
                                        continue;
                                    }
                                }
                            }
                            st.rows_total = st.rows_total.saturating_add(
                                u64::try_from(row_chunk.rows.len()).unwrap_or(u64::MAX),
                            );
                        }
                        let resp = QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(row_chunk)),
                        };
                        return Some((Ok(resp), st));
                    }
                    Some(Err(err)) => {
                        st.finished = true;
                        return Some((Err(err), st));
                    }
                    None => {
                        st.finished = true;
                        let truncated =
                            st.byte_truncated || st.slot_truncated.load(Ordering::Acquire);
                        let latency_us =
                            u32::try_from(st.started.elapsed().as_micros()).unwrap_or(u32::MAX);
                        let complete = QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                next_cursor: String::new(),
                                truncated,
                                rows_total: st.rows_total,
                                upstream_calls: st.calls_handle.get(),
                                latency_us,
                            })),
                        };
                        return Some((Ok(complete), st));
                    }
                }
            }
        }))
    }
}

#[derive(Clone)]
struct DistinctGroup {
    values: prost_types::Struct,
    indices: Vec<u32>,
}

struct PlannedBatch {
    groups: Vec<DistinctGroup>,
}

fn emit_rows_for_index(
    index: u32,
    rows: &[prost_types::Struct],
    max_rows_per_chunk: usize,
    out: &mut Vec<RowSetChunk>,
) {
    let step = max_rows_per_chunk.max(1);
    if rows.is_empty() {
        out.push(RowSetChunk {
            foreach_index: index,
            rows: Vec::new(),
            last_for_index: true,
            error: None,
        });
        return;
    }

    let total_slices = rows.len().div_ceil(step);
    for (slice_idx, slice) in rows.chunks(step).enumerate() {
        let is_last = slice_idx + 1 == total_slices;
        out.push(RowSetChunk {
            foreach_index: index,
            rows: slice.to_vec(),
            last_for_index: is_last,
            error: None,
        });
    }
}

fn emit_error_for_index(index: u32, err: &NgcErrorInfo, out: &mut Vec<RowSetChunk>) {
    out.push(RowSetChunk {
        foreach_index: index,
        rows: Vec::new(),
        last_for_index: true,
        error: Some(ngc_error_to_proto(err)),
    });
}

fn build_batch_chunks<R: Into<SlotRows>>(
    groups: &[DistinctGroup],
    batch_outcome: NgcResult<Vec<NgcResult<R>>>,
    max_rows_per_chunk: usize,
    slot_truncated: &AtomicBool,
) -> Vec<RowSetChunk> {
    let mut chunks = Vec::new();
    match batch_outcome {
        Err(batch_err) => {
            for group in groups {
                for &idx in &group.indices {
                    emit_error_for_index(idx, &batch_err, &mut chunks);
                }
            }
        }
        Ok(elem_results) => {
            if elem_results.len() != groups.len() {
                let mismatch = NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    format!(
                        "foreach upstream returned {} results for batch of {} distinct variable sets",
                        elem_results.len(),
                        groups.len()
                    ),
                );
                for group in groups {
                    for &idx in &group.indices {
                        emit_error_for_index(idx, &mismatch, &mut chunks);
                    }
                }
            } else {
                for (group, elem_res) in groups.iter().zip(elem_results) {
                    match elem_res {
                        Ok(raw_slot) => {
                            let slot: SlotRows = raw_slot.into();
                            if slot.truncated {
                                slot_truncated.store(true, Ordering::Release);
                            }
                            for &idx in &group.indices {
                                emit_rows_for_index(
                                    idx,
                                    &slot.rows,
                                    max_rows_per_chunk,
                                    &mut chunks,
                                );
                            }
                        }
                        Err(elem_err) => {
                            for &idx in &group.indices {
                                emit_error_for_index(idx, &elem_err, &mut chunks);
                            }
                        }
                    }
                }
            }
        }
    }
    chunks
}

/// Evaluates `sets` in deduplicated, concurrency-bounded batches against `upstream` (`NGC-096`, `ADR-035`).
///
/// The `upstream` closure returns per-slot results convertible into [`SlotRows`] (both
/// [`SlotRows`] directly and plain `Vec<prost_types::Struct>` are accepted).
///
/// # Errors
///
/// Synchronously returns `INVALID_ARGUMENT` if `cfg.max_batch_size == 0`, `cfg.max_in_flight == 0`,
/// or `sets` contains duplicate `VariableSet.index` values (`NGC-096` (a), (c)).
pub fn foreach<F, Fut, R>(
    sets: Vec<VariableSet>,
    cfg: ForeachConfig,
    scope: &CallScope,
    mut upstream: F,
) -> NgcResult<ForeachRun>
where
    R: Into<SlotRows>,
    F: FnMut(Vec<prost_types::Struct>) -> Fut + Send + 'static,
    Fut: Future<Output = NgcResult<Vec<NgcResult<R>>>> + Send + 'static,
{
    if cfg.max_batch_size == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach max_batch_size must be >= 1 (0 means foreach unsupported, NGC-015)",
        ));
    }
    if cfg.max_in_flight == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach max_in_flight must be >= 1",
        ));
    }

    let started = Instant::now();
    let mut seen_indices = BTreeSet::new();
    let mut distinct_by_key: BTreeMap<CanonicalKey, usize> = BTreeMap::new();
    let mut distinct_groups: Vec<DistinctGroup> = Vec::new();

    for vs in sets {
        if !seen_indices.insert(vs.index) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("duplicate foreach VariableSet.index {}", vs.index),
            ));
        }

        let canon = CanonicalKey::try_from_prost_struct(vs.values.as_ref())?;
        if let Some(&group_pos) = distinct_by_key.get(&canon) {
            distinct_groups[group_pos].indices.push(vs.index);
        } else {
            let group_pos = distinct_groups.len();
            distinct_by_key.insert(canon, group_pos);
            distinct_groups.push(DistinctGroup {
                values: vs.values.unwrap_or_default(),
                indices: vec![vs.index],
            });
        }
    }

    let counter = Arc::new(AtomicU32::new(0));
    let handle = UpstreamCallsHandle {
        counter: Arc::clone(&counter),
    };
    let slot_truncated = Arc::new(AtomicBool::new(false));

    if distinct_groups.is_empty() {
        return Ok(ForeachRun {
            stream: Box::pin(stream::empty()),
            upstream_calls: handle,
            slot_truncated,
            started,
        });
    }

    let batches: Vec<PlannedBatch> = distinct_groups
        .chunks(cfg.max_batch_size)
        .map(|slice| PlannedBatch {
            groups: slice.to_vec(),
        })
        .collect();

    let cancel = scope.cancel.clone();
    let cancel_for_map = cancel.clone();
    let deadline = scope.deadline;
    let max_rows_per_chunk = cfg.max_rows_per_chunk.max(1);
    let slot_truncated_for_batches = Arc::clone(&slot_truncated);

    let batch_stream: Pin<Box<dyn Stream<Item = Vec<RowSetChunk>> + Send>> = Box::pin(
        stream::iter(batches)
            .map(move |planned| {
                if cancel_for_map.is_cancelled() || Instant::now() >= deadline {
                    Either::Right(ready(Vec::new()))
                } else {
                    counter.fetch_add(1, Ordering::AcqRel);
                    let inputs: Vec<prost_types::Struct> =
                        planned.groups.iter().map(|g| g.values.clone()).collect();
                    let fut = upstream(inputs);
                    let groups = planned.groups;
                    let slot_trunc = Arc::clone(&slot_truncated_for_batches);
                    Either::Left(async move {
                        let outcome = fut.await;
                        build_batch_chunks(&groups, outcome, max_rows_per_chunk, &slot_trunc)
                    })
                }
            })
            .buffer_unordered(cfg.max_in_flight),
    );

    struct UnfoldState {
        in_flight: Option<Pin<Box<dyn Stream<Item = Vec<RowSetChunk>> + Send>>>,
        pending: VecDeque<NgcResult<RowSetChunk>>,
        cancel: CancellationToken,
        deadline: Instant,
        deadline_sleep: Pin<Box<Sleep>>,
        done: bool,
    }

    let state = UnfoldState {
        in_flight: Some(batch_stream),
        pending: VecDeque::new(),
        cancel,
        deadline,
        deadline_sleep: Box::pin(sleep_until(deadline)),
        done: false,
    };

    let chunk_stream: BoxStream<RowSetChunk> =
        Box::pin(stream::unfold(state, |mut st| async move {
            if st.done {
                return None;
            }
            if st.cancel.is_cancelled() {
                st.done = true;
                st.in_flight = None;
                st.pending.clear();
                return Some((
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::Cancelled,
                        "foreach cancelled",
                    )),
                    st,
                ));
            }
            if Instant::now() >= st.deadline {
                st.done = true;
                st.in_flight = None;
                st.pending.clear();
                return Some((
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::DeadlineExceeded,
                        "foreach deadline exceeded",
                    )),
                    st,
                ));
            }

            if let Some(item) = st.pending.pop_front() {
                return Some((item, st));
            }

            loop {
                let batch_s = st.in_flight.as_mut()?;

                let next_batch = tokio::select! {
                    biased;
                    () = st.cancel.cancelled() => {
                        st.done = true;
                        st.in_flight = None;
                        return Some((
                            Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "foreach cancelled")),
                            st,
                        ));
                    }
                    () = st.deadline_sleep.as_mut() => {
                        st.done = true;
                        st.in_flight = None;
                        return Some((
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::DeadlineExceeded,
                                "foreach deadline exceeded",
                            )),
                            st,
                        ));
                    }
                    maybe_chunks = batch_s.next() => maybe_chunks,
                };

                match next_batch {
                    Some(chunks) => {
                        for ch in chunks {
                            st.pending.push_back(Ok(ch));
                        }
                        if let Some(first) = st.pending.pop_front() {
                            return Some((first, st));
                        }
                    }
                    None => {
                        return None;
                    }
                }
            }
        }));

    Ok(ForeachRun {
        stream: chunk_stream,
        upstream_calls: handle,
        slot_truncated,
        started,
    })
}

/// Protocol violation detected while consuming a `foreach` [`QueryResponse`] stream
/// (`NGC-020`, `NGC-096`, `FED-007`, `ADR-035`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForeachProtocolError {
    /// A [`RowSetChunk`] carried a `foreach_index` outside the expected index set.
    #[error("foreach protocol violation: unknown foreach_index {index}")]
    UnknownIndex {
        /// Unexpected `foreach_index` reported by the producer.
        index: u32,
    },
    /// A [`RowSetChunk`] with `last_for_index = true` arrived for an already-closed index.
    #[error("foreach protocol violation: duplicate closing chunk for foreach_index {index}")]
    DoubleClose {
        /// `foreach_index` closed more than once.
        index: u32,
    },
    /// A [`RowSetChunk`] arrived for an index that had already received `last_for_index = true`.
    #[error("foreach protocol violation: chunk arrived after close for foreach_index {index}")]
    RowAfterClose {
        /// `foreach_index` that received data after closing.
        index: u32,
    },
    /// A [`RowSetChunk`] carried `error = Some(..)` without setting `last_for_index = true` (`NGC-020`).
    #[error("foreach protocol violation: error on non-closing chunk for foreach_index {index}")]
    ErrorOnNonClosingChunk {
        /// `foreach_index` that emitted a non-closing error chunk.
        index: u32,
    },
    /// A [`RowSetChunk`] arrived after the terminal [`Complete`] frame.
    #[error("foreach protocol violation: chunk for foreach_index {index} arrived after Complete")]
    ChunkAfterComplete {
        /// `foreach_index` emitted after `Complete`.
        index: u32,
    },
    /// More than one [`Complete`] frame arrived on the same stream.
    #[error("foreach protocol violation: duplicate Complete frame")]
    DuplicateComplete,
    /// The stream ended while one or more expected `foreach_index` values were still unclosed (`NGC-020`).
    #[error(
        "foreach protocol violation: missing closing chunk for foreach_index(es) {open_indices:?}"
    )]
    MissingClose {
        /// Sorted list of expected indices that never received `last_for_index = true`.
        open_indices: Vec<u32>,
    },
    /// A [`QueryResponse`] arrived with `chunk = None` (`NGC-020`).
    #[error("foreach protocol violation: QueryResponse missing chunk")]
    EmptyResponseChunk,
    /// A [`RowSetChunk`] carried both `error = Some(..)` and non-empty `rows` (`NGC-020`).
    #[error(
        "foreach protocol violation: error chunk for foreach_index {index} carried non-empty rows"
    )]
    ErrorChunkWithRows {
        /// `foreach_index` that emitted rows alongside an error.
        index: u32,
    },
    /// Buffered row count exceeded the collector's bounded row limit (`NGC-027`).
    #[error("foreach protocol violation: buffered row count exceeded limit ({limit})")]
    RowLimitExceeded {
        /// Configured row ceiling.
        limit: u64,
    },
    /// Buffered encoded byte size exceeded the collector's bounded byte limit (`NGC-027`).
    #[error("foreach protocol violation: buffered bytes exceeded limit ({limit})")]
    ByteLimitExceeded {
        /// Configured byte ceiling.
        limit: u64,
    },
}

impl ForeachProtocolError {
    /// Converts this protocol violation into a typed [`NgcErrorInfo`] (`UPSTREAM_ERROR`).
    #[must_use]
    pub fn into_ngc_error(self) -> NgcErrorInfo {
        NgcErrorInfo::new(NgcErrorCode::UpstreamError, self.to_string())
    }
}

impl From<ForeachProtocolError> for NgcErrorInfo {
    fn from(err: ForeachProtocolError) -> Self {
        err.into_ngc_error()
    }
}

/// Validated output produced by [`ForeachCollector::finish`] (`NGC-020`, `NGC-096`, `FED-007`, `ADR-035`).
#[derive(Debug, Clone)]
pub struct CollectedForeach {
    /// Expected `foreach_index` values in registration order (`0..expected_slots` for [`ForeachCollector::new`]).
    pub indices: Vec<u32>,
    /// Per-slot outcome aligned 1:1 with `indices`: either the slot's rows in arrival order or its per-index error.
    pub slots: Vec<NgcResult<Vec<prost_types::Struct>>>,
    /// Terminal [`Complete`] metadata. When the producer omitted `Complete`, `saw_complete` is
    /// `false` and `complete.truncated` is forced to `true` (`ADR-035`).
    pub complete: Complete,
    /// `true` if the producer emitted a [`Complete`] frame before closing the stream.
    pub saw_complete: bool,
}

impl CollectedForeach {
    /// Returns `true` when either the producer reported `Complete.truncated = true` OR the stream
    /// ended without a [`Complete`] frame (`ADR-035`).
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.complete.truncated || !self.saw_complete
    }

    /// Reconstructs a single-slot [`QueryResponse`] sequence (one closing [`RowSetChunk`] with
    /// `foreach_index = 0` plus a [`Complete`] frame) suitable for feeding into per-slot projection
    /// consumers.
    #[must_use]
    pub fn slot_as_query_responses(&self, pos: usize) -> Option<Vec<QueryResponse>> {
        let slot = self.slots.get(pos)?;
        let chunk = match slot {
            Ok(rows) => RowSetChunk {
                foreach_index: 0,
                rows: rows.clone(),
                last_for_index: true,
                error: None,
            },
            Err(err) => RowSetChunk {
                foreach_index: 0,
                rows: Vec::new(),
                last_for_index: true,
                error: Some(ngc_error_to_proto(err)),
            },
        };
        Some(vec![
            QueryResponse {
                chunk: Some(query_response::Chunk::Rows(chunk)),
            },
            QueryResponse {
                chunk: Some(query_response::Chunk::Complete(self.complete.clone())),
            },
        ])
    }

    /// Consumes `self` and returns `(slots, complete, saw_complete)`.
    #[must_use]
    pub fn into_parts(self) -> (Vec<NgcResult<Vec<prost_types::Struct>>>, Complete, bool) {
        (self.slots, self.complete, self.saw_complete)
    }
}

#[derive(Debug, Clone)]
enum IndexLookup {
    Contiguous(usize),
    Explicit {
        order: Vec<u32>,
        map: BTreeMap<u32, usize>,
    },
}

impl IndexLookup {
    fn len(&self) -> usize {
        match self {
            Self::Contiguous(n) => *n,
            Self::Explicit { order, .. } => order.len(),
        }
    }

    fn position_of(&self, index: u32) -> Option<usize> {
        match self {
            Self::Contiguous(n) => {
                let pos = usize::try_from(index).ok()?;
                (pos < *n).then_some(pos)
            }
            Self::Explicit { map, .. } => map.get(&index).copied(),
        }
    }

    fn index_at(&self, pos: usize) -> u32 {
        match self {
            Self::Contiguous(_) => u32::try_from(pos).unwrap_or(u32::MAX),
            Self::Explicit { order, .. } => order.get(pos).copied().unwrap_or(u32::MAX),
        }
    }

    fn into_indices(self) -> Vec<u32> {
        match self {
            Self::Contiguous(n) => (0..n)
                .map(|i| u32::try_from(i).unwrap_or(u32::MAX))
                .collect(),
            Self::Explicit { order, .. } => order,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SlotState {
    rows: Vec<prost_types::Struct>,
    row_count: u64,
    byte_count: u64,
    error: Option<NgcErrorInfo>,
    closed: bool,
}

/// Validating consumer accumulator for NGC `foreach` [`QueryResponse`] streams
/// (`NGC-020`, `NGC-096`, `FED-007`, `ADR-035`).
///
/// Enforces every wire invariant on incoming frames (including from untrusted peers):
/// - Rejects unknown `foreach_index` values outside the expected set.
/// - Rejects duplicate `last_for_index = true` (double close).
/// - Rejects any chunk arriving for an index after it closed.
/// - Rejects per-index errors on non-closing chunks (`NGC-020`).
/// - Rejects empty `QueryResponse` frames and error chunks carrying rows.
/// - Enforces bounded row and byte caps across buffered rows.
/// - Rejects chunks arriving after `Complete` and duplicate `Complete` frames.
/// - Rejects streams ending with any expected index still unclosed (`NGC-020`).
/// - Treats a missing `Complete` frame at stream end as `truncated = true` (`saw_complete = false`).
/// - Isolates per-index errors to their own slot without affecting sibling indices.
#[derive(Debug, Clone)]
pub struct ForeachCollector {
    lookup: IndexLookup,
    slots: Vec<SlotState>,
    closed_count: usize,
    rows_total: u64,
    bytes_total: u64,
    max_rows: u64,
    max_bytes: u64,
    complete: Option<Complete>,
}

impl ForeachCollector {
    /// Creates a collector expecting contiguous `foreach_index` values `0..expected_slots`.
    #[must_use]
    pub fn new(expected_slots: usize) -> Self {
        Self {
            lookup: IndexLookup::Contiguous(expected_slots),
            slots: vec![SlotState::default(); expected_slots],
            closed_count: 0,
            rows_total: 0,
            bytes_total: 0,
            max_rows: DEFAULT_COLLECTOR_MAX_ROWS,
            max_bytes: DEFAULT_COLLECTOR_MAX_BYTES,
            complete: None,
        }
    }

    /// Creates a collector expecting an explicit set of distinct `foreach_index` values
    /// (preserving registration order; useful when sub-batching arbitrary caller indices).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` if `indices` contains duplicate values.
    pub fn with_indices(indices: impl IntoIterator<Item = u32>) -> NgcResult<Self> {
        let mut order = Vec::new();
        let mut map = BTreeMap::new();
        for idx in indices {
            let pos = order.len();
            if map.insert(idx, pos).is_some() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("duplicate expected foreach_index {idx}"),
                ));
            }
            order.push(idx);
        }
        let len = order.len();
        Ok(Self {
            lookup: IndexLookup::Explicit { order, map },
            slots: vec![SlotState::default(); len],
            closed_count: 0,
            rows_total: 0,
            bytes_total: 0,
            max_rows: DEFAULT_COLLECTOR_MAX_ROWS,
            max_bytes: DEFAULT_COLLECTOR_MAX_BYTES,
            complete: None,
        })
    }

    /// Overrides the maximum buffered row count (`0` disables the cap).
    #[must_use]
    pub const fn with_max_rows(mut self, max_rows: u64) -> Self {
        self.max_rows = max_rows;
        self
    }

    /// Overrides the maximum buffered encoded row byte count (`0` disables the cap).
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Returns the number of expected `foreach` slots.
    #[must_use]
    pub fn expected_len(&self) -> usize {
        self.lookup.len()
    }

    /// Returns how many expected slots have received their closing `last_for_index = true` chunk.
    #[must_use]
    pub const fn closed_count(&self) -> usize {
        self.closed_count
    }

    /// Returns `true` if a [`Complete`] frame has been observed.
    #[must_use]
    pub const fn saw_complete(&self) -> bool {
        self.complete.is_some()
    }

    fn validate_slot_for_chunk(&self, chunk: &RowSetChunk) -> Result<usize, ForeachProtocolError> {
        if self.complete.is_some() {
            return Err(ForeachProtocolError::ChunkAfterComplete {
                index: chunk.foreach_index,
            });
        }
        let Some(pos) = self.lookup.position_of(chunk.foreach_index) else {
            return Err(ForeachProtocolError::UnknownIndex {
                index: chunk.foreach_index,
            });
        };
        let slot = &self.slots[pos];
        if slot.closed {
            return if chunk.last_for_index {
                Err(ForeachProtocolError::DoubleClose {
                    index: chunk.foreach_index,
                })
            } else {
                Err(ForeachProtocolError::RowAfterClose {
                    index: chunk.foreach_index,
                })
            };
        }
        if chunk.error.is_some() && !chunk.last_for_index {
            return Err(ForeachProtocolError::ErrorOnNonClosingChunk {
                index: chunk.foreach_index,
            });
        }
        if chunk.error.is_some() && !chunk.rows.is_empty() {
            return Err(ForeachProtocolError::ErrorChunkWithRows {
                index: chunk.foreach_index,
            });
        }
        Ok(pos)
    }

    /// Validates and records a [`RowSetChunk`], buffering its rows or per-index error.
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError`] on unknown index, double close, row after close,
    /// non-closing error chunk, error chunk with rows, limit breach, or chunk after `Complete`.
    pub fn push_chunk(&mut self, chunk: RowSetChunk) -> Result<(), ForeachProtocolError> {
        let pos = self.validate_slot_for_chunk(&chunk)?;
        if let Some(proto_err) = chunk.error {
            let slot = &mut self.slots[pos];
            self.rows_total = self.rows_total.saturating_sub(slot.row_count);
            self.bytes_total = self.bytes_total.saturating_sub(slot.byte_count);
            slot.row_count = 0;
            slot.byte_count = 0;
            slot.rows.clear();
            slot.error = Some(ngc_error_from_proto(&proto_err));
            slot.closed = true;
            self.closed_count = self.closed_count.saturating_add(1);
        } else {
            let added = u64::try_from(chunk.rows.len()).unwrap_or(u64::MAX);
            let next_rows_total = self.rows_total.saturating_add(added);
            if self.max_rows > 0 && next_rows_total > self.max_rows {
                return Err(ForeachProtocolError::RowLimitExceeded {
                    limit: self.max_rows,
                });
            }
            let chunk_bytes: u64 = chunk
                .rows
                .iter()
                .map(encoded_row_bytes)
                .fold(0_u64, u64::saturating_add);
            let next_bytes_total = self.bytes_total.saturating_add(chunk_bytes);
            if self.max_bytes > 0 && next_bytes_total > self.max_bytes {
                return Err(ForeachProtocolError::ByteLimitExceeded {
                    limit: self.max_bytes,
                });
            }
            let slot = &mut self.slots[pos];
            slot.row_count = slot.row_count.saturating_add(added);
            slot.byte_count = slot.byte_count.saturating_add(chunk_bytes);
            self.rows_total = next_rows_total;
            self.bytes_total = next_bytes_total;
            slot.rows.extend(chunk.rows);
            if chunk.last_for_index {
                slot.closed = true;
                self.closed_count = self.closed_count.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Validates a [`RowSetChunk`] against the `NGC-020` state machine without buffering its rows
    /// (for streaming pass-through consumers such as `gap-ngc-peer`).
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError`] on the same wire violations as [`Self::push_chunk`].
    pub fn observe_chunk(&mut self, chunk: &RowSetChunk) -> Result<(), ForeachProtocolError> {
        let pos = self.validate_slot_for_chunk(chunk)?;
        let slot = &mut self.slots[pos];
        if let Some(ref proto_err) = chunk.error {
            self.rows_total = self.rows_total.saturating_sub(slot.row_count);
            slot.row_count = 0;
            slot.error = Some(ngc_error_from_proto(proto_err));
            slot.closed = true;
            self.closed_count = self.closed_count.saturating_add(1);
        } else {
            let added = u64::try_from(chunk.rows.len()).unwrap_or(u64::MAX);
            slot.row_count = slot.row_count.saturating_add(added);
            self.rows_total = self.rows_total.saturating_add(added);
            if chunk.last_for_index {
                slot.closed = true;
                self.closed_count = self.closed_count.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Records the terminal [`Complete`] frame.
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError::DuplicateComplete`] if `Complete` was already received.
    pub fn push_complete(&mut self, complete: Complete) -> Result<(), ForeachProtocolError> {
        if self.complete.is_some() {
            return Err(ForeachProtocolError::DuplicateComplete);
        }
        self.complete = Some(complete);
        Ok(())
    }

    /// Alias of [`Self::push_complete`] for streaming pass-through consumers.
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError::DuplicateComplete`] if `Complete` was already received.
    pub fn observe_complete(&mut self, complete: Complete) -> Result<(), ForeachProtocolError> {
        self.push_complete(complete)
    }

    /// Validates and records one [`QueryResponse`] frame (buffering rows).
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError`] on any wire invariant violation.
    pub fn push_response(&mut self, response: QueryResponse) -> Result<(), ForeachProtocolError> {
        match response.chunk {
            Some(query_response::Chunk::Rows(chunk)) => self.push_chunk(chunk),
            Some(query_response::Chunk::Complete(comp)) => self.push_complete(comp),
            None => Err(ForeachProtocolError::EmptyResponseChunk),
        }
    }

    /// Validates one [`QueryResponse`] frame without buffering rows.
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError`] on any wire invariant violation.
    pub fn observe_response(
        &mut self,
        response: &QueryResponse,
    ) -> Result<(), ForeachProtocolError> {
        match &response.chunk {
            Some(query_response::Chunk::Rows(chunk)) => self.observe_chunk(chunk),
            Some(query_response::Chunk::Complete(comp)) => self.observe_complete(comp.clone()),
            None => Err(ForeachProtocolError::EmptyResponseChunk),
        }
    }

    fn verify_all_closed(&self) -> Result<(), ForeachProtocolError> {
        if self.closed_count == self.slots.len() {
            return Ok(());
        }
        let mut open_indices: Vec<u32> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| !slot.closed)
            .map(|(pos, _)| self.lookup.index_at(pos))
            .collect();
        open_indices.sort_unstable();
        Err(ForeachProtocolError::MissingClose { open_indices })
    }

    fn resolve_complete(complete: Option<Complete>, rows_total: u64) -> (Complete, bool) {
        match complete {
            Some(c) => (c, true),
            None => (
                Complete {
                    next_cursor: String::new(),
                    truncated: true,
                    rows_total,
                    upstream_calls: 0,
                    latency_us: 0,
                },
                false,
            ),
        }
    }

    /// Finalizes collection after the stream ends, verifying every expected index closed and
    /// surfacing a missing [`Complete`] frame as `truncated = true` (`saw_complete = false`).
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError::MissingClose`] if any expected index never closed.
    pub fn finish(self) -> Result<CollectedForeach, ForeachProtocolError> {
        self.verify_all_closed()?;
        let (complete, saw_complete) = Self::resolve_complete(self.complete, self.rows_total);
        let indices = self.lookup.into_indices();
        let slots = self
            .slots
            .into_iter()
            .map(|slot| match slot.error {
                Some(err) => Err(err),
                None => Ok(slot.rows),
            })
            .collect();
        Ok(CollectedForeach {
            indices,
            slots,
            complete,
            saw_complete,
        })
    }

    /// Finalizes pass-through validation without returning buffered row slots, returning
    /// `(complete, saw_complete)` with `complete.truncated = true` if `Complete` was omitted.
    ///
    /// # Errors
    ///
    /// Returns [`ForeachProtocolError::MissingClose`] if any expected index never closed.
    pub fn finish_validation(self) -> Result<(Complete, bool), ForeachProtocolError> {
        self.verify_all_closed()?;
        Ok(Self::resolve_complete(self.complete, self.rows_total))
    }

    /// Drains `stream`, validates every frame, and returns the finalized [`CollectedForeach`].
    ///
    /// # Errors
    ///
    /// Returns any fatal stream error from `stream`, or `UPSTREAM_ERROR` on a
    /// [`ForeachProtocolError`].
    pub async fn collect_stream<S>(mut self, mut stream: S) -> NgcResult<CollectedForeach>
    where
        S: Stream<Item = NgcResult<QueryResponse>> + Unpin,
    {
        while let Some(item) = stream.next().await {
            let resp = item?;
            self.push_response(resp)
                .map_err(ForeachProtocolError::into_ngc_error)?;
        }
        self.finish().map_err(ForeachProtocolError::into_ngc_error)
    }
}
