//! In-process loopback mock servers for Qdrant REST, Chroma v2 HTTP, and PostgreSQL v3 wire (`VEC-002`..`VEC-012`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct RecordedHttpReq {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct StoredPoint {
    pub id: String,
    pub vector: Vec<f32>,
    pub payload: Map<String, Value>,
}

#[derive(Default)]
pub struct MockState {
    pub collections: BTreeMap<String, Vec<StoredPoint>>,
    pub requests: Vec<RecordedHttpReq>,
    pub expected_api_key: Option<String>,
    pub expected_header: String,
    pub reject_filters: bool,
    pub return_500_secret: Option<String>,
    pub stall_ms: u64,
    pub bearer_leak_detected: bool,
    pub scroll_cap: Option<usize>,
}

#[allow(dead_code)]
pub struct MockHttpServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<MockState>>,
    handle: JoinHandle<()>,
}

impl MockHttpServer {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn start_mock_qdrant(state: Arc<Mutex<MockState>>) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback qdrant");
    let addr = listener.local_addr().expect("local addr");
    let st = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let _ = handle_http_conn(stream, st_conn, true).await;
            });
        }
    });
    MockHttpServer {
        addr,
        state,
        handle,
    }
}

pub async fn start_mock_chroma(state: Arc<Mutex<MockState>>) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback chroma");
    let addr = listener.local_addr().expect("local addr");
    let st = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let _ = handle_http_conn(stream, st_conn, false).await;
            });
        }
    });
    MockHttpServer {
        addr,
        state,
        handle,
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
    is_qdrant: bool,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 4096];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let mut headers = BTreeMap::new();
    let mut content_len = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let tv = v.trim().to_owned();
            if lk == "content-length" {
                content_len = tv.parse::<usize>().unwrap_or(0);
            }
            headers.insert(lk, tv);
        }
    }

    let mut body_bytes = buf[(header_end + 4)..].to_vec();
    while body_bytes.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&tmp[..n]);
    }
    body_bytes.truncate(content_len);
    let body: Value = if body_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body_bytes).unwrap_or(Value::Null)
    };

    let (stall_ms, err_secret, expected_key, expected_hdr, reject_filters) = {
        let mut st = state.lock().await;
        if headers.contains_key("authorization") {
            st.bearer_leak_detected = true;
        }
        st.requests.push(RecordedHttpReq {
            method: method.clone(),
            path: path.clone(),
            headers: headers.clone(),
            body: body.clone(),
        });
        (
            st.stall_ms,
            st.return_500_secret.clone(),
            st.expected_api_key.clone(),
            st.expected_header.clone(),
            st.reject_filters,
        )
    };

    if stall_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(stall_ms)).await;
    }

    if let Some(expected) = expected_key {
        let hdr_name = if expected_hdr.is_empty() {
            if is_qdrant {
                "api-key"
            } else {
                "x-chroma-token"
            }
        } else {
            expected_hdr.as_str()
        };
        if headers.get(hdr_name).map(String::as_str) != Some(expected.as_str()) {
            return write_json_resp(&mut stream, 401, &json!({ "error": "unauthorized" })).await;
        }
    }

    if let Some(secret) = err_secret {
        let msg = format!(
            "Internal backend failure DSN=postgresql://admin:{secret}@10.0.0.42:5432/vec {}",
            "X".repeat(1400)
        );
        return write_json_resp(&mut stream, 500, &json!({ "status": { "error": msg } })).await;
    }

    let mut st = state.lock().await;
    let (status, resp) = if is_qdrant {
        dispatch_qdrant(&mut st, &method, &path, &body, reject_filters)
    } else {
        dispatch_chroma(&mut st, &method, &path, &body, reject_filters)
    };
    drop(st);
    write_json_resp(&mut stream, status, &resp).await
}

async fn write_json_resp(stream: &mut TcpStream, status: u16, body: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

fn cosine_sim(a: &[f32], b: &[f32]) -> f64 {
    let dot: f64 = a
        .iter()
        .zip(b.iter())
        .map(|(&x, &y)| f64::from(x) * f64::from(y))
        .sum();
    let na: f64 = a
        .iter()
        .map(|&x| f64::from(x) * f64::from(x))
        .sum::<f64>()
        .sqrt();
    let nb: f64 = b
        .iter()
        .map(|&x| f64::from(x) * f64::from(x))
        .sum::<f64>()
        .sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na * nb)
    }
}

fn validate_qdrant_top_level_filter(filter: &Value) -> Result<(), Value> {
    if filter.is_null() {
        return Ok(());
    }
    let Some(obj) = filter.as_object() else {
        return Err(json!({ "status": { "error": "Qdrant filter must be a JSON object" } }));
    };
    if obj.is_empty() {
        return Ok(());
    }
    let has_filter_clause =
        obj.contains_key("must") || obj.contains_key("should") || obj.contains_key("must_not");
    let has_bare_condition = obj.contains_key("key")
        || obj.contains_key("match")
        || obj.contains_key("has_id")
        || obj.contains_key("range");
    if !has_filter_clause || has_bare_condition {
        return Err(json!({
            "status": {
                "error": "invalid Qdrant Filter: top-level filter requires must/should/must_not and forbids bare key/match/has_id/range"
            }
        }));
    }
    Ok(())
}

fn eval_qdrant_filter(pt: &StoredPoint, filter: &Value) -> bool {
    let Some(obj) = filter.as_object() else {
        return true;
    };
    if let Some(must) = obj.get("must").and_then(Value::as_array)
        && !must.iter().all(|c| eval_qdrant_condition(pt, c))
    {
        return false;
    }
    if let Some(should) = obj.get("should").and_then(Value::as_array)
        && !should.is_empty()
        && !should.iter().any(|c| eval_qdrant_condition(pt, c))
    {
        return false;
    }
    if let Some(must_not) = obj.get("must_not").and_then(Value::as_array)
        && must_not.iter().any(|c| eval_qdrant_condition(pt, c))
    {
        return false;
    }
    true
}

fn eval_qdrant_condition(pt: &StoredPoint, cond: &Value) -> bool {
    let Some(obj) = cond.as_object() else {
        return false;
    };
    if let Some(ids) = obj.get("has_id").and_then(Value::as_array) {
        return ids.iter().any(|v| v.as_str() == Some(pt.id.as_str()));
    }
    if obj.contains_key("must") || obj.contains_key("should") || obj.contains_key("must_not") {
        return eval_qdrant_filter(pt, cond);
    }
    if let Some(key) = obj.get("key").and_then(Value::as_str) {
        let actual = pt.payload.get(key);
        if let Some(m) = obj.get("match").and_then(Value::as_object) {
            if let Some(val) = m.get("value") {
                return actual == Some(val);
            }
            if let Some(any) = m.get("any").and_then(Value::as_array) {
                return actual.is_some_and(|a| any.contains(a));
            }
        }
        if let Some(r) = obj.get("range").and_then(Value::as_object) {
            let Some(av) = actual.and_then(Value::as_f64) else {
                return false;
            };
            if let Some(gt) = r.get("gt").and_then(Value::as_f64)
                && av <= gt
            {
                return false;
            }
            if let Some(gte) = r.get("gte").and_then(Value::as_f64)
                && av < gte
            {
                return false;
            }
            if let Some(lt) = r.get("lt").and_then(Value::as_f64)
                && av >= lt
            {
                return false;
            }
            if let Some(lte) = r.get("lte").and_then(Value::as_f64)
                && av > lte
            {
                return false;
            }
            return true;
        }
    }
    false
}

fn dispatch_qdrant(
    st: &mut MockState,
    method: &str,
    path: &str,
    body: &Value,
    reject_filters: bool,
) -> (u16, Value) {
    if method == "GET" && path == "/collections" {
        let cols: Vec<Value> = st
            .collections
            .keys()
            .map(|name| json!({ "name": name }))
            .collect();
        return (
            200,
            json!({ "result": { "collections": cols }, "status": "ok" }),
        );
    }
    let Some(rest) = path.strip_prefix("/collections/") else {
        return (404, json!({ "status": { "error": "not found" } }));
    };
    let (col, tail) = rest.split_once('/').map_or((rest, ""), |(c, t)| (c, t));

    if method == "GET" && tail.is_empty() {
        let Some(pts) = st.collections.get(col) else {
            return (
                404,
                json!({ "status": { "error": "collection not found" } }),
            );
        };
        let dim = pts.first().map_or(4, |p| p.vector.len());
        return (
            200,
            json!({
                "result": {
                    "status": "green",
                    "config": { "params": { "vectors": { "size": dim, "distance": "Cosine" } } }
                },
                "status": "ok"
            }),
        );
    }

    if tail == "points/search" && method == "POST" {
        if reject_filters && body.get("filter").is_some_and(|f| !f.is_null()) {
            return (
                400,
                json!({ "status": { "error": "pre-filter unsupported on this index" } }),
            );
        }
        if let Some(flt) = body.get("filter")
            && let Err(err_body) = validate_qdrant_top_level_filter(flt)
        {
            return (400, err_body);
        }
        let hits = run_qdrant_search(st.collections.get(col), body);
        return (200, json!({ "result": hits, "status": "ok" }));
    }

    if tail == "points/search/batch" && method == "POST" {
        if reject_filters {
            return (
                400,
                json!({ "status": { "error": "pre-filter unsupported on this index" } }),
            );
        }
        let searches = body
            .get("searches")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for s in &searches {
            if let Some(flt) = s.get("filter")
                && let Err(err_body) = validate_qdrant_top_level_filter(flt)
            {
                return (400, err_body);
            }
        }
        let pts = st.collections.get(col);
        let results: Vec<Value> = searches
            .iter()
            .map(|s| Value::Array(run_qdrant_search(pts, s)))
            .collect();
        return (200, json!({ "result": results, "status": "ok" }));
    }

    if tail == "points/query" && method == "POST" {
        let pts = st.collections.get(col).cloned().unwrap_or_default();
        let filter = body.get("filter").unwrap_or(&Value::Null);
        if let Err(err_body) = validate_qdrant_top_level_filter(filter) {
            return (400, err_body);
        }
        let limit = body.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
        let with_payload = body
            .get("with_payload")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let with_vector = body
            .get("with_vector")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let matched: Vec<Value> = pts
            .into_iter()
            .filter(|p| eval_qdrant_filter(p, filter))
            .take(limit)
            .map(|p| {
                let mut m = Map::new();
                m.insert("id".to_owned(), json!(p.id));
                m.insert("score".to_owned(), json!(0.95));
                if with_payload {
                    m.insert("payload".to_owned(), Value::Object(p.payload));
                }
                if with_vector {
                    m.insert("vector".to_owned(), json!(p.vector));
                }
                Value::Object(m)
            })
            .collect();
        return (
            200,
            json!({ "result": { "points": matched }, "status": "ok" }),
        );
    }

    if tail == "points/scroll" && method == "POST" {
        let pts = st.collections.get(col).cloned().unwrap_or_default();
        let filter = body.get("filter").unwrap_or(&Value::Null);
        if let Err(err_body) = validate_qdrant_top_level_filter(filter) {
            return (400, err_body);
        }
        let req_limit = body.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
        let limit = st
            .scroll_cap
            .map_or(req_limit, |cap| req_limit.min(cap.max(1)));
        let offset = body.get("offset").and_then(Value::as_str);
        let with_payload = body
            .get("with_payload")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let with_vector = body
            .get("with_vector")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let filtered: Vec<StoredPoint> = pts
            .into_iter()
            .filter(|p| eval_qdrant_filter(p, filter))
            .collect();
        let start_idx = offset
            .and_then(|off| filtered.iter().position(|p| p.id == off))
            .unwrap_or(0);
        let remaining = &filtered[start_idx..];
        let next_page_offset = if limit > 0 && remaining.len() > limit {
            Value::String(remaining[limit].id.clone())
        } else {
            Value::Null
        };
        let matched: Vec<Value> = remaining
            .iter()
            .take(limit)
            .map(|p| {
                let mut m = Map::new();
                m.insert("id".to_owned(), json!(p.id));
                if with_payload {
                    m.insert("payload".to_owned(), Value::Object(p.payload.clone()));
                }
                if with_vector {
                    m.insert("vector".to_owned(), json!(p.vector));
                }
                Value::Object(m)
            })
            .collect();
        return (
            200,
            json!({
                "result": {
                    "points": matched,
                    "next_page_offset": next_page_offset
                },
                "status": "ok"
            }),
        );
    }

    if tail == "points" && method == "PUT" {
        let col_vec = st.collections.entry(col.to_owned()).or_default();
        let incoming = body
            .get("points")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in incoming {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let vec: Vec<f32> = item
                .get("vector")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_f64().map(|f| f as f32))
                        .collect()
                })
                .unwrap_or_default();
            let payload = item
                .get("payload")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(existing) = col_vec.iter_mut().find(|p| p.id == id) {
                existing.vector = vec;
                existing.payload = payload;
            } else {
                col_vec.push(StoredPoint {
                    id,
                    vector: vec,
                    payload,
                });
            }
        }
        return (
            200,
            json!({ "result": { "operation_id": 1, "status": "completed" }, "status": "ok" }),
        );
    }

    if tail == "points/delete" && method == "POST" {
        let Some(filter) = body.get("filter") else {
            return (
                400,
                json!({ "status": { "error": "tenant filter required on delete" } }),
            );
        };
        if let Err(err_body) = validate_qdrant_top_level_filter(filter) {
            return (400, err_body);
        }
        if let Some(col_vec) = st.collections.get_mut(col) {
            col_vec.retain(|p| !eval_qdrant_filter(p, filter));
        }
        return (
            200,
            json!({ "result": { "operation_id": 2, "status": "completed" }, "status": "ok" }),
        );
    }

    (
        404,
        json!({ "status": { "error": "unknown qdrant route" } }),
    )
}

fn run_qdrant_search(pts: Option<&Vec<StoredPoint>>, body: &Value) -> Vec<Value> {
    let Some(pts) = pts else {
        return Vec::new();
    };
    let q_vec: Vec<f32> = body
        .get("vector")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_f64().map(|f| f as f32))
                .collect()
        })
        .unwrap_or_default();
    let limit = body.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize;
    let filter = body.get("filter").unwrap_or(&Value::Null);
    let min_score = body.get("score_threshold").and_then(Value::as_f64);
    let with_payload = body
        .get("with_payload")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let with_vector = body
        .get("with_vector")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut scored: Vec<(f64, &StoredPoint)> = pts
        .iter()
        .filter(|p| eval_qdrant_filter(p, filter))
        .map(|p| (cosine_sim(&q_vec, &p.vector), p))
        .filter(|(s, _)| min_score.is_none_or(|ms| *s >= ms))
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(limit);

    scored
        .into_iter()
        .map(|(score, p)| {
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(p.id));
            m.insert("score".to_owned(), json!(score));
            if with_payload {
                m.insert("payload".to_owned(), Value::Object(p.payload.clone()));
            }
            if with_vector {
                m.insert("vector".to_owned(), json!(p.vector));
            }
            Value::Object(m)
        })
        .collect()
}

fn eval_chroma_where(pt: &StoredPoint, where_val: &Value) -> bool {
    let Some(obj) = where_val.as_object() else {
        return true;
    };
    if let Some(and_arr) = obj.get("$and").and_then(Value::as_array) {
        return and_arr.iter().all(|c| eval_chroma_where(pt, c));
    }
    if let Some(or_arr) = obj.get("$or").and_then(Value::as_array) {
        return or_arr.iter().any(|c| eval_chroma_where(pt, c));
    }
    for (k, cond) in obj {
        // Real Chroma v2 `where` evaluates metadata keys only (never point `id`).
        let actual = pt.payload.get(k);
        if let Some(cobj) = cond.as_object() {
            if let Some(eq_v) = cobj.get("$eq")
                && actual != Some(eq_v)
            {
                return false;
            }
            if let Some(ne_v) = cobj.get("$ne")
                && actual == Some(ne_v)
            {
                return false;
            }
            if let Some(in_arr) = cobj.get("$in").and_then(Value::as_array)
                && !actual.is_some_and(|a| in_arr.contains(a))
            {
                return false;
            }
            if let Some(gt_v) = cobj.get("$gt").and_then(Value::as_f64)
                && !actual.and_then(Value::as_f64).is_some_and(|a| a > gt_v)
            {
                return false;
            }
            if let Some(gte_v) = cobj.get("$gte").and_then(Value::as_f64)
                && !actual.and_then(Value::as_f64).is_some_and(|a| a >= gte_v)
            {
                return false;
            }
            if let Some(lt_v) = cobj.get("$lt").and_then(Value::as_f64)
                && !actual.and_then(Value::as_f64).is_some_and(|a| a < lt_v)
            {
                return false;
            }
            if let Some(lte_v) = cobj.get("$lte").and_then(Value::as_f64)
                && !actual.and_then(Value::as_f64).is_some_and(|a| a <= lte_v)
            {
                return false;
            }
        } else if actual != Some(cond) {
            return false;
        }
    }
    true
}

fn dispatch_chroma(
    st: &mut MockState,
    method: &str,
    path: &str,
    body: &Value,
    reject_filters: bool,
) -> (u16, Value) {
    let Some(after) = path.strip_prefix("/api/v2/tenants/") else {
        return (404, json!({ "error": "invalid chroma path" }));
    };
    let parts: Vec<&str> = after.split('/').collect();
    // {t}/databases/{d}/collections[/{col}[/{op}]]
    if parts.len() < 4 || parts[1] != "databases" || parts[3] != "collections" {
        return (404, json!({ "error": "invalid chroma path" }));
    }
    if parts.len() == 4 && method == "GET" {
        let cols: Vec<Value> = st
            .collections
            .keys()
            .map(|name| {
                json!({
                    "id": name,
                    "name": name,
                    "metadata": { "hnsw:space": "cosine" }
                })
            })
            .collect();
        return (200, Value::Array(cols));
    }
    if parts.len() == 5 && method == "GET" {
        let col = parts[4];
        if !st.collections.contains_key(col) {
            return (404, json!({ "error": "collection not found" }));
        }
        return (
            200,
            json!({
                "id": col,
                "name": col,
                "metadata": { "hnsw:space": "cosine" }
            }),
        );
    }
    if parts.len() == 6 && method == "POST" {
        let col = parts[4];
        let op = parts[5];
        if reject_filters
            && (body.get("where").is_some_and(|w| !w.is_null())
                || body.get("ids").is_some_and(|i| !i.is_null()))
        {
            return (
                400,
                json!({ "error": "pre-filter unsupported in chroma mock" }),
            );
        }
        if op == "query" {
            let pts = st.collections.get(col).cloned().unwrap_or_default();
            let q_embeds = body
                .get("query_embeddings")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let n_results = body.get("n_results").and_then(Value::as_u64).unwrap_or(10) as usize;
            let ids_filter: Option<Vec<String>> =
                body.get("ids").and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                });
            let where_val = body.get("where").unwrap_or(&Value::Null);
            let include: Vec<String> = body
                .get("include")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let inc_emb = include.iter().any(|s| s == "embeddings");

            let mut ids_out = Vec::new();
            let mut dists_out = Vec::new();
            let mut metas_out = Vec::new();
            let mut docs_out = Vec::new();
            let mut embeds_out = Vec::new();

            for qe in q_embeds {
                let qv: Vec<f32> = qe
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_f64().map(|f| f as f32))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut scored: Vec<(f64, &StoredPoint)> = pts
                    .iter()
                    .filter(|p| {
                        ids_filter.as_ref().is_none_or(|ids| ids.contains(&p.id))
                            && eval_chroma_where(p, where_val)
                    })
                    .map(|p| (1.0 - cosine_sim(&qv, &p.vector), p))
                    .collect();
                scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                scored.truncate(n_results);

                ids_out.push(Value::Array(
                    scored.iter().map(|(_, p)| json!(p.id)).collect(),
                ));
                dists_out.push(Value::Array(scored.iter().map(|(d, _)| json!(d)).collect()));
                metas_out.push(Value::Array(
                    scored
                        .iter()
                        .map(|(_, p)| Value::Object(p.payload.clone()))
                        .collect(),
                ));
                docs_out.push(Value::Array(
                    scored
                        .iter()
                        .map(|(_, p)| p.payload.get("document").cloned().unwrap_or(Value::Null))
                        .collect(),
                ));
                if inc_emb {
                    embeds_out.push(Value::Array(
                        scored.iter().map(|(_, p)| json!(p.vector)).collect(),
                    ));
                }
            }
            return (
                200,
                json!({
                    "ids": ids_out,
                    "distances": dists_out,
                    "metadatas": metas_out,
                    "documents": docs_out,
                    "embeddings": if inc_emb { Value::Array(embeds_out) } else { Value::Null },
                }),
            );
        }
        if op == "get" {
            let pts = st.collections.get(col).cloned().unwrap_or_default();
            let ids_filter: Option<Vec<String>> =
                body.get("ids").and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                });
            let where_val = body.get("where").unwrap_or(&Value::Null);
            let matched: Vec<StoredPoint> = pts
                .into_iter()
                .filter(|p| {
                    ids_filter.as_ref().is_none_or(|ids| ids.contains(&p.id))
                        && eval_chroma_where(p, where_val)
                })
                .collect();
            return (
                200,
                json!({
                    "ids": matched.iter().map(|p| json!(p.id)).collect::<Vec<_>>(),
                    "metadatas": matched.iter().map(|p| Value::Object(p.payload.clone())).collect::<Vec<_>>(),
                    "documents": matched.iter().map(|_| Value::Null).collect::<Vec<_>>(),
                    "embeddings": matched.iter().map(|p| json!(p.vector)).collect::<Vec<_>>(),
                }),
            );
        }
        if op == "upsert" {
            let col_vec = st.collections.entry(col.to_owned()).or_default();
            let ids = body
                .get("ids")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let embeds = body
                .get("embeddings")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let metas = body
                .get("metadatas")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for (i, id_v) in ids.iter().enumerate() {
                let id = id_v.as_str().unwrap_or("").to_owned();
                let vec: Vec<f32> = embeds
                    .get(i)
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_f64().map(|f| f as f32))
                            .collect()
                    })
                    .unwrap_or_default();
                let payload = metas
                    .get(i)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if let Some(ex) = col_vec.iter_mut().find(|p| p.id == id) {
                    ex.vector = vec;
                    ex.payload = payload;
                } else {
                    col_vec.push(StoredPoint {
                        id,
                        vector: vec,
                        payload,
                    });
                }
            }
            return (200, Value::Bool(true));
        }
        if op == "delete" {
            let ids_filter: Option<Vec<String>> =
                body.get("ids").and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                });
            let where_val = body.get("where").unwrap_or(&Value::Null);
            let mut deleted_ids = Vec::new();
            if let Some(col_vec) = st.collections.get_mut(col) {
                col_vec.retain(|p| {
                    let hit = ids_filter.as_ref().is_none_or(|ids| ids.contains(&p.id))
                        && eval_chroma_where(p, where_val);
                    if hit {
                        deleted_ids.push(json!(p.id));
                        false
                    } else {
                        true
                    }
                });
            }
            return (200, Value::Array(deleted_ids));
        }
    }
    (404, json!({ "error": "unknown chroma route" }))
}

#[derive(Default)]
pub struct PgMockState {
    pub tables: BTreeMap<String, Vec<StoredPoint>>,
    pub queries: Vec<(String, Vec<String>)>,
    pub expected_password: Option<String>,
    pub return_error_secret: Option<String>,
    pub force_score_str: Option<String>,
    pub tx_snapshot: Option<BTreeMap<String, Vec<StoredPoint>>>,
}

#[allow(dead_code)]
pub struct MockPgServer {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<PgMockState>>,
    handle: JoinHandle<()>,
}

impl MockPgServer {
    pub fn dsn(&self) -> String {
        format!("postgresql://{}/gap_test", self.addr)
    }
}

impl Drop for MockPgServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn start_mock_pgvector(state: Arc<Mutex<PgMockState>>) -> MockPgServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback pg");
    let addr = listener.local_addr().expect("local addr");
    let st = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let _ = handle_pg_conn(stream, st_conn).await;
            });
        }
    });
    MockPgServer {
        addr,
        state,
        handle,
    }
}

async fn handle_pg_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<PgMockState>>,
) -> std::io::Result<()> {
    let mut len_buf = [0_u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return Ok(());
    }
    let startup_len = u32::from_be_bytes(len_buf) as usize;
    let mut startup_body = vec![0_u8; startup_len.saturating_sub(4)];
    stream.read_exact(&mut startup_body).await?;

    let expected_pw = state.lock().await.expected_password.clone();
    if let Some(pw) = expected_pw {
        let mut r = vec![b'R'];
        r.extend_from_slice(&8_u32.to_be_bytes());
        r.extend_from_slice(&3_i32.to_be_bytes());
        stream.write_all(&r).await?;

        let mut hdr = [0_u8; 5];
        stream.read_exact(&mut hdr).await?;
        let plen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut pbuf = vec![0_u8; plen.saturating_sub(4)];
        stream.read_exact(&mut pbuf).await?;
        let got_pw = String::from_utf8_lossy(&pbuf)
            .trim_end_matches('\0')
            .to_owned();
        if got_pw != pw {
            let err = pg_error_frame("28P01", "password authentication failed");
            stream.write_all(&err).await?;
            return Ok(());
        }
    }

    // AuthOk + ReadyForQuery
    let mut ready = vec![b'R'];
    ready.extend_from_slice(&8_u32.to_be_bytes());
    ready.extend_from_slice(&0_i32.to_be_bytes());
    ready.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    stream.write_all(&ready).await?;

    let mut last_sql = String::new();
    let mut last_params: Vec<String> = Vec::new();
    let mut want_describe = false;

    loop {
        let mut hdr = [0_u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let tag = hdr[0];
        let mlen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0_u8; mlen.saturating_sub(4)];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).await?;
        }

        match tag {
            b'X' => break,
            b'P' => {
                let first_nul = payload.iter().position(|&b| b == 0).unwrap_or(0);
                let after = &payload[(first_nul + 1).min(payload.len())..];
                let sql_nul = after.iter().position(|&b| b == 0).unwrap_or(after.len());
                last_sql = String::from_utf8_lossy(&after[..sql_nul]).into_owned();
                stream.write_all(&[b'1', 0, 0, 0, 4]).await?;
            }
            b'B' => {
                // Skip portal\0 stmt\0, param_fmts
                let mut pos = 0_usize;
                for _ in 0..2 {
                    let nul = payload[pos..].iter().position(|&b| b == 0).unwrap_or(0);
                    pos += nul + 1;
                }
                let nfmt = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
                pos += 2 + nfmt * 2;
                let nparams = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
                pos += 2;
                last_params.clear();
                for _ in 0..nparams {
                    let plen = i32::from_be_bytes([
                        payload[pos],
                        payload[pos + 1],
                        payload[pos + 2],
                        payload[pos + 3],
                    ]);
                    pos += 4;
                    if plen < 0 {
                        last_params.push(String::new());
                    } else {
                        let n = plen as usize;
                        last_params
                            .push(String::from_utf8_lossy(&payload[pos..pos + n]).into_owned());
                        pos += n;
                    }
                }
                stream.write_all(&[b'2', 0, 0, 0, 4]).await?;
            }
            b'D' => {
                want_describe = true;
            }
            b'E' => {
                let (err_secret, cols, rows, cmd_tag) = {
                    let mut st = state.lock().await;
                    st.queries.push((last_sql.clone(), last_params.clone()));
                    if let Some(sec) = st.return_error_secret.clone() {
                        (Some(sec), Vec::new(), Vec::new(), String::new())
                    } else {
                        let (c, r, t) = exec_pg_sql(&mut st, &last_sql, &last_params);
                        (None, c, r, t)
                    }
                };
                if let Some(sec) = err_secret {
                    let msg = format!(
                        "PG failure postgresql://admin:{sec}@10.0.0.42:5432/vec {}",
                        "Z".repeat(1400)
                    );
                    stream.write_all(&pg_error_frame("XX000", &msg)).await?;
                    want_describe = false;
                    continue;
                }
                if want_describe {
                    if cols.is_empty() {
                        stream.write_all(&[b'n', 0, 0, 0, 4]).await?;
                    } else {
                        stream.write_all(&pg_row_desc_frame(&cols)).await?;
                    }
                    want_describe = false;
                }
                for row in rows {
                    stream.write_all(&pg_data_row_frame(&row)).await?;
                }
                let mut cc = vec![b'C'];
                cc.extend_from_slice(&(4 + cmd_tag.len() as u32 + 1).to_be_bytes());
                cc.extend_from_slice(cmd_tag.as_bytes());
                cc.push(0);
                stream.write_all(&cc).await?;
            }
            b'S' => {
                stream.write_all(&[b'Z', 0, 0, 0, 5, b'I']).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn pg_error_frame(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    let mut frame = vec![b'E'];
    frame.extend_from_slice(&(4 + body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn pg_row_desc_frame(cols: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for c in cols {
        body.extend_from_slice(c.as_bytes());
        body.push(0);
        body.extend_from_slice(&[0_u8; 18]);
    }
    let mut frame = vec![b'T'];
    frame.extend_from_slice(&(4 + body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn pg_data_row_frame(row: &[String]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(row.len() as u16).to_be_bytes());
    for col in row {
        let b = col.as_bytes();
        body.extend_from_slice(&(b.len() as i32).to_be_bytes());
        body.extend_from_slice(b);
    }
    let mut frame = vec![b'D'];
    frame.extend_from_slice(&(4 + body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn parse_pg_array_lit(raw: &str) -> Vec<String> {
    raw.trim_matches(|c| c == '{' || c == '}')
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn exec_pg_sql(
    st: &mut PgMockState,
    sql: &str,
    params: &[String],
) -> (Vec<&'static str>, Vec<Vec<String>>, String) {
    let trimmed = sql.trim();
    match trimmed {
        "BEGIN" => {
            st.tx_snapshot = Some(st.tables.clone());
            return (Vec::new(), Vec::new(), trimmed.to_owned());
        }
        "COMMIT" => {
            st.tx_snapshot = None;
            return (Vec::new(), Vec::new(), trimmed.to_owned());
        }
        "ROLLBACK" => {
            if let Some(snap) = st.tx_snapshot.take() {
                st.tables = snap;
            }
            return (Vec::new(), Vec::new(), trimmed.to_owned());
        }
        _ => {}
    }
    if trimmed == "SELECT 1" {
        return (
            vec!["?column?"],
            vec![vec!["1".to_owned()]],
            "SELECT 1".to_owned(),
        );
    }
    if trimmed.contains("information_schema.tables") {
        let rows: Vec<Vec<String>> = st.tables.keys().map(|t| vec![t.clone()]).collect();
        let n = rows.len();
        return (vec!["table_name"], rows, format!("SELECT {n}"));
    }
    if trimmed.starts_with("INSERT INTO ") {
        let table = trimmed
            .strip_prefix("INSERT INTO ")
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("vec_docs")
            .to_owned();
        let id = params.first().cloned().unwrap_or_default();
        let vec: Vec<f32> = params
            .get(1)
            .and_then(|s| serde_json::from_str::<Vec<f32>>(s).ok())
            .unwrap_or_default();
        let mut payload: Map<String, Value> = params
            .get(2)
            .and_then(|s| serde_json::from_str::<Map<String, Value>>(s).ok())
            .unwrap_or_default();
        if let Some(t) = params.get(3) {
            payload.insert("tenant_id".to_owned(), Value::String(t.clone()));
        }
        let tbl = st.tables.entry(table).or_default();
        if let Some(ex) = tbl.iter_mut().find(|p| p.id == id) {
            if trimmed.contains("WHERE ") && trimmed.contains("tenant_id = EXCLUDED.tenant_id") {
                let existing_tenant = ex.payload.get("tenant_id").and_then(Value::as_str);
                let incoming_tenant = payload.get("tenant_id").and_then(Value::as_str);
                if existing_tenant != incoming_tenant {
                    return (Vec::new(), Vec::new(), "INSERT 0 0".to_owned());
                }
            }
            ex.vector = vec;
            ex.payload = payload;
        } else {
            tbl.push(StoredPoint {
                id,
                vector: vec,
                payload,
            });
        }
        return (Vec::new(), Vec::new(), "INSERT 0 1".to_owned());
    }
    if trimmed.starts_with("DELETE FROM ") {
        let table = trimmed
            .strip_prefix("DELETE FROM ")
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("vec_docs")
            .to_owned();
        let tenant = params.first().cloned().unwrap_or_default();
        let ids: Option<Vec<String>> = params.get(1).map(|s| parse_pg_array_lit(s));
        let mut deleted = 0_usize;
        if let Some(tbl) = st.tables.get_mut(&table) {
            tbl.retain(|p| {
                let t_match =
                    p.payload.get("tenant_id").and_then(Value::as_str) == Some(tenant.as_str());
                let id_match = ids.as_ref().is_none_or(|list| list.contains(&p.id));
                if t_match && id_match {
                    deleted += 1;
                    false
                } else {
                    true
                }
            });
        }
        return (Vec::new(), Vec::new(), format!("DELETE {deleted}"));
    }

    // SELECT
    let table = trimmed
        .split(" FROM ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("vec_docs");
    let pts = st.tables.get(table).cloned().unwrap_or_default();
    if trimmed.contains("ORDER BY") {
        let qv: Vec<f32> = params
            .first()
            .and_then(|s| serde_json::from_str::<Vec<f32>>(s).ok())
            .unwrap_or_default();
        let tenant = params.get(1).cloned().unwrap_or_default();
        let limit = params
            .last()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(10);
        let mut scored: Vec<(f64, StoredPoint)> = pts
            .into_iter()
            .filter(|p| p.payload.get("tenant_id").and_then(Value::as_str) == Some(tenant.as_str()))
            .map(|p| (cosine_sim(&qv, &p.vector), p))
            .collect();
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored.truncate(limit);
        // Mirror MockPgVectorServer: always include `embedding` in RowDescription when `embedding` appears in SELECT!
        let forced_score = st.force_score_str.clone();
        let rows: Vec<Vec<String>> = scored
            .into_iter()
            .map(|(score, p)| {
                vec![
                    p.id,
                    forced_score.clone().unwrap_or_else(|| score.to_string()),
                    Value::Object(p.payload).to_string(),
                    json!(p.vector).to_string(),
                ]
            })
            .collect();
        let n = rows.len();
        return (
            vec!["id", "score", "payload", "embedding"],
            rows,
            format!("SELECT {n}"),
        );
    }

    if trimmed.contains("IS DISTINCT FROM") {
        let tenant = params.first().cloned().unwrap_or_default();
        let ids = params
            .get(1)
            .map(|s| parse_pg_array_lit(s))
            .unwrap_or_default();
        let rows: Vec<Vec<String>> = pts
            .into_iter()
            .filter(|p| {
                ids.contains(&p.id)
                    && p.payload.get("tenant_id").and_then(Value::as_str) != Some(tenant.as_str())
            })
            .map(|p| vec![p.id])
            .collect();
        let n = rows.len();
        return (vec!["id"], rows, format!("SELECT {n}"));
    }

    let tenant = params.first().cloned().unwrap_or_default();
    let ids = params
        .get(1)
        .map(|s| parse_pg_array_lit(s))
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = pts
        .into_iter()
        .filter(|p| {
            p.payload.get("tenant_id").and_then(Value::as_str) == Some(tenant.as_str())
                && ids.contains(&p.id)
        })
        .map(|p| {
            vec![
                p.id,
                Value::Object(p.payload).to_string(),
                json!(p.vector).to_string(),
            ]
        })
        .collect();
    let n = rows.len();
    (
        vec!["id", "payload", "embedding"],
        rows,
        format!("SELECT {n}"),
    )
}
