//! In-process loopback mock servers for RFC 8693 STS and NGC Peer endpoints (`FED-001`..`FED-010`).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use gap_sec::audit::jcs::to_rfc8785_jcs;
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::json::JsonValue;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct RecordedHttpCall {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub raw_body: Vec<u8>,
    pub json_body: Option<Value>,
}

#[derive(Default)]
pub struct MockStsState {
    pub requests: Vec<RecordedHttpCall>,
    pub forbidden_subject_tokens: BTreeSet<String>,
    pub client_jwt_leak_detected: bool,
    pub redirect_location: Option<String>,
    pub next_error: Option<(u16, String, String)>,
}

pub struct MockHttpServer {
    pub addr: SocketAddr,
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

pub async fn start_mock_sts(state: Arc<Mutex<MockStsState>>) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback sts");
    let addr = listener.local_addr().expect("local addr");
    let st = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let _ = handle_sts_conn(stream, st_conn).await;
            });
        }
    });
    MockHttpServer { addr, handle }
}

pub struct MockPeerState {
    pub node_id: String,
    pub max_hops: u32,
    pub requests: Vec<RecordedHttpCall>,
    pub forbidden_bearer_tokens: BTreeSet<String>,
    pub bearer_leak_detected: bool,
    pub flat_describe_payload: Value,
    pub canonical_describe_payload: Option<Value>,
    pub rows_by_op: BTreeMap<String, Vec<Value>>,
    pub sketch_keys: BTreeMap<String, Vec<Option<String>>>,
    pub hostile_sketch_response: Option<Value>,
    pub fail_foreach_index: Option<u32>,
    pub idempotency_results: BTreeMap<String, (String, String, Value)>,
    pub redirect_location: Option<String>,
    pub inject_error: Option<(u16, Value)>,
    pub stall_ms: u64,
    pub use_chunked_ndjson: bool,
    pub tasks: BTreeMap<String, Value>,
}

impl Default for MockPeerState {
    fn default() -> Self {
        let ops = json!([
            {
                "id": "orders.list",
                "name": "listOrders",
                "description": "List customer orders from peer node.",
                "side_effect": "NONE",
                "input_schema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
                "output_schema": {"type": "array"}
            },
            {
                "id": "orders.create",
                "name": "createOrder",
                "description": "Create a new order on peer node.",
                "side_effect": "REVERSIBLE",
                "compensation_operation": "orders.compensate",
                "input_schema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
                "output_schema": {"type": "object"}
            }
        ]);
        let flat = json!({
            "node_id": "peer-alpha",
            "protocol": "GRAPHQL",
            "spec_hash": "initial-peer-spec-hash",
            "desc_hash": "initial-peer-desc-hash",
            "capabilities": {
                "foreach_batch": true,
                "sketch": true,
                "dry_run": true,
                "idempotency": true,
                "explain": true,
                "tasks": true,
                "gap.peer.subgraph_query": "true"
            },
            "operations": ops,
            "schema_sdl": "type Order { id: ID! customer_id: ID! total: Int! } type Query { listOrders(customer_id: ID): [Order!]! } type Mutation { createOrder(customer_id: ID!): Order! }"
        });
        Self {
            node_id: "peer-alpha".to_owned(),
            max_hops: 4,
            requests: Vec::new(),
            forbidden_bearer_tokens: BTreeSet::new(),
            bearer_leak_detected: false,
            flat_describe_payload: flat,
            canonical_describe_payload: None,
            rows_by_op: BTreeMap::new(),
            sketch_keys: BTreeMap::new(),
            hostile_sketch_response: None,
            fail_foreach_index: None,
            idempotency_results: BTreeMap::new(),
            redirect_location: None,
            inject_error: None,
            stall_ms: 0,
            use_chunked_ndjson: false,
            tasks: BTreeMap::new(),
        }
    }
}

pub async fn start_mock_peer(state: Arc<Mutex<MockPeerState>>) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback peer");
    let addr = listener.local_addr().expect("local addr");
    let st = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st_conn = Arc::clone(&st);
            tokio::spawn(async move {
                let _ = handle_peer_conn(stream, st_conn).await;
            });
        }
    });
    MockHttpServer { addr, handle }
}

async fn read_http_req(
    stream: &mut TcpStream,
) -> Result<(String, String, BTreeMap<String, String>, Vec<u8>), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 4096];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        let n = stream.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 256 * 1024 {
            return Err(());
        }
    }
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or(())?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_owned();
    let path = parts.next().ok_or(())?.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let tv = v.trim().to_owned();
            if lk == "content-length" {
                content_length = tv.parse::<usize>().unwrap_or(0);
            }
            headers.insert(lk, tv);
        }
    }

    let mut body = buf[(header_end + 4)..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Ok((method, path, headers, body))
}

async fn write_http_resp(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), ()> {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        500 => "Internal Server Error",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    stream.write_all(body).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())?;
    Ok(())
}

async fn write_chunked_ndjson_resp(stream: &mut TcpStream, lines: &[String]) -> Result<(), ()> {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
    for line in lines {
        let mut with_nl = line.as_bytes().to_vec();
        with_nl.push(b'\n');
        let chunk_hdr = format!("{:x}\r\n", with_nl.len());
        stream
            .write_all(chunk_hdr.as_bytes())
            .await
            .map_err(|_| ())?;
        stream.write_all(&with_nl).await.map_err(|_| ())?;
        stream.write_all(b"\r\n").await.map_err(|_| ())?;
    }
    stream.write_all(b"0\r\n\r\n").await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())?;
    Ok(())
}

fn parse_form(raw: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(raw);
    let mut out = BTreeMap::new();
    for pair in text.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_sts_conn(mut stream: TcpStream, state: Arc<Mutex<MockStsState>>) -> Result<(), ()> {
    let (method, path, headers, raw_body) = read_http_req(&mut stream).await?;
    let form = parse_form(&raw_body);

    let (redirect, injected_err, leaked) = {
        let mut guard = state.lock().await;
        guard.requests.push(RecordedHttpCall {
            method: method.clone(),
            path: path.clone(),
            headers: headers.clone(),
            raw_body: raw_body.clone(),
            json_body: None,
        });
        let redirect = guard.redirect_location.clone();
        let injected = guard.next_error.take();
        let subj = form.get("subject_token").cloned().unwrap_or_default();
        let actor = form.get("actor_token").cloned().unwrap_or_default();
        let auth = headers.get("authorization").cloned().unwrap_or_default();
        let bearer = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .unwrap_or("");
        let leaked = guard.forbidden_subject_tokens.contains(&subj)
            || guard.forbidden_subject_tokens.contains(&actor)
            || guard.forbidden_subject_tokens.contains(bearer);
        if leaked {
            guard.client_jwt_leak_detected = true;
        }
        (redirect, injected, leaked)
    };

    if let Some(loc) = redirect {
        let body = b"{\"error\":\"redirect\"}";
        return write_http_resp(
            &mut stream,
            302,
            "application/json",
            &[("Location", &loc)],
            body,
        )
        .await;
    }
    if path != "/oauth/token" || method != "POST" {
        return write_http_resp(
            &mut stream,
            404,
            "application/json",
            &[],
            b"{\"error\":\"not_found\"}",
        )
        .await;
    }
    if leaked {
        let body = br#"{"error":"invalid_grant","error_description":"end-user bearer token passthrough forbidden"}"#;
        return write_http_resp(&mut stream, 401, "application/json", &[], body).await;
    }
    if let Some((st, err, desc)) = injected_err {
        let body = serde_json::to_vec(&json!({"error": err, "error_description": desc}))
            .unwrap_or_default();
        return write_http_resp(&mut stream, st, "application/json", &[], &body).await;
    }

    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let subject_token = form.get("subject_token").map(String::as_str).unwrap_or("");
    let resource = form.get("resource").map(String::as_str).unwrap_or("");
    let scope = form.get("scope").map(String::as_str).unwrap_or("read");

    if grant_type != "urn:ietf:params:oauth:grant-type:token-exchange"
        || subject_token.is_empty()
        || resource.is_empty()
    {
        let body = br#"{"error":"invalid_request","error_description":"missing required RFC 8693 parameter"}"#;
        return write_http_resp(&mut stream, 400, "application/json", &[], body).await;
    }

    let digest = hex_encode(&blake3_hash(
        format!("{subject_token}|{resource}|{scope}").as_bytes(),
    ));
    let tok = format!("gap_exchanged_{}", &digest[..24]);
    let resp = json!({
        "access_token": tok,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "token_type": "Bearer",
        "expires_in": 300,
        "scope": scope,
    });
    let body = serde_json::to_vec(&resp).unwrap_or_default();
    write_http_resp(&mut stream, 200, "application/json", &[], &body).await
}

async fn handle_peer_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockPeerState>>,
) -> Result<(), ()> {
    let (method, path, headers, raw_body) = read_http_req(&mut stream).await?;
    let json_body: Value = if raw_body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&raw_body).unwrap_or_else(|_| json!({}))
    };

    let (stall_ms, redirect, inject_error, leaked, node_id, max_hops, use_chunked) = {
        let mut guard = state.lock().await;
        guard.requests.push(RecordedHttpCall {
            method,
            path: path.clone(),
            headers: headers.clone(),
            raw_body: raw_body.clone(),
            json_body: Some(json_body.clone()),
        });
        let auth = headers.get("authorization").cloned().unwrap_or_default();
        let bearer = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .unwrap_or("");
        let leaked = !bearer.is_empty() && guard.forbidden_bearer_tokens.contains(bearer);
        if leaked {
            guard.bearer_leak_detected = true;
        }
        (
            guard.stall_ms,
            guard.redirect_location.clone(),
            guard.inject_error.clone(),
            leaked,
            guard.node_id.clone(),
            guard.max_hops,
            guard.use_chunked_ndjson,
        )
    };

    if stall_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(stall_ms)).await;
    }

    if let Some(loc) = redirect {
        return write_http_resp(
            &mut stream,
            302,
            "application/json",
            &[("Location", &loc)],
            b"{\"error\":\"redirect\"}",
        )
        .await;
    }

    if leaked {
        let body = br#"{"code":"UNAUTHENTICATED","message":"caller JWT passthrough rejected"}"#;
        return write_http_resp(&mut stream, 401, "application/json", &[], body).await;
    }

    if let Some((status, err_json)) = inject_error {
        let body = serde_json::to_vec(&err_json).unwrap_or_default();
        return write_http_resp(&mut stream, status, "application/json", &[], &body).await;
    }

    if !path.starts_with("/gap/ngc/v1/") {
        return write_http_resp(
            &mut stream,
            404,
            "application/json",
            &[],
            b"{\"error\":\"unknown_path\"}",
        )
        .await;
    }
    let rpc = &path["/gap/ngc/v1/".len()..];

    if let Some(ctx) = json_body.get("ctx").and_then(Value::as_object) {
        if let Some(tp) = ctx
            .get("trace_path")
            .or_else(|| ctx.get("tracePath"))
            .and_then(Value::as_array)
            && tp.iter().any(|v| v.as_str() == Some(node_id.as_str()))
        {
            let err = json!({"code":"FAILED_PRECONDITION","gap_code":"GAP_LOOP_DETECTED","message":"loop detected"});
            return write_http_resp(
                &mut stream,
                412,
                "application/json",
                &[],
                &serde_json::to_vec(&err).unwrap_or_default(),
            )
            .await;
        }
        let hop = ctx
            .get("hop_count")
            .or_else(|| ctx.get("hopCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        if hop + 1 > max_hops {
            let err = json!({"code":"FAILED_PRECONDITION","gap_code":"GAP_HOP_LIMIT","message":"hop limit exceeded"});
            return write_http_resp(
                &mut stream,
                412,
                "application/json",
                &[],
                &serde_json::to_vec(&err).unwrap_or_default(),
            )
            .await;
        }
    }

    match rpc {
        "Health" => {
            let body = serde_json::to_vec(&json!({"status": "SERVING", "version": "gap/0.1", "details": {"node_id": node_id}})).unwrap_or_default();
            write_http_resp(&mut stream, 200, "application/json", &[], &body).await
        }
        "Describe" => {
            let guard = state.lock().await;
            let payload = guard
                .canonical_describe_payload
                .clone()
                .unwrap_or_else(|| guard.flat_describe_payload.clone());
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_resp(&mut stream, 200, "application/json", &[], &body).await
        }
        "Query" => {
            let op_id = json_body
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("");
            let foreach = json_body.get("foreach").and_then(Value::as_array);
            let (rows, fail_idx) = {
                let guard = state.lock().await;
                (
                    guard.rows_by_op.get(op_id).cloned().unwrap_or_default(),
                    guard.fail_foreach_index,
                )
            };
            let mut lines = Vec::new();
            let mut total_rows = 0_u64;
            if let Some(sets) = foreach {
                for vs in sets {
                    let idx = vs.get("index").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let vals = vs.get("values").and_then(Value::as_object);
                    if fail_idx == Some(idx) {
                        lines.push(json!({
                            "rows": {
                                "foreachIndex": idx,
                                "rows": [],
                                "lastForIndex": true,
                                "error": {
                                    "code": "INTERNAL",
                                    "message": format!("injected failure at foreach_index={idx}"),
                                    "retryable": false
                                }
                            }
                        }).to_string());
                        continue;
                    }
                    let matched: Vec<Value> = rows
                        .iter()
                        .filter(|r| match (r.as_object(), vals) {
                            (Some(ro), Some(vo)) => vo.iter().all(|(k, v)| ro.get(k) == Some(v)),
                            _ => true,
                        })
                        .cloned()
                        .collect();
                    total_rows += matched.len() as u64;
                    lines.push(
                        json!({
                            "chunk": {
                                "foreach_index": idx,
                                "rows": matched,
                                "last_for_index": true
                            }
                        })
                        .to_string(),
                    );
                }
            } else {
                let args = json_body.get("arguments").and_then(Value::as_object);
                let matched: Vec<Value> = rows
                    .iter()
                    .filter(|r| match (r.as_object(), args) {
                        (Some(ro), Some(ao)) => ao.iter().all(|(k, v)| ro.get(k) == Some(v)),
                        _ => true,
                    })
                    .cloned()
                    .collect();
                total_rows = matched.len() as u64;
                lines.push(
                    json!({
                        "chunk": {
                            "foreach_index": 0,
                            "rows": matched,
                            "last_for_index": true
                        }
                    })
                    .to_string(),
                );
            }
            lines.push(
                json!({
                    "complete": {
                        "truncated": false,
                        "rows_total": total_rows,
                        "upstream_calls": 1,
                        "latency_us": 120
                    }
                })
                .to_string(),
            );
            if use_chunked {
                write_chunked_ndjson_resp(&mut stream, &lines).await
            } else {
                let body = (lines.join("\n") + "\n").into_bytes();
                write_http_resp(&mut stream, 200, "application/x-ndjson", &[], &body).await
            }
        }
        "Sketch" => {
            let hostile = state.lock().await.hostile_sketch_response.clone();
            if let Some(h) = hostile {
                let body = serde_json::to_vec(&h).unwrap_or_default();
                return write_http_resp(&mut stream, 200, "application/json", &[], &body).await;
            }
            let field_path = json_body
                .get("field_path")
                .or_else(|| json_body.get("fieldPath"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let salt_str = json_body.get("salt").and_then(Value::as_str).unwrap_or("");
            if salt_str.is_empty() {
                return write_http_resp(
                    &mut stream,
                    400,
                    "application/json",
                    &[],
                    br#"{"code":"INVALID_ARGUMENT","message":"non-empty salt required"}"#,
                )
                .await;
            }
            let sample_size = json_body
                .get("sample_size")
                .or_else(|| json_body.get("sampleSize"))
                .and_then(Value::as_u64)
                .unwrap_or(1000) as usize;
            let bottom_k = json_body
                .get("bottom_k")
                .or_else(|| json_body.get("bottomK"))
                .and_then(Value::as_u64)
                .unwrap_or(1024) as usize;
            let raw_vals = state
                .lock()
                .await
                .sketch_keys
                .get(field_path)
                .cloned()
                .unwrap_or_default();
            let slice: Vec<_> = raw_vals.into_iter().take(sample_size).collect();
            let total = slice.len();
            let non_null: Vec<String> = slice.into_iter().flatten().collect();
            let null_ratio = if total > 0 {
                (total - non_null.len()) as f64 / total as f64
            } else {
                0.0
            };
            let distinct: BTreeSet<String> = non_null.iter().cloned().collect();
            let uniq_ratio = if non_null.is_empty() {
                1.0
            } else {
                distinct.len() as f64 / non_null.len() as f64
            };
            let mut hashes: Vec<u64> = distinct
                .iter()
                .map(|v| {
                    let mut input = salt_str.as_bytes().to_vec();
                    input.extend_from_slice(v.as_bytes());
                    let h = blake3_hash(&input);
                    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
                })
                .collect();
            hashes.sort_unstable();
            hashes.dedup();
            hashes.truncate(bottom_k);
            let resp = json!({
                "distinct_estimate": distinct.len(),
                "null_ratio": null_ratio,
                "uniqueness_ratio": uniq_ratio,
                "bottom_k_hashes": hashes,
                "sample_count": total,
                "value_kind": "STRING",
                "exact": true
            });
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            write_http_resp(&mut stream, 200, "application/json", &[], &body).await
        }
        "Mutate" => {
            let op = json_body
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let args = json_body
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let dry_run = json_body
                .get("dry_run")
                .or_else(|| json_body.get("dryRun"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ctx = json_body.get("ctx").and_then(Value::as_object);
            let idem_key = ctx
                .and_then(|c| c.get("idempotency_key").or_else(|| c.get("idempotencyKey")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let args_jcs = to_rfc8785_jcs(&serde_to_gap_json(&args)).unwrap_or_default();
            let mut guard = state.lock().await;
            if !dry_run
                && !idem_key.is_empty()
                && let Some((cached_op, cached_args, cached_resp)) =
                    guard.idempotency_results.get(&idem_key)
            {
                if *cached_op != op || *cached_args != args_jcs {
                    return write_http_resp(
                        &mut stream,
                        409,
                        "application/json",
                        &[],
                        br#"{"code":"CONFLICT","gap_code":"GAP_IDEMPOTENCY_CONFLICT","message":"idempotency_key conflict"}"#,
                    )
                    .await;
                }
                let mut replay = cached_resp.clone();
                if let Some(obj) = replay.as_object_mut() {
                    obj.insert("was_replayed".to_owned(), Value::Bool(true));
                }
                return write_http_resp(
                    &mut stream,
                    200,
                    "application/json",
                    &[],
                    &serde_json::to_vec(&replay).unwrap_or_default(),
                )
                .await;
            }
            let resp = json!({
                "result": {"status": if dry_run { "dry_run" } else { "committed" }, "operation": op, "idempotency_key": idem_key},
                "outcome": if dry_run { "OUTCOME_DRY_RUN" } else { "OUTCOME_APPLIED" },
                "was_replayed": false,
                "compensation_token": format!("comp_{}", idem_key),
                "dry_run_report": if dry_run { json!({"would_apply": true}) } else { Value::Null }
            });
            if !dry_run && !idem_key.is_empty() {
                guard
                    .idempotency_results
                    .insert(idem_key, (op, args_jcs, resp.clone()));
            }
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            write_http_resp(&mut stream, 200, "application/json", &[], &body).await
        }
        "Explain" => {
            let body = serde_json::to_vec(&json!({
                "nativeQuery": format!("peer:{}:{}", node_id, json_body.get("operation").and_then(Value::as_str).unwrap_or("")),
                "details": {"planned_cost": 5}
            })).unwrap_or_default();
            write_http_resp(&mut stream, 200, "application/json", &[], &body).await
        }
        "StartTask" => {
            let tid = "task-001".to_owned();
            let status = json!({
                "taskId": tid,
                "state": "COMPLETED",
                "message": "done",
                "seq": 1
            });
            state.lock().await.tasks.insert(tid, status.clone());
            write_http_resp(
                &mut stream,
                200,
                "application/json",
                &[],
                &serde_json::to_vec(&status).unwrap_or_default(),
            )
            .await
        }
        "GetTask" => {
            let tid = json_body
                .get("taskId")
                .or_else(|| json_body.get("task_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let found = state.lock().await.tasks.get(tid).cloned();
            match found {
                Some(t) => {
                    write_http_resp(
                        &mut stream,
                        200,
                        "application/json",
                        &[],
                        &serde_json::to_vec(&t).unwrap_or_default(),
                    )
                    .await
                }
                None => {
                    write_http_resp(
                        &mut stream,
                        404,
                        "application/json",
                        &[],
                        br#"{"code":"NOT_FOUND","message":"task not found"}"#,
                    )
                    .await
                }
            }
        }
        "CancelTask" => {
            let tid = json_body
                .get("taskId")
                .or_else(|| json_body.get("task_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let status = json!({
                "taskId": tid,
                "state": "CANCELED",
                "message": "canceled",
                "seq": 2
            });
            write_http_resp(
                &mut stream,
                200,
                "application/json",
                &[],
                &serde_json::to_vec(&status).unwrap_or_default(),
            )
            .await
        }
        _ => {
            write_http_resp(
                &mut stream,
                501,
                "application/json",
                &[],
                br#"{"code":"UNIMPLEMENTED","message":"unimplemented"}"#,
            )
            .await
        }
    }
}

fn serde_to_gap_json(val: &Value) -> JsonValue {
    match val {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                JsonValue::Int(i)
            } else {
                JsonValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => JsonValue::String(s.clone()),
        Value::Array(arr) => JsonValue::Array(arr.iter().map(serde_to_gap_json).collect()),
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), serde_to_gap_json(v));
            }
            JsonValue::Object(out)
        }
    }
}

fn encode_proto<M: gap_ngc_sdk::json::ProtoMessage>(m: &M) -> Vec<u8> {
    m.encode_to_vec()
}

fn decode_proto<M: gap_ngc_sdk::json::ProtoMessage>(bytes: &[u8]) -> M {
    M::decode(bytes).expect("decode proto")
}

pub fn make_test_struct<S: gap_ngc_sdk::json::ProtoMessage>(entries: &[(&str, Value)]) -> S {
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert((*k).to_owned(), v.clone());
    }
    let st = gap_ngc_sdk::error::json_map_to_prost_struct(&map);
    let wire = encode_proto(&st);
    decode_proto(&wire)
}
