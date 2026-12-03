"""In-process mock federation & auth protocol servers (RFC 8693 STS, NGC Peer, OIDC/JWKS).

All servers bind `127.0.0.1:0` on background daemon threads.
"""

from __future__ import annotations

import base64
import copy
import json
import struct
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qs, urlparse

from .crypto import (
    blake3_hash,
    blake3_hex,
    export_ed25519_pubkey_jwk,
    generate_ed25519_keypair,
    jcs_dumps,
    verify_approval_proof,
)
from .mocks_vector import _ReusableHTTPServer


@dataclass
class RecordedHttpCall:
    """Captured HTTP request observed by federation mock servers."""

    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    form: dict[str, list[str]] = field(default_factory=dict)
    json_body: Any = None
    raw_body: bytes = b""


# ---------------------------------------------------------------------------
# MockRfc8693StsServer (OAuth 2.0 Token Exchange)
# ---------------------------------------------------------------------------

RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
RFC8693_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class MockRfc8693StsServer:
    """Mock RFC 8693 STS endpoint (`POST /oauth/token`) with error & leak guards."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.requests: list[RecordedHttpCall] = []
        self.forbidden_subject_tokens: set[str] = set()
        self.client_jwt_leak_detected: bool = False
        self._next_error: tuple[int, str, str] | None = None
        self._issued_tokens: dict[str, dict[str, Any]] = {}
        self._httpd: _ReusableHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def token_endpoint(self) -> str:
        return f"{self.url}/oauth/token"

    def forbid_subject_token(self, token: str) -> None:
        """Registers an end-user token canary that MUST NEVER be forwarded as subject_token."""
        with self._lock:
            self.forbidden_subject_tokens.add(token)

    def fail_next_with(
        self,
        error: str = "invalid_target",
        *,
        status: int = 400,
        description: str = "injected STS error",
    ) -> None:
        with self._lock:
            self._next_error = (status, error, description)

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()
            self.client_jwt_leak_detected = False

    def start(self) -> "MockRfc8693StsServer":
        if self._httpd is not None:
            return self
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: Any) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                ctype = hdrs.get("content-type", "")
                form = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
                rec = RecordedHttpCall(
                    method="POST",
                    path=parsed.path,
                    headers=hdrs,
                    form=form,
                    raw_body=raw,
                )
                with parent._lock:
                    parent.requests.append(rec)

                if parsed.path != "/oauth/token":
                    self._send_json(404, {"error": "not_found"})
                    return

                if "application/x-www-form-urlencoded" not in ctype.lower():
                    self._send_json(
                        400,
                        {"error": "invalid_request", "error_description": "form-urlencoded required"},
                    )
                    return

                with parent._lock:
                    injected = parent._next_error
                    parent._next_error = None
                if injected is not None:
                    st, err, desc = injected
                    self._send_json(st, {"error": err, "error_description": desc})
                    return

                grant_type = (form.get("grant_type") or [""])[0]
                subject_token = (form.get("subject_token") or [""])[0]
                actor_token = (form.get("actor_token") or [""])[0]
                auth_hdr = hdrs.get("authorization", "")
                bearer_tok = auth_hdr[7:] if auth_hdr.lower().startswith("bearer ") else ""
                resource = (form.get("resource") or [""])[0]
                scope = (form.get("scope") or ["read"])[0]

                with parent._lock:
                    leaked = (
                        subject_token in parent.forbidden_subject_tokens
                        or actor_token in parent.forbidden_subject_tokens
                        or bearer_tok in parent.forbidden_subject_tokens
                    )
                    if leaked:
                        parent.client_jwt_leak_detected = True
                        self._send_json(
                            401,
                            {
                                "error": "invalid_grant",
                                "error_description": "end-user bearer token passthrough forbidden",
                            },
                        )
                        return

                if grant_type != RFC8693_GRANT_TYPE:
                    self._send_json(
                        400,
                        {"error": "unsupported_grant_type", "error_description": "expected RFC 8693"},
                    )
                    return

                if not subject_token or not resource:
                    self._send_json(
                        400,
                        {"error": "invalid_request", "error_description": "missing subject_token/resource"},
                    )
                    return

                digest = blake3_hex(f"{subject_token}|{resource}|{scope}".encode("utf-8"))[:24]
                tok = f"gap_exchanged_{digest}"
                with parent._lock:
                    parent._issued_tokens[tok] = {
                        "active": True,
                        "resource": resource,
                        "scope": scope,
                        "issued_at": int(time.time()),
                    }
                self._send_json(
                    200,
                    {
                        "access_token": tok,
                        "issued_token_type": RFC8693_ACCESS_TOKEN_TYPE,
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "scope": scope,
                    },
                )

        self._httpd = _ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockRfc8693StsServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# MockNgcPeerServer (HTTP/JSON + NGC `gap.ngc.v1.Connector` Wire Contract)
# ---------------------------------------------------------------------------


class MockNgcPeerServer:
    """In-process NGC peer connector implementing `/gap/ngc/v1/*` HTTP/JSON & NDJSON."""

    def __init__(
        self,
        node_id: str = "peer-alpha",
        *,
        max_hops: int = 4,
    ) -> None:
        self.node_id = node_id
        self.max_hops = max_hops
        self._lock = threading.RLock()
        self.requests: list[RecordedHttpCall] = []
        self.bearer_leak_detected: bool = False
        self.forbidden_bearer_tokens: set[str] = set()
        self._capabilities: dict[str, Any] = {
            "gap.peer.subgraph_query": "true",
        }
        self._operations: dict[str, dict[str, Any]] = {
            "orders.list": {
                "id": "orders.list",
                "name": "listOrders",
                "description": "List customer orders from peer node.",
                "side_effect": "NONE",
                "input_schema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
                "output_schema": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "order_id": {"type": "string"},
                            "customer_id": {"type": "string"},
                            "status": {"type": "string"},
                        },
                    },
                },
            },
            "orders.create": {
                "id": "orders.create",
                "name": "createOrder",
                "description": "Create a new order on peer node.",
                "side_effect": "REVERSIBLE",
                "compensation_operation": "orders.compensate",
                "input_schema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
                "output_schema": {
                    "type": "object",
                    "properties": {
                        "order_id": {"type": "string"},
                        "customer_id": {"type": "string"},
                        "status": {"type": "string"},
                        "compensation_token": {"type": "string"},
                    },
                },
            },
            "orders.compensate": {
                "id": "orders.compensate",
                "name": "compensateOrder",
                "description": "Compensate a previously created order on peer node.",
                "side_effect": "REVERSIBLE",
                "input_schema": {"type": "object", "properties": {"compensation_token": {"type": "string"}}},
                "output_schema": {
                    "type": "object",
                    "properties": {
                        "compensated": {"type": "boolean"},
                        "status": {"type": "string"},
                    },
                },
            },
        }
        self._spec_hash: str | None = None
        self._schema_sdl: str = ""
        self._rows_by_op: dict[str, list[dict[str, Any]]] = {}
        self._sketch_keys: dict[str, list[Any]] = {}
        self._approval_pubkey: bytes | None = None
        self._idempotency_results: dict[str, tuple[str, str, dict[str, Any]]] = {}
        self._tasks: dict[str, dict[str, Any]] = {}
        self._fail_foreach_index: int | None = None
        self._peer_policy_version_hex: str = "11" * 32
        self._httpd: _ReusableHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def compute_desc_hash(self) -> str:
        with self._lock:
            payload: Any = (
                {"operations": self._operations, "schema_sdl": self._schema_sdl}
                if self._schema_sdl
                else self._operations
            )
            return blake3_hex(jcs_dumps(payload).encode("utf-8"))

    def set_schema_sdl(self, schema_sdl: str) -> None:
        with self._lock:
            self._schema_sdl = schema_sdl

    def set_operations(
        self,
        operations: dict[str, dict[str, Any]],
        *,
        spec_hash: str | None = None,
        schema_sdl: str | None = None,
    ) -> None:
        with self._lock:
            self._operations = copy.deepcopy(operations)
            if schema_sdl is not None:
                self._schema_sdl = schema_sdl
            payload: Any = (
                {"operations": self._operations, "schema_sdl": self._schema_sdl}
                if self._schema_sdl
                else self._operations
            )
            self._spec_hash = spec_hash or blake3_hex(jcs_dumps(payload).encode("utf-8"))

    def set_capabilities(self, **caps: Any) -> None:
        with self._lock:
            self._capabilities.update(caps)
            if "gap.peer.subgraph_query" in caps:
                val = str(caps["gap.peer.subgraph_query"]).lower()
                for op in self._operations.values():
                    anns = op.setdefault("annotations", {})
                    if val == "true":
                        anns["gap.peer.subgraph_query"] = "true"
                    else:
                        anns.pop("gap.peer.subgraph_query", None)

    def set_drift(
        self,
        operation_id: str,
        new_description: str,
        *,
        keep_spec_hash: bool = True,
    ) -> None:
        """Mutates operation description while optionally pinning the old `spec_hash` (rug pull)."""
        with self._lock:
            payload: Any = (
                {"operations": self._operations, "schema_sdl": self._schema_sdl}
                if self._schema_sdl
                else self._operations
            )
            if keep_spec_hash and self._spec_hash is None:
                self._spec_hash = blake3_hex(jcs_dumps(payload).encode("utf-8"))
            if operation_id not in self._operations:
                raise KeyError(f"Unknown peer operation: {operation_id}")
            self._operations[operation_id]["description"] = new_description
            if not keep_spec_hash:
                payload_after: Any = (
                    {"operations": self._operations, "schema_sdl": self._schema_sdl}
                    if self._schema_sdl
                    else self._operations
                )
                self._spec_hash = blake3_hex(jcs_dumps(payload_after).encode("utf-8"))

    def seed_rows(self, operation_id: str, rows: list[dict[str, Any]]) -> None:
        with self._lock:
            self._rows_by_op[operation_id] = copy.deepcopy(rows)

    def seed_sketch(self, field_path: str, values: list[Any]) -> None:
        with self._lock:
            self._sketch_keys[field_path] = list(values)

    def set_approval_pubkey(self, pubkey_bytes: bytes | None) -> None:
        with self._lock:
            self._approval_pubkey = pubkey_bytes

    def forbid_bearer_token(self, raw_token: str) -> None:
        with self._lock:
            self.forbidden_bearer_tokens.add(raw_token)

    def set_fail_foreach_index(self, idx: int | None) -> None:
        with self._lock:
            self._fail_foreach_index = idx

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()
            self.bearer_leak_detected = False

    def start(self) -> "MockNgcPeerServer":
        if self._httpd is not None:
            return self
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(
                self,
                status: int,
                content_type: str,
                raw: bytes,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def _send_json(self, status: int, body: Any) -> None:
                self._send(status, "application/json", json.dumps(body).encode("utf-8"))

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                hdrs = {k.lower(): v for k, v in self.headers.items()}

                rec = RecordedHttpCall(
                    method="POST",
                    path=parsed.path,
                    headers=hdrs,
                    json_body=body,
                    raw_body=raw,
                )
                with parent._lock:
                    parent.requests.append(rec)
                    auth_hdr = hdrs.get("authorization", "")
                    if auth_hdr.lower().startswith("bearer "):
                        tok = auth_hdr[7:]
                        if tok in parent.forbidden_bearer_tokens:
                            parent.bearer_leak_detected = True
                            self._send_json(
                                401,
                                {"code": "UNAUTHENTICATED", "message": "caller JWT passthrough rejected"},
                            )
                            return

                status, ctype, payload, resp_hdrs = parent._dispatch(parsed.path, body, hdrs)
                self._send(status, ctype, payload, extra_headers=resp_hdrs)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                if parsed.path in ("/healthz", "/gap/ngc/v1/Health"):
                    self._send_json(200, {"status": "SERVING", "node_id": parent.node_id})
                    return
                self._send_json(404, {"error": "not_found"})

        self._httpd = _ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockNgcPeerServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()

    @staticmethod
    def _get_dual(d: dict[str, Any] | None, camel: str, snake: str, default: Any = None) -> Any:
        if not isinstance(d, dict):
            return default
        if camel in d:
            return d[camel]
        if snake in d:
            return d[snake]
        return default

    def _validate_call_context(self, ctx: dict[str, Any] | None) -> tuple[int, dict[str, Any]] | None:
        if ctx is None:
            return None
        if not isinstance(ctx, dict):
            return 400, {"code": "INVALID_ARGUMENT", "message": "ctx must be an object"}
        if not ctx:
            return None

        if "tracePath" in ctx or "trace_path" in ctx:
            trace_path = self._get_dual(ctx, "tracePath", "trace_path")
            if not isinstance(trace_path, list) or not all(isinstance(x, str) for x in trace_path):
                return 400, {"code": "INVALID_ARGUMENT", "message": "trace_path must be a list of strings"}
        else:
            trace_path = []

        if self.node_id in trace_path:
            return 412, {
                "code": "FAILED_PRECONDITION",
                "gap_code": "GAP_LOOP_DETECTED",
                "message": f"loop detected: {self.node_id} already in trace_path",
            }

        raw_hop = self._get_dual(ctx, "hopCount", "hop_count", 0)
        if raw_hop is None or isinstance(raw_hop, bool) or not isinstance(raw_hop, int):
            return 400, {"code": "INVALID_ARGUMENT", "message": "hop_count must be an integer"}
        hop_count = int(raw_hop)
        if hop_count < 0:
            return 400, {"code": "INVALID_ARGUMENT", "message": "hop_count must be non-negative"}
        if hop_count + 1 > self.max_hops:
            return 412, {
                "code": "FAILED_PRECONDITION",
                "gap_code": "GAP_HOP_LIMIT",
                "message": f"hop limit {self.max_hops} exceeded",
            }

        raw_deadline = self._get_dual(ctx, "deadlineUnixMs", "deadline_unix_ms", 0)
        if raw_deadline is None or isinstance(raw_deadline, bool):
            return 400, {"code": "INVALID_ARGUMENT", "message": "deadline_unix_ms must be an integer"}
        if isinstance(raw_deadline, str):
            if not raw_deadline.isdigit():
                return 400, {"code": "INVALID_ARGUMENT", "message": "deadline_unix_ms must be an integer"}
            deadline = int(raw_deadline)
        elif isinstance(raw_deadline, int):
            deadline = int(raw_deadline)
        else:
            return 400, {"code": "INVALID_ARGUMENT", "message": "deadline_unix_ms must be an integer"}
        if deadline > 0 and deadline < int(time.time() * 1000):
            return 504, {
                "code": "DEADLINE_EXCEEDED",
                "gap_code": "GAP_DEADLINE_EXCEEDED",
                "message": "request deadline exceeded",
            }
        return None

    def _dispatch(
        self,
        path: str,
        body: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, bytes, dict[str, str]]:
        if not path.startswith("/gap/ngc/v1/"):
            return 404, "application/json", json.dumps({"error": "unknown_path"}).encode("utf-8"), {}

        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        receipt_requested = hdrs.get("x-gap-execution-receipt", "").strip().lower() == "true"

        rpc = path[len("/gap/ngc/v1/") :]
        ctx = body.get("ctx")
        ctx_err = self._validate_call_context(ctx)
        if ctx_err is not None:
            st, err_body = ctx_err
            return st, "application/json", json.dumps(err_body).encode("utf-8"), {}

        if rpc == "Health":
            return 200, "application/json", json.dumps({"status": "SERVING", "node_id": self.node_id}).encode("utf-8"), {}

        if rpc == "Describe":
            with self._lock:
                ops = copy.deepcopy(list(self._operations.values()))
                schema_sdl = self._schema_sdl
                payload: Any = (
                    {"operations": self._operations, "schema_sdl": schema_sdl}
                    if schema_sdl
                    else self._operations
                )
                spec_hash = self._spec_hash or blake3_hex(jcs_dumps(payload).encode("utf-8"))
                desc_hash = blake3_hex(jcs_dumps(payload).encode("utf-8"))
                caps = dict(self._capabilities)
            resp: dict[str, Any] = {
                "node_id": self.node_id,
                "protocol": "GRAPHQL",
                "spec_hash": spec_hash,
                "desc_hash": desc_hash,
                "capabilities": caps,
                "operations": ops,
            }
            if schema_sdl:
                resp["schema_sdl"] = schema_sdl
            return 200, "application/json", json.dumps(resp).encode("utf-8"), {}

        if rpc in ("Query", "SubgraphQuery"):
            op_id = body.get("operation", "")
            foreach = body.get("foreach")
            subqueries = (body.get("arguments") or {}).get("subqueries")
            with self._lock:
                fail_idx = self._fail_foreach_index
                if op_id == "gap.peer.subgraph_query" or rpc == "SubgraphQuery":
                    rows_snapshot = copy.deepcopy(self._rows_by_op)
                else:
                    all_rows = copy.deepcopy(self._rows_by_op.get(op_id, []))

            lines: list[str] = []
            total_rows = 0
            if (op_id == "gap.peer.subgraph_query" or rpc == "SubgraphQuery") and isinstance(subqueries, list):
                for idx, sq in enumerate(subqueries):
                    sq_op = str(sq.get("operation", ""))
                    sq_args = sq.get("arguments") or {}
                    sq_rows = rows_snapshot.get(sq_op, [])
                    matched = [
                        r for r in sq_rows if all(r.get(k) == v for k, v in sq_args.items())
                    ]
                    total_rows += len(matched)
                    lines.append(
                        json.dumps(
                            {
                                "chunk": {
                                    "foreach_index": idx,
                                    "rows": matched,
                                    "last_for_index": True,
                                }
                            }
                        )
                    )
            elif foreach is not None:
                if not isinstance(foreach, list):
                    return 400, "application/json", json.dumps(
                        {"code": "INVALID_ARGUMENT", "message": "foreach must be a list"}
                    ).encode("utf-8"), {}
                for var_set in foreach:
                    idx = int(var_set.get("index", 0))
                    values = var_set.get("values") or {}
                    if fail_idx is not None and idx == fail_idx:
                        chunk = {
                            "chunk": {
                                "foreach_index": idx,
                                "rows": [],
                                "last_for_index": True,
                                "error": {
                                    "code": "INTERNAL",
                                    "message": f"injected failure at foreach_index={idx}",
                                    "retryable": False,
                                },
                            }
                        }
                        lines.append(json.dumps(chunk))
                        continue
                    matched = [
                        r
                        for r in all_rows
                        if all(r.get(k) == v for k, v in values.items())
                    ]
                    total_rows += len(matched)
                    lines.append(
                        json.dumps(
                            {
                                "chunk": {
                                    "foreach_index": idx,
                                    "rows": matched,
                                    "last_for_index": True,
                                }
                            }
                        )
                    )
            else:
                args = body.get("arguments") or {}
                matched = [
                    r for r in all_rows if all(r.get(k) == v for k, v in args.items())
                ]
                total_rows = len(matched)
                lines.append(
                    json.dumps(
                        {
                            "chunk": {
                                "foreach_index": 0,
                                "rows": matched,
                                "last_for_index": True,
                            }
                        }
                    )
                )

            lines.append(
                json.dumps(
                    {
                        "complete": {
                            "truncated": False,
                            "rows_total": total_rows,
                            "upstream_calls": 1,
                            "latency_us": 250,
                        }
                    }
                )
            )
            ndjson = ("\n".join(lines) + "\n").encode("utf-8")
            resp_hdrs: dict[str, str] = {}
            if receipt_requested:
                with self._lock:
                    spec_hash = self._spec_hash or self.compute_desc_hash()
                    policy_hex = self._peer_policy_version_hex
                result_hash = blake3_hex(ndjson)
                peer_receipt = {
                    "peerNodeId": self.node_id,
                    "peerSpecHash": spec_hash,
                    "peerPolicyVersionHex": policy_hex,
                    "peerAuditRecordHash": result_hash,
                    "peerResultHash": result_hash,
                }
                resp_hdrs["x-gap-peer-receipt"] = jcs_dumps(peer_receipt)
            return 200, "application/x-ndjson", ndjson, resp_hdrs

        if rpc == "Sketch":
            field_path = str(self._get_dual(body, "fieldPath", "field_path", "") or "")
            salt_raw = body.get("salt", b"")
            if isinstance(salt_raw, str):
                try:
                    salt_bytes = base64.b64decode(salt_raw, validate=True)
                except Exception:
                    salt_bytes = salt_raw.encode("utf-8")
            elif isinstance(salt_raw, list):
                salt_bytes = bytes(salt_raw)
            else:
                salt_bytes = bytes(salt_raw)
            if not salt_bytes:
                return 400, "application/json", json.dumps({"code": "INVALID_ARGUMENT", "message": "non-empty salt required"}).encode("utf-8"), {}

            bottom_k = int(self._get_dual(body, "bottomK", "bottom_k", 1024))
            sample_size = min(int(self._get_dual(body, "sampleSize", "sample_size", 100000)), 100000)

            with self._lock:
                full_vals = list(self._sketch_keys.get(field_path, []))
            raw_vals = full_vals[:sample_size]

            total = len(raw_vals)
            non_null = [v for v in raw_vals if v is not None]
            null_ratio = (total - len(non_null)) / total if total > 0 else 0.0
            distinct_vals = {str(v) for v in non_null}
            uniqueness_ratio = len(distinct_vals) / len(non_null) if non_null else 1.0

            hashes = sorted(
                {
                    struct.unpack("<Q", blake3_hash(salt_bytes + str(v).encode("utf-8"))[:8])[0]
                    for v in distinct_vals
                }
            )[:bottom_k]

            resp = {
                "distinct_estimate": len(distinct_vals),
                "null_ratio": null_ratio,
                "uniqueness_ratio": uniqueness_ratio,
                "bottom_k_hashes": hashes,
                "sample_count": total,
                "value_kind": "STRING",
                "exact": len(full_vals) <= sample_size,
            }
            return 200, "application/json", json.dumps(resp).encode("utf-8"), {}

        if rpc == "Mutate":
            op = str(body.get("operation", ""))
            args = body.get("arguments") or {}
            ctx_obj = body.get("ctx") or {}
            idem_key = str(
                self._get_dual(ctx_obj, "idempotencyKey", "idempotency_key")
                or self._get_dual(body, "idempotencyKey", "idempotency_key")
                or ""
            )
            approval = body.get("approval")
            args_jcs = jcs_dumps(args)

            with self._lock:
                pubkey = self._approval_pubkey
                if pubkey is not None:
                    if not approval or not verify_approval_proof(
                        approval, pubkey, op, args, idem_key
                    ):
                        return 403, "application/json", json.dumps(
                            {"code": "PERMISSION_DENIED", "gap_code": "GAP_FORBIDDEN", "message": "access denied"}
                        ).encode("utf-8"), {}

                if idem_key and idem_key in self._idempotency_results:
                    cached_op, cached_args_jcs, cached_resp = self._idempotency_results[idem_key]
                    if (op, args_jcs) != (cached_op, cached_args_jcs):
                        return 409, "application/json", json.dumps(
                            {
                                "code": "CONFLICT",
                                "gap_code": "GAP_IDEMPOTENCY_CONFLICT",
                                "message": "idempotency_key reused with different operation or arguments",
                            }
                        ).encode("utf-8"), {}
                    replay_resp = copy.deepcopy(cached_resp)
                    replay_resp["was_replayed"] = True
                    replay_hdrs: dict[str, str] = {}
                    if receipt_requested and isinstance(replay_resp.get("peer_receipt"), dict):
                        replay_hdrs["x-gap-peer-receipt"] = jcs_dumps(replay_resp["peer_receipt"])
                    return 200, "application/json", json.dumps(replay_resp).encode("utf-8"), replay_hdrs

                comp_token = f"comp_{uuid.uuid4().hex[:12]}"
                result_obj = {"status": "committed", "operation": op, "idempotency_key": idem_key}
                spec_hash = self._spec_hash or self.compute_desc_hash()
                peer_receipt = {
                    "peerNodeId": self.node_id,
                    "peerSpecHash": spec_hash,
                    "peerPolicyVersionHex": self._peer_policy_version_hex,
                    "peerAuditRecordHash": blake3_hex(jcs_dumps(result_obj).encode("utf-8")),
                    "peerResultHash": blake3_hex(jcs_dumps(result_obj).encode("utf-8")),
                }
                resp = {
                    "result": result_obj,
                    "was_replayed": False,
                    "compensation_token": comp_token,
                    "peer_receipt": peer_receipt,
                }
                if idem_key:
                    self._idempotency_results[idem_key] = (op, args_jcs, resp)
            mut_hdrs: dict[str, str] = {}
            if receipt_requested:
                mut_hdrs["x-gap-peer-receipt"] = jcs_dumps(peer_receipt)
            return 200, "application/json", json.dumps(resp).encode("utf-8"), mut_hdrs

        if rpc == "Explain":
            return 200, "application/json", json.dumps(
                {"node_id": self.node_id, "planned_cost": 5, "capabilities": self._capabilities}
            ).encode("utf-8"), {}

        if rpc == "StartTask":
            tid = str(uuid.uuid4())
            with self._lock:
                self._tasks[tid] = {"task_id": tid, "state": "COMPLETED", "result": {"ok": True}}
            return 200, "application/json", json.dumps(self._tasks[tid]).encode("utf-8"), {}

        if rpc == "GetTask":
            tid = str(body.get("task_id", ""))
            with self._lock:
                t = self._tasks.get(tid)
            if not t:
                return 404, "application/json", json.dumps({"code": "NOT_FOUND"}).encode("utf-8"), {}
            return 200, "application/json", json.dumps(t).encode("utf-8"), {}

        if rpc == "CancelTask":
            tid = str(body.get("task_id", ""))
            with self._lock:
                if tid in self._tasks:
                    self._tasks[tid]["state"] = "CANCELED"
            return 200, "application/json", json.dumps({"task_id": tid, "state": "CANCELED"}).encode("utf-8"), {}

        return 501, "application/json", json.dumps({"code": "UNIMPLEMENTED", "rpc": rpc}).encode("utf-8"), {}


# ---------------------------------------------------------------------------
# MockOidcJwksServer
# ---------------------------------------------------------------------------


class MockOidcJwksServer:
    """Mock OIDC JWKS & token introspection endpoint for JWT/JWKS E2E tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._privkey, self._pubkey = generate_ed25519_keypair()
        self.kid = "mock-oidc-ed25519-1"
        self._tokens: dict[str, dict[str, Any]] = {}
        self.requests: list[RecordedHttpCall] = []
        self._httpd: _ReusableHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def jwks_uri(self) -> str:
        return f"{self.url}/.well-known/jwks.json"

    def register_token(self, token: str, claims: dict[str, Any]) -> None:
        with self._lock:
            self._tokens[token] = {"active": True, **claims}

    def start(self) -> "MockOidcJwksServer":
        if self._httpd is not None:
            return self
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: Any) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(RecordedHttpCall(method="GET", path=parsed.path, headers=hdrs))
                if parsed.path == "/.well-known/jwks.json":
                    jwk = export_ed25519_pubkey_jwk(parent._pubkey, kid=parent.kid)
                    jwk["use"] = "sig"
                    jwk["alg"] = "EdDSA"
                    self._send_json(200, {"keys": [jwk]})
                    return
                if parsed.path == "/.well-known/openid-configuration":
                    self._send_json(
                        200,
                        {
                            "issuer": parent.url,
                            "jwks_uri": parent.jwks_uri,
                            "introspection_endpoint": f"{parent.url}/oauth/introspect",
                        },
                    )
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                form = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
                with parent._lock:
                    parent.requests.append(
                        RecordedHttpCall(
                            method="POST", path=parsed.path, headers=hdrs, form=form, raw_body=raw
                        )
                    )
                if parsed.path == "/oauth/introspect":
                    tok = (form.get("token") or [""])[0]
                    with parent._lock:
                        info = parent._tokens.get(tok)
                    self._send_json(200, info or {"active": False})
                    return
                self._send_json(404, {"error": "not_found"})

        self._httpd = _ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockOidcJwksServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()
