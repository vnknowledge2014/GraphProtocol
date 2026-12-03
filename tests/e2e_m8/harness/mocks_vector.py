"""In-process mock vector protocol servers (Qdrant HTTP, Chroma v2 HTTP, PgVector TCP PGv3).

All servers bind `127.0.0.1:0` on background daemon threads so they work cleanly across
both synchronous and asynchronous tests as well as external `gap serve` child processes.
"""

from __future__ import annotations

import copy
import json
import math
import re
import socketserver
import struct
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _strict_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return bool(a == b)


@dataclass
class RecordedRequest:
    """Captured request observed by a mock server."""

    method: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    raw_body: bytes = b""


@dataclass
class VectorPoint:
    """In-memory vector point stored by mock vector backends."""

    point_id: str
    vector: list[float]
    payload: dict[str, Any] = field(default_factory=dict)
    document: str | None = None


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _dot_product(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def _euclidean_distance(a: list[float], b: list[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b, strict=True)))


def _score_point(query_vec: list[float], point_vec: list[float], distance: str) -> float:
    d = distance.lower()
    if d in ("cosine", "cos"):
        return _cosine_similarity(query_vec, point_vec)
    if d in ("dot", "ip", "inner_product"):
        return _dot_product(query_vec, point_vec)
    if d in ("euclid", "euclidean", "l2"):
        return _euclidean_distance(query_vec, point_vec)
    raise ValueError(f"Unsupported distance metric: {distance}")


def _sort_key_for_distance(distance: str) -> bool:
    """Returns True if higher score is better (descending), False if lower distance is better."""
    return distance.lower() not in ("euclid", "euclidean", "l2")


# ---------------------------------------------------------------------------
# MockQdrantServer (HTTP/REST)
# ---------------------------------------------------------------------------


def _validate_qdrant_filter(flt: dict[str, Any] | None) -> None:
    if not flt:
        return
    for key in ("must", "must_not", "should"):
        for cond in flt.get(key, []):
            if any(k in cond for k in ("must", "must_not", "should")):
                _validate_qdrant_filter(cond)
            elif "range" in cond:
                rng = cond["range"]
                if not isinstance(rng, dict):
                    raise ValueError("range must be an object")
                for bound_k in ("gt", "gte", "lt", "lte"):
                    if bound_k in rng:
                        bval = rng[bound_k]
                        if isinstance(bval, bool) or not isinstance(bval, (int, float)):
                            raise ValueError(
                                f"range.{bound_k} must be numeric, got {type(bval).__name__}"
                            )


def _eval_qdrant_filter(flt: dict[str, Any] | None, point: VectorPoint) -> bool:
    if not flt:
        return True
    for cond in flt.get("must", []):
        if not _eval_qdrant_condition(cond, point):
            return False
    for cond in flt.get("must_not", []):
        if _eval_qdrant_condition(cond, point):
            return False
    should = flt.get("should", [])
    if should and not any(_eval_qdrant_condition(c, point) for c in should):
        return False
    return True


def _eval_qdrant_condition(cond: dict[str, Any], point: VectorPoint) -> bool:
    if "has_id" in cond:
        return str(point.point_id) in {str(x) for x in cond["has_id"]}
    if any(k in cond for k in ("must", "must_not", "should")):
        return _eval_qdrant_filter(cond, point)

    key = cond.get("key")
    if not isinstance(key, str):
        return False
    val = point.point_id if key == "id" and "id" not in point.payload else point.payload.get(key)

    if "match" in cond:
        match = cond["match"]
        if "value" in match:
            return _strict_eq(val, match["value"])
        if "any" in match:
            return any(_strict_eq(val, item) for item in match["any"])
        if "except" in match:
            return not any(_strict_eq(val, item) for item in match["except"])
    if "range" in cond:
        rng = cond["range"]
        if not isinstance(rng, dict):
            raise ValueError("range must be an object")
        for bound_k in ("gt", "gte", "lt", "lte"):
            if bound_k in rng:
                bval = rng[bound_k]
                if isinstance(bval, bool) or not isinstance(bval, (int, float)):
                    raise ValueError(
                        f"range.{bound_k} must be numeric, got {type(bval).__name__}"
                    )
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return False
        if "gt" in rng and not (val > rng["gt"]):
            return False
        if "gte" in rng and not (val >= rng["gte"]):
            return False
        if "lt" in rng and not (val < rng["lt"]):
            return False
        if "lte" in rng and not (val <= rng["lte"]):
            return False
        return True
    return False


class MockQdrantServer:
    """In-memory HTTP/REST Qdrant mock with pre-filter pushdown & fault injection."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._collections: dict[str, dict[str, Any]] = {}
        self._points: dict[str, dict[str, VectorPoint]] = {}
        self.requests: list[RecordedRequest] = []
        self.bearer_leak_detected: bool = False
        self._behavior: dict[str, Any] = {
            "expected_api_key": None,
            "reject_bearer_auth": False,
            "disable_prefilter": False,
            "reject_filters": False,
            "return_oversized": False,
            "return_500_secret": None,
            "fail_batch_index": None,
        }
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def seed(
        self,
        collection: str,
        points: list[dict[str, Any]],
        *,
        dimension: int = 4,
        distance: str = "Cosine",
    ) -> None:
        with self._lock:
            self._collections[collection] = {"dimension": dimension, "distance": distance}
            col_points = self._points.setdefault(collection, {})
            for p in points:
                pid = str(p["id"])
                col_points[pid] = VectorPoint(
                    point_id=pid,
                    vector=[float(x) for x in p["vector"]],
                    payload=copy.deepcopy(p.get("payload") or {}),
                )

    def get_points_snapshot(self, collection: str) -> dict[str, VectorPoint]:
        with self._lock:
            return copy.deepcopy(self._points.get(collection, {}))

    def set_behavior(self, **kwargs: Any) -> None:
        with self._lock:
            self._behavior.update(kwargs)

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()
            self.bearer_leak_detected = False

    def start(self) -> "MockQdrantServer":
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

            def _read_json(self) -> tuple[bytes, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                if not raw:
                    return raw, None
                return raw, json.loads(raw.decode("utf-8"))

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                raw_body, body = self._read_json()
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                rec = RecordedRequest(
                    method=method,
                    path=parsed.path,
                    query=parse_qs(parsed.query),
                    headers=hdrs,
                    json_body=body,
                    raw_body=raw_body,
                )
                with parent._lock:
                    parent.requests.append(rec)
                    behavior = dict(parent._behavior)
                    if "authorization" in hdrs:
                        parent.bearer_leak_detected = True

                if behavior["reject_bearer_auth"] and "authorization" in hdrs:
                    self._send_json(403, {"status": {"error": "forbidden bearer forwarding"}})
                    return

                expected_key = behavior["expected_api_key"]
                if expected_key is not None and hdrs.get("api-key") != expected_key:
                    self._send_json(401, {"status": {"error": "unauthorized api-key"}})
                    return

                secret_500 = behavior["return_500_secret"]
                if secret_500 is not None:
                    msg = f"Internal Qdrant failure connecting to {secret_500} " + ("X" * 1400)
                    self._send_json(500, {"status": {"error": msg}})
                    return

                try:
                    status, resp = parent._dispatch(method, parsed.path, body, behavior)
                except (ValueError, TypeError) as exc:
                    status, resp = 400, {"error": str(exc)}
                self._send_json(status, resp)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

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

    def __enter__(self) -> "MockQdrantServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def _search_single(
        self,
        col: str,
        req: dict[str, Any],
        behavior: dict[str, Any],
    ) -> tuple[int, Any]:
        with self._lock:
            meta = self._collections.get(col)
            if meta is None:
                return 404, {"status": {"error": f"Collection `{col}` doesn't exist!"}}
            points = list(self._points.get(col, {}).values())

        flt = req.get("filter")
        if flt is not None and behavior["reject_filters"]:
            return 400, {"status": {"error": "pre-filter unsupported on this collection"}}
        _validate_qdrant_filter(flt)

        vec = req.get("vector")
        text_query: str | None = None
        if vec is None:
            q = req.get("query")
            if isinstance(q, list):
                vec = q
            elif isinstance(q, str):
                text_query = q
            elif isinstance(q, dict):
                vec = q.get("nearest")
                if vec is None and isinstance(q.get("text"), str):
                    text_query = q.get("text")
        if text_query is None:
            for key in ("query_text", "text"):
                val = req.get(key)
                if isinstance(val, str):
                    text_query = val
                    break

        if vec is None and text_query is None:
            return 400, {"status": {"error": "missing vector in search request"}}

        if vec is not None:
            if not isinstance(vec, list):
                return 400, {"status": {"error": "vector must be a list of floats"}}
            if len(vec) != meta["dimension"]:
                return 400, {
                    "status": {
                        "error": f"vector dimension mismatch: expected {meta['dimension']}, got {len(vec)}"
                    }
                }
            for elem in vec:
                if isinstance(elem, bool) or not isinstance(elem, (int, float)) or not math.isfinite(float(elem)):
                    return 400, {"status": {"error": "vector contains non-numeric or non-finite value"}}

        raw_limit = req.get("limit", 10)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            return 400, {"status": {"error": "limit must be an integer"}}
        limit = int(raw_limit)
        if limit <= 0:
            return 400, {"status": {"error": "limit must be positive"}}

        with_payload = bool(req.get("with_payload", True))
        with_vector = bool(req.get("with_vector", False))
        score_threshold = req.get("score_threshold")
        dist_name = meta["distance"]

        if not behavior["disable_prefilter"] and flt is not None:
            points = [p for p in points if _eval_qdrant_filter(flt, p)]

        scored: list[tuple[float, VectorPoint]] = []
        if vec is not None:
            qvec = [float(x) for x in vec]
            for p in points:
                s = _score_point(qvec, p.vector, dist_name)
                if score_threshold is not None:
                    if _sort_key_for_distance(dist_name) and s < float(score_threshold):
                        continue
                    if not _sort_key_for_distance(dist_name) and s > float(score_threshold):
                        continue
                scored.append((s, p))
        else:
            assert text_query is not None
            terms = {tok for tok in re.findall(r"[a-z0-9]+", text_query.lower()) if tok}
            for p in points:
                blob = " ".join(
                    str(v).lower() for v in p.payload.values() if isinstance(v, (str, int, float))
                )
                if p.document:
                    blob += " " + p.document.lower()
                doc_terms = set(re.findall(r"[a-z0-9]+", blob))
                overlap = len(terms & doc_terms) if terms else 0
                s = (overlap / len(terms)) if terms else 0.0
                if score_threshold is not None and s < float(score_threshold):
                    continue
                scored.append((s, p))

        scored.sort(key=lambda item: item[0], reverse=_sort_key_for_distance(dist_name))
        hits = []
        for s, p in scored[:limit]:
            hit: dict[str, Any] = {"id": p.point_id, "version": 1, "score": s}
            if with_payload:
                payload = copy.deepcopy(p.payload)
                if behavior["return_oversized"]:
                    payload["_oversized_blob"] = "A" * (1024 * 1024 + 4096)
                hit["payload"] = payload
            if with_vector:
                hit["vector"] = list(p.vector)
            hits.append(hit)
        return 200, hits

    def _dispatch(
        self,
        method: str,
        path: str,
        body: Any,
        behavior: dict[str, Any],
    ) -> tuple[int, Any]:
        # GET /collections
        if path == "/collections" and method == "GET":
            with self._lock:
                cols = [{"name": name} for name in sorted(self._collections)]
            return 200, {"result": {"collections": cols}, "status": "ok"}

        # GET /collections/{col}
        m = re.fullmatch(r"/collections/([^/]+)", path)
        if m:
            col = m.group(1)
            if method == "GET":
                with self._lock:
                    meta = self._collections.get(col)
                if meta is None:
                    return 404, {"status": {"error": f"Collection `{col}` not found"}}
                return 200, {
                    "result": {
                        "status": "green",
                        "config": {
                            "params": {
                                "vectors": {
                                    "size": meta["dimension"],
                                    "distance": meta["distance"],
                                }
                            }
                        },
                    },
                    "status": "ok",
                }
            if method == "PUT":
                vec_cfg = (body or {}).get("vectors", {})
                with self._lock:
                    self._collections[col] = {
                        "dimension": int(vec_cfg.get("size", 4)),
                        "distance": str(vec_cfg.get("distance", "Cosine")),
                    }
                    self._points.setdefault(col, {})
                return 200, {"result": True, "status": "ok"}

        # POST /collections/{col}/points/search | /points/query
        m = re.fullmatch(r"/collections/([^/]+)/points/(search|query)", path)
        if m and method == "POST":
            col, endpoint = m.group(1), m.group(2)
            status, res = self._search_single(col, body or {}, behavior)
            if status != 200:
                return status, res
            if endpoint == "query":
                return 200, {"result": {"points": res}, "status": "ok", "time": 0.001}
            return 200, {"result": res, "status": "ok", "time": 0.001}

        # POST /collections/{col}/points/search/batch | /points/query/batch
        m = re.fullmatch(r"/collections/([^/]+)/points/(search|query)/batch", path)
        if m and method == "POST":
            col, endpoint = m.group(1), m.group(2)
            searches = (body or {}).get("searches", [])
            fail_idx = behavior["fail_batch_index"]
            if fail_idx is not None and 0 <= fail_idx < len(searches):
                return 400, {"status": {"error": f"batch search item {fail_idx} failed"}}
            out = []
            for item in searches:
                status, res = self._search_single(col, item, behavior)
                if status != 200:
                    return status, res
                out.append({"points": res} if endpoint == "query" else res)
            return 200, {"result": out, "status": "ok", "time": 0.001}

        # POST /collections/{col}/points/scroll
        m = re.fullmatch(r"/collections/([^/]+)/points/scroll", path)
        if m and method == "POST":
            col = m.group(1)
            req = body or {}
            flt = req.get("filter")
            if flt is not None and behavior["reject_filters"]:
                return 400, {"status": {"error": "pre-filter unsupported on scroll"}}
            _validate_qdrant_filter(flt)
            raw_limit = req.get("limit", 100)
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
                return 400, {"status": {"error": "limit must be an integer"}}
            limit = int(raw_limit)
            if limit <= 0:
                return 400, {"status": {"error": "limit must be positive"}}
            with self._lock:
                if col not in self._collections:
                    return 404, {"status": {"error": f"Collection `{col}` not found"}}
                points = list(self._points.get(col, {}).values())
            if not behavior["disable_prefilter"] and flt is not None:
                points = [p for p in points if _eval_qdrant_filter(flt, p)]
            with_payload = bool(req.get("with_payload", True))
            with_vector = bool(req.get("with_vector", False))
            items = []
            for p in points[:limit]:
                entry: dict[str, Any] = {"id": p.point_id}
                if with_payload:
                    entry["payload"] = copy.deepcopy(p.payload)
                if with_vector:
                    entry["vector"] = list(p.vector)
                items.append(entry)
            return 200, {"result": {"points": items, "next_page_offset": None}, "status": "ok"}

        # POST /collections/{col}/points (get by ids)
        m = re.fullmatch(r"/collections/([^/]+)/points", path)
        if m and method == "POST":
            col = m.group(1)
            req = body or {}
            ids = [str(x) for x in req.get("ids", [])]
            with_payload = bool(req.get("with_payload", True))
            with_vector = bool(req.get("with_vector", False))
            with self._lock:
                if col not in self._collections:
                    return 404, {"status": {"error": f"Collection `{col}` not found"}}
                col_points = self._points.get(col, {})
                found = [col_points[i] for i in ids if i in col_points]
            items = []
            for p in found:
                entry: dict[str, Any] = {"id": p.point_id}
                if with_payload:
                    payload = copy.deepcopy(p.payload)
                    if behavior["return_oversized"]:
                        payload["_oversized_blob"] = "A" * (1024 * 1024 + 4096)
                    entry["payload"] = payload
                if with_vector:
                    entry["vector"] = list(p.vector)
                items.append(entry)
            return 200, {"result": items, "status": "ok"}

        # PUT /collections/{col}/points (upsert)
        if m and method == "PUT":
            col = m.group(1)
            pts = (body or {}).get("points", [])
            with self._lock:
                meta = self._collections.get(col)
                if meta is None:
                    return 404, {"status": {"error": f"Collection `{col}` not found"}}
                expected_dim = meta["dimension"]
                for p in pts:
                    vec = p.get("vector")
                    if not isinstance(vec, list) or len(vec) != expected_dim:
                        return 400, {
                            "status": {
                                "error": f"vector dimension mismatch: expected {expected_dim}"
                            }
                        }
                    for elem in vec:
                        if (
                            isinstance(elem, bool)
                            or not isinstance(elem, (int, float))
                            or not math.isfinite(float(elem))
                        ):
                            return 400, {
                                "status": {"error": "vector contains non-numeric or non-finite value"}
                            }
                col_points = self._points.setdefault(col, {})
                for p in pts:
                    pid = str(p["id"])
                    col_points[pid] = VectorPoint(
                        point_id=pid,
                        vector=[float(x) for x in p["vector"]],
                        payload=copy.deepcopy(p.get("payload") or {}),
                    )
            return 200, {"result": {"operation_id": 1, "status": "completed"}, "status": "ok"}

        # POST /collections/{col}/points/delete
        m = re.fullmatch(r"/collections/([^/]+)/points/delete", path)
        if m and method == "POST":
            col = m.group(1)
            req = body or {}
            with self._lock:
                if col not in self._collections:
                    return 404, {"status": {"error": f"Collection `{col}` not found"}}
                col_points = self._points.get(col, {})
                if "points" in req:
                    for pid in req["points"]:
                        col_points.pop(str(pid), None)
                elif "filter" in req:
                    to_del = [
                        pid
                        for pid, pt in col_points.items()
                        if _eval_qdrant_filter(req["filter"], pt)
                    ]
                    for pid in to_del:
                        col_points.pop(pid, None)
            return 200, {"result": {"operation_id": 2, "status": "completed"}, "status": "ok"}

        return 404, {"status": {"error": f"Unhandled Qdrant mock path: {method} {path}"}}


# ---------------------------------------------------------------------------
# MockChromaServer (Chroma v2 HTTP)
# ---------------------------------------------------------------------------


def _eval_chroma_where(
    where: dict[str, Any] | None,
    metadata: dict[str, Any],
    point_id: str | None = None,
) -> bool:
    if not where:
        return True
    if not isinstance(where, dict):
        raise ValueError("Chroma where clause must be an object")
    if "$and" in where:
        return all(_eval_chroma_where(c, metadata, point_id=point_id) for c in where["$and"])
    if "$or" in where:
        return any(_eval_chroma_where(c, metadata, point_id=point_id) for c in where["$or"])

    for field_name, cond in where.items():
        if field_name.startswith("$"):
            continue
        val = (
            point_id
            if field_name == "id" and "id" not in metadata and point_id is not None
            else metadata.get(field_name)
        )
        if isinstance(cond, dict):
            for op, target in cond.items():
                if op == "$eq":
                    if not _strict_eq(val, target):
                        return False
                elif op == "$ne":
                    if _strict_eq(val, target):
                        return False
                elif op == "$in":
                    if not isinstance(target, list):
                        raise ValueError("$in target must be a list")
                    if not any(_strict_eq(val, item) for item in target):
                        return False
                elif op == "$nin":
                    if not isinstance(target, list):
                        raise ValueError("$nin target must be a list")
                    if any(_strict_eq(val, item) for item in target):
                        return False
                elif op in ("$gt", "$gte", "$lt", "$lte"):
                    if isinstance(target, bool) or not isinstance(target, (int, float)):
                        raise ValueError(f"{op} target must be numeric, got {type(target).__name__}")
                    if isinstance(val, bool) or not isinstance(val, (int, float)):
                        return False
                    if op == "$gt" and not (val > target):
                        return False
                    if op == "$gte" and not (val >= target):
                        return False
                    if op == "$lt" and not (val < target):
                        return False
                    if op == "$lte" and not (val <= target):
                        return False
                else:
                    raise ValueError(f"Unsupported Chroma where operator: {op}")
        else:
            if not _strict_eq(val, cond):
                return False
    return True


class MockChromaServer:
    """In-memory Chroma v2 HTTP server with `$and` pre-filtering & batch queries."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._collections: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._id_to_key: dict[str, tuple[str, str, str]] = {}
        self._points: dict[tuple[str, str, str], dict[str, VectorPoint]] = {}
        self.requests: list[RecordedRequest] = []
        self.bearer_leak_detected: bool = False
        self._behavior: dict[str, Any] = {
            "expected_token": None,
            "reject_bearer_auth": False,
            "disable_prefilter": False,
            "reject_filters": False,
            "return_oversized": False,
            "return_500_secret": None,
        }
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def seed(
        self,
        collection: str,
        points: list[dict[str, Any]],
        *,
        tenant: str = "default_tenant",
        database: str = "default_database",
        metric: str = "cosine",
        collection_id: str | None = None,
    ) -> str:
        key = (tenant, database, collection)
        with self._lock:
            if key not in self._collections:
                cid = collection_id or str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{tenant}/{database}/{collection}"))
                self._collections[key] = {
                    "id": cid,
                    "name": collection,
                    "tenant": tenant,
                    "database": database,
                    "metric": metric,
                }
                self._id_to_key[cid] = key
            else:
                cid = self._collections[key]["id"]
            col_points = self._points.setdefault(key, {})
            for p in points:
                pid = str(p["id"])
                col_points[pid] = VectorPoint(
                    point_id=pid,
                    vector=[float(x) for x in p["vector"]],
                    payload=copy.deepcopy(p.get("metadata") or p.get("payload") or {}),
                    document=p.get("document"),
                )
            return cid

    def set_behavior(self, **kwargs: Any) -> None:
        with self._lock:
            self._behavior.update(kwargs)

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()
            self.bearer_leak_detected = False

    def start(self) -> "MockChromaServer":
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

            def _read_json(self) -> tuple[bytes, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                if not raw:
                    return raw, None
                return raw, json.loads(raw.decode("utf-8"))

            def _handle(self, method: str) -> None:
                parsed = urlparse(self.path)
                raw_body, body = self._read_json()
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                rec = RecordedRequest(
                    method=method,
                    path=parsed.path,
                    query=parse_qs(parsed.query),
                    headers=hdrs,
                    json_body=body,
                    raw_body=raw_body,
                )
                with parent._lock:
                    parent.requests.append(rec)
                    behavior = dict(parent._behavior)
                    if "authorization" in hdrs:
                        parent.bearer_leak_detected = True

                if behavior["reject_bearer_auth"] and "authorization" in hdrs:
                    self._send_json(403, {"error": "forbidden bearer forwarding"})
                    return

                expected_tok = behavior["expected_token"]
                if expected_tok is not None and hdrs.get("x-chroma-token") != expected_tok:
                    self._send_json(401, {"error": "unauthorized chroma token"})
                    return

                if behavior["return_500_secret"] is not None:
                    msg = f"Chroma internal failure {behavior['return_500_secret']} " + ("Y" * 1400)
                    self._send_json(500, {"error": msg})
                    return

                try:
                    status, resp = parent._dispatch(method, parsed.path, body, behavior)
                except (ValueError, TypeError) as exc:
                    status, resp = 400, {"error": str(exc)}
                self._send_json(status, resp)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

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

    def __enter__(self) -> "MockChromaServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def _resolve_key(self, tenant: str, database: str, col_ref: str) -> tuple[str, str, str] | None:
        key = (tenant, database, col_ref)
        if key in self._collections:
            return key
        mapped = self._id_to_key.get(col_ref)
        if mapped and mapped[0] == tenant and mapped[1] == database:
            return mapped
        return None

    def _dispatch(
        self,
        method: str,
        path: str,
        body: Any,
        behavior: dict[str, Any],
    ) -> tuple[int, Any]:
        # GET /api/v2/tenants/{t}/databases/{d}/collections/{name}
        m = re.fullmatch(r"/api/v2/tenants/([^/]+)/databases/([^/]+)/collections/([^/]+)", path)
        if m and method == "GET":
            t, d, col_ref = m.groups()
            with self._lock:
                key = self._resolve_key(t, d, col_ref)
                if key is None:
                    return 404, {"error": f"Collection {col_ref} not found"}
                meta = self._collections[key]
                return 200, {
                    "id": meta["id"],
                    "name": meta["name"],
                    "tenant": t,
                    "database": d,
                    "metadata": {"hnsw:space": meta["metric"]},
                }

        # POST /api/v2/tenants/{t}/databases/{d}/collections
        # GET  /api/v2/tenants/{t}/databases/{d}/collections
        m = re.fullmatch(r"/api/v2/tenants/([^/]+)/databases/([^/]+)/collections", path)
        if m and method == "GET":
            t, d = m.groups()
            with self._lock:
                cols = [
                    {
                        "id": meta["id"],
                        "name": meta["name"],
                        "tenant": ct,
                        "database": cd,
                        "metadata": {"hnsw:space": meta["metric"]},
                    }
                    for (ct, cd, _), meta in sorted(self._collections.items())
                    if ct == t and cd == d
                ]
            return 200, cols
        if m and method == "POST":
            t, d = m.groups()
            name = (body or {}).get("name", "default")
            cid = self.seed(name, [], tenant=t, database=d)
            return 200, {"id": cid, "name": name, "tenant": t, "database": d}

        # POST /api/v2/tenants/{t}/databases/{d}/collections/{id_or_name}/{action}
        m = re.fullmatch(
            r"/api/v2/tenants/([^/]+)/databases/([^/]+)/collections/([^/]+)/(query|get|upsert|delete)",
            path,
        )
        if m and method == "POST":
            t, d, col_ref, action = m.groups()
            req = body or {}
            with self._lock:
                key = self._resolve_key(t, d, col_ref)
                if key is None:
                    return 404, {"error": f"Collection {col_ref} not found"}
                meta = self._collections[key]
                col_points = self._points[key]

                if action == "upsert":
                    ids = req.get("ids", [])
                    embeddings = req.get("embeddings", [])
                    metadatas = req.get("metadatas") or [{} for _ in ids]
                    documents = req.get("documents") or [None for _ in ids]
                    for pid, emb, md, doc in zip(ids, embeddings, metadatas, documents, strict=True):
                        spid = str(pid)
                        col_points[spid] = VectorPoint(
                            point_id=spid,
                            vector=[float(x) for x in emb],
                            payload=copy.deepcopy(md or {}),
                            document=doc,
                        )
                    return 200, True

                if action == "delete":
                    where = req.get("where")
                    ids = req.get("ids")
                    to_del: list[str] = []
                    for pid, pt in col_points.items():
                        if ids is not None and pid not in {str(x) for x in ids}:
                            continue
                        if where is not None and not _eval_chroma_where(
                            where, pt.payload, point_id=pt.point_id
                        ):
                            continue
                        to_del.append(pid)
                    for pid in to_del:
                        col_points.pop(pid, None)
                    return 200, to_del

                where = req.get("where")
                if where is not None and behavior["reject_filters"]:
                    return 400, {"error": "where pre-filter unsupported"}

                points_list = list(col_points.values())
                if not behavior["disable_prefilter"] and where is not None:
                    points_list = [
                        p
                        for p in points_list
                        if _eval_chroma_where(where, p.payload, point_id=p.point_id)
                    ]

                include = set(req.get("include", ["metadatas", "documents", "distances"]))

                if action == "get":
                    req_ids = req.get("ids")
                    if req_ids is not None:
                        id_set = {str(x) for x in req_ids}
                        points_list = [p for p in points_list if p.point_id in id_set]
                    return 200, {
                        "ids": [p.point_id for p in points_list],
                        "metadatas": [copy.deepcopy(p.payload) for p in points_list]
                        if "metadatas" in include
                        else None,
                        "documents": [p.document for p in points_list]
                        if "documents" in include
                        else None,
                        "embeddings": [list(p.vector) for p in points_list]
                        if "embeddings" in include
                        else None,
                    }

                if action == "query":
                    q_embs = req.get("query_embeddings", [])
                    raw_n = req.get("n_results", 10)
                    if isinstance(raw_n, bool) or not isinstance(raw_n, int) or int(raw_n) <= 0:
                        return 400, {"error": "n_results must be a positive integer"}
                    n_results = int(raw_n)
                    metric = meta["metric"].lower()

                    def chroma_dist(q_vec: list[float], p_vec: list[float]) -> float:
                        if metric in ("cosine", "cos"):
                            return 1.0 - _cosine_similarity(q_vec, p_vec)
                        if metric in ("ip", "dot", "inner_product"):
                            return -_dot_product(q_vec, p_vec)
                        return _euclidean_distance(q_vec, p_vec) ** 2

                    res_ids: list[list[str]] = []
                    res_dists: list[list[float]] = []
                    res_metas: list[list[dict[str, Any]]] = []
                    res_docs: list[list[str | None]] = []
                    res_embs: list[list[list[float]]] = []

                    q_texts = req.get("query_texts", [])
                    if not q_embs and isinstance(q_texts, list) and q_texts:
                        for q_text in q_texts:
                            terms = {
                                tok
                                for tok in re.findall(r"[a-z0-9]+", str(q_text).lower())
                                if tok
                            }

                            def _chroma_text_dist(p: VectorPoint) -> float:
                                blob = " ".join(
                                    str(v).lower()
                                    for v in p.payload.values()
                                    if isinstance(v, (str, int, float))
                                )
                                if p.document:
                                    blob += " " + p.document.lower()
                                doc_terms = set(re.findall(r"[a-z0-9]+", blob))
                                overlap = len(terms & doc_terms) if terms else 0
                                score = (overlap / len(terms)) if terms else 0.0
                                if metric in ("ip", "dot", "inner_product"):
                                    return -score
                                return 1.0 - score

                            ranked = sorted(
                                ((_chroma_text_dist(p), p) for p in points_list),
                                key=lambda item: item[0],
                            )[:n_results]
                            res_ids.append([p.point_id for _, p in ranked])
                            res_dists.append([d for d, _ in ranked])
                            metas = []
                            for _, p in ranked:
                                md = copy.deepcopy(p.payload)
                                if behavior["return_oversized"]:
                                    md["_oversized_blob"] = "B" * (1024 * 1024 + 4096)
                                metas.append(md)
                            res_metas.append(metas)
                            res_docs.append([p.document for _, p in ranked])
                            res_embs.append([list(p.vector) for _, p in ranked])

                    for q_vec in q_embs:
                        qf = [float(x) for x in q_vec]
                        ranked = sorted(
                            ((chroma_dist(qf, p.vector), p) for p in points_list),
                            key=lambda item: item[0],
                        )[:n_results]
                        res_ids.append([p.point_id for _, p in ranked])
                        res_dists.append([d for d, _ in ranked])
                        metas = []
                        for _, p in ranked:
                            md = copy.deepcopy(p.payload)
                            if behavior["return_oversized"]:
                                md["_oversized_blob"] = "B" * (1024 * 1024 + 4096)
                            metas.append(md)
                        res_metas.append(metas)
                        res_docs.append([p.document for _, p in ranked])
                        res_embs.append([list(p.vector) for _, p in ranked])

                    return 200, {
                        "ids": res_ids,
                        "distances": res_dists if "distances" in include else None,
                        "metadatas": res_metas if "metadatas" in include else None,
                        "documents": res_docs if "documents" in include else None,
                        "embeddings": res_embs if "embeddings" in include else None,
                    }

        return 404, {"error": f"Unhandled Chroma v2 path: {method} {path}"}


# ---------------------------------------------------------------------------
# MockPgVectorServer (Genuine TCP PostgreSQL v3 Wire Protocol)
# ---------------------------------------------------------------------------


def _pg_msg(tag: bytes, payload: bytes) -> bytes:
    return tag + struct.pack("!I", len(payload) + 4) + payload


def _pg_cstr(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _pg_error_response(message: str, sqlstate: str = "42000") -> bytes:
    body = b"S" + _pg_cstr("ERROR") + b"C" + _pg_cstr(sqlstate) + b"M" + _pg_cstr(message) + b"\x00"
    return _pg_msg(b"E", body)


def _pg_row_description(columns: list[tuple[str, int]]) -> bytes:
    parts = [struct.pack("!H", len(columns))]
    for name, oid in columns:
        parts.append(_pg_cstr(name))
        parts.append(struct.pack("!IhIhih", 0, 0, oid, -1, -1, 0))
    return _pg_msg(b"T", b"".join(parts))


def _pg_data_row(values: list[str | None]) -> bytes:
    parts = [struct.pack("!H", len(values))]
    for v in values:
        if v is None:
            parts.append(struct.pack("!i", -1))
        else:
            raw = v.encode("utf-8")
            parts.append(struct.pack("!I", len(raw)) + raw)
    return _pg_msg(b"D", b"".join(parts))


def _parse_pg_vector_literal(val: Any) -> list[float]:
    if isinstance(val, list):
        return [float(x) for x in val]
    s = str(val).strip()
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [float(x.strip()) for x in inner.split(",")]
    return json.loads(s)


@dataclass
class RecordedSqlQuery:
    """Captured SQL query + bound parameters on MockPgVectorServer."""

    sql: str
    params: list[Any]
    mode: str  # "simple" | "extended"


@dataclass(frozen=True)
class _PgLexResult:
    comment_stripped: str
    no_lits_preserve_ident: str
    bare_sql: str
    filter_sql: str
    literals: tuple[str, ...]
    unclosed_error: str | None
    multi_stmt: bool


class MockPgVectorServer:
    """Genuine TCP PostgreSQL v3 wire-protocol mock server with Simple & Extended Query support."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tables: dict[str, dict[str, VectorPoint]] = {}
        self.queries: list[RecordedSqlQuery] = []
        self.requests: list[RecordedSqlQuery] = []
        self._behavior: dict[str, Any] = {
            "disable_prefilter": False,
            "reject_filters": False,
            "reject_unparameterized": False,
            "return_500_secret": None,
            "return_oversized": False,
        }
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def dsn(self) -> str:
        return f"postgresql://127.0.0.1:{self.port}/gap_test"

    def seed(self, table: str, points: list[dict[str, Any]]) -> None:
        with self._lock:
            tbl = self._tables.setdefault(table, {})
            for p in points:
                pid = str(p["id"])
                tbl[pid] = VectorPoint(
                    point_id=pid,
                    vector=[float(x) for x in p["vector"]],
                    payload=copy.deepcopy(p.get("payload") or p.get("metadata") or {}),
                )

    def set_behavior(self, **kwargs: Any) -> None:
        with self._lock:
            self._behavior.update(kwargs)

    def clear_requests(self) -> None:
        with self._lock:
            self.queries.clear()
            self.requests.clear()

    def start(self) -> "MockPgVectorServer":
        if self._server is not None:
            return self
        parent = self

        class PgTcpHandler(socketserver.BaseRequestHandler):
            def _recv_exact(self, n: int) -> bytes:
                chunks = []
                remaining = n
                while remaining > 0:
                    chunk = self.request.recv(remaining)
                    if not chunk:
                        raise EOFError("Client closed PGv3 connection")
                    chunks.append(chunk)
                    remaining -= len(chunk)
                return b"".join(chunks)

            def _send_ready(self) -> None:
                self.request.sendall(_pg_msg(b"Z", b"I"))

            def _read_startup(self) -> bool:
                while True:
                    hdr = self._recv_exact(4)
                    length = struct.unpack("!I", hdr)[0]
                    if length < 8:
                        return False
                    body = self._recv_exact(length - 4)
                    code = struct.unpack("!I", body[:4])[0]
                    if code == 80877103:  # SSLRequest
                        self.request.sendall(b"N")
                        continue
                    if code == 196608:  # Protocol 3.0
                        self.request.sendall(_pg_msg(b"R", struct.pack("!i", 0)))  # AuthOk
                        for k, v in (
                            ("server_version", "16.0"),
                            ("client_encoding", "UTF8"),
                            ("standard_conforming_strings", "on"),
                        ):
                            self.request.sendall(_pg_msg(b"S", _pg_cstr(k) + _pg_cstr(v)))
                        self.request.sendall(_pg_msg(b"K", struct.pack("!II", 1, 1)))
                        self._send_ready()
                        return True
                    return False

            def handle(self) -> None:
                statements: dict[str, tuple[str, list[int]]] = {}
                portals: dict[str, tuple[str, list[Any]]] = {}
                try:
                    if not self._read_ready_startup():
                        return
                except EOFError:
                    return

                while True:
                    try:
                        tag = self._recv_exact(1)
                        length = struct.unpack("!I", self._recv_exact(4))[0]
                        payload = self._recv_exact(length - 4) if length > 4 else b""
                    except EOFError:
                        break

                    if tag == b"X":  # Terminate
                        break
                    if tag == b"Q":  # Simple Query
                        sql = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
                        try:
                            cols, rows, cmd_tag = parent._execute_sql(sql, [], "simple")
                            if cols:
                                self.request.sendall(_pg_row_description(cols))
                                for row in rows:
                                    self.request.sendall(_pg_data_row(row))
                            self.request.sendall(_pg_msg(b"C", _pg_cstr(cmd_tag)))
                        except Exception as exc:
                            self.request.sendall(_pg_error_response(str(exc)))
                        self._send_ready()
                    elif tag == b"P":  # Parse
                        idx0 = payload.index(b"\x00")
                        stmt_name = payload[:idx0].decode("utf-8")
                        rest = payload[idx0 + 1 :]
                        idx1 = rest.index(b"\x00")
                        sql = rest[:idx1].decode("utf-8")
                        tail = rest[idx1 + 1 :]
                        num_params = struct.unpack("!H", tail[:2])[0]
                        oids = list(struct.unpack(f"!{num_params}I", tail[2 : 2 + 4 * num_params]))
                        statements[stmt_name] = (sql, oids)
                        self.request.sendall(_pg_msg(b"1", b""))  # ParseComplete
                    elif tag == b"B":  # Bind
                        idx0 = payload.index(b"\x00")
                        portal_name = payload[:idx0].decode("utf-8")
                        rest = payload[idx0 + 1 :]
                        idx1 = rest.index(b"\x00")
                        stmt_name = rest[:idx1].decode("utf-8")
                        pos = idx1 + 1
                        num_fmts = struct.unpack("!H", rest[pos : pos + 2])[0]
                        pos += 2
                        p_fmts = list(struct.unpack(f"!{num_fmts}H", rest[pos : pos + 2 * num_fmts]))
                        pos += 2 * num_fmts
                        num_vals = struct.unpack("!H", rest[pos : pos + 2])[0]
                        pos += 2
                        params: list[Any] = []
                        for i in range(num_vals):
                            plen = struct.unpack("!i", rest[pos : pos + 4])[0]
                            pos += 4
                            if plen == -1:
                                params.append(None)
                            else:
                                raw_p = rest[pos : pos + plen]
                                pos += plen
                                fmt = (
                                    p_fmts[0]
                                    if len(p_fmts) == 1
                                    else (p_fmts[i] if i < len(p_fmts) else 0)
                                )
                                if fmt == 1 and len(raw_p) == 4:
                                    params.append(struct.unpack("!i", raw_p)[0])
                                elif fmt == 1 and len(raw_p) == 8:
                                    params.append(struct.unpack("!q", raw_p)[0])
                                else:
                                    params.append(raw_p.decode("utf-8", errors="replace"))
                        sql, _ = statements.get(stmt_name, ("", []))
                        portals[portal_name] = (sql, params)
                        self.request.sendall(_pg_msg(b"2", b""))  # BindComplete
                    elif tag == b"D":  # Describe
                        kind = chr(payload[0])
                        name = payload[1:].rstrip(b"\x00").decode("utf-8")
                        if kind == "S":
                            sql, oids = statements.get(name, ("", []))
                            param_desc = struct.pack("!H", len(oids)) + b"".join(
                                struct.pack("!I", oid) for oid in oids
                            )
                            self.request.sendall(_pg_msg(b"t", param_desc))
                            cols = parent._infer_columns(sql)
                            if cols:
                                self.request.sendall(_pg_row_description(cols))
                            else:
                                self.request.sendall(_pg_msg(b"n", b""))
                        else:
                            sql, _ = portals.get(name, ("", []))
                            cols = parent._infer_columns(sql)
                            if cols:
                                self.request.sendall(_pg_row_description(cols))
                            else:
                                self.request.sendall(_pg_msg(b"n", b""))
                    elif tag == b"E":  # Execute
                        idx0 = payload.index(b"\x00")
                        portal_name = payload[:idx0].decode("utf-8")
                        sql, params = portals.get(portal_name, ("", []))
                        try:
                            cols, rows, cmd_tag = parent._execute_sql(sql, params, "extended")
                            for row in rows:
                                self.request.sendall(_pg_data_row(row))
                            self.request.sendall(_pg_msg(b"C", _pg_cstr(cmd_tag)))
                        except Exception as exc:
                            self.request.sendall(_pg_error_response(str(exc)))
                    elif tag == b"C":  # Close statement or portal
                        kind = chr(payload[0]) if payload else ""
                        name = payload[1:].rstrip(b"\x00").decode("utf-8") if len(payload) > 1 else ""
                        if kind == "S":
                            statements.pop(name, None)
                        elif kind == "P":
                            portals.pop(name, None)
                        self.request.sendall(_pg_msg(b"3", b""))  # CloseComplete
                    elif tag == b"S":  # Sync
                        self._send_ready()
                    elif tag == b"H":  # Flush
                        continue

            def _read_ready_startup(self) -> bool:
                return self._read_startup()

        class ReusableTcpServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = ReusableTcpServer(("127.0.0.1", 0), PgTcpHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockPgVectorServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()

    @staticmethod
    def _decode_pg_escape_literal(raw_body: str) -> str:
        out: list[str] = []
        j = 0
        m = len(raw_body)
        escape_map = {
            "n": "\n",
            "r": "\r",
            "t": "\t",
            "b": "\b",
            "f": "\f",
            "\\": "\\",
            "'": "'",
        }
        while j < m:
            c = raw_body[j]
            if c == "\\" and j + 1 < m:
                nxt = raw_body[j + 1]
                out.append(escape_map.get(nxt, nxt))
                j += 2
            elif c == "'" and j + 1 < m and raw_body[j + 1] == "'":
                out.append("'")
                j += 2
            else:
                out.append(c)
                j += 1
        return "".join(out)

    @classmethod
    def _lex_pg_sql(cls, sql: str) -> _PgLexResult:
        n = len(sql)
        i = 0
        cs_parts: list[str] = []
        nl_parts: list[str] = []
        bare_parts: list[str] = []
        flt_parts: list[str] = []
        literals: list[str] = []
        unclosed_error: str | None = None
        saw_semicolon = False
        multi_stmt = False
        prev_was_ident_char = False

        while i < n:
            ch = sql[i]

            # Line comment: -- ... \n
            if ch == "-" and i + 1 < n and sql[i + 1] == "-":
                nl_pos = sql.find("\n", i + 2)
                i = nl_pos if nl_pos != -1 else n
                cs_parts.append(" ")
                nl_parts.append(" ")
                bare_parts.append(" ")
                flt_parts.append(" ")
                prev_was_ident_char = False
                continue

            # Nested block comment: /* /* ... */ */
            if ch == "/" and i + 1 < n and sql[i + 1] == "*":
                depth = 1
                i += 2
                while i < n and depth > 0:
                    if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                        depth += 1
                        i += 2
                    elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                        depth -= 1
                        i += 2
                    else:
                        i += 1
                if depth > 0 and unclosed_error is None:
                    unclosed_error = "unterminated SQL block comment"
                cs_parts.append(" ")
                nl_parts.append(" ")
                bare_parts.append(" ")
                flt_parts.append(" ")
                prev_was_ident_char = False
                continue

            # PostgreSQL escape string literal: E'...' / e'...'
            if (
                ch in ("e", "E")
                and i + 1 < n
                and sql[i + 1] == "'"
                and not prev_was_ident_char
            ):
                if saw_semicolon:
                    multi_stmt = True
                start = i
                i += 2
                closed = False
                while i < n:
                    c = sql[i]
                    if c == "\\":
                        i += 2 if i + 1 < n else 1
                    elif c == "'":
                        if i + 1 < n and sql[i + 1] == "'":
                            i += 2
                        else:
                            i += 1
                            closed = True
                            break
                    else:
                        i += 1
                if not closed and unclosed_error is None:
                    unclosed_error = "unterminated SQL escape string literal"
                lit = sql[start:i]
                decoded = cls._decode_pg_escape_literal(sql[start + 2 : i - 1]) if closed else ""
                lit_idx = len(literals)
                literals.append(decoded)
                cs_parts.append(lit)
                nl_parts.append("''")
                bare_parts.append("''")
                flt_parts.append(f"'{lit_idx}'")
                prev_was_ident_char = False
                continue

            # Standard string literal: '...'
            if ch == "'":
                if saw_semicolon:
                    multi_stmt = True
                start = i
                i += 1
                closed = False
                while i < n:
                    if sql[i] == "'":
                        if i + 1 < n and sql[i + 1] == "'":
                            i += 2
                        else:
                            i += 1
                            closed = True
                            break
                    else:
                        i += 1
                if not closed and unclosed_error is None:
                    unclosed_error = "unterminated SQL string literal"
                lit = sql[start:i]
                decoded = sql[start + 1 : i - 1].replace("''", "'") if closed else ""
                lit_idx = len(literals)
                literals.append(decoded)
                cs_parts.append(lit)
                nl_parts.append("''")
                bare_parts.append("''")
                flt_parts.append(f"'{lit_idx}'")
                prev_was_ident_char = False
                continue

            # Dollar-quoted string literal: $$...$$ or $tag$...$tag$
            if ch == "$" and not prev_was_ident_char:
                delim: str | None = None
                body_start = i
                if i + 1 < n and sql[i + 1] == "$":
                    delim = "$$"
                    body_start = i + 2
                elif i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
                    k = i + 2
                    while k < n and (sql[k].isalnum() or sql[k] == "_"):
                        k += 1
                    if k < n and sql[k] == "$":
                        delim = sql[i : k + 1]
                        body_start = k + 1
                if delim is not None:
                    if saw_semicolon:
                        multi_stmt = True
                    end_idx = sql.find(delim, body_start)
                    if end_idx == -1:
                        if unclosed_error is None:
                            unclosed_error = "unterminated SQL dollar-quoted string literal"
                        lit = sql[i:]
                        decoded = ""
                        i = n
                    else:
                        end_pos = end_idx + len(delim)
                        lit = sql[i:end_pos]
                        decoded = sql[body_start:end_idx]
                        i = end_pos
                    lit_idx = len(literals)
                    literals.append(decoded)
                    cs_parts.append(lit)
                    nl_parts.append("''")
                    bare_parts.append("''")
                    flt_parts.append(f"'{lit_idx}'")
                    prev_was_ident_char = False
                    continue

            # Double-quoted identifier: "..."
            if ch == '"':
                if saw_semicolon:
                    multi_stmt = True
                start = i
                i += 1
                closed = False
                while i < n:
                    if sql[i] == '"':
                        if i + 1 < n and sql[i + 1] == '"':
                            i += 2
                        else:
                            i += 1
                            closed = True
                            break
                    else:
                        i += 1
                if not closed and unclosed_error is None:
                    unclosed_error = "unterminated SQL quoted identifier"
                ident = sql[start:i]
                cs_parts.append(ident)
                nl_parts.append(ident)
                bare_parts.append('"_id_"')
                unquoted = ident[1:-1] if closed and len(ident) >= 2 else ""
                is_simple_ascii_ident = (
                    bool(unquoted)
                    and unquoted[0].isascii()
                    and (unquoted[0].isalpha() or unquoted[0] == "_")
                    and all(c.isascii() and (c.isalnum() or c == "_") for c in unquoted)
                )
                flt_parts.append(ident if is_simple_ascii_ident else '"_id_"')
                prev_was_ident_char = False
                continue

            if ch == ";":
                if saw_semicolon:
                    multi_stmt = True
                else:
                    saw_semicolon = True
            elif not ch.isspace() and saw_semicolon:
                multi_stmt = True

            cs_parts.append(ch)
            nl_parts.append(ch)
            bare_parts.append(ch)
            flt_parts.append(ch)
            prev_was_ident_char = ch.isalnum() or ch in ("_", "$")
            i += 1

        return _PgLexResult(
            comment_stripped="".join(cs_parts),
            no_lits_preserve_ident="".join(nl_parts),
            bare_sql="".join(bare_parts),
            filter_sql="".join(flt_parts),
            literals=tuple(literals),
            unclosed_error=unclosed_error,
            multi_stmt=multi_stmt,
        )

    @classmethod
    def _is_catalog_introspect(cls, sql: str, lex: _PgLexResult | None = None) -> bool:
        if lex is None:
            lex = cls._lex_pg_sql(sql)
        if lex.unclosed_error is not None or lex.multi_stmt:
            return False
        stmt = re.sub(r"\s*;\s*$", "", " ".join(lex.no_lits_preserve_ident.strip().split()))
        if ";" in stmt:
            return False
        up = stmt.upper()
        if not re.match(r"^SELECT\b", up):
            return False
        if re.search(r"\b(UNION|INTERSECT|EXCEPT|JOIN)\b", up):
            return False
        if len(re.findall(r"\bSELECT\b", up)) != 1 or len(re.findall(r"\bFROM\b", up)) != 1:
            return False
        return bool(
            re.search(
                r"\bFROM\s+(?:\"?INFORMATION_SCHEMA\"?\.\"?TABLES\"?|(?:\"?PG_CATALOG\"?\.)?\"?PG_TABLES\"?)"
                r"(?:\s+(?:AS\s+)?(?!WHERE\b|ORDER\b|LIMIT\b|OFFSET\b|GROUP\b|HAVING\b|FETCH\b)"
                r"(?:\"[A-Z_][A-Z0-9_]*\"|[A-Z_][A-Z0-9_]*))?"
                r"(?:\s+(?:WHERE|ORDER|LIMIT|OFFSET|GROUP|HAVING|FETCH)\b|\s*$)",
                up,
            )
        )

    def _infer_columns(self, sql: str, lex: _PgLexResult | None = None) -> list[tuple[str, int]]:
        if lex is None:
            lex = self._lex_pg_sql(sql)
        if lex.unclosed_error is not None or lex.multi_stmt:
            return []
        clean_no_lits = " ".join(lex.no_lits_preserve_ident.strip().split())
        clean_bare = " ".join(lex.bare_sql.strip().split())
        up_no_lits = clean_no_lits.upper()
        up_bare = clean_bare.upper()
        if not re.match(r"^SELECT\b", up_bare):
            return []
        if re.sub(r"\s*;\s*$", "", up_bare) == "SELECT 1":
            return [("?column?", 23)]
        if self._is_catalog_introspect(sql, lex=lex):
            is_pg_tables = bool(
                re.search(r"\bFROM\s+(?:\"?PG_CATALOG\"?\.)?\"?PG_TABLES\"?\b", up_no_lits)
            )
            col_name = "tablename" if is_pg_tables and "TABLE_NAME" not in up_no_lits else "table_name"
            return [(col_name, 25)]
        cols: list[tuple[str, int]] = [("id", 25)]
        if (
            "<=>" in clean_bare
            or "<#>" in clean_bare
            or "<->" in clean_bare
            or re.search(r"\b(?:SCORE|DISTANCE)\b", up_bare)
        ):
            cols.append(("score", 701))
        cols.append(("payload", 3802))
        if "EMBEDDING" in up_no_lits or "VECTOR" in up_no_lits:
            # Check if embedding is in SELECT projection (before FROM)
            select_part = re.split(
                r"\bFROM\b", clean_no_lits, maxsplit=1, flags=re.IGNORECASE
            )[0].lower()
            if "embedding" in select_part or "vector" in select_part:
                cols.append(("embedding", 25))
        return cols

    def _execute_sql(
        self,
        sql: str,
        params: list[Any],
        mode: str,
    ) -> tuple[list[tuple[str, int]], list[list[str | None]], str]:
        rec = RecordedSqlQuery(sql=sql, params=list(params), mode=mode)
        with self._lock:
            self.queries.append(rec)
            self.requests.append(rec)
            behavior = dict(self._behavior)

        if behavior["return_500_secret"] is not None:
            raise RuntimeError(
                f"PG backend error DSN={behavior['return_500_secret']} " + ("Z" * 1400)
            )

        lex = self._lex_pg_sql(sql)
        if lex.unclosed_error is not None:
            raise ValueError(lex.unclosed_error)
        if lex.multi_stmt:
            raise ValueError("multi-statement SQL rejected by security policy")

        clean_no_lits = " ".join(lex.no_lits_preserve_ident.strip().split())
        clean_bare = " ".join(lex.bare_sql.strip().split())
        clean_filter = " ".join(lex.filter_sql.strip().split())
        up_bare = clean_bare.upper()

        for param_m in re.finditer(r"(?<![A-Za-z0-9_$])\$(\d+)", clean_bare):
            pnum = int(param_m.group(1))
            if pnum < 1 or pnum > len(params):
                raise ValueError(f"unbound SQL parameter ${pnum}")

        is_select_one = re.sub(r"\s*;\s*$", "", up_bare) == "SELECT 1"
        is_tx_stmt = re.sub(r"\s*;\s*$", "", up_bare) in {"BEGIN", "COMMIT", "ROLLBACK"}
        is_catalog_introspect = self._is_catalog_introspect(sql, lex=lex)
        if is_tx_stmt:
            return [], [], re.sub(r"\s*;\s*$", "", up_bare)
        if (
            behavior["reject_unparameterized"]
            and not re.search(r"(?<![A-Za-z0-9_$])\$\d+", clean_bare)
            and not is_select_one
            and not is_catalog_introspect
        ):
            raise ValueError("unparameterized SQL rejected by security policy")

        if is_select_one:
            return [("?column?", 23)], [["1"]], "SELECT 1"

        if is_catalog_introspect:
            with self._lock:
                table_names = sorted(self._tables.keys())
            cols = self._infer_columns(sql, lex=lex)
            return cols, [[t] for t in table_names], f"SELECT {len(table_names)}"

        if up_bare.startswith("INSERT"):
            m = re.search(r"INTO\s+\"?([A-Za-z0-9_]+)\"?", clean_no_lits, re.IGNORECASE)
            table = m.group(1) if m else "embeddings"
            if len(params) < 3:
                raise ValueError(
                    f"INSERT requires at least 3 bind parameters (id, vector, payload), got {len(params)}"
                )
            pid = str(params[0])
            vec = _parse_pg_vector_literal(params[1])
            raw_payload = params[2]
            payload = json.loads(raw_payload) if isinstance(raw_payload, str) else dict(raw_payload)
            if len(params) >= 4 and "tenant_id" not in payload:
                payload["tenant_id"] = str(params[3])
            with self._lock:
                tbl = self._tables.setdefault(table, {})
                tbl[pid] = VectorPoint(point_id=pid, vector=vec, payload=payload)
            return [], [], "INSERT 0 1"

        if up_bare.startswith("DELETE"):
            m = re.search(r"FROM\s+\"?([A-Za-z0-9_]+)\"?", clean_no_lits, re.IGNORECASE)
            table = m.group(1) if m else "embeddings"
            del_from_m = re.match(
                r'\s*DELETE\s+FROM\s+(?:"?[A-Za-z0-9_]+"?\.)?"?[A-Za-z0-9_]+"?'
                r'(?:\s+(?:AS\s+)?(?!WHERE\b)(?:"[A-Za-z0-9_]+"|[A-Za-z_][A-Za-z0-9_]*))?',
                clean_bare,
                re.IGNORECASE,
            )
            if not del_from_m:
                raise ValueError("unsupported DELETE syntax")
            after_del_from = clean_bare[del_from_m.end() :]
            has_where = bool(re.match(r'\s*(?<!")\bWHERE\b(?!")', after_del_from, re.IGNORECASE))
            if not has_where:
                if re.sub(r"\s*;\s*$", "", after_del_from).strip():
                    raise ValueError(f"unsupported DELETE trailing clause: {after_del_from.strip()!r}")
            if has_where and behavior["reject_filters"]:
                raise ValueError("WHERE pre-filter unsupported")
            with self._lock:
                tbl = self._tables.get(table, {})
                all_points = list(tbl.values())
                if has_where and not behavior["disable_prefilter"]:
                    matched_points = self._apply_where_filters(
                        all_points,
                        clean_bare,
                        clean_filter,
                        lex.literals,
                        params,
                        allow_trailing_clauses=False,
                    )
                else:
                    matched_points = all_points
                deleted = 0
                for pt in matched_points:
                    if pt.point_id in tbl:
                        del tbl[pt.point_id]
                        deleted += 1
            return [], [], f"DELETE {deleted}"

        if up_bare.startswith("SELECT"):
            m = re.search(r"FROM\s+\"?([A-Za-z0-9_]+)\"?", clean_no_lits, re.IGNORECASE)
            table = m.group(1) if m else "embeddings"
            sel_from_m = re.search(
                r'\bFROM\s+(?:"?[A-Za-z0-9_]+"?\.)?"?[A-Za-z0-9_]+"?'
                r'(?:\s+(?:AS\s+)?(?!WHERE\b|ORDER\b|LIMIT\b|OFFSET\b|GROUP\b|HAVING\b|FETCH\b)'
                r'(?:"[A-Za-z0-9_]+"|[A-Za-z_][A-Za-z0-9_]*))?',
                clean_bare,
                re.IGNORECASE,
            )
            if not sel_from_m:
                raise ValueError("unsupported SELECT without FROM")

            with self._lock:
                points = list(self._tables.get(table, {}).values())

            after_from = clean_bare[sel_from_m.end() :]
            has_where = bool(re.match(r'\s*(?<!")\bWHERE\b(?!")', after_from, re.IGNORECASE))
            if has_where and behavior["reject_filters"]:
                raise ValueError("WHERE pre-filter unsupported")

            if has_where:
                clause_end = (
                    r'(?=(?<!")\b(?:ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|OFFSET|FETCH)\b(?!")|;|$)'
                )
                where_bare_m = re.search(
                    rf'(?<!")\bWHERE\b(?!")\s*(.+?){clause_end}',
                    after_from,
                    re.IGNORECASE,
                )
                if not where_bare_m:
                    raise ValueError("unsupported WHERE predicate")
                tail_bare = after_from[where_bare_m.end() :]
                if not behavior["disable_prefilter"]:
                    points = self._apply_where_filters(
                        points,
                        clean_bare,
                        clean_filter,
                        lex.literals,
                        params,
                        allow_trailing_clauses=True,
                    )
            else:
                tail_bare = after_from

            # Detect vector distance operator (<=> cosine, <#> dot, <-> l2)
            op_m = re.search(r"(<=>|<#>|<->)\s*\$(\d+)", clean_bare)
            cols = self._infer_columns(sql, lex=lex)
            include_vec = any(c[0] == "embedding" for c in cols)
            include_score = any(c[0] == "score" for c in cols)

            limit, offset = self._parse_select_tail(tail_bare, params)

            rows: list[list[str | None]] = []
            if op_m:
                op = op_m.group(1)
                vidx = int(op_m.group(2)) - 1
                qvec = _parse_pg_vector_literal(params[vidx])
                scored: list[tuple[float, float, VectorPoint]] = []
                for p in points:
                    if op == "<=>":
                        dist = 1.0 - _cosine_similarity(qvec, p.vector)
                        score = 1.0 - dist
                    elif op == "<#>":
                        dist = -_dot_product(qvec, p.vector)
                        score = -dist
                    else:
                        dist = _euclidean_distance(qvec, p.vector)
                        score = dist
                    scored.append((dist, score, p))
                scored.sort(key=lambda item: item[0])
                for _, score, p in scored[offset : offset + limit]:
                    payload = copy.deepcopy(p.payload)
                    if behavior["return_oversized"]:
                        payload["_oversized_blob"] = "C" * (1024 * 1024 + 4096)
                    row: list[str | None] = [p.point_id]
                    if include_score:
                        row.append(f"{score:.6f}")
                    row.append(json.dumps(payload))
                    if include_vec:
                        row.append(json.dumps(p.vector))
                    rows.append(row)
            else:
                for p in points[offset : offset + limit]:
                    row = [p.point_id]
                    if include_score:
                        row.append("1.0")
                    row.append(json.dumps(p.payload))
                    if include_vec:
                        row.append(json.dumps(p.vector))
                    rows.append(row)

            return cols, rows, f"SELECT {len(rows)}"

        return [], [], "OK"

    @staticmethod
    def _parse_pg_array_param(raw: Any) -> set[str]:
        if raw is None:
            return set()
        if isinstance(raw, (list, tuple, set)):
            return {str(v) for v in raw}
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", errors="replace")
        if not isinstance(raw, str):
            raise ValueError(f"ANY() parameter must be an array, got {type(raw).__name__}")
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid array parameter for ANY(): {s!r}") from exc
            if not isinstance(parsed, list):
                raise ValueError(f"ANY() JSON parameter must be a list, got {type(parsed).__name__}")
            return {str(v) for v in parsed}
        if not (s.startswith("{") and s.endswith("}")):
            raise ValueError(f"invalid PostgreSQL array literal for ANY(): {s!r}")
        inner = s[1:-1].strip()
        if not inner:
            return set()
        items: set[str] = set()
        i = 0
        n = len(inner)
        while i < n:
            while i < n and inner[i].isspace():
                i += 1
            if i >= n:
                break
            if inner[i] == '"':
                i += 1
                buf: list[str] = []
                closed = False
                while i < n:
                    ch = inner[i]
                    if ch == "\\":
                        if i + 1 < n:
                            buf.append(inner[i + 1])
                            i += 2
                        else:
                            i += 1
                    elif ch == '"':
                        closed = True
                        i += 1
                        break
                    else:
                        buf.append(ch)
                        i += 1
                if not closed:
                    raise ValueError(f"unterminated quoted element in PG array: {s!r}")
                items.add("".join(buf))
                while i < n and inner[i].isspace():
                    i += 1
                if i < n:
                    if inner[i] != ",":
                        raise ValueError(f"expected ',' in PG array: {s!r}")
                    i += 1
            else:
                comma = inner.find(",", i)
                elem = (inner[i:] if comma == -1 else inner[i:comma]).strip()
                if elem.upper() != "NULL":
                    items.add(elem)
                if comma == -1:
                    break
                i = comma + 1
        return items

    @staticmethod
    def _parse_select_tail(tail_bare: str, params: list[Any]) -> tuple[int, int]:
        s = re.sub(r"\s*;\s*$", "", tail_bare).strip()
        if not s:
            return 100, 0

        pos = 0
        n = len(s)

        cast_pat = r"(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\])?)*"
        ident_pat = (
            r'(?:"[A-Za-z_][A-Za-z0-9_]*"|'
            r"(?!WHERE\b|ORDER\b|LIMIT\b|OFFSET\b|GROUP\b|HAVING\b|FETCH\b|ASC\b|DESC\b|NULLS\b)"
            r"[A-Za-z_][A-Za-z0-9_]*)"
        )
        operand_pat = rf"(?:{ident_pat}|\$\d+|''){cast_pat}"
        dist_pat = rf"{operand_pat}\s*(?:<=>|<->|<#>)\s*{operand_pat}"
        order_expr_pat = (
            rf"(?:\(\s*{dist_pat}\s*\)|{operand_pat}(?:\s*(?:<=>|<->|<#>)\s*{operand_pat})?)"
        )
        order_item_pat = rf"{order_expr_pat}(?:\s+(?:ASC|DESC))?(?:\s+NULLS\s+(?:FIRST|LAST))?"
        order_by_re = re.compile(
            rf"ORDER\s+BY\s+{order_item_pat}(?:\s*,\s*{order_item_pat})*(?=\s|$)",
            re.IGNORECASE,
        )
        ord_m = order_by_re.match(s, pos)
        if ord_m:
            pos = ord_m.end()
            while pos < n and s[pos].isspace():
                pos += 1

        def _consume_int_clause(keyword: str, default_val: int) -> int:
            nonlocal pos
            clause_re = re.compile(
                rf"{keyword}\s+(?:\$(\d+)|(-?\d+))(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)?(?=\s|$)",
                re.IGNORECASE,
            )
            cm = clause_re.match(s, pos)
            if not cm:
                return default_val
            if cm.group(1) is not None:
                pidx = int(cm.group(1)) - 1
                if not (0 <= pidx < len(params)):
                    raise ValueError(f"unbound SQL parameter ${pidx + 1}")
                raw_val = params[pidx]
                if isinstance(raw_val, bool):
                    raise ValueError(f"{keyword} parameter must be an integer")
                try:
                    val = int(raw_val)
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{keyword} parameter must be an integer") from exc
            else:
                val = int(cm.group(2))
            if val < 0:
                raise ValueError(f"{keyword} must not be negative")
            pos = cm.end()
            while pos < n and s[pos].isspace():
                pos += 1
            return val

        limit = _consume_int_clause("LIMIT", 100)
        offset = _consume_int_clause("OFFSET", 0)

        if pos < n:
            raise ValueError(f"unsupported SQL trailing clause: {s[pos:].strip()!r}")
        return limit, offset

    @staticmethod
    def _replace_spans_with_cond(
        text: str, spans: list[tuple[int, int]], start_idx: int = 0
    ) -> str:
        if not spans:
            return text
        parts: list[str] = []
        pos = 0
        for offset, (start, end) in enumerate(spans):
            parts.append(text[pos:start])
            parts.append(f" __C{start_idx + offset}__ ")
            pos = end
        parts.append(text[pos:])
        return "".join(parts)

    @classmethod
    def _extract_payload_constraints(
        cls,
        where_sql: str,
        literals: tuple[str, ...],
        params: list[Any],
        start_idx: int = 0,
    ) -> tuple[list[tuple[str, bool, set[str]]], str]:
        cast_suffix = r"(?:\s*::\s*[A-Za-z0-9_]+(?:\s*\[\s*\])?)?"
        op_pat = r"(?:!=|<>|(?<![!<>=])=(?![=>]))"
        constraints: list[tuple[str, bool, set[str]]] = []
        matched_spans: list[tuple[int, int]] = []

        def _resolve_target(param_grp: str | None, lit_grp: str | None) -> tuple[bool, Any]:
            if param_grp is not None:
                pidx = int(param_grp) - 1
                if 0 <= pidx < len(params):
                    return True, params[pidx]
                return False, None
            if lit_grp is not None:
                rhs_idx = int(lit_grp)
                if 0 <= rhs_idx < len(literals):
                    return True, literals[rhs_idx]
            return False, None

        for m in re.finditer(
            rf"(?<![A-Za-z0-9_])\"?(?:payload|metadata)\"?\s*->>\s*'(\d+)'\s*({op_pat})\s*ANY\s*\(\s*(?:\$(\d+)|'(\d+)'){cast_suffix}\s*\)",
            where_sql,
            re.IGNORECASE,
        ):
            lit_idx = int(m.group(1))
            if not (0 <= lit_idx < len(literals)):
                continue
            mkey = literals[lit_idx]
            is_neg = m.group(2) in ("!=", "<>")
            ok, target = _resolve_target(m.group(3), m.group(4))
            if ok and mkey != "":
                constraints.append((mkey, is_neg, cls._parse_pg_array_param(target)))
                matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            where_sql, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        matched_spans = []

        for m in re.finditer(
            rf"(?<![A-Za-z0-9_])\"?(?:payload|metadata)\"?\s*->>\s*'(\d+)'\s*({op_pat})\s*(?:\$(\d+)|'(\d+)'){cast_suffix}",
            rem,
            re.IGNORECASE,
        ):
            lit_idx = int(m.group(1))
            if not (0 <= lit_idx < len(literals)):
                continue
            mkey = literals[lit_idx]
            is_neg = m.group(2) in ("!=", "<>")
            ok, target = _resolve_target(m.group(3), m.group(4))
            if ok and mkey != "":
                vals = set() if target is None else {str(target)}
                constraints.append((mkey, is_neg, vals))
                matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            rem, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        matched_spans = []

        for m in re.finditer(
            rf"(?:(?<![A-Za-z0-9_$])\$(\d+)|(?<![A-Za-z0-9_])'(\d+)'){cast_suffix}\s*({op_pat})\s*\"?(?:payload|metadata)\"?\s*->>\s*'(\d+)'",
            rem,
            re.IGNORECASE,
        ):
            if m.group(2) is not None:
                k = m.start() - 1
                while k >= 0 and rem[k].isspace():
                    k -= 1
                if k >= 1 and rem[max(0, k - 2) : k + 1].endswith(("->", "->>")):
                    continue
            lit_idx = int(m.group(4))
            if not (0 <= lit_idx < len(literals)):
                continue
            mkey = literals[lit_idx]
            is_neg = m.group(3) in ("!=", "<>")
            ok, target = _resolve_target(m.group(1), m.group(2))
            if ok and mkey != "":
                vals = set() if target is None else {str(target)}
                constraints.append((mkey, is_neg, vals))
                matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            rem, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        return constraints, rem

    @classmethod
    def _extract_numeric_payload_constraints(
        cls,
        where_sql: str,
        literals: tuple[str, ...],
        params: list[Any],
        start_idx: int = 0,
    ) -> tuple[list[tuple[str, str, float]], str]:
        cast_suffix = r"(?:\s*::\s*[A-Za-z0-9_]+(?:\s*\[\s*\])?)?"
        constraints: list[tuple[str, str, float]] = []
        matched_spans: list[tuple[int, int]] = []
        pat = (
            rf"\(\s*\"?(?:payload|metadata)\"?\s*->>\s*'(\d+)'\s*\)\s*::\s*"
            rf"(?:double\s+precision|float8|numeric|real|bigint|integer)\s*"
            rf"(>=|<=|>|<)\s*(?:\$(\d+)|'(\d+)'){cast_suffix}"
        )
        for m in re.finditer(pat, where_sql, re.IGNORECASE):
            lit_idx = int(m.group(1))
            if not (0 <= lit_idx < len(literals)):
                continue
            mkey = literals[lit_idx]
            if not mkey:
                continue
            cmp_op = m.group(2)
            raw_val: Any = None
            if m.group(3) is not None:
                pidx = int(m.group(3)) - 1
                if not (0 <= pidx < len(params)):
                    continue
                raw_val = params[pidx]
            elif m.group(4) is not None:
                rhs_idx = int(m.group(4))
                if not (0 <= rhs_idx < len(literals)):
                    continue
                raw_val = literals[rhs_idx]
            if raw_val is None or isinstance(raw_val, bool):
                continue
            try:
                num_val = float(raw_val)
            except (TypeError, ValueError):
                continue
            constraints.append((mkey, cmp_op, num_val))
            matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            where_sql, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        return constraints, rem

    @classmethod
    def _extract_col_constraints(
        cls,
        col: str,
        where_sql: str,
        literals: tuple[str, ...],
        params: list[Any],
        *,
        allow_ne: bool = False,
        start_idx: int = 0,
    ) -> tuple[list[tuple[bool, set[str]]], str]:
        cast_suffix = r"(?:\s*::\s*[A-Za-z0-9_]+(?:\s*\[\s*\])?)?"
        op_pat = r"(?:!=|<>|(?<![!<>=])=(?![=>]))" if allow_ne else r"(?<![!<>=])=(?![=>])"
        constraints: list[tuple[bool, set[str]]] = []
        matched_spans: list[tuple[int, int]] = []

        for m in re.finditer(
            rf'(?<![A-Za-z0-9_])"?{col}"?(?![A-Za-z0-9_])\s*({op_pat})\s*ANY\s*\(\s*(?:\$(\d+)|\'(\d+)\'){cast_suffix}\s*\)',
            where_sql,
            re.IGNORECASE,
        ):
            is_neg = m.group(1) in ("!=", "<>")
            if m.group(2) is not None:
                pidx = int(m.group(2)) - 1
                if 0 <= pidx < len(params):
                    constraints.append((is_neg, cls._parse_pg_array_param(params[pidx])))
                    matched_spans.append(m.span())
            else:
                lit_idx = int(m.group(3))
                if 0 <= lit_idx < len(literals):
                    constraints.append((is_neg, cls._parse_pg_array_param(literals[lit_idx])))
                    matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            where_sql, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        matched_spans = []

        for m in re.finditer(
            rf'(?<![A-Za-z0-9_])"?{col}"?(?![A-Za-z0-9_])\s*({op_pat})\s*(?:\$(\d+)|\'(\d+)\'){cast_suffix}',
            rem,
            re.IGNORECASE,
        ):
            is_neg = m.group(1) in ("!=", "<>")
            if m.group(2) is not None:
                pidx = int(m.group(2)) - 1
                if 0 <= pidx < len(params):
                    val = params[pidx]
                    constraints.append((is_neg, set() if val is None else {str(val)}))
                    matched_spans.append(m.span())
            else:
                lit_idx = int(m.group(3))
                if 0 <= lit_idx < len(literals):
                    constraints.append((is_neg, {str(literals[lit_idx])}))
                    matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            rem, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        matched_spans = []

        for m in re.finditer(
            rf'(?:(?<![A-Za-z0-9_$])\$(\d+)|(?<![A-Za-z0-9_])\'(\d+)\'){cast_suffix}\s*({op_pat})\s*"?{col}"?(?![A-Za-z0-9_])',
            rem,
            re.IGNORECASE,
        ):
            if m.group(2) is not None:
                k = m.start() - 1
                while k >= 0 and rem[k].isspace():
                    k -= 1
                if k >= 1 and rem[max(0, k - 2) : k + 1].endswith(("->", "->>")):
                    continue
            is_neg = m.group(3) in ("!=", "<>")
            if m.group(1) is not None:
                pidx = int(m.group(1)) - 1
                if 0 <= pidx < len(params):
                    val = params[pidx]
                    constraints.append((is_neg, set() if val is None else {str(val)}))
                    matched_spans.append(m.span())
            else:
                lit_idx = int(m.group(2))
                if 0 <= lit_idx < len(literals):
                    constraints.append((is_neg, {str(literals[lit_idx])}))
                    matched_spans.append(m.span())

        rem = cls._replace_spans_with_cond(
            rem, matched_spans, start_idx + len(constraints) - len(matched_spans)
        )
        return constraints, rem

    @classmethod
    def _apply_where_filters(
        cls,
        points: list[VectorPoint],
        clean_bare: str,
        clean_filter: str,
        literals: tuple[str, ...],
        params: list[Any],
        *,
        allow_trailing_clauses: bool = True,
    ) -> list[VectorPoint]:
        clause_end = (
            r"(?=(?<!\")\b(?:ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|OFFSET|FETCH)\b(?!\")|;|$)"
            if allow_trailing_clauses
            else r"(?=;|$)"
        )
        where_bare_m = re.search(
            rf"(?<!\")\bWHERE\b(?!\")\s*(.+?){clause_end}",
            clean_bare,
            re.IGNORECASE,
        )
        where_flt_m = re.search(
            rf"(?<!\")\bWHERE\b(?!\")\s*(.+?){clause_end}",
            clean_filter,
            re.IGNORECASE,
        )
        where_bare = where_bare_m.group(1).strip() if where_bare_m else ""
        where_sql = where_flt_m.group(1).strip() if where_flt_m else ""
        if not where_sql:
            raise ValueError("unsupported WHERE predicate")
        if re.search(r"\bNOT\b", where_bare, re.IGNORECASE):
            raise ValueError("unsupported WHERE NOT predicate")
        if re.search(
            r'(?<!")(?<![A-Za-z0-9_])(?:__COND__|__C\d+__)(?![A-Za-z0-9_])(?!")',
            where_sql,
        ):
            raise ValueError(f"unsupported WHERE predicate remainder: {where_sql!r}")

        num_constraints, rem = cls._extract_numeric_payload_constraints(
            where_sql, literals, params, start_idx=0
        )
        payload_constraints, rem = cls._extract_payload_constraints(
            rem, literals, params, start_idx=len(num_constraints)
        )
        tenant_constraints, rem = cls._extract_col_constraints(
            "tenant_id",
            rem,
            literals,
            params,
            allow_ne=False,
            start_idx=len(num_constraints) + len(payload_constraints),
        )
        id_constraints, rem = cls._extract_col_constraints(
            "id",
            rem,
            literals,
            params,
            allow_ne=True,
            start_idx=len(num_constraints) + len(payload_constraints) + len(tenant_constraints),
        )

        predicates: list[tuple[str, Any]] = []
        for mkey, cmp_op, target_num in num_constraints:

            def _match_num(
                p: VectorPoint,
                key: str = mkey,
                op: str = cmp_op,
                target: float = target_num,
            ) -> bool:
                raw_v = p.payload.get(key)
                if raw_v is None or isinstance(raw_v, bool):
                    return False
                try:
                    val_num = float(raw_v)
                except (TypeError, ValueError):
                    return False
                if op == ">":
                    return val_num > target
                if op == ">=":
                    return val_num >= target
                if op == "<":
                    return val_num < target
                if op == "<=":
                    return val_num <= target
                return False

            predicates.append(("other", _match_num))

        for mkey, is_neg, vals in payload_constraints:

            def _match_payload(
                p: VectorPoint,
                key: str = mkey,
                neg: bool = is_neg,
                allowed: set[str] = vals,
            ) -> bool:
                if neg:
                    return p.payload.get(key) is None or str(p.payload.get(key)) not in allowed
                return (
                    key in p.payload
                    and p.payload[key] is not None
                    and str(p.payload[key]) in allowed
                )

            predicates.append(("other", _match_payload))

        for is_neg, vals in tenant_constraints:

            def _match_tenant(
                p: VectorPoint,
                neg: bool = is_neg,
                allowed: set[str] = vals,
            ) -> bool:
                if neg:
                    return (
                        p.payload.get("tenant_id") is None
                        or str(p.payload.get("tenant_id")) not in allowed
                    )
                return (
                    p.payload.get("tenant_id") is not None
                    and str(p.payload.get("tenant_id")) in allowed
                )

            predicates.append(("tenant_neg" if is_neg else "tenant_pos", _match_tenant))

        for is_neg, vals in id_constraints:

            def _match_id(
                p: VectorPoint,
                neg: bool = is_neg,
                allowed: set[str] = vals,
            ) -> bool:
                return (p.point_id not in allowed) if neg else (p.point_id in allowed)

            predicates.append(("id_neg" if is_neg else "id_pos", _match_id))

        if not predicates:
            raise ValueError("unsupported WHERE predicate")
        if re.search(r'(?<![A-Za-z0-9_])"?tenant_id"?(?![A-Za-z0-9_])', rem, re.IGNORECASE):
            raise ValueError("unsupported WHERE predicate on tenant_id")

        has_pos_tenant = any(kind == "tenant_pos" for kind, _ in predicates)
        has_pos_id = any(kind == "id_pos" for kind, _ in predicates)
        if not has_pos_tenant and not has_pos_id:
            raise ValueError("unsupported WHERE predicate without positive tenant_id or id")

        tokens = re.findall(r"\(|\)|[^\s()]+", rem)
        rpn: list[tuple[str, int] | str] = []
        op_stack: list[str] = []
        expect_term = True
        prec = {"OR": 1, "AND": 2}

        for tok in tokens:
            if tok == "(":
                if not expect_term:
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                op_stack.append("(")
            elif tok == ")":
                if expect_term:
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                while op_stack and op_stack[-1] != "(":
                    rpn.append(op_stack.pop())
                if not op_stack:
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                op_stack.pop()
                expect_term = False
            elif tok.upper() in prec:
                if expect_term:
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                op = tok.upper()
                while op_stack and op_stack[-1] in prec and prec[op_stack[-1]] >= prec[op]:
                    rpn.append(op_stack.pop())
                op_stack.append(op)
                expect_term = True
            else:
                cond_m = re.fullmatch(r"__C(\d+)__", tok)
                if not expect_term or not cond_m:
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                idx = int(cond_m.group(1))
                if idx >= len(predicates):
                    raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
                rpn.append(("PRED", idx))
                expect_term = False

        if expect_term:
            raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
        while op_stack:
            op = op_stack.pop()
            if op == "(":
                raise ValueError(f"unsupported WHERE predicate remainder: {rem.strip()!r}")
            rpn.append(op)

        ast_stack: list[tuple[Any, ...]] = []
        for item in rpn:
            if isinstance(item, tuple):
                ast_stack.append(item)
            else:
                rhs = ast_stack.pop()
                lhs = ast_stack.pop()
                ast_stack.append((item, lhs, rhs))
        ast = ast_stack[0]

        has_top_pos_scope = False
        conj_stack: list[tuple[Any, ...]] = [ast]
        while conj_stack:
            node = conj_stack.pop()
            if node[0] == "AND":
                conj_stack.append(node[1])
                conj_stack.append(node[2])
            elif node[0] == "PRED" and predicates[node[1]][0] in ("tenant_pos", "id_pos"):
                has_top_pos_scope = True
                break

        if not has_top_pos_scope:
            if ast[0] == "OR":
                raise ValueError("unsupported WHERE OR predicate")
            raise ValueError("unsupported WHERE predicate without positive tenant_id or id")

        def _eval_rpn(point: VectorPoint) -> bool:
            val_stack: list[bool] = []
            for item in rpn:
                if isinstance(item, tuple):
                    val_stack.append(bool(predicates[item[1]][1](point)))
                elif item == "AND":
                    b = val_stack.pop()
                    a = val_stack.pop()
                    val_stack.append(a and b)
                else:
                    b = val_stack.pop()
                    a = val_stack.pop()
                    val_stack.append(a or b)
            return val_stack[0]

        return [p for p in points if _eval_rpn(p)]

    @classmethod
    def _extract_param_filters(
        cls,
        col: str,
        filter_sql: str,
        literals: tuple[str, ...],
        params: list[Any],
    ) -> list[Any]:
        constraints, _ = cls._extract_col_constraints(
            col, filter_sql, literals, params, allow_ne=False
        )
        values: list[Any] = []
        for is_neg, allowed in constraints:
            if not is_neg:
                if len(allowed) == 1:
                    values.append(next(iter(allowed)))
                elif len(allowed) == 0:
                    values.append(None)
        return values

    @classmethod
    def _extract_param_filter(
        cls,
        col: str,
        filter_sql: str,
        literals: tuple[str, ...],
        params: list[Any],
    ) -> Any | None:
        vals = cls._extract_param_filters(col, filter_sql, literals, params)
        return vals[0] if vals else None
