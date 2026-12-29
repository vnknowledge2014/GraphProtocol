"""Loopback/UDS LibreOffice Python UNO Bridge (`DOC-013`..`DOC-016`, `ADR-065`).

Runs inside LibreOffice as an `XJobExecutor` UNO component when `uno` / `unohelper`
are present, and exposes a pure-Python HTTP server + pluggable backend protocol so
the security posture, request framing, auth, and Writer/Calc/Impress handlers can be
tested hermetically without requiring LibreOffice installed.
"""

from __future__ import annotations

import hmac
import http.server
import json
import os
import socket
import socketserver
import stat
import sys
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

BRIDGE_VERSION = "2.2.0"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18765
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_OPS_PER_REQUEST = 256
MAX_CONCURRENT_REQUESTS = 32
SOCKET_TIMEOUT_SECS = 15.0
DEFAULT_MAX_BLOCKS = 256
ALLOWED_OPS = frozenset({"replace_text", "set_cell", "append_paragraph", "set_slide_text"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def load_token_file(path: str | Path) -> str:
    """Load a non-empty auth token from a strict `0600`-permissioned regular file without TOCTOU."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("UNO token file must be a regular non-symlink file")
        if os.name == "posix" and (st.st_mode & 0o077) != 0:
            raise ValueError("UNO token file must not be group/world accessible (expected 0600)")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
            tok = fh.read(4096).strip()
    finally:
        os.close(fd)
    if not tok:
        raise ValueError("UNO token file is empty")
    return tok


def is_loopback_host_header(host_header: str | None) -> bool:
    """Validate that a single HTTP `Host` header references strictly loopback."""
    if not host_header:
        return False
    raw = host_header.strip()
    if any(ch in raw for ch in ("/", "\\", "@", " ", "\t", "\r", "\n")):
        return False
    port_str: str | None = None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return False
        host = raw[1:end]
        tail = raw[end + 1 :]
        if tail:
            if not (tail.startswith(":") and tail[1:].isdigit()):
                return False
            port_str = tail[1:]
    elif ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        if not port_str.isdigit():
            return False
    else:
        host = raw
    if port_str is not None:
        port_val = int(port_str)
        if port_val < 1 or port_val > 65535:
            return False
    if host.endswith(".."):
        return False
    normalized = host[:-1] if host.endswith(".") else host
    return normalized.lower() in LOOPBACK_HOSTS


@dataclass
class BridgeConfig:
    """Runtime configuration for `GapUnoHttpServer`."""

    auth_token: str
    allow_live_write: bool = False
    max_body_bytes: int = MAX_BODY_BYTES
    version: str = BRIDGE_VERSION
    transport: str = "loopback_http"


@dataclass
class DocumentBlock:
    """Single readable unit extracted from an open Writer/Calc/Impress document."""

    block_id: str
    kind: str
    text: str
    location: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_id": self.block_id,
            "kind": self.kind,
            "text": self.text,
            "location": self.location,
        }


class DocumentBackend(Protocol):
    """Abstract document backend implemented by real UNO desktop adapter or test doubles."""

    def list_documents(self) -> list[dict[str, Any]]: ...

    def read_document(self, doc_id: str, max_blocks: int) -> dict[str, Any]: ...

    def apply_ops(self, doc_id: str, ops: list[dict[str, Any]], dry_run: bool) -> dict[str, Any]: ...


class InMemoryMockBackend:
    """Reference Writer/Calc/Impress backend used for deterministic verification tests."""

    def __init__(self, docs: list[dict[str, Any]] | None = None) -> None:
        self._lock = threading.Lock()
        self._docs: dict[str, dict[str, Any]] = {}
        for d in docs or []:
            self._docs[d["doc_id"]] = json.loads(json.dumps(d))

    def list_documents(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "doc_id": d["doc_id"],
                    "title": d["title"],
                    "kind": d["kind"],
                    "dirty": bool(d.get("dirty", False)),
                }
                for d in sorted(self._docs.values(), key=lambda x: x["doc_id"])
            ]

    def read_document(self, doc_id: str, max_blocks: int) -> dict[str, Any]:
        with self._lock:
            doc = self._docs.get(doc_id)
            if doc is None:
                raise KeyError(f"document not found: {doc_id}")
            blocks = doc.get("blocks", [])[:max_blocks]
            return {
                "doc_id": doc["doc_id"],
                "title": doc["title"],
                "kind": doc["kind"],
                "total_blocks": len(doc.get("blocks", [])),
                "blocks": blocks,
            }

    def apply_ops(self, doc_id: str, ops: list[dict[str, Any]], dry_run: bool) -> dict[str, Any]:
        with self._lock:
            doc = self._docs.get(doc_id)
            if doc is None:
                raise KeyError(f"document not found: {doc_id}")
            applied = 0
            preview: list[dict[str, Any]] = []
            blocks = doc.setdefault("blocks", [])
            for op in ops:
                kind = op.get("op")
                if kind not in ALLOWED_OPS:
                    raise ValueError(f"unsupported live UNO op: {kind}")
                if kind == "replace_text":
                    target_id = op.get("block_id")
                    new_text = str(op.get("text", ""))
                    old_text = ""
                    matched = False
                    for b in blocks:
                        if b.get("block_id") == target_id:
                            old_text = b.get("text", "")
                            if not dry_run:
                                b["text"] = new_text
                            matched = True
                            break
                    if not matched:
                        raise KeyError(f"block not found: {target_id}")
                    preview.append({"op": kind, "block_id": target_id, "before": old_text, "after": new_text})
                    applied += 1
                elif kind == "set_cell":
                    if doc["kind"] != "calc":
                        raise ValueError("set_cell applies only to Calc documents")
                    sheet = str(op.get("sheet", "Sheet1"))
                    cell = str(op.get("cell", "A1"))
                    value = str(op.get("value", ""))
                    block_id = f"{sheet}!{cell}"
                    old_text = ""
                    for b in blocks:
                        if b.get("block_id") == block_id:
                            old_text = b.get("text", "")
                            if not dry_run:
                                b["text"] = value
                            break
                    else:
                        if not dry_run:
                            blocks.append(
                                {
                                    "block_id": block_id,
                                    "kind": "cell",
                                    "text": value,
                                    "location": {"sheet": sheet, "cell": cell},
                                }
                            )
                    preview.append({"op": kind, "block_id": block_id, "before": old_text, "after": value})
                    applied += 1
                elif kind == "append_paragraph":
                    if doc["kind"] != "writer":
                        raise ValueError("append_paragraph applies only to Writer documents")
                    text = str(op.get("text", ""))
                    next_id = f"p{len(blocks) + 1}"
                    if not dry_run:
                        blocks.append({"block_id": next_id, "kind": "paragraph", "text": text, "location": {}})
                    preview.append({"op": kind, "block_id": next_id, "before": "", "after": text})
                    applied += 1
                elif kind == "set_slide_text":
                    if doc["kind"] != "impress":
                        raise ValueError("set_slide_text applies only to Impress documents")
                    slide_idx = int(op.get("slide", 1))
                    text = str(op.get("text", ""))
                    block_id = f"slide-{slide_idx}"
                    old_text = ""
                    for b in blocks:
                        if b.get("block_id") == block_id:
                            old_text = b.get("text", "")
                            if not dry_run:
                                b["text"] = text
                            break
                    else:
                        if not dry_run:
                            blocks.append(
                                {
                                    "block_id": block_id,
                                    "kind": "slide",
                                    "text": text,
                                    "location": {"slide": slide_idx},
                                }
                            )
                    preview.append({"op": kind, "block_id": block_id, "before": old_text, "after": text})
                    applied += 1
            if not dry_run and applied > 0:
                doc["dirty"] = True
            return {
                "doc_id": doc_id,
                "dry_run": dry_run,
                "applied_ops": applied,
                "preview": preview,
            }


class LibreOfficeDesktopBackend:
    """Real LibreOffice UNO Desktop backend (imported lazily inside LibreOffice Python)."""

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx
        smgr = ctx.ServiceManager
        self._desktop = smgr.createInstanceWithContext("com.sun.star.frame.Desktop", ctx)
        self._lock = threading.Lock()

    @staticmethod
    def _doc_kind(doc: Any) -> str:
        if doc.supportsService("com.sun.star.text.TextDocument"):
            return "writer"
        if doc.supportsService("com.sun.star.sheet.SpreadsheetDocument"):
            return "calc"
        if doc.supportsService("com.sun.star.presentation.PresentationDocument"):
            return "impress"
        return "unknown"

    def _iter_docs(self) -> list[tuple[str, Any]]:
        out: list[tuple[str, Any]] = []
        enum = self._desktop.getComponents().createEnumeration()
        idx = 0
        while enum.hasMoreElements():
            doc = enum.nextElement()
            idx += 1
            doc_id = f"doc-{idx}"
            out.append((doc_id, doc))
        return out

    def _find_doc(self, doc_id: str) -> Any:
        for cid, doc in self._iter_docs():
            if cid == doc_id:
                return doc
        raise KeyError(f"document not found: {doc_id}")

    def list_documents(self) -> list[dict[str, Any]]:
        docs: list[dict[str, Any]] = []
        for doc_id, doc in self._iter_docs():
            docs.append(
                {
                    "doc_id": doc_id,
                    "title": getattr(doc, "Title", doc_id),
                    "kind": self._doc_kind(doc),
                    "dirty": bool(doc.isModified()) if hasattr(doc, "isModified") else False,
                }
            )
        return docs

    def read_document(self, doc_id: str, max_blocks: int) -> dict[str, Any]:
        doc = self._find_doc(doc_id)
        kind = self._doc_kind(doc)
        blocks: list[dict[str, Any]] = []
        if kind == "writer":
            enum = doc.getText().createEnumeration()
            idx = 0
            while enum.hasMoreElements() and len(blocks) < max_blocks:
                elem = enum.nextElement()
                if elem.supportsService("com.sun.star.text.Paragraph"):
                    idx += 1
                    blocks.append(
                        DocumentBlock(f"p{idx}", "paragraph", elem.getString(), {"index": idx}).to_dict()
                    )
        elif kind == "calc":
            sheets = doc.getSheets()
            for si in range(sheets.getCount()):
                if len(blocks) >= max_blocks:
                    break
                sheet = sheets.getByIndex(si)
                sname = sheet.getName()
                for row in range(64):
                    if len(blocks) >= max_blocks:
                        break
                    for col in range(16):
                        if len(blocks) >= max_blocks:
                            break
                        cell = sheet.getCellByPosition(col, row)
                        text = cell.getString()
                        if text:
                            col_ch = chr(ord("A") + col)
                            blocks.append(
                                DocumentBlock(
                                    f"{sname}!{col_ch}{row + 1}",
                                    "cell",
                                    text,
                                    {"sheet": sname, "row": row + 1, "col": col + 1},
                                ).to_dict()
                            )
        elif kind == "impress":
            pages = doc.getDrawPages()
            for pi in range(min(pages.getCount(), max_blocks)):
                page = pages.getByIndex(pi)
                parts: list[str] = []
                for si in range(page.getCount()):
                    shape = page.getByIndex(si)
                    if hasattr(shape, "getString"):
                        s = shape.getString()
                        if s:
                            parts.append(s)
                blocks.append(
                    DocumentBlock(f"slide-{pi + 1}", "slide", "\n".join(parts), {"slide": pi + 1}).to_dict()
                )
        return {
            "doc_id": doc_id,
            "title": getattr(doc, "Title", doc_id),
            "kind": kind,
            "total_blocks": len(blocks),
            "blocks": blocks,
        }

    def apply_ops(self, doc_id: str, ops: list[dict[str, Any]], dry_run: bool) -> dict[str, Any]:
        with self._lock:
            return self._apply_ops_locked(doc_id, ops, dry_run)

    def _apply_ops_locked(self, doc_id: str, ops: list[dict[str, Any]], dry_run: bool) -> dict[str, Any]:
        doc = self._find_doc(doc_id)
        kind = self._doc_kind(doc)
        preview: list[dict[str, Any]] = []
        applied = 0
        for op in ops:
            if not isinstance(op, dict):
                raise ValueError("each op entry must be a JSON object")
            op_kind = op.get("op")
            if op_kind not in ALLOWED_OPS:
                raise ValueError(f"unsupported live UNO op: {op_kind}")
            if op_kind == "replace_text" and kind == "writer":
                find_s = str(op.get("find", ""))
                repl_s = str(op.get("replace", ""))
                if not find_s:
                    raise ValueError("replace_text requires non-empty `find`")
                if not dry_run:
                    desc = doc.createReplaceDescriptor()
                    desc.SearchString = find_s
                    desc.ReplaceString = repl_s
                    doc.replaceAll(desc)
                preview.append({"op": op_kind, "before": find_s, "after": repl_s})
                applied += 1
            elif op_kind == "append_paragraph" and kind == "writer":
                text = str(op.get("text", ""))
                if not dry_run:
                    t = doc.getText()
                    cur = t.getEnd()
                    t.insertString(cur, "\n" + text, False)
                preview.append({"op": op_kind, "after": text})
                applied += 1
            elif op_kind == "set_cell" and kind == "calc":
                sheet_name = str(op.get("sheet", "Sheet1"))
                cell_ref = str(op.get("cell", "A1"))
                value = str(op.get("value", ""))
                if not dry_run:
                    sheet = doc.getSheets().getByName(sheet_name)
                    cell = sheet.getCellRangeByName(cell_ref)
                    cell.setString(value)
                preview.append({"op": op_kind, "block_id": f"{sheet_name}!{cell_ref}", "after": value})
                applied += 1
            elif op_kind == "set_slide_text" and kind == "impress":
                slide_idx = max(1, int(op.get("slide", 1)))
                text = str(op.get("text", ""))
                if not dry_run:
                    page = doc.getDrawPages().getByIndex(slide_idx - 1)
                    if page.getCount() > 0 and hasattr(page.getByIndex(0), "setString"):
                        page.getByIndex(0).setString(text)
                preview.append({"op": op_kind, "block_id": f"slide-{slide_idx}", "after": text})
                applied += 1
            else:
                raise ValueError(f"operation `{op_kind}` incompatible with document kind `{kind}`")
        return {
            "doc_id": doc_id,
            "dry_run": dry_run,
            "applied_ops": applied,
            "preview": preview,
        }


def _make_handler(
    config: BridgeConfig,
    backend: DocumentBackend,
    transport: str,
    semaphore: threading.BoundedSemaphore,
) -> type[http.server.BaseHTTPRequestHandler]:
    class GapUnoHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT_SECS

        def handle(self) -> None:
            if not semaphore.acquire(blocking=False):
                try:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                except OSError:
                    pass
                return
            try:
                super().handle()
            except (TimeoutError, socket.timeout):
                return
            finally:
                semaphore.release()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if len(raw) > config.max_body_bytes:
                raw = b'{"error":"response exceeds max_body_bytes"}'
                code = 502
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _authorize(self) -> bool:
            if transport == "loopback_http":
                hosts = self.headers.get_all("Host") or []
                if len(hosts) != 1 or not is_loopback_host_header(hosts[0]):
                    self._send_json(403, {"error": "non-loopback or duplicate Host header rejected"})
                    return False
            token = self.headers.get("X-GAP-UNO-Token", "")
            if not token or not hmac.compare_digest(token.encode("utf-8"), config.auth_token.encode("utf-8")):
                self._send_json(401, {"error": "invalid or missing X-GAP-UNO-Token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorize():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/v1/status":
                docs = backend.list_documents()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "version": config.version,
                        "mode": "read_write" if config.allow_live_write else "read_only",
                        "open_documents": len(docs),
                    },
                )
            elif parsed.path == "/v1/documents":
                self._send_json(200, {"documents": backend.list_documents()})
            elif parsed.path == "/v1/read":
                qs = urllib.parse.parse_qs(parsed.query)
                doc_id = (qs.get("doc_id") or [""])[0].strip()
                if not doc_id:
                    self._send_json(400, {"error": "missing doc_id"})
                    return
                raw_max = (qs.get("max_blocks") or [str(DEFAULT_MAX_BLOCKS)])[0]
                try:
                    max_blocks = max(1, min(4096, int(raw_max)))
                except ValueError:
                    self._send_json(400, {"error": "invalid max_blocks"})
                    return
                try:
                    self._send_json(200, backend.read_document(doc_id, max_blocks))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
            else:
                self._send_json(404, {"error": "unknown endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorize():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/v1/apply":
                self._send_json(404, {"error": "unknown endpoint"})
                return
            if not config.allow_live_write:
                self._send_json(403, {"error": "live writes disabled on UNO bridge"})
                return
            raw_len = self.headers.get("Content-Length")
            try:
                content_len = int(raw_len or "0")
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if content_len <= 0 or content_len > config.max_body_bytes:
                self._send_json(413, {"error": "request body exceeds max_body_bytes"})
                return
            body = self.rfile.read(content_len)
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "JSON payload must be an object"})
                return
            doc_id = str(payload.get("doc_id", "")).strip()
            ops = payload.get("ops")
            raw_dry = payload.get("dry_run", False)
            if not isinstance(raw_dry, bool):
                self._send_json(400, {"error": "dry_run must be a boolean"})
                return
            if not doc_id or not isinstance(ops, list) or not ops:
                self._send_json(400, {"error": "doc_id and non-empty ops array required"})
                return
            if len(ops) > MAX_OPS_PER_REQUEST:
                self._send_json(413, {"error": f"ops exceeds max count {MAX_OPS_PER_REQUEST}"})
                return
            try:
                result = backend.apply_ops(doc_id, ops, dry_run=raw_dry)
                self._send_json(200, result)
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

    return GapUnoHandler


class LoopbackUnoHttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threaded loopback HTTP server for the LibreOffice UNO bridge."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host: str, port: int, config: BridgeConfig, backend: DocumentBackend) -> None:
        if host.lower() not in LOOPBACK_HOSTS:
            raise ValueError("refusing to bind UNO HTTP bridge outside loopback")
        if port != 0 and (port < 1 or port > 65535):
            raise ValueError("port must be 0 or within 1..=65535")
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__((host, port), _make_handler(config, backend, "loopback_http", sem))


if hasattr(socket, "AF_UNIX"):

    class UnixUnoHttpServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        """Threaded Unix-domain-socket HTTP server (`0600`) for local UNO IPC."""

        daemon_threads = True

        def __init__(self, sock_path: str | Path, config: BridgeConfig, backend: DocumentBackend) -> None:
            p = Path(sock_path)
            if p.exists() or p.is_symlink():
                st = p.lstat()
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
                    raise ValueError("refusing to unlink symlink or non-socket at UNO socket path")
                p.unlink()
            sem = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
            super().__init__(str(p), _make_handler(config, backend, "unix_socket", sem))
            os.chmod(str(p), 0o600)


# Register LibreOffice UNO component only when running inside LibreOffice's Python runtime.
try:  # pragma: no cover - requires live LibreOffice UNO runtime
    import unohelper
    from com.sun.star.task import XJobExecutor

    class GapUnoBridgeJob(unohelper.Base, XJobExecutor):
        def __init__(self, ctx: Any) -> None:
            self.ctx = ctx
            self._server: Any = None
            self._thread: threading.Thread | None = None

        def trigger(self, args: str) -> None:
            if args == "toggle" and self._server is not None:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
                self._thread = None
                return
            tok_path = os.environ.get("GAP_UNO_TOKEN_FILE", "")
            token = load_token_file(tok_path)
            allow_write = os.environ.get("GAP_UNO_ALLOW_WRITE", "0") == "1"
            port = int(os.environ.get("GAP_UNO_PORT", str(DEFAULT_PORT)))
            cfg = BridgeConfig(auth_token=token, allow_live_write=allow_write)
            backend = LibreOfficeDesktopBackend(self.ctx)
            self._server = LoopbackUnoHttpServer(DEFAULT_HOST, port, cfg, backend)
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()

    g_ImplementationHelper = unohelper.ImplementationHelper()
    g_ImplementationHelper.addImplementation(
        GapUnoBridgeJob,
        "org.graphprotocol.gap.LibreOfficeUnoBridge",
        ("com.sun.star.task.Job",),
    )
except ImportError:
    pass


def main(argv: list[str] | None = None) -> int:
    """Minimal standalone entrypoint for testing with the mock backend."""
    import argparse

    ap = argparse.ArgumentParser(description="GAP LibreOffice UNO Bridge")
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--allow-write", action="store_true")
    args = ap.parse_args(argv)
    cfg = BridgeConfig(auth_token=load_token_file(args.token_file), allow_live_write=args.allow_write)
    srv = LoopbackUnoHttpServer(DEFAULT_HOST, args.port, cfg, InMemoryMockBackend())
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
