"""Unit tests for the GAP LibreOffice `.oxt` UNO bridge extension (`DOC-013`..`DOC-016`)."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

EXT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(EXT_ROOT / "python"))
sys.path.insert(0, str(EXT_ROOT / "scripts"))

import build_oxt  # noqa: E402
import gap_uno_bridge as uno  # noqa: E402


def _sample_docs() -> list[dict]:
    return [
        {
            "doc_id": "writer-1",
            "title": "Design.odt",
            "kind": "writer",
            "dirty": False,
            "blocks": [{"block_id": "p1", "kind": "paragraph", "text": "Hello GAP", "location": {"index": 1}}],
        },
        {
            "doc_id": "calc-1",
            "title": "Budget.ods",
            "kind": "calc",
            "dirty": False,
            "blocks": [{"block_id": "Sheet1!A1", "kind": "cell", "text": "42", "location": {"sheet": "Sheet1", "cell": "A1"}}],
        },
        {
            "doc_id": "impress-1",
            "title": "Keynote.odp",
            "kind": "impress",
            "dirty": False,
            "blocks": [{"block_id": "slide-1", "kind": "slide", "text": "Title Slide", "location": {"slide": 1}}],
        },
    ]


class UnoBridgeTest(unittest.TestCase):
    def _start_server(self, allow_write: bool) -> tuple[uno.LoopbackUnoHttpServer, int]:
        cfg = uno.BridgeConfig(auth_token="secret-tok-123", allow_live_write=allow_write)
        srv = uno.LoopbackUnoHttpServer("127.0.0.1", 0, cfg, uno.InMemoryMockBackend(_sample_docs()))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, srv.server_address[1]

    def _req(
        self,
        port: int,
        method: str,
        path: str,
        token: str | None = "secret-tok-123",
        body: bytes | None = None,
        host_header: str | None = None,
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers: dict[str, str] = {}
        if token is not None:
            headers["X-GAP-UNO-Token"] = token
        if host_header is not None:
            headers["Host"] = host_header
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_status_auth_host_and_read_only_guard(self) -> None:
        srv, port = self._start_server(allow_write=False)
        try:
            # Missing / wrong token rejected.
            code, _ = self._req(port, "GET", "/v1/status", token=None)
            self.assertEqual(code, 401)
            code, _ = self._req(port, "GET", "/v1/status", token="wrong")
            self.assertEqual(code, 401)

            # Non-loopback Host rejected.
            code, _ = self._req(port, "GET", "/v1/status", host_header="evil.example.com")
            self.assertEqual(code, 403)

            # Authorized read-only status & documents.
            code, status = self._req(port, "GET", "/v1/status")
            self.assertEqual(code, 200)
            self.assertEqual(status["mode"], "read_only")
            self.assertEqual(status["open_documents"], 3)

            code, docs = self._req(port, "GET", "/v1/documents")
            self.assertEqual(code, 200)
            self.assertEqual([d["kind"] for d in docs["documents"]], ["calc", "impress", "writer"])

            # Live write blocked in read-only mode.
            payload = json.dumps({"doc_id": "writer-1", "ops": [{"op": "append_paragraph", "text": "x"}]}).encode()
            code, _ = self._req(port, "POST", "/v1/apply", body=payload)
            self.assertEqual(code, 403)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_writer_calc_impress_dry_run_and_apply(self) -> None:
        srv, port = self._start_server(allow_write=True)
        try:
            # Dry-run does not mutate Writer doc.
            dry = json.dumps({"doc_id": "writer-1", "dry_run": True, "ops": [{"op": "append_paragraph", "text": "Draft"}]}).encode()
            code, res = self._req(port, "POST", "/v1/apply", body=dry)
            self.assertEqual(code, 200)
            self.assertTrue(res["dry_run"])
            _, r = self._req(port, "GET", "/v1/read?doc_id=writer-1")
            self.assertEqual(len(r["blocks"]), 1)

            # Real apply on Writer, Calc, and Impress.
            for doc_id, op in [
                ("writer-1", {"op": "append_paragraph", "text": "Live Line"}),
                ("calc-1", {"op": "set_cell", "sheet": "Sheet1", "cell": "B2", "value": "99"}),
                ("impress-1", {"op": "set_slide_text", "slide": 1, "text": "Updated Keynote"}),
            ]:
                body = json.dumps({"doc_id": doc_id, "dry_run": False, "ops": [op]}).encode()
                code, applied = self._req(port, "POST", "/v1/apply", body=body)
                self.assertEqual(code, 200)
                self.assertEqual(applied["applied_ops"], 1)

            _, calc = self._req(port, "GET", "/v1/read?doc_id=calc-1")
            self.assertEqual(len(calc["blocks"]), 2)
            _, imp = self._req(port, "GET", "/v1/read?doc_id=impress-1")
            self.assertEqual(imp["blocks"][0]["text"], "Updated Keynote")

            # Oversized body (> 4 MiB) rejected with 413.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/v1/apply",
                body=b"{}",
                headers={"X-GAP-UNO-Token": "secret-tok-123", "Content-Length": str(uno.MAX_BODY_BYTES + 1)},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 413)
            resp.read()
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "AF_UNIX required")
    def test_unix_socket_token_file_and_deterministic_oxt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_file = Path(td) / "uno.token"
            tok_file.write_text("unix-secret\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)
            loaded = uno.load_token_file(tok_file)
            self.assertEqual(loaded, "unix-secret")

            os.chmod(tok_file, 0o644)
            with self.assertRaises(ValueError):
                uno.load_token_file(tok_file)

            # Reproducible .oxt build + XML manifest checks.
            oxt_a = Path(td) / "a.oxt"
            oxt_b = Path(td) / "b.oxt"
            sha_a = build_oxt.build_oxt(oxt_a)
            sha_b = build_oxt.build_oxt(oxt_b)
            self.assertEqual(sha_a, sha_b)
            self.assertEqual(hashlib.sha256(oxt_a.read_bytes()).hexdigest(), sha_a)
            with zipfile.ZipFile(oxt_a, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("description.xml", names)
                self.assertIn("META-INF/manifest.xml", names)
                self.assertIn("Addons.xcu", names)
                self.assertIn("python/gap_uno_bridge.py", names)
                ET.fromstring(zf.read("description.xml"))
                ET.fromstring(zf.read("META-INF/manifest.xml"))
                ET.fromstring(zf.read("Addons.xcu"))

    def test_refuses_non_loopback_bind(self) -> None:
        cfg = uno.BridgeConfig(auth_token="tok")
        with self.assertRaises(ValueError):
            uno.LoopbackUnoHttpServer("0.0.0.0", 0, cfg, uno.InMemoryMockBackend())

    def test_audit_hardening_host_ops_bool_and_immutable_config(self) -> None:
        self.assertFalse(uno.is_loopback_host_header("localhost.."))
        self.assertFalse(uno.is_loopback_host_header("127.0.0.1:99999"))
        self.assertTrue(uno.is_loopback_host_header("localhost.:18765"))
        self.assertTrue(uno.is_loopback_host_header("[::1]:18765"))

        srv, port = self._start_server(allow_write=True)
        try:
            # String "false" for dry_run rejected with 400 (`L6`).
            bad_dry = json.dumps({"doc_id": "writer-1", "dry_run": "false", "ops": [{"op": "append_paragraph", "text": "x"}]}).encode()
            code, _ = self._req(port, "POST", "/v1/apply", body=bad_dry)
            self.assertEqual(code, 400)

            # Excessive ops count (> 256) rejected with 413 (`M8`).
            too_many = json.dumps({"doc_id": "writer-1", "ops": [{"op": "append_paragraph", "text": "x"}] * (uno.MAX_OPS_PER_REQUEST + 1)}).encode()
            code, _ = self._req(port, "POST", "/v1/apply", body=too_many)
            self.assertEqual(code, 413)

            # Duplicate Host headers rejected with 403 (`M6`).
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(
                    b"GET /v1/status HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Host: evil.example.com\r\n"
                    b"X-GAP-UNO-Token: secret-tok-123\r\n"
                    b"Connection: close\r\n\r\n"
                )
                raw = sock.recv(4096).decode("utf-8", errors="replace")
            self.assertTrue(raw.startswith("HTTP/1.1 403"), f"expected 403, got: {raw!r}")
        finally:
            srv.shutdown()
            srv.server_close()

        # Sharing BridgeConfig across servers never mutates config.transport (`M5`).
        if hasattr(socket, "AF_UNIX"):
            with tempfile.TemporaryDirectory() as td:
                shared = uno.BridgeConfig(auth_token="tok")
                before = shared.transport
                sock_p = Path(td) / "u.sock"
                usrv = uno.UnixUnoHttpServer(sock_p, shared, uno.InMemoryMockBackend())
                try:
                    self.assertEqual(shared.transport, before)
                    self.assertEqual(os.stat(sock_p).st_mode & 0o777, 0o600)
                finally:
                    usrv.server_close()
                # Non-socket regular file refused (`M7`).
                reg = Path(td) / "not-a-sock"
                reg.write_text("keep", encoding="utf-8")
                with self.assertRaises(ValueError):
                    uno.UnixUnoHttpServer(reg, shared, uno.InMemoryMockBackend())
                self.assertEqual(reg.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
