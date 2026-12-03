"""Process lifecycle manager, config builder, and protocol clients for GAP (`gap serve` / `gap` CLI)."""

from __future__ import annotations

import copy
import json
import math
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import tomli_w

from .crypto import blake3_hex

REPO_ROOT = Path(__file__).resolve().parents[3]


def free_port() -> int:
    """Allocates an available ephemeral loopback TCP port on `127.0.0.1`."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def resolve_gap_bin(explicit: str | Path | None = None, *, auto_build: bool = True) -> Path:
    """Resolves the `gap` CLI binary (`GAP_BIN` -> `target/debug/gap` -> `cargo build --bin gap`)."""
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    env_bin = os.environ.get("GAP_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    debug_bin = REPO_ROOT / "target" / "debug" / "gap"
    candidates.append(debug_bin)

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand

    if not auto_build:
        raise FileNotFoundError(
            f"GAP binary not found in {[str(c) for c in candidates]} and auto_build=False"
        )

    proc = subprocess.run(
        ["cargo", "build", "--bin", "gap"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not debug_bin.is_file():
        raise RuntimeError(
            f"`cargo build --bin gap` failed (rc={proc.returncode}):\n{proc.stderr}"
        )
    return debug_bin


@dataclass
class GapNodeConfig:
    """Declarative configuration for an isolated `gap serve` test instance."""

    profile: str = "dev"
    listen_host: str = "127.0.0.1"
    listen_port: int | None = None
    default_tenant: str = "default"
    operation_mode: str | None = None
    allow_anonymous: bool = False
    facade_spotlight: bool = True
    max_hops: int = 4
    api_keys: list[dict[str, Any]] = field(default_factory=list)
    branches: list[dict[str, Any]] = field(default_factory=list)
    extra_sections: dict[str, Any] = field(default_factory=dict)
    use_default_policies: bool = True
    cedar_schema: str | None = None
    cedar_policies: dict[str, str] = field(default_factory=dict)
    extra_files: dict[str, str | bytes] = field(default_factory=dict)
    env_overrides: dict[str, str] = field(default_factory=dict)


class GapTestCluster:
    """Manages an isolated temporary `gap serve` process + HTTP/CLI test clients."""

    def __init__(
        self,
        workdir: Path,
        config: GapNodeConfig | None = None,
        *,
        gap_bin: str | Path | None = None,
        auto_build: bool = True,
    ) -> None:
        self.workdir = Path(workdir)
        self.config = config or GapNodeConfig()
        self.gap_bin = resolve_gap_bin(gap_bin, auto_build=auto_build)
        self.port = self.config.listen_port or free_port()
        self.listen_addr = f"{self.config.listen_host}:{self.port}"
        self.base_url = f"http://{self.listen_addr}"
        self.config_path = self.workdir / "gap.toml"
        self._proc: subprocess.Popen[str] | None = None
        self._client = httpx.Client(base_url=self.base_url, timeout=15.0)
        self._stdout_text: str = ""
        self._stderr_text: str = ""
        self._prepared = False

    def prepare(self) -> Path:
        """Materializes `gap.toml`, Cedar policies, and fixture files inside `self.workdir`."""
        self.workdir.mkdir(parents=True, exist_ok=True)
        policy_dir = self.workdir / "policies"
        (self.workdir / ".gap" / "blobs").mkdir(parents=True, exist_ok=True)

        effective_use_default = self.config.use_default_policies
        repo_policies = REPO_ROOT / "policies"
        has_policies = (
            self.config.cedar_schema is not None
            or effective_use_default
            or bool(self.config.cedar_policies)
        )
        if has_policies:
            policy_dir.mkdir(parents=True, exist_ok=True)
            if self.config.cedar_schema is not None:
                (policy_dir / "schema.cedarschema").write_text(
                    self.config.cedar_schema, encoding="utf-8"
                )
            elif (repo_policies / "schema.cedarschema").is_file():
                shutil.copy2(
                    repo_policies / "schema.cedarschema", policy_dir / "schema.cedarschema"
                )

            if effective_use_default and (repo_policies / "default.cedar").is_file():
                shutil.copy2(repo_policies / "default.cedar", policy_dir / "default.cedar")

            for fname, content in self.config.cedar_policies.items():
                (policy_dir / fname).write_text(content, encoding="utf-8")

        for rel_path, content in self.config.extra_files.items():
            dest = self.workdir / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                dest.write_bytes(content)
            else:
                dest.write_text(content, encoding="utf-8")

        gateway_cfg: dict[str, Any] = {
            "default_tenant": self.config.default_tenant,
            "facade_spotlight": self.config.facade_spotlight,
            "max_hops": self.config.max_hops,
        }
        if self.config.operation_mode is not None:
            gateway_cfg["operation_mode"] = self.config.operation_mode

        toml_doc: dict[str, Any] = {
            "profile": self.config.profile,
            "server": {
                "listen": self.listen_addr,
                "shutdown_grace_ms": 2000,
            },
            "gateway": gateway_cfg,
            "auth": {
                "allow_anonymous": self.config.allow_anonymous,
            },
            "security": {
                "policy_dir": "policies",
            },
            "storage": {
                "sqlite_path": ".gap/state.db",
                "blob_dir": ".gap/blobs",
            },
            "telemetry": {
                "log_level": "warn",
                "log_json": False,
                "service_name": "gap-e2e-test",
            },
        }

        if self.config.api_keys:
            rendered_keys = []
            for entry in self.config.api_keys:
                item = copy.deepcopy(entry)
                raw_key = item.pop("raw_key", None)
                if raw_key is not None and "key_hash" not in item:
                    item["key_hash"] = blake3_hex(str(raw_key).encode("utf-8"))
                rendered_keys.append(item)
            toml_doc["api_keys"] = rendered_keys

        if self.config.branches:
            toml_doc["branches"] = copy.deepcopy(self.config.branches)

        for section, values in self.config.extra_sections.items():
            if isinstance(values, dict) and isinstance(toml_doc.get(section), dict):
                toml_doc[section].update(copy.deepcopy(values))
            else:
                toml_doc[section] = copy.deepcopy(values)

        self.config_path.write_text(tomli_w.dumps(toml_doc), encoding="utf-8")
        self._prepared = True
        return self.config_path

    def start(
        self,
        *,
        wait: bool = True,
        ready_endpoint: str = "/readyz",
        timeout_s: float = 20.0,
    ) -> "GapTestCluster":
        """Starts `gap serve --config <path>` and optionally waits for readiness."""
        try:
            if not self._prepared:
                self.prepare()
            if self._proc is not None and self._proc.poll() is None:
                return self

            env = os.environ.copy()
            # `gap-core` interprets every `GAP_*` env var as a config override (`deny_unknown_fields`).
            env.pop("GAP_BIN", None)
            env["GAP_SERVER__LISTEN"] = self.listen_addr
            env.update(self.config.env_overrides)

            self._proc = subprocess.Popen(
                [str(self.gap_bin), "serve", "--config", str(self.config_path)],
                cwd=self.workdir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if wait:
                self.wait_ready(timeout_s=timeout_s, endpoint=ready_endpoint)
            return self
        except BaseException:
            self.stop()
            raise

    def wait_ready(self, *, timeout_s: float = 20.0, endpoint: str = "/readyz") -> None:
        """Polls `endpoint` with exponential backoff until HTTP 200 or process exit."""
        deadline = time.monotonic() + timeout_s
        delay = 0.02
        stopper = threading.Event()
        last_err = ""

        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                out, err = self._proc.communicate(timeout=2.0)
                self._stdout_text = out or ""
                self._stderr_text = err or ""
                raise RuntimeError(
                    f"`gap serve` exited prematurely with rc={self._proc.returncode}\n"
                    f"stdout:\n{self._stdout_text}\nstderr:\n{self._stderr_text}"
                )
            try:
                resp = self._client.get(endpoint, timeout=1.0)
                if resp.status_code == 200:
                    return
                last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            except httpx.HTTPError as exc:
                last_err = str(exc)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            stopper.wait(min(delay, remaining))
            delay = min(delay * 2.0, 0.4)

        self.stop()
        raise TimeoutError(
            f"`gap serve` did not become ready at {self.base_url}{endpoint} within {timeout_s}s "
            f"(last={last_err})\nstdout:\n{self._stdout_text}\nstderr:\n{self._stderr_text}"
        )

    def stop(self) -> None:
        """Terminates `gap serve` cleanly via SIGTERM -> wait -> SIGKILL."""
        try:
            if self._proc is not None:
                if self._proc.poll() is None:
                    self._proc.send_signal(signal.SIGTERM)
                    try:
                        out, err = self._proc.communicate(timeout=5.0)
                        self._stdout_text = out or ""
                        self._stderr_text = err or ""
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        out, err = self._proc.communicate(timeout=3.0)
                        self._stdout_text = out or ""
                        self._stderr_text = err or ""
                else:
                    out, err = self._proc.communicate(timeout=1.0)
                    self._stdout_text = out or ""
                    self._stderr_text = err or ""
                self._proc = None
        finally:
            self._client.close()

    def __enter__(self) -> "GapTestCluster":
        try:
            return self.start()
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *_: Any) -> None:
        self.stop()

    @property
    def logs(self) -> tuple[str, str]:
        return self._stdout_text, self._stderr_text

    def get(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> httpx.Response:
        return self._client.get(path, headers=headers, timeout=timeout)

    def graphql(
        self,
        query: str | None,
        *,
        variables: dict[str, Any] | None = None,
        extensions: dict[str, Any] | None = None,
        operation_name: str | None = None,
        bearer_token: str | None = None,
        api_key: str | None = None,
        headers: dict[str, str] | None = None,
        method: str = "POST",
        timeout: float = 15.0,
    ) -> httpx.Response:
        req_headers = {"Accept": "application/json"}
        if bearer_token is not None:
            req_headers["Authorization"] = f"Bearer {bearer_token}"
        if api_key is not None:
            req_headers["X-API-Key"] = api_key
        if headers:
            req_headers.update(headers)

        if method.upper() == "GET":
            params: dict[str, str] = {}
            if query is not None:
                params["query"] = query
            if operation_name is not None:
                params["operationName"] = operation_name
            if variables is not None:
                params["variables"] = json.dumps(variables)
            if extensions is not None:
                params["extensions"] = json.dumps(extensions)
            return self._client.get("/graphql", params=params, headers=req_headers, timeout=timeout)

        req_headers.setdefault("Content-Type", "application/json")
        payload: dict[str, Any] = {}
        if query is not None:
            payload["query"] = query
        if variables is not None:
            payload["variables"] = variables
        if extensions is not None:
            payload["extensions"] = extensions
        if operation_name is not None:
            payload["operationName"] = operation_name
        return self._client.post("/graphql", json=payload, headers=req_headers, timeout=timeout)

    def graphql_stream(
        self,
        query: str,
        *,
        variables: dict[str, Any] | None = None,
        extensions: dict[str, Any] | None = None,
        bearer_token: str | None = None,
        api_key: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> httpx.Response:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }
        if bearer_token is not None:
            req_headers["Authorization"] = f"Bearer {bearer_token}"
        if api_key is not None:
            req_headers["X-API-Key"] = api_key
        if headers:
            req_headers.update(headers)

        payload: dict[str, Any] = {"query": query}
        if variables is not None:
            payload["variables"] = variables
        if extensions is not None:
            payload["extensions"] = extensions
        return self._client.post("/graphql/stream", json=payload, headers=req_headers, timeout=timeout)

    def mcp_call(
        self,
        method: str,
        *,
        params: dict[str, Any] | None = None,
        name: str | None = None,
        rpc_id: int | str = 1,
        bearer_token: str | None = None,
        api_key: str | None = None,
        protocol_version: str = "2026-07-28",
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> httpx.Response:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": protocol_version,
            "Mcp-Method": method,
        }
        if name is not None:
            req_headers["Mcp-Name"] = name
        if bearer_token is not None:
            req_headers["Authorization"] = f"Bearer {bearer_token}"
        if api_key is not None:
            req_headers["X-API-Key"] = api_key
        if headers:
            req_headers.update(headers)

        rpc_params = copy.deepcopy(params) if params is not None else {}
        meta = rpc_params.setdefault("_meta", {})
        meta.setdefault("io.modelcontextprotocol/protocolVersion", protocol_version)
        meta.setdefault("io.modelcontextprotocol/clientCapabilities", {})

        body = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": method,
            "params": rpc_params,
        }
        return self._client.post("/mcp", json=body, headers=req_headers, timeout=timeout)

    def agui_run(
        self,
        payload: dict[str, Any],
        *,
        path: str = "/ag-ui",
        bearer_token: str | None = None,
        api_key: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> httpx.Response:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json",
        }
        if bearer_token is not None:
            req_headers["Authorization"] = f"Bearer {bearer_token}"
        if api_key is not None:
            req_headers["X-API-Key"] = api_key
        if headers:
            req_headers.update(headers)
        return self._client.post(path, json=payload, headers=req_headers, timeout=timeout)

    def run_cli(
        self,
        args: list[str],
        *,
        env_overrides: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("GAP_BIN", None)
        if env_overrides:
            env.update(env_overrides)
        return subprocess.run(
            [str(self.gap_bin), *args],
            cwd=self.workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def supports_m8_feature(
        self,
        feature: str,
        *,
        bearer_token: str | None = None,
    ) -> bool:
        """Probes whether the running `gap` binary/server supports an M8 subsystem."""
        feat = feature.lower()
        if feat == "receipt":
            proc = self.run_cli(["receipt", "--help"])
            return proc.returncode == 0
        if feat in ("vector", "federation"):
            proc = self.run_cli(["config", "schema"])
            if proc.returncode != 0:
                return False
            needle = '"vector"' if feat == "vector" else '"federation"'
            return needle in proc.stdout
        if feat == "pipeline":
            if self._proc is None or self._proc.poll() is not None:
                return False
            token = bearer_token
            if token is None and not self.config.allow_anonymous:
                for entry in self.config.api_keys:
                    raw_key = entry.get("raw_key")
                    if raw_key:
                        token = str(raw_key)
                        break
            resp = self.graphql(
                "{ gap { pipeline(input: { steps: [] }) { state } } }",
                bearer_token=token,
            )
            if resp.status_code == 401:
                return False
            body = resp.text
            return "PipelineInput" in body or (
                "pipeline" in body
                and "Cannot query field" not in body
                and "unknown field" not in body.lower()
            )
        raise ValueError(f"Unknown M8 feature probe: {feature!r}")

    def require_m8_capability(self, feature: str) -> None:
        """Fails loudly if the `gap` binary lacks an M8 capability required by Tier 1-4 tests."""
        if not self.supports_m8_feature(feature):
            raise AssertionError(
                f"GAP binary at {self.gap_bin} does not support required M8 capability `{feature}` yet."
            )


def parse_sse_events(sse_text: str) -> list[dict[str, Any]]:
    """Parses JSON `data:` frames from an AG-UI / GraphQL-SSE text/event-stream body."""
    events: list[dict[str, Any]] = []
    normalized = sse_text.replace("\r\n", "\n")
    for block in normalized.split("\n\n"):
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        if not data_lines:
            continue
        payload = "\n".join(data_lines).strip()
        if not payload or payload == "[DONE]":
            continue
        parsed = json.loads(payload)
        if isinstance(parsed, dict):
            events.append(parsed)
    return events


_VALID_RECEIPT_STATUSES = frozenset({"PENDING", "ISSUED", "FINALIZED"})
_POSITIVE_RECEIPT_REF_KEYS = (
    "receiptUri",
    "receiptDigest",
    "receiptSha256",
    "executionReceiptUri",
    "executionReceiptDigest",
)
_UNTRUSTED_WRAPPER_RE = re.compile(
    r"^\s*<gap:untrusted(?:\s+[^>]*)?>([\s\S]*)</gap:untrusted>\s*$"
)

ADMIN_INGEST_CEDAR = """@id("permit-scoped-ingest-admins")
permit (
    principal,
    action in [Action::"ProposeSource", Action::"DecideProposal", Action::"AdminIngest", Action::"DecideApproval"],
    resource
) when {
    principal.scopes.contains("admin:ingest")
        && principal.tenant == resource.tenant
};

@id("permit-scoped-schema-admins")
permit (
    principal,
    action == Action::"AdminSchema",
    resource
) when {
    principal.scopes.contains("admin:schema")
        && principal.tenant == resource.tenant
};
"""


def _unwrap_spotlight(text: str) -> str:
    m = _UNTRUSTED_WRAPPER_RE.match(text)
    return m.group(1) if m else text


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


_NEGATIVE_CUSTOM_RECEIPT_TOKENS = (
    "fail",
    "error",
    "revoked",
    "disabled",
    "denied",
    "rejected",
    "invalid",
    "cancelled",
    "canceled",
    "aborted",
    "unavailable",
    "timeout",
)
_NUMERIC_STR_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
_VALIDITY_KEYS = frozenset({"valid", "verified", "ok", "success", "issued", "receiptvalid"})
_STATUS_KEYS = frozenset({"status", "state", "outcome", "receiptstatus"})
_MESSAGE_KEYS = frozenset(
    {
        "message",
        "msg",
        "reason",
        "detail",
        "details",
        "note",
        "summary",
        "result",
        "statusmessage",
        "errormessage",
    }
)
_NEGATIVE_LITERALS_UPPER = frozenset(
    {
        "NONE",
        "NULL",
        "FALSE",
        "NO",
        "N",
        "REVOKED",
        "FAILED",
        "ERROR",
        "DISABLED",
        "DENIED",
        "REJECTED",
        "INVALID",
        "CANCELLED",
        "CANCELED",
        "ABORTED",
        "UNAVAILABLE",
        "TIMEOUT",
    }
)
_BOOL_NULL_STRS_LOWER = frozenset({"true", "false", "null", "none", "no", "n"})
_VALIDITY_FALSY_STRS_LOWER = frozenset({"0", "-1", "no", "n", "false", "null", "none"})
_NON_FINITE_FLOAT_STRS_LOWER = frozenset(
    {"nan", "-nan", "+nan", "inf", "-inf", "+inf", "infinity", "-infinity", "+infinity"}
)
_TOP_CUSTOM_DATA_RE = re.compile(r"^CUSTOM\.value\.data(?:\[\d+\])*$")
_BRANCH_NEGATIVE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:REVOKED|FAILED|ERROR|DISABLED|DENIED|REJECTED|"
    r"INVALID|CANCELLED|CANCELED|ABORTED|UNAVAILABLE|TIMEOUT)(?![A-Za-z0-9])"
)


def _format_path(path: str | tuple[Any, str]) -> str:
    if isinstance(path, str):
        return path
    parts: list[str] = []
    cur: tuple[Any, str] | None = path
    while cur is not None:
        parent, seg = cur
        parts.append(seg)
        cur = parent
    parts.reverse()
    return "".join(parts)


def _find_status_value_failure(val: Any, path: str | tuple[Any, str]) -> str | None:
    if not isinstance(val, str) or not val.strip():
        return f"Invalid/empty receipt status in {_format_path(path)}: {val!r}"
    s = val.strip()
    s_lower = s.lower()
    if (
        _NUMERIC_STR_RE.fullmatch(s)
        or s_lower in _BOOL_NULL_STRS_LOWER
        or s_lower in _NON_FINITE_FLOAT_STRS_LOWER
        or any(tok in s_lower for tok in _NEGATIVE_CUSTOM_RECEIPT_TOKENS)
    ):
        return f"Negative receipt status in {_format_path(path)}: {val!r}"
    return None


def _find_validity_value_failure(val: Any, path: str | tuple[Any, str]) -> str | None:
    if val is None or val is False:
        return f"Negative/null receipt validity flag in {_format_path(path)}: {val!r}"
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if not math.isfinite(val) or val <= 0:
            return f"Negative/zero receipt validity flag in {_format_path(path)}: {val!r}"
        return None
    if isinstance(val, str):
        s = val.strip()
        s_lower = s.lower()
        if (
            not s
            or s_lower in _VALIDITY_FALSY_STRS_LOWER
            or s_lower in _NON_FINITE_FLOAT_STRS_LOWER
            or any(tok in s_lower for tok in _NEGATIVE_CUSTOM_RECEIPT_TOKENS)
        ):
            return f"Negative/empty receipt validity flag in {_format_path(path)}: {val!r}"
        if _NUMERIC_STR_RE.fullmatch(s):
            try:
                num = float(s)
            except ValueError:
                return f"Malformed numeric receipt validity flag in {_format_path(path)}: {val!r}"
            if not math.isfinite(num) or num <= 0:
                return f"Negative/zero receipt validity flag in {_format_path(path)}: {val!r}"
        return None
    if isinstance(val, (dict, list)) and not val:
        return f"Empty receipt validity flag in {_format_path(path)}: {val!r}"
    return None


def _has_negative_receipt_indicator(mapping: dict[str, Any]) -> bool:
    status = mapping.get("receiptStatus")
    if status is not None and (
        not isinstance(status, str) or status not in _VALID_RECEIPT_STATUSES
    ):
        return True
    for k, v in mapping.items():
        kl = str(k).lower()
        if "receipt" in kl and any(bad in kl for bad in ("error", "fail", "disabled")) and v:
            return True
    return False


def _find_receipt_descendant_failure(
    node: Any,
    context: str,
    *,
    skip_payload_keys: bool = False,
    in_taint_summary: bool = False,
) -> str | None:
    if not isinstance(node, (dict, list)):
        return None
    stack: list[tuple[Any, tuple[Any, str], bool, bool]] = [
        (node, (None, context), skip_payload_keys, in_taint_summary)
    ]
    while stack:
        cur_node, path_ref, cur_skip_payload_keys, cur_in_taint_summary = stack.pop()
        if isinstance(cur_node, dict):
            if _has_negative_receipt_indicator(cur_node):
                return f"Negative receipt indicator in {_format_path(path_ref)}: {cur_node}"
            if cur_node.get("error") or cur_node.get("errors"):
                return f"Error field in {_format_path(path_ref)}: {cur_node}"
            if "credentialSubject" in cur_node and not isinstance(
                cur_node["credentialSubject"], dict
            ):
                return (
                    f"Malformed credentialSubject in {_format_path(path_ref)}: "
                    f"expected dict, got {type(cur_node['credentialSubject']).__name__}"
                )
            for list_key in ("subReceipts", "receipts"):
                if list_key in cur_node:
                    sub_val = cur_node[list_key]
                    if not isinstance(sub_val, list) or not all(
                        isinstance(item, dict) for item in sub_val
                    ):
                        return (
                            f"Malformed {list_key} in {_format_path(path_ref)}: "
                            f"expected list of dicts, got {sub_val!r}"
                        )
            for dict_key in ("taintSummary", "receipt", "executionReceipt"):
                if dict_key in cur_node and not isinstance(cur_node[dict_key], dict):
                    return (
                        f"Malformed {dict_key} in {_format_path(path_ref)}: "
                        f"expected dict, got {type(cur_node[dict_key]).__name__}"
                    )
            if "anchorProof" in cur_node and cur_node["anchorProof"] is not None:
                if not isinstance(cur_node["anchorProof"], dict):
                    return (
                        f"Malformed anchorProof in {_format_path(path_ref)}: "
                        f"expected dict or null, got {type(cur_node['anchorProof']).__name__}"
                    )
            if "branches" in cur_node:
                br_val = cur_node["branches"]
                if not isinstance(br_val, list):
                    return (
                        f"Malformed branches in {_format_path(path_ref)}: "
                        f"expected list, got {br_val!r}"
                    )
                is_state_snapshot_root = (
                    path_ref[0] is None and path_ref[1] == "STATE_SNAPSHOT"
                )
                if not is_state_snapshot_root:
                    if not all(isinstance(item, dict) for item in br_val):
                        return (
                            f"Malformed branches in {_format_path(path_ref)}: "
                            f"expected list of dicts, got {br_val!r}"
                        )
                else:
                    for item in br_val:
                        if isinstance(item, dict):
                            continue
                        if not isinstance(item, str):
                            return (
                                f"Malformed branches in {_format_path(path_ref)}: "
                                f"expected dict or string entry, got {item!r}"
                            )
                        item_stripped = item.strip()
                        item_lower = item_stripped.lower()
                        if (
                            item_lower in _NEGATIVE_CUSTOM_RECEIPT_TOKENS
                            or item_stripped.upper() in ("NONE", "NULL", "FALSE")
                            or _BRANCH_NEGATIVE_TOKEN_RE.search(item_stripped)
                        ):
                            return (
                                f"Negative branch indicator in {_format_path(path_ref)}: {br_val!r}"
                            )
            if "proof" in cur_node:
                proof = cur_node["proof"]
                if not isinstance(proof, dict) or (
                    proof.get("type") != "DataIntegrityProof"
                    or proof.get("cryptosuite") != "eddsa-jcs-2022"
                ):
                    return f"Invalid DataIntegrityProof in {_format_path(path_ref)}: {cur_node}"

            children: list[tuple[Any, tuple[Any, str], bool, bool]] = []
            for k, v in cur_node.items():
                if cur_skip_payload_keys and k == "lastData":
                    continue
                child_path = (path_ref, f".{k}")
                if not cur_in_taint_summary and k != "taintSummary":
                    kl = str(k).lower()
                    if kl in _STATUS_KEYS:
                        err = _find_status_value_failure(v, child_path)
                        if err is not None:
                            return err
                    elif kl in _VALIDITY_KEYS:
                        err = _find_validity_value_failure(v, child_path)
                        if err is not None:
                            return err
                    elif kl in _MESSAGE_KEYS and isinstance(v, str):
                        v_stripped = v.strip()
                        if (
                            v_stripped.upper() in _NEGATIVE_LITERALS_UPPER
                            or any(
                                tok in v_stripped.lower()
                                for tok in _NEGATIVE_CUSTOM_RECEIPT_TOKENS
                            )
                        ):
                            return (
                                f"Negative receipt message in {_format_path(child_path)}: {v!r}"
                            )
                if isinstance(v, (dict, list)):
                    child_in_taint = cur_in_taint_summary or (k == "taintSummary")
                    children.append((v, child_path, False, child_in_taint))
            for child in reversed(children):
                stack.append(child)
        elif isinstance(cur_node, list):
            for idx in range(len(cur_node) - 1, -1, -1):
                item = cur_node[idx]
                if isinstance(item, (dict, list)):
                    stack.append(
                        (item, (path_ref, f"[{idx}]"), False, cur_in_taint_summary)
                    )
    return None


def _assert_receipt_candidate_not_malformed(
    obj: Any,
    context: str,
    *,
    skip_payload_keys: bool = False,
) -> None:
    if obj is None:
        return
    assert isinstance(obj, dict), (
        f"Malformed receipt container in {context}: expected dict, got {type(obj).__name__}"
    )
    err = _find_receipt_descendant_failure(
        obj,
        context,
        skip_payload_keys=skip_payload_keys,
    )
    assert err is None, err


def _assert_custom_data_not_negative(data_val: Any, context: str) -> None:
    if isinstance(data_val, (dict, list)):
        err = _find_receipt_descendant_failure(
            data_val, context, skip_payload_keys=False
        )
        assert err is None, err

    root_is_top = bool(_TOP_CUSTOM_DATA_RE.fullmatch(context))
    stack: list[tuple[Any, tuple[Any, str], bool]] = [
        (data_val, (None, context), root_is_top)
    ]
    while stack:
        cur_val, path_ref, is_top_custom_data = stack.pop()
        if cur_val is False or cur_val is None:
            raise AssertionError(
                f"Negative/null receipt indicator in {_format_path(path_ref)}: {cur_val!r}"
            )
        if isinstance(cur_val, (int, float)) and not isinstance(cur_val, bool):
            if is_top_custom_data:
                raise AssertionError(
                    f"Malformed scalar receipt indicator in {_format_path(path_ref)}: {cur_val!r}"
                )
            continue
        if isinstance(cur_val, dict):
            children: list[tuple[Any, tuple[Any, str], bool]] = []
            for k, v in cur_val.items():
                if k == "taintSummary":
                    continue
                kl = str(k).lower()
                child_path = (path_ref, f".{k}")
                child_is_top = k == "data" and path_ref == (None, "CUSTOM.value")
                if kl in _STATUS_KEYS:
                    err = _find_status_value_failure(v, child_path)
                    if err is not None:
                        raise AssertionError(err)
                elif kl in _VALIDITY_KEYS:
                    err = _find_validity_value_failure(v, child_path)
                    if err is not None:
                        raise AssertionError(err)
                    if isinstance(v, (dict, list)):
                        children.append((v, child_path, child_is_top))
                elif isinstance(v, (dict, list)):
                    children.append((v, child_path, child_is_top))
                elif isinstance(v, str):
                    if kl in _MESSAGE_KEYS:
                        children.append((v, child_path, child_is_top))
                    elif v.strip().upper() in _NEGATIVE_LITERALS_UPPER:
                        raise AssertionError(
                            f"Negative receipt indicator in {_format_path(child_path)}: {v!r}"
                        )
            for child in reversed(children):
                stack.append(child)
        elif isinstance(cur_val, list):
            if is_top_custom_data and not cur_val:
                raise AssertionError(
                    f"Empty list receipt indicator in {_format_path(path_ref)}: {cur_val!r}"
                )
            for idx in range(len(cur_val) - 1, -1, -1):
                stack.append((cur_val[idx], (path_ref, f"[{idx}]"), is_top_custom_data))
        elif isinstance(cur_val, str):
            val_stripped = cur_val.strip()
            val_lower = val_stripped.lower()
            val_upper = val_stripped.upper()
            if is_top_custom_data:
                if not val_stripped:
                    raise AssertionError(
                        f"Empty receipt indicator in {_format_path(path_ref)}: {cur_val!r}"
                    )
                if _NUMERIC_STR_RE.fullmatch(val_stripped) or val_lower in _BOOL_NULL_STRS_LOWER:
                    raise AssertionError(
                        f"Negative/scalar receipt indicator in {_format_path(path_ref)}: "
                        f"{cur_val!r}"
                    )
            if (
                any(tok in val_lower for tok in _NEGATIVE_CUSTOM_RECEIPT_TOKENS)
                or val_upper in ("NONE", "NULL", "FALSE")
            ):
                raise AssertionError(
                    f"Negative receipt indicator in {_format_path(path_ref)}: {cur_val!r}"
                )


def _is_valid_receipt_obj(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if _find_receipt_descendant_failure(obj, "receipt") is not None:
        return False
    vc_type = obj.get("type")
    is_vc = vc_type == "GapExecutionReceipt" or (
        isinstance(vc_type, list) and "GapExecutionReceipt" in vc_type
    )
    if is_vc:
        return True
    status = obj.get("receiptStatus")
    if isinstance(status, str) and status in _VALID_RECEIPT_STATUSES:
        return any(
            _is_nonempty_str(obj.get(k))
            for k in (
                "receiptId",
                "requestId",
                "planHash",
                "pendingAnchorUri",
                *_POSITIVE_RECEIPT_REF_KEYS,
            )
        )
    return False


def assert_agui_receipt_emitted(sse_text: str) -> list[dict[str, Any]]:
    """Verifies AG-UI SSE events succeeded without errors and emitted genuine receipt data.

    Explicitly rejects `RUN_ERROR`, ignores `TOOL_CALL_ARGS` and `STATE_SNAPSHOT.lastData`,
    rejects non-positive `receiptStatus` / `receiptError` markers, and requires structured
    `GapExecutionReceipt` VC, `PendingReceipt`, or positive receipt URI/digest metadata.
    """
    events = parse_sse_events(sse_text)
    assert events, f"Expected non-empty AG-UI SSE events, got: {sse_text[:400]}"

    run_errors = [e for e in events if e.get("type") == "RUN_ERROR"]
    assert not run_errors, f"Unexpected RUN_ERROR event in AG-UI stream: {run_errors}"

    fin_events = [e for e in events if e.get("type") == "RUN_FINISHED"]
    assert fin_events, f"Missing RUN_FINISHED event in AG-UI stream: {events}"
    for fin in fin_events:
        fin_meta = fin.get("metadata") or {}
        assert isinstance(fin_meta, dict), f"Expected RUN_FINISHED metadata dict, got: {fin}"
        assert (
            type(fin_meta.get("errorCount")) is int and fin_meta.get("errorCount") == 0
        ), f"Expected RUN_FINISHED metadata.errorCount == 0, got: {fin}"

    snap_events = [e for e in events if e.get("type") == "STATE_SNAPSHOT"]
    assert snap_events, f"Missing STATE_SNAPSHOT event in AG-UI stream: {events}"
    for se in snap_events:
        se_snap = se.get("snapshot")
        assert isinstance(se_snap, dict), f"Expected STATE_SNAPSHOT dict, got: {se}"
        assert not se_snap.get("error") and not se_snap.get("errors"), (
            f"Unexpected errors in STATE_SNAPSHOT: {se_snap}"
        )
        snap_non_data = {k: v for k, v in se_snap.items() if k != "lastData"}
        _assert_receipt_candidate_not_malformed(
            snap_non_data, "STATE_SNAPSHOT", skip_payload_keys=True
        )
    snap = snap_events[-1].get("snapshot") or {}
    assert "lastData" in snap and snap["lastData"] is not None, (
        f"Missing lastData in STATE_SNAPSHOT: {snap}"
    )

    has_genuine_receipt = False
    for frame in events:
        ftype = frame.get("type")
        if ftype == "TOOL_CALL_ARGS":
            continue
        elif ftype == "TOOL_CALL_RESULT":
            raw_content = frame.get("content")
            if not isinstance(raw_content, str):
                continue
            try:
                parsed = json.loads(_unwrap_spotlight(raw_content))
            except json.JSONDecodeError:
                continue
            if not isinstance(parsed, dict):
                continue
            assert not parsed.get("error") and not parsed.get("errors"), (
                f"Unexpected GraphQL errors in TOOL_CALL_RESULT: {parsed}"
            )
            exts = parsed.get("extensions")
            gap_ext = exts.get("gap") if isinstance(exts, dict) else None
            if isinstance(exts, dict) and "gap" in exts:
                _assert_receipt_candidate_not_malformed(
                    gap_ext, "TOOL_CALL_RESULT.extensions.gap"
                )
            if isinstance(gap_ext, dict):
                _assert_receipt_candidate_not_malformed(
                    gap_ext.get("receipt"), "TOOL_CALL_RESULT.extensions.gap.receipt"
                )
                _assert_receipt_candidate_not_malformed(
                    gap_ext.get("executionReceipt"),
                    "TOOL_CALL_RESULT.extensions.gap.executionReceipt",
                )
                if _is_valid_receipt_obj(gap_ext.get("receipt")) or _is_valid_receipt_obj(
                    gap_ext.get("executionReceipt")
                ):
                    has_genuine_receipt = True
                elif (
                    isinstance(gap_ext.get("receiptStatus"), str)
                    and gap_ext.get("receiptStatus") in _VALID_RECEIPT_STATUSES
                    and any(
                        _is_nonempty_str(gap_ext.get(k))
                        for k in (
                            "receiptId",
                            "planHash",
                            "pendingAnchorUri",
                            *_POSITIVE_RECEIPT_REF_KEYS,
                        )
                    )
                ):
                    has_genuine_receipt = True
        elif ftype == "RUN_FINISHED":
            meta = frame.get("metadata")
            if isinstance(meta, dict):
                _assert_receipt_candidate_not_malformed(meta, "RUN_FINISHED.metadata")
                _assert_receipt_candidate_not_malformed(
                    meta.get("receipt"), "RUN_FINISHED.metadata.receipt"
                )
                _assert_receipt_candidate_not_malformed(
                    meta.get("executionReceipt"), "RUN_FINISHED.metadata.executionReceipt"
                )
                if _is_valid_receipt_obj(meta.get("receipt")) or _is_valid_receipt_obj(
                    meta.get("executionReceipt")
                ):
                    has_genuine_receipt = True
                elif any(_is_nonempty_str(meta.get(k)) for k in _POSITIVE_RECEIPT_REF_KEYS):
                    has_genuine_receipt = True
                elif (
                    isinstance(meta.get("receiptStatus"), str)
                    and meta.get("receiptStatus") in _VALID_RECEIPT_STATUSES
                    and any(
                        _is_nonempty_str(meta.get(k))
                        for k in ("receiptId", "pendingAnchorUri", *_POSITIVE_RECEIPT_REF_KEYS)
                    )
                ):
                    has_genuine_receipt = True
        elif ftype == "CUSTOM":
            val = frame.get("value")
            name_lower = str(frame.get("name", "")).lower()
            if isinstance(val, dict):
                _assert_receipt_candidate_not_malformed(val, "CUSTOM.value")
                _assert_receipt_candidate_not_malformed(
                    val.get("receipt"), "CUSTOM.value.receipt"
                )
                _assert_receipt_candidate_not_malformed(
                    val.get("executionReceipt"), "CUSTOM.value.executionReceipt"
                )
                media_type = val.get("mediaType")
                media_lower = media_type.lower() if isinstance(media_type, str) else ""
                is_vc_media = media_type in (
                    "application/vc+ld+json",
                    "gap/execution-receipt+vc+json",
                )
                has_receipt_keys = any(
                    k in val
                    for k in (
                        *_POSITIVE_RECEIPT_REF_KEYS,
                        "receipt",
                        "executionReceipt",
                        "receiptStatus",
                        "sha256",
                        "uri",
                    )
                )
                is_receipt_custom = is_vc_media or "receipt" in name_lower or has_receipt_keys
                has_data = "data" in val
                raw_data = val.get("data")
                parsed_data_obj: dict[str, Any] | None = None
                if has_data:
                    if isinstance(raw_data, dict):
                        parsed_data_obj = raw_data
                        if is_receipt_custom:
                            _assert_custom_data_not_negative(raw_data, "CUSTOM.value.data")
                    elif isinstance(raw_data, list):
                        if is_vc_media or "vc" in media_lower or "receipt" in name_lower:
                            raise AssertionError(
                                "Malformed CUSTOM.value.data: expected JSON object, "
                                f"got {type(raw_data).__name__}"
                            )
                        if is_receipt_custom:
                            _assert_custom_data_not_negative(raw_data, "CUSTOM.value.data")
                    elif isinstance(raw_data, str):
                        must_be_json = (
                            is_vc_media
                            or "vc" in media_lower
                            or "json" in media_lower
                            or raw_data.lstrip().startswith("{")
                        )
                        raw_stripped = raw_data.strip()
                        maybe_json = is_receipt_custom and (
                            raw_data.lstrip().startswith(("[", '"'))
                            or (
                                "receipt" in name_lower
                                and (
                                    raw_stripped in ("true", "false", "null")
                                    or bool(_NUMERIC_STR_RE.fullmatch(raw_stripped))
                                )
                            )
                        )
                        if must_be_json or maybe_json:
                            try:
                                decoded = json.loads(raw_data)
                            except json.JSONDecodeError as exc:
                                if must_be_json:
                                    raise AssertionError(
                                        f"Malformed JSON in CUSTOM.value.data: {raw_data[:200]!r}"
                                    ) from exc
                                _assert_custom_data_not_negative(raw_data, "CUSTOM.value.data")
                            else:
                                if not isinstance(decoded, dict):
                                    if is_vc_media or "vc" in media_lower or "receipt" in name_lower:
                                        raise AssertionError(
                                            "Malformed CUSTOM.value.data: expected JSON object, "
                                            f"got {type(decoded).__name__}"
                                        )
                                    if is_receipt_custom:
                                        if not isinstance(decoded, (list, str)):
                                            _assert_custom_data_not_negative(
                                                decoded, "CUSTOM.value.data"
                                            )
                                            raise AssertionError(
                                                "Malformed scalar CUSTOM.value.data: "
                                                f"expected dict, list, or str, got {decoded!r}"
                                            )
                                        _assert_custom_data_not_negative(
                                            decoded, "CUSTOM.value.data"
                                        )
                                else:
                                    _assert_receipt_candidate_not_malformed(
                                        decoded, "CUSTOM.value.data"
                                    )
                                    if is_receipt_custom:
                                        _assert_custom_data_not_negative(decoded, "CUSTOM.value.data")
                                    parsed_data_obj = decoded
                        elif is_receipt_custom:
                            _assert_custom_data_not_negative(raw_data, "CUSTOM.value.data")
                    else:
                        if is_vc_media:
                            raise AssertionError(
                                f"Malformed CUSTOM.value.data for {media_type}: "
                                f"expected dict or JSON string, got {type(raw_data).__name__}"
                            )
                        if is_receipt_custom:
                            _assert_custom_data_not_negative(raw_data, "CUSTOM.value.data")
                            raise AssertionError(
                                "Malformed scalar CUSTOM.value.data: "
                                f"expected dict, list, or str, got {raw_data!r}"
                            )

                if is_vc_media and parsed_data_obj is not None and not _is_valid_receipt_obj(
                    parsed_data_obj
                ):
                    raise AssertionError(
                        f"Malformed inline VC receipt in CUSTOM.value.data: {parsed_data_obj!r}"
                    )

                if (
                    _is_valid_receipt_obj(val)
                    or _is_valid_receipt_obj(val.get("receipt"))
                    or _is_valid_receipt_obj(val.get("executionReceipt"))
                ):
                    has_genuine_receipt = True
                elif any(_is_nonempty_str(val.get(k)) for k in _POSITIVE_RECEIPT_REF_KEYS):
                    has_genuine_receipt = True
                elif is_vc_media and (
                    any(_is_nonempty_str(val.get(k)) for k in ("sha256", "uri"))
                    or (parsed_data_obj is not None and _is_valid_receipt_obj(parsed_data_obj))
                ):
                    has_genuine_receipt = True
            elif "receipt" in name_lower:
                if any(bad in name_lower for bad in ("error", "fail", "disabled")) and val:
                    raise AssertionError(
                        f"Negative receipt CUSTOM event {frame.get('name')!r}: {frame}"
                    )
                if not isinstance(val, str) or not val.strip():
                    raise AssertionError(
                        f"Malformed or empty receipt CUSTOM event {frame.get('name')!r}: {frame}"
                    )
                val_stripped = val.strip()
                val_lower = val_stripped.lower()
                val_upper = val_stripped.upper()
                if (
                    any(tok in val_lower for tok in _NEGATIVE_CUSTOM_RECEIPT_TOKENS)
                    or val_upper in ("NONE", "NULL", "FALSE", "NO", "N")
                    or _NUMERIC_STR_RE.fullmatch(val_stripped)
                ):
                    raise AssertionError(
                        f"Negative receipt CUSTOM event {frame.get('name')!r}: {frame}"
                    )
                if "status" in name_lower and val_upper not in _VALID_RECEIPT_STATUSES:
                    raise AssertionError(
                        f"Invalid receipt status in CUSTOM event {frame.get('name')!r}: {frame}"
                    )
        elif ftype == "STATE_SNAPSHOT":
            s = frame.get("snapshot")
            if isinstance(s, dict):
                snap_non_data = {k: v for k, v in s.items() if k != "lastData"}
                assert not _has_negative_receipt_indicator(snap_non_data), (
                    f"Negative receipt indicator in STATE_SNAPSHOT: {s}"
                )
                _assert_receipt_candidate_not_malformed(
                    s.get("executionReceipt"), "STATE_SNAPSHOT.executionReceipt"
                )
                _assert_receipt_candidate_not_malformed(
                    s.get("receipt"), "STATE_SNAPSHOT.receipt"
                )
                if _is_valid_receipt_obj(s.get("executionReceipt")) or _is_valid_receipt_obj(
                    s.get("receipt")
                ):
                    has_genuine_receipt = True

    assert has_genuine_receipt, (
        f"No genuine emitted receipt found outside TOOL_CALL_ARGS; events={events}"
    )
    return events


def wait_for_peer_rpcs(
    peers: list[Any],
    rpc_path: str,
    min_count: int = 1,
    timeout_s: float = 5.0,
) -> dict[int, list[Any]]:
    """Polls `peer.requests` until every peer has at least `min_count` matching RPCs.

    Never silently swallows timeouts: raises `TimeoutError` if `min_count` is not met.
    """
    assert peers, "wait_for_peer_rpcs requires a non-empty list of peers"
    assert min_count >= 1, f"min_count must be >= 1, got {min_count}"

    deadline = time.monotonic() + timeout_s
    stopper = threading.Event()
    while True:
        matched = {
            id(p): [r for r in p.requests if r.path.endswith(rpc_path)]
            for p in peers
        }
        if all(len(reqs) >= min_count for reqs in matched.values()):
            return matched
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            counts = {
                getattr(p, "node_id", str(id(p))): (
                    len(matched[id(p)]),
                    [r.path for r in p.requests],
                )
                for p in peers
            }
            raise TimeoutError(
                f"Timed out after {timeout_s}s waiting for >= {min_count} `{rpc_path}` RPC(s); "
                f"observed={counts}"
            )
        stopper.wait(min(0.05, remaining))


def propose_source(
    cluster: GapTestCluster,
    location: str,
    name: str,
    *,
    kind: str = "CUSTOM",
    trust: str = "T2",
    notes: str | None = None,
    bearer_token: str | None = None,
) -> dict[str, Any]:
    """Submits `GapMutation.proposeSource` and asserts HTTP 200 with zero GraphQL errors."""
    mut = """
    mutation ($input: ProposeSourceInput!) {
      gap {
        proposeSource(input: $input) {
          id
          status
          branch
          kind
          location
          report
        }
      }
    }
    """
    inp: dict[str, Any] = {
        "kind": kind,
        "location": location,
        "name": name,
        "trust": trust,
    }
    if notes is not None:
        inp["notes"] = notes
    resp = cluster.graphql(mut, variables={"input": inp}, bearer_token=bearer_token)
    assert resp.status_code == 200, f"proposeSource HTTP {resp.status_code}: {resp.text}"
    body = resp.json()
    assert not body.get("errors"), f"proposeSource GraphQL errors: {body}"
    prop = ((body.get("data") or {}).get("gap") or {}).get("proposeSource")
    assert isinstance(prop, dict) and prop.get("id"), f"Invalid proposeSource payload: {body}"
    return prop


def decide_proposal(
    cluster: GapTestCluster,
    proposal_id: str,
    *,
    decision: str = "APPROVE",
    reason: str | None = None,
    breaking_change_ack: bool = False,
    bearer_token: str | None = None,
) -> dict[str, Any]:
    """Submits `GapMutation.decideProposal` and asserts HTTP 200 with zero GraphQL errors."""
    mut = """
    mutation ($id: ID!, $decision: ApprovalDecision!, $note: String, $ack: Boolean!) {
      gap {
        decideProposal(id: $id, decision: $decision, note: $note, breakingChangeAck: $ack) {
          id
          status
          branch
          report
        }
      }
    }
    """
    resp = cluster.graphql(
        mut,
        variables={
            "id": proposal_id,
            "decision": decision,
            "note": reason,
            "ack": breaking_change_ack,
        },
        bearer_token=bearer_token,
    )
    assert resp.status_code == 200, f"decideProposal HTTP {resp.status_code}: {resp.text}"
    body = resp.json()
    assert not body.get("errors"), f"decideProposal GraphQL errors: {body}"
    prop = ((body.get("data") or {}).get("gap") or {}).get("decideProposal")
    assert isinstance(prop, dict) and prop.get("id"), f"Invalid decideProposal payload: {body}"
    return prop
