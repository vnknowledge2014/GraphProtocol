#!/usr/bin/env python3
"""Enforce unified outbound egress via gap-net / gap_sec::egress (ADR-033 §5, SEC-075).

Scans all production Rust source files under `crates/` and `adapters/` and fails if any
raw socket dial, DNS lookup, unguarded reqwest client, or unguarded tonic Endpoint/connect_lazy
appears outside the explicit allow-list (`crates/gap-net/`, `crates/gap-sec/src/egress/`,
`crates/gap-conformance/`, `crates/gap-testkit/`, test/bench/example trees, and `#[cfg(test)]`
items).
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_ROOTS = ("crates", "adapters")

ALLOWLIST_PREFIXES = (
    "crates/gap-net/",
    "crates/gap-sec/src/egress/",
    "crates/gap-conformance/",
    "crates/gap-testkit/",
)

# Socket-free in-memory `tokio::io::duplex` harness (`NGC-001`, zero OS sockets).
ALLOWLIST_EXACT = frozenset(
    {
        "crates/gap-ngc-sdk/src/testing.rs",
    }
)

SKIP_DIR_COMPONENTS = frozenset({"tests", "benches", "examples"})

# Ordered so more specific patterns (e.g. `TcpStream::connect_timeout`) match before shorter prefixes.
FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("TcpStream::connect_timeout", re.compile(r"\bTcpStream::connect_timeout\b")),
    ("TcpStream::connect", re.compile(r"\bTcpStream::connect\b(?!_timeout)")),
    ("TcpSocket::new_v4", re.compile(r"\bTcpSocket::new_v4\b")),
    ("TcpSocket::new_v6", re.compile(r"\bTcpSocket::new_v6\b")),
    ("UdpSocket::connect", re.compile(r"\bUdpSocket::connect\b")),
    ("to_socket_addrs", re.compile(r"\bto_socket_addrs\b")),
    ("lookup_host", re.compile(r"\blookup_host\b")),
    ("reqwest::Client::builder", re.compile(r"\breqwest::Client::builder\b")),
    ("reqwest::Client::new", re.compile(r"\breqwest::Client::new\b")),
    ("reqwest::Client::default", re.compile(r"\breqwest::Client::default\b")),
    ("reqwest::get", re.compile(r"\breqwest::get\b")),
    ("Channel::from_shared", re.compile(r"\bChannel::from_shared\b")),
    ("Channel::from_static", re.compile(r"\bChannel::from_static\b")),
    ("Endpoint::from_shared", re.compile(r"\bEndpoint::from_shared\b")),
    ("Endpoint::from_static", re.compile(r"\bEndpoint::from_static\b")),
    ("Endpoint::new", re.compile(r"(?<!quinn::)\bEndpoint::new\b")),
    (".connect_lazy(", re.compile(r"\.connect_lazy\s*\(")),
    ("hyper::client::conn", re.compile(r"\bhyper::client::conn\b")),
    (
        "hyper_util::client::legacy::Client",
        re.compile(r"\bhyper_util::client::legacy::Client\b"),
    ),
)

CFG_TEST_ATTR_RE = re.compile(r"cfg\s*\((.*)\)", re.DOTALL)


@dataclass(frozen=True)
class Violation:
    """Single forbidden egress-bypass occurrence in a production Rust file."""

    rel_path: str
    line: int
    pattern: str
    snippet: str

    def format(self) -> str:
        return f"{self.rel_path}:{self.line}: {self.pattern}: {self.snippet}"


def is_allowlisted(rel_posix: str) -> bool:
    """Returns True if `rel_posix` is exempted from the production egress scan."""
    if rel_posix in ALLOWLIST_EXACT:
        return True
    for prefix in ALLOWLIST_PREFIXES:
        if rel_posix.startswith(prefix):
            return True
    parts = Path(rel_posix).parts
    if any(part in SKIP_DIR_COMPONENTS for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if name == "tests.rs" or name.endswith("_tests.rs"):
        return True
    return False


def _strip_comments_and_strings(source: str) -> str:
    """Replaces Rust comments and string/byte/raw string literals with spaces while preserving newlines."""
    n = len(source)
    out: list[str] = []
    i = 0

    while i < n:
        ch = source[i]

        # Line comment `// ...`
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment `/* ... */`
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
            continue

        # Raw strings: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
        raw_prefix_len = 0
        if ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            raw_prefix_len = 1
        elif (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == "r"
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            raw_prefix_len = 2

        if raw_prefix_len:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                out.append(" " * (j - i + 1))
                i = j + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if source.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                continue

        # Byte or C string literal: `b"..."`, `c"..."`
        if (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            out.append("  ")
            i += 2
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue

        # Normal string literal `"..."`
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue

        # Character / byte-character literals (`'x'`, `'\''`, `b'{'`) — avoid consuming lifetimes `'a`
        if ch == "'":
            if i + 2 < n and source[i + 1] != "\\" and source[i + 1] != "\n" and source[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
            if i + 1 < n and source[i + 1] == "\\":
                j = i + 2
                while j < n and source[j] != "'" and source[j] != "\n" and j - i <= 12:
                    j += 1
                if j < n and source[j] == "'":
                    out.append(" " * (j - i + 1))
                    i = j + 1
                    continue

        out.append(ch)
        i += 1

    return "".join(out)


def _strip_not_clauses(expr: str) -> str:
    """Removes `not(...)` subexpressions from a `cfg(...)` predicate so `cfg(not(test))` is not treated as test-only."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        m = re.match(r"\bnot\s*\(", expr[i:])
        if m and (i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_")):
            depth = 1
            j = i + m.end()
            while j < n and depth > 0:
                if expr[j] == "(":
                    depth += 1
                elif expr[j] == ")":
                    depth -= 1
                j += 1
            i = j
        else:
            out.append(expr[i])
            i += 1
    return "".join(out)


def _is_cfg_test_attribute(attr_body: str) -> bool:
    """Returns True if `attr_body` (inside `#[...]`) gates an item under `cfg(test)`."""
    m = CFG_TEST_ATTR_RE.fullmatch(attr_body.strip())
    if not m:
        return False
    predicate = _strip_not_clauses(m.group(1))
    return re.search(r"\btest\b", predicate) is not None


def _mask_cfg_test_items(code: str) -> str:
    """Replaces items annotated with `#[cfg(test)]` (or `#[cfg(all(test, ...))]`) with spaces, preserving newlines."""
    chars = list(code)
    n = len(chars)
    i = 0

    def mask_range(start: int, end: int) -> None:
        for k in range(start, end):
            if chars[k] != "\n":
                chars[k] = " "

    def consume_bracket(pos: int) -> int:
        """Given pos at `[`, returns index immediately after matching `]`."""
        depth = 1
        j = pos + 1
        while j < n and depth > 0:
            if chars[j] == "[":
                depth += 1
            elif chars[j] == "]":
                depth -= 1
            j += 1
        return j

    while i < n:
        if chars[i] == "#" and i + 1 < n and chars[i + 1] == "[":
            attr_start = i
            attr_end = consume_bracket(i + 1)
            attr_body = "".join(chars[i + 2 : attr_end - 1])
            if _is_cfg_test_attribute(attr_body):
                j = attr_end
                # Skip whitespace and any stacked outer attributes attached to the same item.
                while j < n:
                    while j < n and chars[j].isspace():
                        j += 1
                    if j + 1 < n and chars[j] == "#" and chars[j + 1] == "[":
                        j = consume_bracket(j + 1)
                        continue
                    break
                # Advance to either the item's `{ ... }` block or terminating `;`.
                while j < n and chars[j] not in ("{", ";"):
                    j += 1
                if j < n and chars[j] == ";":
                    item_end = j + 1
                elif j < n and chars[j] == "{":
                    depth = 1
                    j += 1
                    while j < n and depth > 0:
                        if chars[j] == "{":
                            depth += 1
                        elif chars[j] == "}":
                            depth -= 1
                        j += 1
                    item_end = j
                else:
                    item_end = n
                mask_range(attr_start, item_end)
                i = item_end
                continue
            i = attr_end
            continue
        i += 1

    return "".join(chars)


def scan_source(rel_posix: str, source: str) -> list[Violation]:
    """Scans a single Rust file's source text and returns any production egress-bypass violations."""
    if is_allowlisted(rel_posix):
        return []
    stripped = _strip_comments_and_strings(source)
    prod_only = _mask_cfg_test_items(stripped)

    raw_lines = source.splitlines()
    code_lines = prod_only.splitlines()
    violations: list[Violation] = []

    for idx, code_line in enumerate(code_lines, start=1):
        if not code_line.strip():
            continue
        raw_line = raw_lines[idx - 1].strip() if idx - 1 < len(raw_lines) else ""
        for label, rx in FORBIDDEN_PATTERNS:
            if rx.search(code_line):
                violations.append(
                    Violation(
                        rel_path=rel_posix,
                        line=idx,
                        pattern=label,
                        snippet=raw_line,
                    )
                )
    return violations


def check_repo(root: Path = ROOT) -> tuple[int, list[Violation]]:
    """Scans all non-allowlisted production `.rs` files under `crates/` and `adapters/`."""
    scanned = 0
    violations: list[Violation] = []
    for subdir in SCAN_ROOTS:
        base = root / subdir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.rs")):
            rel_posix = path.relative_to(root).as_posix()
            if is_allowlisted(rel_posix):
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            violations.extend(scan_source(rel_posix, text))
    violations.sort(key=lambda v: (v.rel_path, v.line, v.pattern))
    return scanned, violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce unified outbound egress through gap-net (ADR-033 §5, SEC-075)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to scan (defaults to GAP repo root).",
    )
    args = parser.parse_args(argv)

    scanned, violations = check_repo(args.root)
    if violations:
        print(f"EGRESS CHECK FAILED ({len(violations)} violation(s) across {scanned} files):")
        for v in violations:
            print(f"  - {v.format()}")
        return 1

    print(f"OK: check_egress scanned {scanned} production Rust files; 0 violations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
