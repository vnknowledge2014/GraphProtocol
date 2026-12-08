#!/usr/bin/env python3
"""Validate skills/gap-protocol against the agentskills.io specification."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SKILL_MD = SKILL_DIR / "SKILL.md"
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ALLOWED_KEYS = {"name", "description", "license", "compatibility", "allowed-tools", "metadata"}
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
FORBIDDEN_SECRET_PATTERNS = ("sk-live", "ghp_", "AKIA", "-----BEGIN RSA PRIVATE KEY-----")


def parse_frontmatter(text: str) -> tuple[dict[str, object], str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must begin with YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("Missing closing '---' YAML frontmatter delimiter")

    meta: dict[str, object] = {}
    current_map: dict[str, str] | None = None
    for raw in lines[1:end_idx]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith("  ") and current_map is not None:
            k, _, v = raw.strip().partition(":")
            current_map[k.strip()] = v.strip().strip('"').strip("'")
            continue
        current_map = None
        if ":" not in raw:
            raise ValueError(f"Malformed frontmatter line: {raw!r}")
        key, _, val = raw.partition(":")
        key = key.strip()
        val = val.strip()
        if not val:
            nested: dict[str, str] = {}
            meta[key] = nested
            current_map = nested
        else:
            meta[key] = val.strip('"').strip("'")

    body = "\n".join(lines[end_idx + 1 :])
    return meta, body


def main() -> int:
    if not SKILL_MD.exists():
        print(f"ERROR: missing {SKILL_MD}", file=sys.stderr)
        return 1

    text = SKILL_MD.read_text(encoding="utf-8")
    all_lines = text.splitlines()
    if len(all_lines) >= 500:
        print(f"ERROR: SKILL.md exceeds 500-line agentskills.io guideline ({len(all_lines)} lines)", file=sys.stderr)
        return 1

    meta, body = parse_frontmatter(text)
    unknown = set(meta) - ALLOWED_KEYS
    if unknown:
        print(f"ERROR: unexpected frontmatter keys: {sorted(unknown)}", file=sys.stderr)
        return 1

    name = meta.get("name")
    if not isinstance(name, str) or not (1 <= len(name) <= 64) or not NAME_RE.match(name):
        print(f"ERROR: invalid skill name {name!r}", file=sys.stderr)
        return 1
    if name != SKILL_DIR.name:
        print(f"ERROR: frontmatter name {name!r} != directory {SKILL_DIR.name!r}", file=sys.stderr)
        return 1

    desc = meta.get("description")
    if not isinstance(desc, str) or not desc.strip() or len(desc) > 1024:
        print("ERROR: description must be non-empty and <= 1024 characters", file=sys.stderr)
        return 1

    for match in LINK_RE.finditer(body):
        target = match.group(1)
        if target.startswith(("http://", "https://", "#")):
            continue
        target_path = (SKILL_DIR / target.split("#", 1)[0]).resolve()
        if not target_path.exists():
            print(f"ERROR: broken relative link in SKILL.md -> {target}", file=sys.stderr)
            return 1

    starter_toml = SKILL_DIR / "assets" / "gap.starter.toml"
    tomllib.loads(starter_toml.read_text(encoding="utf-8"))
    cargo_snippet = SKILL_DIR / "assets" / "Cargo.snippet.toml"
    tomllib.loads(cargo_snippet.read_text(encoding="utf-8"))

    for path in SKILL_DIR.rglob("*"):
        if path.is_file() and path.name != Path(__file__).name:
            content = path.read_text(encoding="utf-8")
            for pat in FORBIDDEN_SECRET_PATTERNS:
                if pat in content:
                    print(f"ERROR: secret-like pattern {pat!r} found in {path}", file=sys.stderr)
                    return 1

    print(
        f"OK: agentskills.io validation passed for {name} "
        f"({len(all_lines)} lines, {len(desc)} char description)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
