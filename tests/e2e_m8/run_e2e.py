#!/usr/bin/env python3
"""Unified CLI runner for the GAP v1.1 (M8) opaque-box E2E test suite."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
PYTEST_INI = SUITE_DIR / "pytest.ini"


def _build_marker_expr(args: argparse.Namespace) -> str | None:
    if args.self_test:
        return "self_test"
    if args.tier == "all":
        return "tier1 or tier2 or tier3 or tier4"
    if args.tier in ("1", "2", "3", "4"):
        return f"tier{args.tier}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run GAP v1.1 (M8) opaque-box E2E tests.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--self-test",
        action="store_true",
        help="Run harness, crypto, mock server, and baseline gap binary self-tests.",
    )
    mode.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "all"),
        help="Run Tier 1/2/3/4 (or all) M8 E2E tests.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List collected tests without executing them.",
    )
    parser.add_argument(
        "--gap-bin",
        type=str,
        default=None,
        help="Explicit path to the `gap` binary (overrides GAP_BIN).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON run summary after pytest completes.",
    )

    args, passthrough = parser.parse_known_args(argv)
    marker = _build_marker_expr(args)

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-c",
        str(PYTEST_INI),
        str(SUITE_DIR),
    ]
    if marker:
        cmd.extend(["-m", marker])
    if args.list:
        cmd.extend(["--collect-only", "-q"])
    cmd.extend(passthrough)

    env = os.environ.copy()
    if args.gap_bin:
        explicit_bin = Path(args.gap_bin).expanduser().resolve()
        if not explicit_bin.is_file() or not os.access(explicit_bin, os.X_OK):
            print(
                f"error: --gap-bin must point to an existing executable file: {args.gap_bin}",
                file=sys.stderr,
            )
            return 2
        env["GAP_BIN"] = str(explicit_bin)

    if args.json:
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
            junit_path = Path(tf.name)
        cmd.extend(["--junitxml", str(junit_path)])
        proc = subprocess.run(cmd, env=env, check=False)
        summary: dict[str, object] = {
            "exit_code": proc.returncode,
            "marker": marker or "all",
            "gap_bin": env.get("GAP_BIN"),
        }
        if junit_path.exists():
            import xml.etree.ElementTree as ET

            try:
                root = ET.parse(junit_path).getroot()
                suite = root.find("testsuite") if root.tag == "testsuites" else root
                if suite is not None:
                    summary.update(
                        {
                            "tests": int(suite.attrib.get("tests", 0)),
                            "failures": int(suite.attrib.get("failures", 0)),
                            "errors": int(suite.attrib.get("errors", 0)),
                            "skipped": int(suite.attrib.get("skipped", 0)),
                        }
                    )
            finally:
                junit_path.unlink(missing_ok=True)
        print(json.dumps(summary, indent=2))
        return proc.returncode

    proc = subprocess.run(cmd, env=env, check=False)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
