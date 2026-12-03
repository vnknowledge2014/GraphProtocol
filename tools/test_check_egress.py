#!/usr/bin/env python3
"""Unit and repository-level tests for tools/check_egress.py (ADR-033 §5, SEC-075)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_egress


class CheckEgressTests(unittest.TestCase):
    def test_detects_every_forbidden_pattern_with_exact_file_and_line(self) -> None:
        cases = [
            ("TcpStream::connect", "let _ = tokio::net::TcpStream::connect(addr).await;"),
            (
                "TcpStream::connect_timeout",
                "let _ = std::net::TcpStream::connect_timeout(&addr, dur);",
            ),
            ("TcpSocket::new_v4", "let _ = tokio::net::TcpSocket::new_v4();"),
            ("TcpSocket::new_v6", "let _ = tokio::net::TcpSocket::new_v6();"),
            ("UdpSocket::connect", "let _ = std::net::UdpSocket::connect(&sock, addr);"),
            ("to_socket_addrs", "let _ = authority.to_socket_addrs();"),
            ("lookup_host", "let _ = tokio::net::lookup_host(host).await;"),
            ("reqwest::Client::builder", "let c = reqwest::Client::builder().build();"),
            ("reqwest::Client::new", "let c = reqwest::Client::new();"),
            ("reqwest::Client::default", "let c = reqwest::Client::default();"),
            ("reqwest::get", "let r = reqwest::get(url).await;"),
            ("Channel::from_shared", "let ep = Channel::from_shared(url)?;"),
            ("Channel::from_static", "let ep = Channel::from_static(\"https://x\");"),
            ("Endpoint::from_shared", "let ep = Endpoint::from_shared(url)?;"),
            ("Endpoint::from_static", "let ep = Endpoint::from_static(\"https://x\");"),
            ("Endpoint::new", "let ep = tonic::transport::Endpoint::new(url)?;"),
            (".connect_lazy(", "let ch = ep.connect_lazy();"),
            ("hyper::client::conn", "let _ = hyper::client::conn::http1::handshake(io).await;"),
            (
                "hyper_util::client::legacy::Client",
                "let _ = hyper_util::client::legacy::Client::builder(exec);",
            ),
        ]
        for expected_pattern, stmt in cases:
            with self.subTest(pattern=expected_pattern):
                src = f"pub fn f() {{\n    let x = 1;\n    {stmt}\n}}\n"
                violations = check_egress.scan_source("crates/gap-demo/src/lib.rs", src)
                self.assertEqual(len(violations), 1, f"unexpected violations: {violations}")
                self.assertEqual(violations[0].rel_path, "crates/gap-demo/src/lib.rs")
                self.assertEqual(violations[0].line, 3)
                self.assertEqual(violations[0].pattern, expected_pattern)
                self.assertIn(f"crates/gap-demo/src/lib.rs:3: {expected_pattern}:", violations[0].format())

    def test_ignores_comments_doc_comments_and_string_literals(self) -> None:
        src = """
        // TcpStream::connect(addr)
        /// Uses `reqwest::Client::builder` never, nor `Endpoint::from_shared`.
        /* nested /* TcpStream::connect_timeout(&a, d) */ to_socket_addrs() lookup_host() */
        pub fn msg() -> &'static str {
            let _a = "reqwest::Client::new() and ep.connect_lazy()";
            let _b = r#"TcpStream::connect(addr) Endpoint::from_shared(u)"#;
            let _c = b"to_socket_addrs";
            "ok"
        }
        """
        violations = check_egress.scan_source("adapters/gap-demo/src/lib.rs", src)
        self.assertEqual(violations, [])

    def test_ignores_cfg_test_blocks_but_scans_production_code_before_and_after(self) -> None:
        src = """
        pub fn clean_before() {}

        #[cfg(test)]
        mod tests {
            #[test]
            fn loopback() {
                let _ = std::net::TcpStream::connect("127.0.0.1:80");
                let _ = reqwest::Client::builder();
                let _ = Endpoint::from_shared("http://127.0.0.1:50051").unwrap().connect_lazy();
            }
        }

        #[cfg(all(test, feature = "store-surreal"))]
        fn test_helper() {
            let _ = "127.0.0.1:8000".to_socket_addrs();
        }

        #[cfg(not(test))]
        pub fn prod_only_bypass() {
            let _ = tokio::net::lookup_host("example.com:443");
        }

        pub fn prod_after_tests() {
            let _ = reqwest::Client::new();
        }
        """
        violations = check_egress.scan_source("crates/gap-demo/src/client.rs", src)
        self.assertEqual(
            [(v.line, v.pattern) for v in violations],
            [(21, "lookup_host"), (25, "reqwest::Client::new")],
        )

    def test_allowlisted_paths_are_exempt_and_temp_repo_reports_non_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed_files = [
                "crates/gap-net/src/grpc.rs",
                "crates/gap-sec/src/egress/guard.rs",
                "crates/gap-conformance/src/driver.rs",
                "crates/gap-testkit/src/net.rs",
                "crates/gap-transport/tests/socket_smoke.rs",
                "adapters/gap-ngc-vector/benches/net_bench.rs",
                "adapters/gap-mcp/examples/demo.rs",
                "crates/gap-store/src/surreal/tests.rs",
            ]
            bad_code = "pub fn f() { let _ = TcpStream::connect(\"127.0.0.1:80\"); }\n"
            for rel in allowed_files:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(bad_code, encoding="utf-8")

            scanned, violations = check_egress.check_repo(root)
            self.assertEqual(scanned, 0)
            self.assertEqual(violations, [])

            prod_file = root / "adapters/gap-bad/src/client.rs"
            prod_file.parent.mkdir(parents=True, exist_ok=True)
            prod_file.write_text(bad_code, encoding="utf-8")

            scanned, violations = check_egress.check_repo(root)
            self.assertEqual(scanned, 1)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rel_path, "adapters/gap-bad/src/client.rs")
            self.assertEqual(violations[0].line, 1)
            self.assertEqual(violations[0].pattern, "TcpStream::connect")

    def test_quinn_server_endpoint_is_not_flagged_as_tonic_endpoint(self) -> None:
        src = """
        pub fn listen_h3() {
            let _ = quinn::Endpoint::new(cfg, Some(server_cfg), udp, runtime);
        }
        """
        violations = check_egress.scan_source("crates/gap-transport/src/http3.rs", src)
        self.assertEqual(violations, [])

    def test_real_repository_has_zero_egress_bypass_violations(self) -> None:
        scanned, violations = check_egress.check_repo(check_egress.ROOT)
        self.assertGreater(scanned, 100, "expected to scan > 100 production Rust files")
        self.assertEqual(
            violations,
            [],
            "Found production egress bypasses:\n" + "\n".join(v.format() for v in violations),
        )


if __name__ == "__main__":
    unittest.main()
