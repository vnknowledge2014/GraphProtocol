#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_route::s1_adapter::{DecisionBackend, S1_CHOICE_QUESTION};
use gap_route::{GroupOption, SINK_OPTION_KEY, SINK_OPTION_TEXT};
use gap_sec::egress::{EgressGuard, EgressPolicy, PinnedEndpoint, SequenceResolver};

use super::egress::{EgressGuardHook, GapSecEgressHook, ParsedEndpoint, resolve_and_validate};
use super::protocol::SystemOneRequest;
use super::{HttpSidecar, LoopbackSidecarServer, SidecarConfig};
use crate::candle::{LayaCandle, Precision, parse_json};

fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => {
                assert!(
                    Instant::now() < deadline,
                    "timed out polling sidecar future"
                );
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn sample_options() -> Vec<GroupOption> {
    vec![
        GroupOption {
            key: "g0".to_owned(),
            text: "Create or fetch customer invoices in billing ledger".to_owned(),
            prior: 0.85,
        },
        GroupOption {
            key: "g1".to_owned(),
            text: "List warehouse shipment tracking updates".to_owned(),
            prior: 0.45,
        },
        GroupOption {
            key: SINK_OPTION_KEY.to_owned(),
            text: SINK_OPTION_TEXT.to_owned(),
            prior: 0.15,
        },
    ]
}

// spec: RTE-041, RTE-044
// Design ref: ADR-005
#[test]
fn sidecar_single_and_batch_roundtrip_matches_laya_candle_golden_oracle() {
    let candle = Arc::new(LayaCandle::calibrated_default(Precision::F32));
    let oracle_backend: Arc<dyn DecisionBackend> = Arc::clone(&candle) as Arc<dyn DecisionBackend>;
    let server = LoopbackSidecarServer::start(oracle_backend).expect("start oracle sidecar");

    let cfg = SidecarConfig::loopback(server.endpoint_url());
    let sidecar = HttpSidecar::new(cfg).expect("valid loopback sidecar");

    let opts_a = sample_options();
    let opts_b = vec![
        GroupOption {
            key: "g0".to_owned(),
            text: "Reset customer password token in identity directory".to_owned(),
            prior: 0.80,
        },
        GroupOption {
            key: SINK_OPTION_KEY.to_owned(),
            text: SINK_OPTION_TEXT.to_owned(),
            prior: 0.15,
        },
    ];
    let state_a = r#"{"constraints":{"max_side_effect":"NONE"},"query":"list billing invoices"}"#;
    let state_b = r#"{"constraints":{"max_side_effect":"REVERSIBLE"},"query":"reset password"}"#;

    let direct_a = candle
        .forward(state_a, S1_CHOICE_QUESTION, &opts_a)
        .expect("candle direct forward a")
        .choice_logits;
    let direct_b = candle
        .forward(state_b, S1_CHOICE_QUESTION, &opts_b)
        .expect("candle direct forward b")
        .choice_logits;

    let sidecar_a = block_on_ready(sidecar.score_choice(state_a, S1_CHOICE_QUESTION, &opts_a))
        .expect("single sidecar request");
    assert_eq!(sidecar_a.len(), direct_a.len());
    for (s, d) in sidecar_a.iter().zip(direct_a.iter()) {
        assert!((s - d).abs() <= 1e-5, "single mismatch: {s} vs {d}");
    }

    let batch_out = sidecar
        .score_choice_batch(
            &[
                (state_a, S1_CHOICE_QUESTION, opts_a.as_slice()),
                (state_b, S1_CHOICE_QUESTION, opts_b.as_slice()),
            ],
            Duration::from_millis(500),
        )
        .expect("batch sidecar request");
    assert_eq!(batch_out.len(), 2);
    for (s, d) in batch_out[0].iter().zip(direct_a.iter()) {
        assert!((s - d).abs() <= 1e-5, "batch[0] mismatch: {s} vs {d}");
    }
    for (s, d) in batch_out[1].iter().zip(direct_b.iter()) {
        assert!((s - d).abs() <= 1e-5, "batch[1] mismatch: {s} vs {d}");
    }

    // Also verify `omni decide --endpoint` compatible request JSON roundtrip + chunked HTTP via gap-net.
    let omni_req = SystemOneRequest {
        head: "choice".to_owned(),
        state_jcs: state_a.to_owned(),
        question: S1_CHOICE_QUESTION.to_owned(),
        options: opts_a.clone(),
        temperature: 1.0,
    };
    let parsed_req = parse_json(&omni_req.to_json_string()).expect("valid request JSON");
    assert_eq!(
        parsed_req.get("head").and_then(|v| v.as_str()),
        Some("choice")
    );

    let chunked_listener = TcpListener::bind("127.0.0.1:0").expect("bind chunked listener");
    let chunked_addr = chunked_listener.local_addr().unwrap();
    let chunked_srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = chunked_listener.accept() {
            let mut drain = [0u8; 2048];
            let _ = stream.read(&mut drain);
            let chunked_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n19\r\n{\"logits\":[1.0,0.2,-0.5]}\r\n0\r\n\r\n";
            let _ = stream.write_all(chunked_raw);
        }
    });
    let chunked_sidecar =
        HttpSidecar::new(SidecarConfig::loopback(format!("http://{chunked_addr}")))
            .expect("chunked sidecar");
    let chunked_logits = chunked_sidecar
        .score_choice_sync(state_a, S1_CHOICE_QUESTION, &opts_a, Duration::from_secs(2))
        .expect("chunked HTTP/1.1 decoded via gap-net hyper");
    assert_eq!(chunked_logits, vec![1.0, 0.2, -0.5]);
    let _ = chunked_srv.join();
}

// spec: RTE-044
#[test]
fn sidecar_enforces_io_timeout_and_response_size_cap_rte_044() {
    // 1. Stalling server exceeds `score_choice_with_timeout` budget promptly.
    let stall_listener = TcpListener::bind("127.0.0.1:0").expect("bind stall listener");
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = stall_listener.accept() {
            let mut drain = [0u8; 256];
            let _ = stream.read(&mut drain);
            thread::sleep(Duration::from_millis(350));
        }
    });

    let mut cfg = SidecarConfig::loopback(format!("http://{stall_addr}"));
    cfg.io_timeout = Duration::from_millis(60);
    let sidecar = HttpSidecar::new(cfg).expect("sidecar config");
    let opts = sample_options();

    let started = Instant::now();
    let timeout_err = block_on_ready(sidecar.score_choice_with_timeout(
        r#"{"query":"stall"}"#,
        S1_CHOICE_QUESTION,
        &opts,
        Duration::from_millis(50),
    ))
    .expect_err("stalling sidecar must fail on read timeout");
    assert_eq!(timeout_err.code(), ErrorCode::DiscoveryDegraded);
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "sidecar timeout exceeded wall-clock bound: {:?}",
        started.elapsed()
    );
    let _ = stall_handle.join();

    // 2. Oversized response body violates `max_response_bytes`.
    let big_listener = TcpListener::bind("127.0.0.1:0").expect("bind big listener");
    let big_addr = big_listener.local_addr().unwrap();
    let big_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = big_listener.accept() {
            let mut drain = [0u8; 512];
            let _ = stream.read(&mut drain);
            let pad = "x".repeat(4096);
            let body =
                format!("{{\"model_id\":\"big\",\"logits\":[0.1,0.2,0.3],\"pad\":\"{pad}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let mut small_cap_cfg = SidecarConfig::loopback(format!("http://{big_addr}"));
    small_cap_cfg.max_response_bytes = 512;
    let small_sidecar = HttpSidecar::new(small_cap_cfg).expect("capped sidecar");
    let size_err = small_sidecar
        .score_choice_sync(
            r#"{"query":"big"}"#,
            S1_CHOICE_QUESTION,
            &opts,
            Duration::from_millis(250),
        )
        .expect_err("oversized body must be rejected");
    assert!(size_err.to_string().contains("response_too_large"));
    let _ = big_handle.join();
}

#[derive(Debug)]
struct CountingEgressHook {
    calls: AtomicUsize,
    block_port: u16,
    inner: GapSecEgressHook,
}

impl EgressGuardHook for CountingEgressHook {
    fn pin_endpoint(&self, endpoint: &ParsedEndpoint) -> GapResult<PinnedEndpoint> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if endpoint.port == self.block_port {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "custom hook blocked port",
            ));
        }
        self.inner.pin_endpoint(endpoint)
    }
}

// spec: RTE-041, RTE-044, SEC-075
#[test]
fn sidecar_egress_guard_blocks_metadata_private_userinfo_and_unpermitted_loopback() {
    for bad_url in [
        "https://example.com:8443",
        "http://user:pass@example.com:8080",
        "http://example.com:8080/api?debug=1",
        "http://example.com:8080/../secret",
        "http://127.0.0.1:0/v1/systemone",
    ] {
        assert!(
            ParsedEndpoint::parse(bad_url).is_err(),
            "URL parser must reject `{bad_url}`"
        );
    }

    // Strict guard (`gap_sec::egress::EgressPolicy::default()`) blocks metadata, RFC1918 private
    // subnets, cleartext remote HTTP, and loopback unless explicitly permitted.
    let strict = GapSecEgressHook::strict();
    for blocked in [
        "http://169.254.169.254:80",
        "http://100.100.100.200:80",
        "http://[fd00:ec2::254]:80",
        "http://metadata.google.internal:80",
        "http://10.1.2.3:8080",
        "http://172.16.4.5:8080",
        "http://192.168.1.50:8080",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        let ep = ParsedEndpoint::parse(blocked).expect("syntactically valid blocked target");
        let err = resolve_and_validate(&ep, &strict)
            .expect_err(&format!("strict egress guard must reject `{blocked}`"));
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
    }

    // Loopback-allowed permits 127.0.0.1 and [::1] while STILL blocking cloud metadata & private CIDRs.
    let loopback_ok = GapSecEgressHook::loopback_allowed();
    let local_ep = ParsedEndpoint::parse("http://127.0.0.1:8080/v1/systemone").unwrap();
    let pinned_local = resolve_and_validate(&local_ep, &loopback_ok).unwrap();
    assert_eq!(
        pinned_local.primary_addr(),
        SocketAddr::from(([127, 0, 0, 1], 8080))
    );
    assert_eq!(local_ep.base_path, "");
    assert_eq!(local_ep.request_path("/v1/systemone"), "/v1/systemone");

    let local_v6 = ParsedEndpoint::parse("http://[::1]:8080/v1/systemone").unwrap();
    assert!(resolve_and_validate(&local_v6, &loopback_ok).is_ok());

    let meta_ep = ParsedEndpoint::parse("http://169.254.169.254:80").unwrap();
    assert!(resolve_and_validate(&meta_ep, &loopback_ok).is_err());

    // Custom EgressGuardHook is invoked before opening any TCP connection.
    let hook = Arc::new(CountingEgressHook {
        calls: AtomicUsize::new(0),
        block_port: 19_999,
        inner: GapSecEgressHook::loopback_allowed(),
    });
    let mut custom_cfg = SidecarConfig::loopback("http://127.0.0.1:19999");
    custom_cfg.egress_guard = Arc::clone(&hook) as Arc<dyn EgressGuardHook>;
    let blocked_sidecar = HttpSidecar::new(custom_cfg).unwrap();
    let opts = sample_options();
    let err = blocked_sidecar
        .score_choice_sync(
            r#"{"query":"blocked"}"#,
            S1_CHOICE_QUESTION,
            &opts,
            Duration::from_millis(100),
        )
        .expect_err("custom hook must block connect");
    assert!(err.to_string().contains("custom hook blocked port"));
    assert_eq!(hook.calls.load(Ordering::Relaxed), 1);
}

// spec: RTE-049, SEC-075, SEC-076
#[test]
fn sidecar_egress_guard_blocks_ipv6_tunnels_iana_ranges_sublocalhost_and_odd_ipv4_spellings() {
    let strict = GapSecEgressHook::strict();
    let loopback_ok = GapSecEgressHook::loopback_allowed();

    // 1. Non-canonical numeric IPv4 spellings, zone IDs, backslash authority, trailing-dot
    // localhost, and multiple trailing dots fail fast via `gap_sec::egress::parse_target_url`.
    for bad_url in [
        "http://0177.0.0.1:8080/v1/systemone",
        "http://2130706433:8080/v1/systemone",
        "http://0x7f000001:8080/v1/systemone",
        "http://0x7f.0.0.1:8080/v1/systemone",
        "http://127.1:8080/v1/systemone",
        "http://127.0.0.1.:8080/v1/systemone",
        "http://[fe80::1%25eth0]:8080/v1/systemone",
        "http://[fe80::1%lo0]:8080/v1/systemone",
        "http://127.0.0.1\\@example.com:8080/v1/systemone",
        "http://example.com../v1/systemone",
        "http://localhost.:8080/v1/systemone",
        "http://sub.localhost.:8080/v1/systemone",
    ] {
        assert!(
            ParsedEndpoint::parse(bad_url).is_err(),
            "ParsedEndpoint::parse must reject `{bad_url}`"
        );
    }

    // 2. IPv6 transition/tunnel encodings (SIIT, IPv4-compatible, NAT64 well-known & local-use,
    // 6to4, Teredo, ISATAP) and IANA special-purpose ranges (`fec0::/10`, `2001:db8::/32`,
    // `3fff::/20`, `100::/64`, `2001:2::/48`, `5f00::/16`) must all be blocked even when
    // `allow_insecure` is set on the target URL via `GapSecEgressHook::for_branch`.
    for blocked_ipv6_url in [
        "http://[::ffff:0:169.254.169.254]/v1/systemone",
        "http://[::ffff:0:127.0.0.1]/v1/systemone",
        "http://[::ffff:0:10.0.0.1]/v1/systemone",
        "http://[::169.254.169.254]/v1/systemone",
        "http://[::127.0.0.1]/v1/systemone",
        "http://[64:ff9b::169.254.169.254]/v1/systemone",
        "http://[64:ff9b:1::10.0.0.1]/v1/systemone",
        "http://[64:ff9b:1::8.8.8.8]/v1/systemone",
        "http://[2002:a9fe:a9fe::]/v1/systemone",
        "http://[2002:7f00:0001::]/v1/systemone",
        "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/v1/systemone",
        "http://[2001:1234::5efe:169.254.169.254]/v1/systemone",
        "http://[2001:1234::200:5efe:10.0.0.1]/v1/systemone",
        "http://[2001:1234::300:5efe:169.254.169.254]/v1/systemone",
        "http://[fec0::1]/v1/systemone",
        "http://[2001:db8::1]/v1/systemone",
        "http://[3fff::1]/v1/systemone",
        "http://[100::1]/v1/systemone",
        "http://[2001:2::1]/v1/systemone",
        "http://[5f00::1]/v1/systemone",
    ] {
        let ep = ParsedEndpoint::parse(blocked_ipv6_url)
            .expect("syntactically valid IPv6 SSRF test vector");
        let err = resolve_and_validate(&ep, &strict)
            .expect_err(&format!("strict guard must block `{blocked_ipv6_url}`"));
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
        let err_loopback = resolve_and_validate(&ep, &loopback_ok).expect_err(&format!(
            "loopback_allowed must still block tunnel/IANA `{blocked_ipv6_url}`"
        ));
        assert_eq!(err_loopback.code(), ErrorCode::DiscoveryDegraded);

        let branch_insecure = GapSecEgressHook::for_branch(blocked_ipv6_url, true, [""; 0])
            .expect("branch policy builds");
        let err_branch = resolve_and_validate(&ep, &branch_insecure).expect_err(&format!(
            "for_branch(allow_insecure=true) must still block `{blocked_ipv6_url}`"
        ));
        assert_eq!(err_branch.code(), ErrorCode::DiscoveryDegraded);
    }

    // 3. `localhost`, `*.localhost`, and `.local` hosts fail pre-resolution under `strict()`.
    for blocked_host_url in [
        "http://localhost:8080/v1/systemone",
        "http://sub.localhost:8080/v1/systemone",
        "http://localhost.localdomain:8080/v1/systemone",
        "http://ip6-localhost:8080/v1/systemone",
        "http://ip6-loopback:8080/v1/systemone",
        "http://sidecar.local:8080/v1/systemone",
    ] {
        let ep = ParsedEndpoint::parse(blocked_host_url).expect("valid host URL syntax");
        let err = resolve_and_validate(&ep, &strict)
            .expect_err(&format!("strict guard must block `{blocked_host_url}`"));
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
    }

    // 4. Explicitly allow-listed cleartext HTTP to globally routable IPv6 and public 6to4/Teredo
    // addresses succeeds via `GapSecEgressHook::for_branch(..., true, [])`, while `strict()` denies
    // cleartext `http://` per `SEC-075`.
    for public_url in [
        "http://[2606:4700:4700::1111]:8080/v1/systemone",
        "http://[2002:5db8:d822::1]:8080/v1/systemone",
        // Teredo with public server 65.54.227.120 and public client 8.8.8.8 (!0x08080808 = 0xf7f7f7f7)
        "http://[2001:0000:4136:e378:0000:ffff:f7f7:f7f7]:8080/v1/systemone",
    ] {
        let ep = ParsedEndpoint::parse(public_url).expect("valid public IPv6 URL");
        assert!(
            resolve_and_validate(&ep, &strict).is_err(),
            "strict guard must deny cleartext http:// to `{public_url}`"
        );
        let allowed_http =
            GapSecEgressHook::for_branch(public_url, true, [""; 0]).expect("valid branch policy");
        assert!(
            resolve_and_validate(&ep, &allowed_http).is_ok(),
            "explicit allow_insecure branch policy should permit public IPv6 `{public_url}`"
        );
    }
}

// spec: SEC-075, SEC-076, RTE-041, RTE-049
#[test]
fn sidecar_egress_guard_blocks_teredo_server_ipv4_iana_v4_and_dns_rebinding() {
    let strict = GapSecEgressHook::strict();
    let loopback_ok = GapSecEgressHook::loopback_allowed();

    for blocked_url in [
        // Teredo with server=169.254.169.254 and public client=8.8.8.8
        "http://[2001:0000:a9fe:a9fe:0000:ffff:f7f7:f7f7]/v1/systemone",
        // Teredo with server=127.0.0.1 and public client=8.8.8.8
        "http://[2001:0000:7f00:0001:0000:ffff:f7f7:f7f7]/v1/systemone",
        // Teredo with server=10.0.0.1 and public client=8.8.8.8
        "http://[2001:0000:0a00:0001:0000:ffff:f7f7:f7f7]/v1/systemone",
        // 192.0.0.0/24 IETF Protocol Assignments & 192.88.99.0/24 deprecated 6to4 relay (direct & tunnelled)
        "http://192.0.0.1:8080/v1/systemone",
        "http://192.88.99.1:8080/v1/systemone",
        "http://[::ffff:192.0.0.1]:8080/v1/systemone",
        "http://[64:ff9b::192.0.0.1]:8080/v1/systemone",
        "http://[2002:c000:0001::1]:8080/v1/systemone",
    ] {
        let ep = ParsedEndpoint::parse(blocked_url).expect("valid blocked URL syntax");
        let err_strict = resolve_and_validate(&ep, &strict)
            .expect_err(&format!("strict guard must block `{blocked_url}`"));
        assert_eq!(err_strict.code(), ErrorCode::DiscoveryDegraded);
        let err_loopback = resolve_and_validate(&ep, &loopback_ok).expect_err(&format!(
            "loopback_allowed must still block `{blocked_url}`"
        ));
        assert_eq!(err_loopback.code(), ErrorCode::DiscoveryDegraded);
        let branch_insecure =
            GapSecEgressHook::for_branch(blocked_url, true, [""; 0]).expect("branch policy builds");
        let err_branch = resolve_and_validate(&ep, &branch_insecure).expect_err(&format!(
            "for_branch(allow_insecure=true) must still block `{blocked_url}`"
        ));
        assert_eq!(err_branch.code(), ErrorCode::DiscoveryDegraded);
    }

    // DNS rebinding via `gap_sec::egress::SequenceResolver`: first lookup returns public IP,
    // second lookup rebinds to cloud metadata `169.254.169.254` -> fail closed (`SEC-076`, `RTE-049`).
    let policy = EgressPolicy::for_branch("http://s1.example.com:8080/v1/systemone", true, [""; 0])
        .expect("branch policy");
    let rebind_hook = GapSecEgressHook::new(EgressGuard::with_resolver(
        policy,
        SequenceResolver::new(vec![
            vec![SocketAddr::from(([93, 184, 216, 34], 8080))],
            vec![SocketAddr::from(([169, 254, 169, 254], 8080))],
        ]),
    ));
    let ep = ParsedEndpoint::parse("http://s1.example.com:8080/v1/systemone").expect("valid URL");
    let pinned = resolve_and_validate(&ep, &rebind_hook).expect("first public lookup pins");
    assert_eq!(
        pinned.primary_addr(),
        SocketAddr::from(([93, 184, 216, 34], 8080))
    );
    let rebind_err = resolve_and_validate(&ep, &rebind_hook)
        .expect_err("second lookup rebound to metadata MUST fail");
    assert_eq!(rebind_err.code(), ErrorCode::DiscoveryDegraded);

    // Poisoned `localhost` resolving to RFC 1918 private IP is rejected even under `loopback_dev`.
    let poisoned_lh_hook = GapSecEgressHook::new(EgressGuard::with_resolver(
        EgressPolicy::loopback_dev(),
        SequenceResolver::new(vec![
            vec![SocketAddr::from(([127, 0, 0, 1], 8080))],
            vec![SocketAddr::from(([10, 0, 0, 5], 8080))],
        ]),
    ));
    let lh_ep = ParsedEndpoint::parse("http://localhost:8080/v1/systemone").expect("valid URL");
    assert!(resolve_and_validate(&lh_ep, &poisoned_lh_hook).is_ok());
    let lh_err = resolve_and_validate(&lh_ep, &poisoned_lh_hook)
        .expect_err("poisoned localhost -> 10.0.0.5 MUST fail");
    assert_eq!(lh_err.code(), ErrorCode::DiscoveryDegraded);
}

// spec: RTE-049, SEC-075
#[test]
fn parsed_endpoint_http_or_https_validates_both_schemes_and_rejects_traversal() {
    use gap_sec::egress::Scheme;

    assert!(ParsedEndpoint::parse("https://api.example.com/v1beta/decisions").is_err());

    let https_default =
        ParsedEndpoint::parse_http_or_https("https://api.example.com/v1beta/decisions").unwrap();
    assert_eq!(https_default.scheme, Scheme::Https);
    assert_eq!(https_default.port, 443);
    assert_eq!(
        https_default.canonical_url,
        "https://api.example.com:443/v1beta/decisions"
    );

    let http_default =
        ParsedEndpoint::parse_http_or_https("http://127.0.0.1/v1/systemone").unwrap();
    assert_eq!(http_default.scheme, Scheme::Http);
    assert_eq!(http_default.port, 80);
    assert_eq!(http_default.canonical_url, "http://127.0.0.1:80");

    for bad in [
        "ftp://example.com/v1/systemone",
        "https://example.com/v1beta/decisions?k=1",
        "https://example.com/v1beta/decisions#frag",
        "https://example.com/v1beta/../secret",
    ] {
        assert!(
            ParsedEndpoint::parse_http_or_https(bad).is_err(),
            "parse_http_or_https must reject `{bad}`"
        );
    }
}

// spec: RTE-044, INV-15
#[test]
fn loopback_sidecar_server_rejects_duplicate_or_malformed_content_length_and_oversized_batch() {
    use std::net::TcpStream;

    let candle = Arc::new(LayaCandle::calibrated_default(Precision::F32));
    let server = LoopbackSidecarServer::start(candle).expect("start oracle");
    let addr = server.socket_addr();

    let send_raw = |raw: &str| -> String {
        let mut stream = TcpStream::connect(addr).expect("connect");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        stream.write_all(raw.as_bytes()).expect("write");
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        resp
    };

    let dup = "POST /v1/systemone HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert!(
        send_raw(dup).is_empty(),
        "duplicate Content-Length must fail connection"
    );

    let bad_cl = "POST /v1/systemone HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\nConnection: close\r\n\r\n";
    assert!(
        send_raw(bad_cl).is_empty(),
        "malformed Content-Length must fail connection"
    );

    let items = vec!["{}"; 129].join(",");
    let body = format!("{{\"requests\":[{items}]}}");
    let big_batch = format!(
        "POST /v1/systemone/batch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = send_raw(&big_batch);
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "oversized batch must return 400, got: {resp}"
    );
}
