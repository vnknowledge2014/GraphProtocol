//! Unit tests for `EgressGuard`, IPv4/IPv6 CIDR classification, URL parser hardening, and connector adapters.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use gap_core::error::ErrorCode;

use super::*;

#[derive(Debug)]
struct MapResolver {
    table: Mutex<BTreeMap<String, Vec<Vec<IpAddr>>>>,
}

impl MapResolver {
    fn from_entries(entries: Vec<(&str, Vec<Vec<IpAddr>>)>) -> Self {
        let mut table = BTreeMap::new();
        for (host, rounds) in entries {
            table.insert(host.to_owned(), rounds);
        }
        Self {
            table: Mutex::new(table),
        }
    }
}

impl DnsResolver for MapResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let Ok(mut guard) = self.table.lock() else {
            return Err("lock poisoned".to_owned());
        };
        let Some(rounds) = guard.get_mut(host) else {
            return Err(format!("NXDOMAIN `{host}`"));
        };
        if rounds.is_empty() {
            return Err(format!("exhausted scripted rounds for `{host}`"));
        }
        let ips = if rounds.len() == 1 {
            rounds[0].clone()
        } else {
            rounds.remove(0)
        };
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

// spec: SEC-075, SEC-076
#[test]
fn ip_classifier_blocks_private_metadata_and_ipv6_tunnel_encodings() {
    let blocked = [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.0.1",
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "64:ff9b::169.254.169.254",
        "2002:a9fe:a9fe::1",
        "2001:0000:4136:e378:8000:63bf:5601:5601", // Teredo encoding ~169.254.169.254
    ];
    for raw in blocked {
        let ip: IpAddr = raw
            .parse()
            .unwrap_or_else(|e| panic!("valid IP `{raw}`: {e}"));
        assert!(
            classify_blocked_ip(ip).is_some(),
            "expected `{raw}` to be blocked by SSRF IP classifier"
        );
    }

    let allowed = [
        "93.184.216.34",
        "1.1.1.1",
        "8.8.8.8",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700:4700::1111",
    ];
    for raw in allowed {
        let ip: IpAddr = raw
            .parse()
            .unwrap_or_else(|e| panic!("valid IP `{raw}`: {e}"));
        assert_eq!(
            classify_blocked_ip(ip),
            None,
            "expected public IP `{raw}` to be permitted"
        );
    }
}

// spec: SEC-075, SEC-076
#[test]
fn url_parser_rejects_userinfo_zones_odd_encodings_and_trailing_dots() {
    let invalid = [
        "file:///etc/passwd",
        "gopher://example.com/",
        "https://user:pass@example.com/v1",
        "https://tokenonly@example.com/",
        "https://evil.com\\@169.254.169.254/",
        "https://[fe80::1%lo0]/",
        "https://[fe80::1%25eth0]/",
        "https://2130706433/admin",
        "https://2852039166/latest/meta-data/",
        "https://0177.0.0.1/",
        "https://0251.0376.0251.0376/",
        "https://0x7f000001/",
        "https://0x7f.0.0.1/",
        "https://127.1/",
        "https://169.254.43518/",
        "https://localhost./",
        "https://sub.localhost./",
        "https://127.0.0.1./",
    ];
    let guard = EgressGuard::with_resolver(
        EgressPolicy::default(),
        MapResolver::from_entries(Vec::new()),
    );
    for url in invalid {
        let err = guard
            .check_and_pin(url)
            .expect_err(&format!("expected `{url}` to be rejected"));
        let gap_err = err.into_gap_error();
        assert!(
            matches!(
                gap_err.code(),
                ErrorCode::ValidationError | ErrorCode::Forbidden
            ),
            "unexpected error code for `{url}`: {:?}",
            gap_err.code()
        );
    }
}

// spec: SEC-075
#[test]
fn egress_guard_allows_branch_allowlist_and_connects_to_pinned_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 4];
        stream.read_exact(&mut buf).expect("read ping");
        assert_eq!(&buf, b"PING");
        stream.write_all(b"PONG").expect("write pong");
    });

    // Local dev host allowed for HTTP + localhost, and resolver returns public-then-rebound to prove pinning uses initial resolution.
    let resolver = Arc::new(MapResolver::from_entries(vec![(
        "localdev.internal",
        vec![
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            vec![IpAddr::V4(Ipv4Addr::new(10, 255, 255, 254))],
        ],
    )]));

    let mut policy = EgressPolicy::default().with_local_dev_http_host("localdev.internal");
    policy
        .add_allow_entry("10.42.0.0/16")
        .expect("valid cidr allow rule");
    let guard = EgressGuard::with_resolver(policy, resolver);
    let adapter = EgressHttpAdapter::new(guard.clone());

    let url = format!("http://localdev.internal:{port}/graphql");
    let pinned = adapter
        .prepare_request(&url)
        .expect("allowlisted local dev");
    assert_eq!(
        pinned.primary_addr(),
        SocketAddr::from(([127, 0, 0, 1], port))
    );
    assert_eq!(pinned.host_header, format!("localdev.internal:{port}"));

    let mut conn = pinned
        .connect_tcp(Duration::from_secs(2))
        .expect("dial pinned loopback socket directly without DNS re-resolve");
    conn.write_all(b"PING").expect("send ping");
    let mut reply = [0_u8; 4];
    conn.read_exact(&mut reply).expect("read pong");
    assert_eq!(&reply, b"PONG");
    server.join().expect("server thread");

    // Branch CIDR override permits 10.42.1.10 while still blocking 10.99.1.10.
    let cidr_ok = guard.check_and_pin("https://10.42.1.10/v1/query");
    assert!(cidr_ok.is_ok());
    let cidr_denied = guard
        .check_and_pin("https://10.99.1.10/v1/query")
        .expect_err("non-allowlisted private IP blocked");
    assert!(matches!(cidr_denied, EgressError::BlockedIp { .. }));
}

// spec: SEC-075, SEC-076
#[test]
fn egress_guard_redirects_recheck_metadata_downgrade_and_hop_cap() {
    let resolver = Arc::new(MapResolver::from_entries(vec![
        (
            "api.example.com",
            vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]],
        ),
        (
            "hop1.example.com",
            vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]],
        ),
        (
            "rebind.example.com",
            vec![
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            ],
        ),
    ]));
    let guard = EgressGuard::with_resolver(EgressPolicy::default(), resolver);

    // 1. Redirect to metadata IP must fail on hop 2
    let meta_err = guard
        .follow_redirects("https://api.example.com/spec.json", |_pinned| {
            Ok(HopOutcome::Redirect::<()> {
                location: "https://169.254.169.254/latest/meta-data/iam".to_owned(),
            })
        })
        .expect_err("redirect to metadata denied");
    assert!(matches!(meta_err, EgressError::BlockedIp { .. }));

    // 2. HTTPS -> HTTP scheme downgrade on redirect must fail
    let downgrade_err = guard
        .follow_redirects("https://api.example.com/spec.json", |_pinned| {
            Ok(HopOutcome::Redirect::<()> {
                location: "http://hop1.example.com/spec.json".to_owned(),
            })
        })
        .expect_err("https -> http downgrade denied");
    assert!(matches!(
        downgrade_err,
        EgressError::SchemeDowngradeDenied { .. }
    ));

    // 3. Redirect chain > 3 hops must fail
    let loop_err = guard
        .follow_redirects("https://api.example.com/start", |_pinned| {
            Ok(HopOutcome::Redirect::<()> {
                location: "/next".to_owned(),
            })
        })
        .expect_err("4+ redirects denied");
    assert!(matches!(
        loop_err,
        EgressError::TooManyRedirects { limit: 3 }
    ));

    // 4. Relative redirect to self-rebinding host catches lookup #2 returning metadata IP
    let rebind_err = guard
        .follow_redirects("https://rebind.example.com/v1", |_pinned| {
            Ok(HopOutcome::Redirect::<()> {
                location: "/v2".to_owned(),
            })
        })
        .expect_err("rebinding redirect caught");
    assert!(matches!(
        rebind_err,
        EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }
    ));

    // 5. Public 2-hop redirect succeeds cleanly, plus gRPC adapter validates public host
    let (final_ep, body) = guard
        .follow_redirects("https://api.example.com/v1", |pinned| {
            if pinned.path_and_query == "/v1" {
                Ok(HopOutcome::Redirect {
                    location: "https://hop1.example.com/v2".to_owned(),
                })
            } else {
                Ok(HopOutcome::Final("openapi: 3.1.0"))
            }
        })
        .expect("allowed 1-hop https redirect");
    assert_eq!(body, "openapi: 3.1.0");
    assert_eq!(
        final_ep.primary_addr(),
        SocketAddr::from(([93, 184, 216, 35], 443))
    );

    let grpc_adapter = EgressGrpcAdapter::new(guard);
    let grpc_pinned = grpc_adapter
        .prepare_channel_target("https://api.example.com:8443")
        .expect("public grpc target allowed");
    assert_eq!(
        grpc_pinned.primary_addr(),
        SocketAddr::from(([93, 184, 216, 34], 8443))
    );
    assert!(
        Ipv6Addr::UNSPECIFIED
            .to_string()
            .parse::<IpAddr>()
            .ok()
            .and_then(classify_blocked_ip)
            .is_some()
    );
}

// spec: SEC-072
#[test]
fn egress_guard_self_test_passes_for_gap_doctor() {
    EgressGuard::self_test().expect("built-in SSRF self-test vector matrix must pass");
}

// spec: SEC-075, INV-15
#[test]
fn egress_guard_blocks_ipv4_translated_siit_addresses() {
    let guard = EgressGuard::with_resolver(
        EgressPolicy::default(),
        MapResolver::from_entries(Vec::new()),
    );

    let loopback = guard
        .check_and_pin("https://[::ffff:0:127.0.0.1]/")
        .expect_err("IPv4-translated loopback ::ffff:0:127.0.0.1 must be blocked");
    assert!(
        matches!(
            loopback,
            EgressError::BlockedIp {
                reason: BlockedIpReason::EmbeddedTunnelAddress,
                ..
            }
        ),
        "unexpected error for ::ffff:0:127.0.0.1: {loopback:?}"
    );

    let metadata = guard
        .check_and_pin("https://[::ffff:0:169.254.169.254]/")
        .expect_err("IPv4-translated metadata ::ffff:0:169.254.169.254 must be blocked");
    assert!(
        matches!(
            metadata,
            EgressError::BlockedIp {
                reason: BlockedIpReason::CloudMetadata,
                ..
            }
        ),
        "unexpected error for ::ffff:0:169.254.169.254: {metadata:?}"
    );

    let private = guard
        .check_and_pin("https://[::ffff:0:10.0.0.1]/")
        .expect_err("IPv4-translated private ::ffff:0:10.0.0.1 must be blocked");
    assert!(matches!(
        private,
        EgressError::BlockedIp {
            reason: BlockedIpReason::EmbeddedTunnelAddress,
            ..
        }
    ));
}

// spec: SEC-075, SEC-076
#[test]
fn resolve_redirect_url_treats_relative_paths_with_embedded_schemes_as_relative() {
    let base = parse_target_url("https://api.example.com/v1/auth").expect("valid base");

    let oauth = resolve_redirect_url(&base, "/oauth/callback?next=https://other.example/done")
        .expect("relative path with query scheme");
    assert_eq!(
        oauth,
        "https://api.example.com/oauth/callback?next=https://other.example/done"
    );
    assert!(parse_target_url(&oauth).is_ok());

    let query_only = resolve_redirect_url(&base, "?redirect=https://other.example/cb")
        .expect("query-relative redirect with scheme");
    assert_eq!(
        query_only,
        "https://api.example.com/v1/auth?redirect=https://other.example/cb"
    );
    assert!(parse_target_url(&query_only).is_ok());

    let proxy_path = resolve_redirect_url(&base, "/proxy/http://127.0.0.1/admin")
        .expect("path containing embedded http://");
    assert_eq!(
        proxy_path,
        "https://api.example.com/proxy/http://127.0.0.1/admin"
    );
    let parsed_proxy = parse_target_url(&proxy_path).expect("valid resolved target");
    assert_eq!(parsed_proxy.normalized_host, "api.example.com");
    assert_eq!(parsed_proxy.path_and_query, "/proxy/http://127.0.0.1/admin");

    let proto_rel =
        resolve_redirect_url(&base, "//hop1.example.com/v2").expect("protocol-relative redirect");
    assert_eq!(proto_rel, "https://hop1.example.com/v2");

    let abs = resolve_redirect_url(&base, "https://hop1.example.com/v2")
        .expect("absolute https redirect");
    assert_eq!(abs, "https://hop1.example.com/v2");
}

// spec: SEC-075, SEC-076
#[test]
fn egress_guard_blocks_teredo_server_ipv4_and_isatap_transition_encodings() {
    let guard = EgressGuard::with_resolver(
        EgressPolicy::default(),
        MapResolver::from_entries(Vec::new()),
    );

    // Teredo server=169.254.169.254, public client=8.8.8.8 -> CloudMetadata
    let teredo_meta = guard
        .check_and_pin("https://[2001:0000:a9fe:a9fe:0000:ffff:f7f7:f7f7]/")
        .expect_err("Teredo server=169.254.169.254 must be blocked");
    assert!(matches!(
        teredo_meta,
        EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }
    ));

    // Teredo server=127.0.0.1 or 10.0.0.1, public client=8.8.8.8 -> EmbeddedTunnelAddress
    for raw in [
        "https://[2001:0000:7f00:0001:0000:ffff:f7f7:f7f7]/",
        "https://[2001:0000:0a00:0001:0000:ffff:f7f7:f7f7]/",
        "https://[2001:0db9::0200:5efe:127.0.0.1]/",
        "https://[2001:0db9::5efe:10.0.0.1]/",
    ] {
        let err = guard
            .check_and_pin(raw)
            .expect_err(&format!("transition vector `{raw}` must be blocked"));
        assert!(
            matches!(
                err,
                EgressError::BlockedIp {
                    reason: BlockedIpReason::EmbeddedTunnelAddress,
                    ..
                }
            ),
            "unexpected reason for `{raw}`: {err:?}"
        );
    }

    // ISATAP u=0 wrapping metadata 169.254.169.254 -> CloudMetadata
    let isatap_meta = guard
        .check_and_pin("https://[2001:0db9::5efe:169.254.169.254]/")
        .expect_err("ISATAP metadata 169.254.169.254 must be blocked");
    assert!(matches!(
        isatap_meta,
        EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }
    ));

    // Public Teredo (server 65.54.227.120, client 8.8.8.8) & public ISATAP (8.8.8.8) remain allowed.
    for public_ip in [
        "2001:0000:4136:e378:0000:ffff:f7f7:f7f7",
        "2001:0db9::5efe:8.8.8.8",
    ] {
        let ip: IpAddr = public_ip.parse().expect("valid public tunnel IP");
        assert_eq!(
            classify_blocked_ip(ip),
            None,
            "public tunnel IP `{public_ip}` should remain permitted"
        );
    }
}

// spec: SEC-075, SEC-076
#[test]
fn iana_special_purpose_ipv4_and_ipv6_data_tables_are_complete_and_auditable() {
    // Declarative static tables must be non-empty and auditable as data (`ADR-033 §1`).
    assert!(BLOCKED_IPV4_RANGES.len() >= 15);
    assert!(BLOCKED_IPV6_RANGES.len() >= 14);
    assert!(EMBEDDED_IPV4_ENCODINGS.len() >= 8);
    assert!(!IPV6_PROTOCOL_GLOBAL_EXCEPTIONS.is_empty());

    // Complete IANA IPv4 Special-Purpose Registry table vectors + expected reasons.
    let v4_blocked: &[(&str, BlockedIpReason)] = &[
        ("169.254.169.254", BlockedIpReason::CloudMetadata),
        ("169.254.170.2", BlockedIpReason::CloudMetadata),
        ("100.100.100.200", BlockedIpReason::CloudMetadata),
        ("0.0.0.0", BlockedIpReason::Unspecified),
        ("0.255.255.255", BlockedIpReason::Unspecified),
        ("10.0.0.0", BlockedIpReason::PrivateRfc1918),
        ("10.255.255.255", BlockedIpReason::PrivateRfc1918),
        ("100.64.0.0", BlockedIpReason::Cgnat),
        ("100.127.255.255", BlockedIpReason::Cgnat),
        ("127.0.0.1", BlockedIpReason::Loopback),
        ("127.255.255.255", BlockedIpReason::Loopback),
        ("169.254.0.1", BlockedIpReason::LinkLocal),
        ("169.254.255.254", BlockedIpReason::LinkLocal),
        ("172.16.0.0", BlockedIpReason::PrivateRfc1918),
        ("172.31.255.255", BlockedIpReason::PrivateRfc1918),
        ("192.0.0.0", BlockedIpReason::ReservedOrDocumentation),
        ("192.0.0.170", BlockedIpReason::ReservedOrDocumentation),
        ("192.0.2.1", BlockedIpReason::ReservedOrDocumentation),
        ("192.88.99.1", BlockedIpReason::ReservedOrDocumentation),
        ("192.168.0.1", BlockedIpReason::PrivateRfc1918),
        ("198.18.0.1", BlockedIpReason::ReservedOrDocumentation),
        ("198.19.255.254", BlockedIpReason::ReservedOrDocumentation),
        ("198.51.100.42", BlockedIpReason::ReservedOrDocumentation),
        ("203.0.113.7", BlockedIpReason::ReservedOrDocumentation),
        ("224.0.0.1", BlockedIpReason::Multicast),
        ("239.255.255.255", BlockedIpReason::Multicast),
        ("240.0.0.1", BlockedIpReason::ReservedOrDocumentation),
        ("255.255.255.255", BlockedIpReason::ReservedOrDocumentation),
    ];
    for &(raw, expected) in v4_blocked {
        let ip: IpAddr = raw.parse().expect("valid IPv4 test vector");
        assert_eq!(
            classify_blocked_ip(ip),
            Some(expected),
            "IPv4 `{raw}` mismatch"
        );
    }

    // Complete IANA IPv6 Special-Purpose Registry table vectors + expected reasons.
    let v6_blocked: &[(&str, BlockedIpReason)] = &[
        ("fd00:ec2::254", BlockedIpReason::CloudMetadata),
        ("::", BlockedIpReason::Unspecified),
        ("::1", BlockedIpReason::Loopback),
        ("fe80::1", BlockedIpReason::LinkLocal),
        ("febf:ffff::1", BlockedIpReason::LinkLocal),
        ("fc00::1", BlockedIpReason::UniqueLocalIpv6),
        ("fd12:3456:789a::1", BlockedIpReason::UniqueLocalIpv6),
        ("fec0::1", BlockedIpReason::UniqueLocalIpv6),
        ("ff00::1", BlockedIpReason::Multicast),
        ("ff0e::1", BlockedIpReason::Multicast),
        ("100::1", BlockedIpReason::ReservedOrDocumentation),
        ("100:0:0:1::1", BlockedIpReason::ReservedOrDocumentation),
        ("2001:2::1", BlockedIpReason::ReservedOrDocumentation),
        ("2001:10::1", BlockedIpReason::ReservedOrDocumentation),
        ("2001:5::1", BlockedIpReason::ReservedOrDocumentation),
        ("2001:1ff::1", BlockedIpReason::ReservedOrDocumentation),
        ("2001:db8::1", BlockedIpReason::ReservedOrDocumentation),
        ("3fff::1", BlockedIpReason::ReservedOrDocumentation),
        ("3fff:fff::1", BlockedIpReason::ReservedOrDocumentation),
        ("5f00::1", BlockedIpReason::ReservedOrDocumentation),
        // NAT64 local-use `64:ff9b:1::/48` is non-globally-reachable per RFC 8215 even when
        // embedding a public IPv4 address.
        (
            "64:ff9b:1::8.8.8.8",
            BlockedIpReason::ReservedOrDocumentation,
        ),
        (
            "64:ff9b:1:cafe::8.8.8.8",
            BlockedIpReason::ReservedOrDocumentation,
        ),
        (
            "64:ff9b:1:0808:08:0800::",
            BlockedIpReason::ReservedOrDocumentation,
        ),
        ("64:ff9b:1:cafe::1", BlockedIpReason::EmbeddedTunnelAddress),
    ];
    for &(raw, expected) in v6_blocked {
        let ip: IpAddr = raw.parse().expect("valid IPv6 test vector");
        assert_eq!(
            classify_blocked_ip(ip),
            Some(expected),
            "IPv6 `{raw}` mismatch"
        );
    }

    // Globally-reachable IANA IPv6 sub-allocations under `2001::/23` and public unicast remain allowed.
    for raw in [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.0.1.1",
        "192.88.98.1",
        "198.17.255.255",
        "198.20.0.1",
        "2606:4700:4700::1111",
        "2001:1::1",
        "2001:1::2",
        "2001:1::3",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:30::1",
        "2001:200::1",
        "3ffe::1",
        "4000::1",
        "64:ff9b::93.184.216.34",
        "::ffff:93.184.216.34",
        "2002:5db8:d822::1",
    ] {
        let ip: IpAddr = raw.parse().expect("valid public IP vector");
        assert_eq!(
            classify_blocked_ip(ip),
            None,
            "public IP `{raw}` must remain permitted"
        );
    }
}

// spec: SEC-075, SEC-076
#[test]
fn embedded_ipv4_ipv6_table_catches_all_transition_and_isatap_variants() {
    let cases: &[(&str, BlockedIpReason)] = &[
        // IPv4-mapped `::ffff:0:0/96`
        ("::ffff:127.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("::ffff:10.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("::ffff:169.254.169.254", BlockedIpReason::CloudMetadata),
        ("::ffff:100.100.100.200", BlockedIpReason::CloudMetadata),
        // SIIT `::ffff:0:0:0/96`
        ("::ffff:0:127.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        (
            "::ffff:0:192.88.99.1",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        ("::ffff:0:169.254.169.254", BlockedIpReason::CloudMetadata),
        // IPv4-compatible `::/96` (non-`::`, non-`::1`)
        ("::127.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("::10.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("::0.0.0.2", BlockedIpReason::EmbeddedTunnelAddress),
        ("::169.254.169.254", BlockedIpReason::CloudMetadata),
        // NAT64 well-known `64:ff9b::/96`
        ("64:ff9b::127.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("64:ff9b::10.0.0.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("64:ff9b::192.0.2.1", BlockedIpReason::EmbeddedTunnelAddress),
        ("64:ff9b::169.254.169.254", BlockedIpReason::CloudMetadata),
        // NAT64 local-use `64:ff9b:1::/48` (/96 position + RFC 6052 /48 and /64 positions)
        (
            "64:ff9b:1::10.0.0.1",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        ("64:ff9b:1::169.254.169.254", BlockedIpReason::CloudMetadata),
        ("64:ff9b:1:a9fe:a9:fe00::", BlockedIpReason::CloudMetadata),
        ("64:ff9b:1:0:a9:fea9:fe00:0", BlockedIpReason::CloudMetadata),
        // 6to4 `2002::/16`
        ("2002:7f00:0001::1", BlockedIpReason::EmbeddedTunnelAddress),
        ("2002:0a00:0001::1", BlockedIpReason::EmbeddedTunnelAddress),
        ("2002:a9fe:a9fe::1", BlockedIpReason::CloudMetadata),
        // Teredo `2001:0000::/32` (client XOR-inverted & server)
        (
            "2001:0000:4136:e378:8000:63bf:5601:5601",
            BlockedIpReason::CloudMetadata,
        ),
        (
            "2001:0000:a9fe:a9fe:0000:ffff:f7f7:f7f7",
            BlockedIpReason::CloudMetadata,
        ),
        (
            "2001:0000:4136:e378:0000:ffff:80ff:fffe", // ~127.0.0.1
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        // ISATAP u/g variants (`0x0000`, `0x0100`, `0x0200`, `0x0300` + `0x5efe`)
        (
            "2001:0db9::0000:5efe:127.0.0.1",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        (
            "2001:0db9::0100:5efe:10.0.0.1",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        (
            "2001:0db9::0200:5efe:172.16.0.1",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        (
            "2001:0db9::0300:5efe:169.254.169.254",
            BlockedIpReason::CloudMetadata,
        ),
        // Compound 6to4 with public outer IPv4 (8.8.8.8) + ISATAP inner loopback (127.0.0.1)
        (
            "2002:0808:0808:0000:0000:5efe:7f00:0001",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
        // Globally-reachable ORCHIDv2 prefix + ISATAP inner metadata must STILL be blocked
        (
            "2001:20::0200:5efe:169.254.169.254",
            BlockedIpReason::CloudMetadata,
        ),
    ];

    for &(raw, expected) in cases {
        let ip: IpAddr = raw.parse().expect("valid embedded-IPv4 test vector");
        assert_eq!(
            classify_blocked_ip(ip),
            Some(expected),
            "embedded IPv6 `{raw}` mismatch"
        );
    }
}

// spec: SEC-075, SEC-076
#[test]
fn egress_policy_for_branch_handles_allow_rules_local_dev_and_poisoned_localhost() {
    // 1. Strict branch policy: denies HTTP, private, metadata; permits public + allow-listed CIDR/host.
    let strict = EgressPolicy::for_branch(
        "https://api.example.com/v1",
        false,
        ["10.42.0.0/16", "internal.svc.local"],
    )
    .expect("valid strict branch policy");
    let resolver = Arc::new(MapResolver::from_entries(vec![
        (
            "api.example.com",
            vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]],
        ),
        (
            "internal.svc.local",
            vec![vec![IpAddr::V4(Ipv4Addr::new(10, 42, 7, 9))]],
        ),
    ]));
    let guard = EgressGuard::with_resolver(strict, resolver);
    assert!(guard.check_and_pin("https://api.example.com/v1").is_ok());
    assert!(guard.check_and_pin("https://internal.svc.local/v1").is_ok());
    assert!(guard.check_and_pin("https://10.42.1.5/v1").is_ok());
    assert!(guard.check_and_pin("http://api.example.com/v1").is_err());
    assert!(guard.check_and_pin("https://10.99.0.1/v1").is_err());
    assert!(guard.check_and_pin("https://169.254.169.254/").is_err());

    // 2. Local-dev loopback HTTP (`127.0.0.1` and `[::1]`) allowed without opening metadata/private.
    let loopback_v4 = EgressPolicy::for_branch("http://127.0.0.1:8080/v1", true, [""; 0])
        .expect("loopback v4 policy");
    let g_v4 = EgressGuard::with_resolver(loopback_v4, MapResolver::from_entries(Vec::new()));
    assert!(g_v4.check_and_pin("http://127.0.0.1:8080/v1").is_ok());
    assert!(g_v4.check_and_pin("https://169.254.169.254/").is_err());
    assert!(g_v4.check_and_pin("http://169.254.169.254/").is_err());
    assert!(g_v4.check_and_pin("https://10.0.0.1/").is_err());

    let loopback_v6 = EgressPolicy::for_branch("http://[::1]:8080/v1", true, [""; 0])
        .expect("loopback v6 policy");
    let g_v6 = EgressGuard::with_resolver(loopback_v6, MapResolver::from_entries(Vec::new()));
    assert!(g_v6.check_and_pin("http://[::1]:8080/v1").is_ok());
    assert!(g_v6.check_and_pin("https://[fd00:ec2::254]/").is_err());

    // 3. `allow_insecure = true` on metadata IP NEVER implicitly allow-lists metadata!
    let meta_insecure =
        EgressPolicy::for_branch("http://169.254.169.254/latest/meta-data/", true, [""; 0])
            .expect("policy parses");
    let g_meta = EgressGuard::with_resolver(meta_insecure, MapResolver::from_entries(Vec::new()));
    let meta_err = g_meta
        .check_and_pin("http://169.254.169.254/latest/meta-data/")
        .expect_err("metadata must remain blocked even when allow_insecure = true");
    assert!(matches!(
        meta_err,
        EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }
    ));

    // 4. `http://localhost:8080` with `allow_insecure = true` accepts ONLY loopback IPs and rejects
    // DNS-poisoned private, metadata, or external IPs.
    let lh_policy = EgressPolicy::for_branch("http://localhost:8080/v1", true, [""; 0])
        .expect("localhost policy");
    let lh_resolver = Arc::new(MapResolver::from_entries(vec![(
        "localhost",
        vec![
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        ],
    )]));
    let g_lh = EgressGuard::with_resolver(lh_policy, lh_resolver);
    assert!(g_lh.check_and_pin("http://localhost:8080/v1").is_ok());
    assert!(g_lh.check_and_pin("http://localhost:8080/v1").is_ok());
    assert!(matches!(
        g_lh.check_and_pin("http://localhost:8080/v1")
            .expect_err("poisoned localhost -> 10.0.0.5 must be rejected"),
        EgressError::BlockedIp {
            reason: BlockedIpReason::PrivateRfc1918,
            ..
        }
    ));
    assert!(matches!(
        g_lh.check_and_pin("http://localhost:8080/v1")
            .expect_err("poisoned localhost -> 169.254.169.254 must be rejected"),
        EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        }
    ));
    assert!(
        g_lh.check_and_pin("http://localhost:8080/v1").is_err(),
        "poisoned localhost -> public external IP must be rejected"
    );

    // 5. Malformed `egress.allow[]` fails closed with `InvalidPolicy`.
    let invalid = EgressPolicy::for_branch("https://api.example.com", false, ["10.0.0.0/99"]);
    assert!(matches!(invalid, Err(EgressError::InvalidPolicy(_))));
}

// spec: SEC-075, SEC-076
#[tokio::test]
async fn pinned_endpoint_connect_tcp_async_dials_pinned_loopback_without_dns_reresolution() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;

    let listener = AsyncTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind async loopback");
    let port = listener.local_addr().expect("local addr").port();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buf = [0_u8; 4];
        socket.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"PING");
        socket.write_all(b"PONG").await.expect("write pong");
    });

    // Resolver returns loopback on lookup #1 and a blocked RFC1918 IP on lookup #2; dialing the
    // `PinnedEndpoint` via `connect_tcp_async` MUST NOT trigger lookup #2.
    let resolver = Arc::new(SequenceResolver::new(vec![
        vec![SocketAddr::from(([127, 0, 0, 1], port))],
        vec![SocketAddr::from(([10, 0, 0, 1], port))],
    ]));
    let policy = EgressPolicy::for_branch(&format!("http://localhost:{port}/rpc"), true, [""; 0])
        .expect("loopback policy");
    let guard = EgressGuard::with_resolver(policy, Arc::clone(&resolver));
    let pinned = guard
        .check_and_pin(&format!("http://localhost:{port}/rpc"))
        .expect("initial lookup pins loopback");

    let mut stream = pinned
        .connect_tcp_async(Duration::from_secs(2))
        .await
        .expect("connect_tcp_async dials pinned loopback socket");
    stream.write_all(b"PING").await.expect("write ping");
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.expect("read pong");
    assert_eq!(&reply, b"PONG");
    server.await.expect("server task");

    // Empty `pinned_addrs` returns `InvalidInput`.
    let mut empty_pinned = pinned.clone();
    empty_pinned.pinned_addrs.clear();
    let empty_err = empty_pinned
        .connect_tcp_async(Duration::from_millis(50))
        .await
        .expect_err("empty pinned_addrs must error");
    assert_eq!(empty_err.kind(), std::io::ErrorKind::InvalidInput);

    // Zero timeout returns `TimedOut`.
    let timeout_err = pinned
        .connect_tcp_async(Duration::ZERO)
        .await
        .expect_err("zero timeout must return TimedOut");
    assert_eq!(timeout_err.kind(), std::io::ErrorKind::TimedOut);
}
