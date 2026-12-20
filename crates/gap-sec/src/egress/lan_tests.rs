//! Unit tests for scoped offline PQC LAN `EgressPolicy` and `EgressGuard` (`FED-026`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use gap_core::clock::Timestamp;
use gap_core::config::OfflineLanModeConfig;

use super::*;
use crate::pairing::{
    HybridPeerKeypair, LanTrustStore, SasConfirmation, SasPairingRequest, derive_sas,
};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(raw: &str) -> IpAddr {
    raw.parse::<Ipv6Addr>().expect("valid ipv6 literal").into()
}

// spec: FED-026, SEC-075
#[test]
fn offline_lan_disabled_keeps_private_lan_and_lan_schemes_blocked() {
    let default_guard = EgressGuard::default();
    assert!(!default_guard.policy().offline_lan_enabled());
    for target in [
        "https://192.168.1.42:9444/status",
        "https://10.0.0.5:9444/status",
        "https://100.64.0.42:9444/status",
        "https://[fd12:3456:789a::42]:9444/status",
        "lan+pqc://192.168.1.42:9444/rpc",
        "h3://192.168.1.42:443/rpc",
    ] {
        assert!(
            default_guard.check_and_pin(target).is_err(),
            "target `{target}` must fail closed when offline LAN mode is disabled"
        );
    }

    // Even when CIDRs and paired IPs are present, `enabled = false` keeps them blocked.
    let disabled_policy =
        EgressPolicy::for_offline_lan(false, ["192.168.1.0/24"], [v4(192, 168, 1, 42)])
            .expect("construct disabled offline LAN policy");
    let guard = EgressGuard::new(disabled_policy);
    assert!(!guard.policy().offline_lan_enabled());
    assert!(matches!(
        guard.check_and_pin("https://192.168.1.42:9444/status"),
        Err(EgressError::BlockedIp {
            reason: BlockedIpReason::PrivateRfc1918,
            ..
        })
    ));
    assert!(matches!(
        guard.check_and_pin_lan("lan+pqc://192.168.1.42:9444/status"),
        Err(EgressError::InvalidPolicy(_))
    ));
}

// spec: FED-026
#[test]
fn offline_lan_allows_only_paired_peers_strictly_inside_configured_cidrs() {
    let policy = EgressPolicy::for_offline_lan(
        true,
        ["192.168.1.0/24", "100.64.0.0/16", "fd12:3456:789a::/48"],
        [
            v4(192, 168, 1, 42),
            v4(100, 64, 0, 42),
            v6("fd12:3456:789a::42"),
            // Paired IP intentionally OUTSIDE configured `lan_allow_cidrs`:
            v4(10, 0, 0, 5),
        ],
    )
    .expect("construct offline LAN policy");
    let guard = EgressGuard::with_resolver(
        policy,
        SequenceResolver::new(vec![
            vec![SocketAddr::new(v4(192, 168, 1, 42), 9444)],
            vec![SocketAddr::new(v4(192, 168, 1, 99), 9444)],
        ]),
    );

    // Paired RFC 1918 peer via `lan+pqc://` (default port 9444).
    let lan_pinned = guard
        .check_and_pin_lan("lan+pqc://192.168.1.42/rpc")
        .expect("paired LAN peer allowed via lan+pqc://");
    assert_eq!(lan_pinned.lan_scheme, LanTargetScheme::LanPqc);
    assert_eq!(
        lan_pinned.primary_addr(),
        SocketAddr::new(v4(192, 168, 1, 42), 9444)
    );

    // `check_and_pin` also supports `lan+pqc://`, `https://`, and `h3://` when offline LAN enabled.
    let via_generic = guard
        .check_and_pin("lan+pqc://192.168.1.42/rpc")
        .expect("lan+pqc:// succeeds via check_and_pin");
    assert_eq!(
        via_generic.primary_addr(),
        SocketAddr::new(v4(192, 168, 1, 42), 9444)
    );

    // Paired RFC 6598 peer via `https://`.
    let cgnat_pinned = guard
        .check_and_pin_lan("https://100.64.0.42:8443/v1/gap")
        .expect("paired RFC 6598 peer allowed via https://");
    assert_eq!(cgnat_pinned.lan_scheme, LanTargetScheme::Https);
    assert_eq!(
        cgnat_pinned.primary_addr(),
        SocketAddr::new(v4(100, 64, 0, 42), 8443)
    );

    // Paired RFC 4193 ULA IPv6 peer via `h3://`.
    let ula_pinned = guard
        .check_and_pin_lan("h3://[fd12:3456:789a::42]/v1/gap")
        .expect("paired RFC 4193 ULA peer allowed via h3://");
    assert_eq!(ula_pinned.lan_scheme, LanTargetScheme::H3);
    assert_eq!(
        ula_pinned.primary_addr(),
        SocketAddr::new(v6("fd12:3456:789a::42"), 443)
    );

    // mDNS `.local` hostname resolved to paired IP inside allow CIDR succeeds; unpaired `.local` IP fails.
    let mdns_pinned = guard
        .check_and_pin_lan("lan+pqc://mac-studio.local:9444/rpc")
        .expect("paired mDNS .local peer allowed");
    assert_eq!(
        mdns_pinned.primary_addr(),
        SocketAddr::new(v4(192, 168, 1, 42), 9444)
    );
    assert!(matches!(
        guard.check_and_pin_lan("lan+pqc://mac-studio.local:9444/rpc"),
        Err(EgressError::BlockedIp { .. })
    ));

    // Unpaired IP inside allowed CIDR (`192.168.1.99`) is denied.
    assert!(matches!(
        guard.check_and_pin_lan("lan+pqc://192.168.1.99:9444/rpc"),
        Err(EgressError::BlockedIp {
            reason: BlockedIpReason::PrivateRfc1918,
            ..
        })
    ));

    // Paired IP outside configured `lan_allow_cidrs` (`10.0.0.5`) is denied.
    assert!(matches!(
        guard.check_and_pin_lan("lan+pqc://10.0.0.5:9444/rpc"),
        Err(EgressError::BlockedIp {
            reason: BlockedIpReason::PrivateRfc1918,
            ..
        })
    ));

    // Cleartext `http://` is denied even for paired LAN peers.
    assert!(matches!(
        guard.check_and_pin_lan("http://192.168.1.42:9444/rpc"),
        Err(EgressError::InvalidUrl(UrlParseError::UnsupportedScheme(ref s))) if s == "http"
    ));
    assert!(matches!(
        guard.check_and_pin("http://192.168.1.42:9444/rpc"),
        Err(EgressError::InsecureSchemeDenied { .. })
    ));

    // Public IP is denied by `check_and_pin_lan`.
    assert!(matches!(
        guard.check_and_pin_lan("lan+pqc://93.184.216.34:9444/rpc"),
        Err(EgressError::BlockedIp { .. })
    ));
}

// spec: FED-026, SEC-075, SEC-076
#[test]
fn offline_lan_unconditionally_blocks_imds_unspecified_multicast_link_local_tunnels_and_redirects()
{
    // Broad private subnets (`192.168.1.0/24`, `100.64.0.0/16`, `fd12:3456:789a::/48`) plus
    // malicious entries in `paired_peer_ips` MUST STILL unconditionally fail on IMDS / unspecified /
    // multicast / link-local / embedded IPv4 tunnels (`FED-026`).
    for forbidden_cidr in [
        "100.64.0.0/10",
        "fc00::/7",
        "100.100.100.192/26",
        "169.254.169.254/32",
        "169.254.170.2/32",
        "fd00:ec2::254/128",
    ] {
        assert!(
            matches!(
                EgressPolicy::for_offline_lan(true, [forbidden_cidr], []),
                Err(EgressError::InvalidPolicy(_))
            ),
            "offline LAN policy must reject CIDR overlapping IMDS: {forbidden_cidr}"
        );
    }

    let policy = EgressPolicy::for_offline_lan(
        true,
        ["192.168.1.0/24", "100.64.0.0/16", "fd12:3456:789a::/48"],
        [
            v4(192, 168, 1, 42),
            v4(169, 254, 169, 254),
            v4(169, 254, 170, 2),
            v4(100, 100, 100, 200),
            v6("fd00:ec2::254"),
            v4(0, 0, 0, 0),
            v6("::"),
            v4(224, 0, 0, 1),
            v6("ff02::1"),
            v6("fe80::1"),
            v4(169, 254, 1, 1),
        ],
    )
    .expect("construct LAN policy");
    let guard = EgressGuard::new(policy);

    let denied_vectors = [
        (
            "https://169.254.169.254/latest/meta-data/",
            BlockedIpReason::CloudMetadata,
        ),
        (
            "lan+pqc://169.254.170.2/v2/credentials/",
            BlockedIpReason::CloudMetadata,
        ),
        (
            "lan+pqc://100.100.100.200/latest/meta-data/",
            BlockedIpReason::CloudMetadata,
        ),
        (
            "lan+pqc://[fd00:ec2::254]/latest/meta-data/",
            BlockedIpReason::CloudMetadata,
        ),
        ("lan+pqc://0.0.0.0:9444/rpc", BlockedIpReason::Unspecified),
        ("lan+pqc://[::]:9444/rpc", BlockedIpReason::Unspecified),
        ("lan+pqc://224.0.0.1:9444/rpc", BlockedIpReason::Multicast),
        ("lan+pqc://[ff02::1]:9444/rpc", BlockedIpReason::Multicast),
        ("lan+pqc://[fe80::1]:9444/rpc", BlockedIpReason::LinkLocal),
        ("lan+pqc://169.254.1.1:9444/rpc", BlockedIpReason::LinkLocal),
        // Embedded IPv4-mapped IPv6 wrapping paired `192.168.1.42` stays blocked unconditionally!
        (
            "lan+pqc://[::ffff:192.168.1.42]:9444/rpc",
            BlockedIpReason::EmbeddedTunnelAddress,
        ),
    ];

    for (url, expected_reason) in denied_vectors {
        let lan_err = guard
            .check_and_pin_lan(url)
            .expect_err("forbidden vector must fail check_and_pin_lan");
        assert!(
            matches!(lan_err, EgressError::BlockedIp { reason, .. } if reason == expected_reason),
            "expected {expected_reason:?} for {url}, got {lan_err:?}"
        );
        let generic_err = guard
            .check_and_pin(url)
            .expect_err("forbidden vector must fail check_and_pin");
        assert!(
            matches!(generic_err, EgressError::BlockedIp { reason, .. } if reason == expected_reason),
            "expected {expected_reason:?} via check_and_pin for {url}, got {generic_err:?}"
        );
    }

    // Metadata internal hostnames stay unconditionally blocked.
    for blocked_host in [
        "lan+pqc://metadata.google.internal:9444/",
        "lan+pqc://metadata.local:9444/",
        "lan+pqc://localhost:9444/",
        "lan+pqc://secret.internal:9444/",
    ] {
        assert!(matches!(
            guard.check_and_pin_lan(blocked_host),
            Err(EgressError::BlockedHostname { .. })
        ));
    }

    // Invalid CIDR ranges (link-local, multicast, unspecified, public, exact IMDS) rejected at policy build time.
    for bad_cidr in [
        "169.254.0.0/16",
        "fe80::/10",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "8.8.8.0/24",
        "0.0.0.0/0",
        "100.100.100.200/32",
        "fd00:ec2::254/128",
    ] {
        assert!(matches!(
            OfflineLanAllowPolicy::new(true, [bad_cidr], []),
            Err(EgressError::InvalidPolicy(_))
        ));
    }

    // HTTP redirects are unconditionally blocked in offline LAN mode (`FED-026`).
    let redir_err = guard
        .follow_redirects("lan+pqc://192.168.1.42/rpc", |_pinned| {
            Ok::<HopOutcome<()>, EgressError>(HopOutcome::Redirect {
                location: "https://192.168.1.42/other".to_owned(),
            })
        })
        .expect_err("redirects must fail closed in offline LAN mode");
    assert!(matches!(
        redir_err,
        EgressError::TooManyRedirects { limit: 0 }
    ));

    // DNS rebinding combining paired + IMDS in single response fails closed.
    let rebind_guard = EgressGuard::with_resolver(
        guard.policy().clone(),
        SequenceResolver::new(vec![vec![
            SocketAddr::new(v4(192, 168, 1, 42), 9444),
            SocketAddr::new(v4(169, 254, 169, 254), 9444),
        ]]),
    );
    assert!(matches!(
        rebind_guard.check_and_pin_lan("lan+pqc://mac-studio.local:9444/rpc"),
        Err(EgressError::BlockedIp {
            reason: BlockedIpReason::CloudMetadata,
            ..
        })
    ));
}

// spec: FED-026, FED-027
#[test]
fn offline_lan_policy_syncs_with_lan_trust_store_revocation() {
    let mut store = LanTrustStore::new_in_memory();
    let local_pk = HybridPeerKeypair::from_seed([0x91; 32])
        .expect("local")
        .public_key()
        .expect("local pk");
    let peer_pk = HybridPeerKeypair::from_seed([0x92; 32])
        .expect("peer")
        .public_key()
        .expect("peer pk");
    let nonce = [0x21; 32];
    let sas = derive_sas(&local_pk, &peer_pk, &nonce).expect("sas");
    let now = Timestamp::from_unix_millis(1_700_000_000_000).expect("ts");

    store
        .pair_with_sas(
            SasPairingRequest {
                peer_id: "mac-studio",
                endpoint: "lan+pqc://192.168.1.42:9444",
                pinned_ip: None,
                local_pk: &local_pk,
                remote_pk: &peer_pk,
                nonce: &nonce,
                confirmation: SasConfirmation::Digits(sas.digits),
            },
            now,
        )
        .expect("pair");

    let cfg = OfflineLanModeConfig {
        enabled: true,
        lan_allow_cidrs: vec!["192.168.1.0/24".to_owned()],
        ..OfflineLanModeConfig::default()
    };

    let policy = EgressPolicy::from_offline_lan_config(&cfg, &store).expect("policy from store");
    let guard = EgressGuard::new(policy);
    guard
        .check_and_pin_lan("lan+pqc://192.168.1.42:9444/rpc")
        .expect("active paired peer allowed");

    // Revoking peer removes its IP from newly built egress policy immediately (`FED-027`).
    store.revoke("mac-studio").expect("revoke");
    let revoked_policy =
        EgressPolicy::from_offline_lan_config(&cfg, &store).expect("policy after revoke");
    let revoked_guard = EgressGuard::new(revoked_policy);
    assert!(matches!(
        revoked_guard.check_and_pin_lan("lan+pqc://192.168.1.42:9444/rpc"),
        Err(EgressError::BlockedIp { .. })
    ));
}
