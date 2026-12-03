//! Fuzz target for `EgressGuard` URL parser, redirect resolver, and IP classifier
//! (`SEC-075`, `SEC-076`, `ADR-033`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use gap_sec::egress::{
    EgressGuard, EgressPolicy, SequenceResolver, classify_blocked_ip,
    is_blocked_internal_hostname, parse_target_url, resolve_redirect_url,
};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    if data.len() >= 4 {
        let v4 = IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        let _ = classify_blocked_ip(v4);
    }
    if data.len() >= 16 {
        let mut octets = [0_u8; 16];
        octets.copy_from_slice(&data[..16]);
        let v6 = IpAddr::V6(Ipv6Addr::from(octets));
        let _ = classify_blocked_ip(v6);
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let (base_raw, redirect_raw) = match text.split_once('\n') {
        Some((a, b)) => (a, Some(b)),
        None => (text, None),
    };

    let _ = is_blocked_internal_hostname(base_raw);
    if let Ok(parsed) = parse_target_url(base_raw)
        && let Some(loc) = redirect_raw
    {
        let _ = resolve_redirect_url(&parsed, loc);
    }

    // Verify default strict policy never pins cloud metadata, loopback, or any blocked IP range.
    // Note: public IP literals (e.g. `https://93.184.216.34/`) legitimately bypass DNS resolution
    // and return `Ok(pinned)` — every pinned socket address must still be globally routable.
    let blocked_resolver = SequenceResolver::new(vec![vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
    ]]);
    let guard = EgressGuard::with_resolver(EgressPolicy::default(), blocked_resolver);
    if let Ok(pinned) = guard.check_and_pin(base_raw)
        && (pinned.dial_targets().is_empty()
            || pinned
                .dial_targets()
                .iter()
                .any(|addr| classify_blocked_ip(addr.ip()).is_some()))
    {
        std::process::abort();
    }
});
