//! Seeded deterministic property-matrix tests for `INV-20` and error redaction (`FED-009`, `INV-15`, `INV-20`).

use std::time::Duration;

use gap_core::clock::{Clock, ManualClock};
use gap_core::error::{MAX_ERROR_MESSAGE_CHARS, NgcErrorCode, NgcErrorInfo};
use gap_ngc_peer::context::prepare_peer_call_context;
use gap_ngc_peer::error::sanitize_ngc_error;
use gap_ngc_sdk::connector::CallScope;
use gap_proto::ngc::v1::CallContext;
use gap_sec::vault::{Redactor, SecretString};
use tokio::time::Instant;

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn inv_20_property_hop_and_cycle_transitions() {
    // spec: INV-20, FED-009, NGC-042
    let clock = ManualClock::new(1_700_000_000_000);
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    scope.tenant_id = "acme".to_owned();

    let mut seed = 0x5eed_cafe_1234_u64;
    for case in 0..64 {
        let max_hops = ((next_u64(&mut seed) % 16) + 1) as u8;
        let hop_count = (next_u64(&mut seed) % 20) as u32;
        let local = format!("node-{}", next_u64(&mut seed) % 8);
        let path_len = (next_u64(&mut seed) % 6) as usize;
        let mut trace_path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            trace_path.push(format!("node-{}", next_u64(&mut seed) % 8));
        }

        let ctx = CallContext {
            tenant_id: "acme".to_owned(),
            hop_count,
            trace_path: trace_path.clone(),
            deadline_unix_ms: clock.unix_millis() + 10_000,
            ..CallContext::default()
        };

        let res = prepare_peer_call_context(
            Some(&ctx),
            &scope,
            &local,
            Some("remote-peer"),
            max_hops,
            Duration::from_millis(50),
            0,
            &clock,
        );

        let has_cycle = trace_path.iter().any(|n| n == &local || n == "remote-peer");
        let exceeds_hops = hop_count.saturating_add(1) > u32::from(max_hops);

        if has_cycle || exceeds_hops {
            let err = res.expect_err("case must fail closed");
            assert_eq!(err.code, NgcErrorCode::FailedPrecondition, "case {case}");
        } else {
            let out = res.expect("valid transition must succeed");
            assert_eq!(out.hop_count, hop_count + 1);
            assert_eq!(
                out.trace_path.last().map(String::as_str),
                Some(local.as_str())
            );
        }
    }
}

#[test]
fn property_error_clamping_utf8_boundaries_and_secret_redaction() {
    // spec: FED-010, INV-15, NGC-061
    let redactor = Redactor::new();
    let secret = "sec-canary-9988776655";
    redactor.register_secret(&SecretString::from_slice(secret));

    let glyphs = ['a', 'é', '中', '🦀', ' '];
    let mut seed = 0xdead_beef_9001_u64;
    for _ in 0..64 {
        let len = (next_u64(&mut seed) % 450) as usize;
        let mut msg = String::new();
        msg.push_str("https://192.168.1.42:8443/fail ");
        msg.push_str(secret);
        msg.push(' ');
        for _ in 0..len {
            let g = glyphs[(next_u64(&mut seed) as usize) % glyphs.len()];
            msg.push(g);
        }
        let sanitized = sanitize_ngc_error(
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg),
            &redactor,
            Some("https://192.168.1.42:8443"),
        );
        assert!(sanitized.message().chars().count() <= MAX_ERROR_MESSAGE_CHARS);
        assert!(!sanitized.message().contains(secret));
        assert!(!sanitized.message().contains("192.168.1.42"));
    }
}
