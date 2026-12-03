//! Fuzz target for PostgreSQL DSN parser and `EgressPolicy` allow-rule / CIDR parser
//! (`VEC-002`, `VEC-008`, `SEC-075`, `INV-15`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_ngc_vector::transport::parse_pg_dsn;
use gap_sec::egress::{AllowRule, CidrBlock, EgressPolicy};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let _ = parse_pg_dsn(raw);
    let _ = AllowRule::parse(raw);
    let _ = CidrBlock::parse(raw);
    let _ = EgressPolicy::for_branch("https://api.example.com", false, &[raw.to_owned()]);
});
