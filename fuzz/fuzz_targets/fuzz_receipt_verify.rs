//! Fuzz target for W3C VC execution receipt verifier and RFC 8785 JCS canonicalizer
//! (`REC-001`, `REC-010`, `SEC-090`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_sec::audit::jcs::to_rfc8785_jcs;
use gap_sec::audit::receipt::{ReceiptVerifyOptions, verify_execution_receipt_json};
use gap_sec::authn::json::JsonValue;
use gap_sec::crypto::Ed25519SigningKey;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(parsed) = JsonValue::parse(raw)
        && let Ok(jcs1) = to_rfc8785_jcs(&parsed)
        && let Ok(reparsed) = JsonValue::parse(&jcs1)
        && let Ok(jcs2) = to_rfc8785_jcs(&reparsed)
        && jcs1 != jcs2
    {
        std::process::abort();
    }

    if let Ok(sk) = Ed25519SigningKey::from_seed([0x11_u8; 32])
        && let Ok(vk) = sk.verifying_key()
    {
        let _ = verify_execution_receipt_json(raw, &vk, &ReceiptVerifyOptions::default());
    }
});
