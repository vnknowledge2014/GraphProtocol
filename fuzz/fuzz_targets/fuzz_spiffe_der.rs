//! Fuzz target for X.509 DER certificate and SPIFFE SAN URI extraction
//! (`FED-008`, `SEC-001`, `ADR-033`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_net::spiffe::{
    extract_cert_identity_from_der, extract_san_uris_from_der, extract_spiffe_ids_from_der,
    is_valid_spiffe_uri,
};
use libfuzzer_sys::fuzz_target;

const MAX_DER_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_DER_BYTES {
        return;
    }

    let _ = extract_cert_identity_from_der(data);
    let _ = extract_san_uris_from_der(data);
    if let Ok(ids) = extract_spiffe_ids_from_der(data) {
        for id in &ids {
            if !is_valid_spiffe_uri(id) {
                std::process::abort();
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = is_valid_spiffe_uri(text);
    }
});
