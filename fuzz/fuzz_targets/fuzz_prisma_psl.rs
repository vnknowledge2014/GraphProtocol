//! Fuzz target for Prisma PSL schema extractor and Apollo Federation v2 Supergraph SDL importer
//! (`GQLX-004`..`GQLX-007`, `SEC-082`, `INV-15`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_ingest::{
    ExtractLimits, PrismaExtractOptions, extract_prisma_from_str, import_apollo_supergraph_sdl,
    inspect_federation_v2_sdl,
};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let limits = ExtractLimits::default();
    let opts = PrismaExtractOptions::default();
    let _ = extract_prisma_from_str("fuzz.prisma", raw, &limits, &opts);
    let _ = import_apollo_supergraph_sdl(raw, &limits);
    let _ = inspect_federation_v2_sdl(raw, &limits);
});
