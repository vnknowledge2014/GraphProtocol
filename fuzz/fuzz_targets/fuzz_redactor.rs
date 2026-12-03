//! Fuzz target for `gap_sec::vault::Redactor` (`SEC-041`, `SEC-042`, `ADR-034`, `INV-15`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use gap_sec::vault::{REDACTED_TOKEN, Redactor, SecretString};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_BYTES: usize = 32 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let (maybe_secret, payload) = match text.split_once('\0') {
        Some((sec, rest)) => (Some(sec), rest),
        None => (None, text),
    };

    // 1. Pattern-only redaction must be idempotent on all UTF-8 inputs.
    let pattern_only = Redactor::new();
    let pat_once = pattern_only.redact_text(payload);
    let pat_twice = pattern_only.redact_text(&pat_once);
    if pat_once != pat_twice {
        std::process::abort();
    }

    // 2. Registered secrets that cannot overlap the `REDACTED_TOKEN` (`"***"`) or `[REDACTED]`
    //    delimiters must be completely removed and yield an idempotent fixed point (`KI-M8-06`).
    if let Some(sec) = maybe_secret
        && !sec.is_empty()
        && !REDACTED_TOKEN.contains(sec)
        && !sec.contains('*')
        && !sec.contains('[')
        && !sec.contains(']')
    {
        let redactor = Redactor::new();
        redactor.register_secret(&SecretString::from_slice(sec));

        let once = redactor.redact_text(payload);
        let twice = redactor.redact_text(&once);
        if once != twice || once.contains(sec) {
            std::process::abort();
        }

        let err_once = redactor.redact_error_message(payload);
        let err_twice = redactor.redact_error_message(&err_once);
        if err_once != err_twice || err_once.contains(sec) {
            std::process::abort();
        }
    }

    // 3. Arbitrary registered secrets (including `[` / `]`) must never panic or hang.
    let any_redactor = Redactor::new();
    if let Some(sec) = maybe_secret {
        any_redactor.register_secret(&SecretString::from_slice(sec));
    }
    let _ = any_redactor.redact_text(payload);
    let _ = any_redactor.redact_error_message(payload);
    let _ = any_redactor.sanitize_enricher_input(payload, 8_192);
});
