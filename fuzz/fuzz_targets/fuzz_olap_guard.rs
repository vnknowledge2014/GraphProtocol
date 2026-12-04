//! Fuzz target for OLAP unconditional DDL/DML SQL ban, identifier validation, and partition-key / insert guards
//! (`DATA-001`..`DATA-006`, `ADR-039`, `INV-09`, `INV-15`).
#![no_main]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::time::Duration;

use gap_ngc_olap::{
    OlapColumnSpec, OlapConfig, OlapScalarType, OlapTableSpec, compile_append_insert,
    compile_read_query, enforce_unconditional_sql_ban, validate_olap_ident,
};
use gap_ngc_sdk::connector::CallScope;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use tokio::time::Instant;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let _ = enforce_unconditional_sql_ban(raw, false);
    let _ = enforce_unconditional_sql_ban(raw, true);
    let _ = validate_olap_ident(raw, "table");

    let table = OlapTableSpec {
        name: "events".to_owned(),
        database: None,
        tenant_column: "tenant_id".to_owned(),
        global_small_lookup: false,
        partition_keys: vec!["event_date".to_owned()],
        columns: vec![
            OlapColumnSpec::new("tenant_id", OlapScalarType::String),
            OlapColumnSpec::new("event_date", OlapScalarType::Date),
            OlapColumnSpec::new("event_id", OlapScalarType::String),
        ],
        description: None,
    };
    let mut cfg = OlapConfig::new("olap-fuzz", "https://ch.internal:8443", vec![table]);
    cfg.read_only = false;
    cfg.allow_append_insert = true;
    cfg.writable_tables.insert("events".to_owned());

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "tenant-fuzz".to_owned();

    if let Ok(where_val) = serde_json::from_str::<Value>(raw) {
        let _ = compile_read_query(&cfg, "events", Some(&where_val), None, Some(10), &scope);
        let _ = compile_append_insert(&cfg, "events", std::slice::from_ref(&where_val), &scope);
    }
});
