//! Fuzz target for SurrealDB 3.x identifier validator, cursor decoder, and parameterized query compiler
//! (`DATA-007`..`DATA-011`, `INV-09`, `INV-15`).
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

use gap_ngc_sdk::connector::CallScope;
use gap_ngc_surreal::{
    SurrealConfig, SurrealFieldType, SurrealQuery, SurrealSchema, SurrealTable, decode_cursor,
    validate_surreal_ident,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};
use tokio::time::Instant;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let _ = validate_surreal_ident(raw, "table");
    let _ = decode_cursor("list_person", "args_hash", "tenant-fuzz", raw, &[0x5A_u8; 32]);

    let mut schema = SurrealSchema::new();
    schema.insert_table(
        SurrealTable::document("person")
            .with_schemafull(true)
            .with_field("name", SurrealFieldType::String, false),
    );
    let mut cfg = SurrealConfig::new("surreal-fuzz", "https://surreal.internal:8000", "ns", "db");
    cfg.read_only = false;
    cfg.allowed_tables.insert("person".to_owned());

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "tenant-fuzz".to_owned();

    let _ = SurrealQuery::compile_get_by_id(
        &cfg,
        &schema,
        "person",
        Value::String(raw.to_owned()),
        &[],
        &scope,
    );
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) {
        let _ = SurrealQuery::compile_mutation(&cfg, &schema, "create_person", &map, &scope);
    } else {
        let mut map = Map::new();
        map.insert("name".to_owned(), Value::String(raw.to_owned()));
        let _ = SurrealQuery::compile_mutation(&cfg, &schema, "create_person", &map, &scope);
    }
});
