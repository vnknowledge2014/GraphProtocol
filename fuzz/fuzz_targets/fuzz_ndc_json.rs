//! Fuzz target for NDC v0.2 `/capabilities` + `/schema` JSON decoding and tenant-scoped query compiler
//! (`NDC-001`..`NDC-008`, `INV-09`, `INV-15`).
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

use gap_ngc_ndc::{
    NdcCapabilitiesResponse, NdcConfig, NdcSchemaResponse, build_ndc_schema,
    compile_single_query, sanitize_message, validate_ndc_capabilities,
};
use gap_ngc_sdk::connector::CallScope;
use gap_proto::ngc::v1::QueryRequest;
use gap_sec::vault::Redactor;
use libfuzzer_sys::fuzz_target;
use serde_json::Map;
use tokio::time::Instant;

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let redactor = Redactor::new();
    let _ = sanitize_message(raw, &redactor, Some("https://ndc.internal"));

    if let Ok(caps) = serde_json::from_str::<NdcCapabilitiesResponse>(raw) {
        let _ = validate_ndc_capabilities(&caps);
    }

    if let Ok(schema_resp) = serde_json::from_str::<NdcSchemaResponse>(raw) {
        let cfg = NdcConfig::new("ndc-fuzz", "https://ndc.internal");
        let caps_json = r#"{"version":"0.2.0","capabilities":{"query":{"variables":{}}}}"#;
        if let Ok(caps) = serde_json::from_str::<NdcCapabilitiesResponse>(caps_json)
            && let Ok(schema) = build_ndc_schema(&cfg, caps, schema_resp)
        {
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            scope.tenant_id = "tenant-fuzz".to_owned();
            let req = QueryRequest {
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            };
            let _ = compile_single_query(&schema, &cfg, &req, &Map::new(), &scope);
        }
    }
});
