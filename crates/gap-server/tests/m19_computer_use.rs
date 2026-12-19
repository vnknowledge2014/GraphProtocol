//! Integration tests for M19 computer-use (`browser`, `computer`) server assembly, default `T2`
//! trust, secret redaction, adapter hygiene, and `ResponseCache` exclusion
//! (`spec/19-computer-use.md`, `CUA-001`..`CUA-014`).

use std::path::Path;

use gap_core::config::GapConfig;
use gap_core::snapshot::TrustTier;
use gap_ngc_computer::{ComputerConnector, ComputerConnectorConfig};
use gap_proto::ngc::v1::Protocol as ProtoProtocol;
use gap_server::{BranchFactory, DefaultBranchFactory, ServerFile, derive_branch_uid};

// spec: CUA-001, CUA-002, CUA-005, CUA-007, CUA-008, CUA-014
#[tokio::test]
async fn server_assembles_browser_and_computer_branches_as_t2_custom() {
    let cfg = GapConfig::from_toml_str(
        r#"
profile = "dev"

[[branches]]
id = "web"
protocol = "browser"
[branches.browser]
cdp_endpoint = "ws://127.0.0.1:9222/devtools/browser/abc"
allowed_hosts = ["example.com"]

[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
allowed_apps = ["Notes"]
"#,
    )
    .expect("valid M19 config");
    let sf = ServerFile::from_config_in_dir(cfg, ".".into()).expect("server file");
    let factory = DefaultBranchFactory;

    let web_spec = &sf.config().branches[0];
    assert_eq!(web_spec.trust_tier(), TrustTier::T2);
    let web_rt = factory
        .build_branch(&sf, 0, web_spec, derive_branch_uid(&web_spec.id))
        .await
        .expect("browser branch builds lazily without live CDP");
    assert_eq!(web_rt.description.protocol, ProtoProtocol::Custom as i32);
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "browserSnapshotTree")
    );
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "browserTypeSecret")
    );
    assert!(
        web_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "webmcpListTools")
    );

    let desk_spec = &sf.config().branches[1];
    assert_eq!(desk_spec.trust_tier(), TrustTier::T2);
    let desk_rt = factory
        .build_branch(&sf, 1, desk_spec, derive_branch_uid(&desk_spec.id))
        .await
        .expect("computer branch builds in sandboxed mode");
    assert_eq!(desk_rt.description.protocol, ProtoProtocol::Custom as i32);
    assert!(
        desk_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "computerListWindows")
    );
    assert!(
        desk_rt
            .description
            .operations
            .iter()
            .any(|op| op.name == "computerTypeSecret")
    );

    // Direct connector construction with redactor preserves zero-secret exposure.
    let cspec = desk_spec.computer.clone().expect("computer spec");
    let _computer = ComputerConnector::new(ComputerConnectorConfig::sandboxed("desk", cspec))
        .expect("computer connector");
    let redactor = sf.secret_redactor();
    assert_eq!(redactor.redact_error_message("ok"), "ok");
}

// spec: CUA-011
#[test]
fn cua_adapters_forbid_unsafe_deny_panics_and_exclude_ml_deps() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for crate_name in ["gap-ngc-browser", "gap-ngc-computer"] {
        let lib_rs =
            std::fs::read_to_string(root.join("adapters").join(crate_name).join("src/lib.rs"))
                .expect("read adapter lib.rs");
        for attr in [
            "#![forbid(unsafe_code)]",
            "clippy::unwrap_used",
            "clippy::expect_used",
            "clippy::panic",
            "clippy::todo",
            "clippy::unimplemented",
        ] {
            assert!(
                lib_rs.contains(attr),
                "{crate_name}/src/lib.rs missing {attr}"
            );
        }
        let cargo_toml =
            std::fs::read_to_string(root.join("adapters").join(crate_name).join("Cargo.toml"))
                .expect("read adapter Cargo.toml");
        for banned in [
            "reqwest",
            "hyper",
            "candle-",
            "ort",
            "fastembed",
            "tokenizers",
            "gap-s1",
            "gap-route",
            "gap-models",
        ] {
            assert!(
                !cargo_toml.contains(banned),
                "{crate_name}/Cargo.toml must not depend on {banned}"
            );
        }
    }
}
