#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gap_core::clock::ManualClock;

use super::{
    EnvVault, ExternalKmsBackend, ExternalKmsVault, FileVault, KeychainBackend, OsKeychainVault,
    REDACTED_TOKEN, RedactingVault, Redactor, RotatingVault, SecretBytes, SecretString, Vault,
    VaultError, contains_builtin_secret_pattern, read_secret_file_strict,
    segment_starts_or_embeds_jose_header,
};

struct MockKeychain(BTreeMap<(String, String), String>);

impl KeychainBackend for MockKeychain {
    fn lookup(&self, service: &str, account: &str) -> Result<SecretString, VaultError> {
        self.0
            .get(&(service.to_owned(), account.to_owned()))
            .map(|v| SecretString::from_slice(v))
            .ok_or_else(|| VaultError::NotFound {
                key: account.to_owned(),
            })
    }
}

struct CountingKms {
    calls: AtomicUsize,
    current: std::sync::Mutex<String>,
}

impl ExternalKmsBackend for CountingKms {
    fn fetch_external(&self, secret_path: &str) -> Result<SecretBytes, VaultError> {
        if secret_path != "kms/branch-billing" {
            return Err(VaultError::NotFound {
                key: secret_path.to_owned(),
            });
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        let val = self.current.lock().expect("unpoisoned").clone();
        Ok(SecretBytes::new(val.into_bytes()))
    }
}

// spec: SEC-040, SEC-041, INV-15
#[test]
fn sec_040_041_secret_containers_mask_formatting_and_redact_vault_errors() {
    let s = SecretString::from_slice("super-secret-value-12345");
    let b = SecretBytes::new(b"binary-secret-999".to_vec());

    assert_eq!(format!("{s:?}"), REDACTED_TOKEN);
    assert_eq!(format!("{s}"), REDACTED_TOKEN);
    assert_eq!(format!("{b:?}"), REDACTED_TOKEN);
    assert_eq!(format!("{b}"), REDACTED_TOKEN);
    assert!(!format!("{s:?}").contains("super-secret"));
    assert!(s.ct_equals("super-secret-value-12345"));
    assert!(!s.ct_equals("wrong"));
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// spec: SEC-040
#[cfg(unix)]
#[test]
fn sec_040_file_vault_enforces_0600_and_rotates_via_rotating_vault_without_restart() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("gap-sec-vault-test");
    let secret_path = dir.path().join("billing_api_key");
    fs::write(&secret_path, "v1-secret\n").expect("write v1");

    // 0644 must be rejected cleanly.
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let fv = FileVault::new(dir.path());
    assert!(matches!(
        fv.get_secret("billing_api_key"),
        Err(VaultError::InsecurePermissions { mode: 0o644, .. })
    ));

    // 0600 succeeds cleanly.
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let clock = Arc::new(ManualClock::new(1_730_000_000_000));
    let rotating = RotatingVault::new(Arc::new(fv), clock.clone(), 5_000);
    assert_eq!(
        rotating
            .get_secret("billing_api_key")
            .expect("get v1")
            .expose_secret(),
        "v1-secret"
    );

    // Simulate external secret rotation on disk and advance clock beyond TTL.
    fs::write(&secret_path, "v2-rotated-secret\n").expect("write v2");
    clock.advance(Duration::from_secs(6));
    assert_eq!(
        rotating
            .get_secret("billing_api_key")
            .expect("get v2 without restart")
            .expose_secret(),
        "v2-rotated-secret"
    );
}

// spec: SEC-040
#[test]
fn sec_040_env_keychain_and_external_kms_vault_providers_work_with_hot_rotation() {
    let mut vars = BTreeMap::new();
    vars.insert(
        "GAP_SECRET_CRM_TOKEN".to_owned(),
        "crm-tok-alpha".to_owned(),
    );
    let env = EnvVault::from_map("GAP_SECRET_", vars);
    assert_eq!(
        env.get_secret("crm.token")
            .expect("env secret")
            .expose_secret(),
        "crm-tok-alpha"
    );

    let mut kc_entries = BTreeMap::new();
    kc_entries.insert(
        ("gap-gateway".to_owned(), "shop_pat".to_owned()),
        "kc-secret-beta".to_owned(),
    );
    let kc = OsKeychainVault::new("gap-gateway", Arc::new(MockKeychain(kc_entries)));
    assert_eq!(
        kc.get_secret("shop_pat")
            .expect("kc secret")
            .expose_secret(),
        "kc-secret-beta"
    );

    let kms = Arc::new(CountingKms {
        calls: AtomicUsize::new(0),
        current: std::sync::Mutex::new("kms-v1".to_owned()),
    });
    let kms_vault = Arc::new(ExternalKmsVault::new(kms.clone()));
    let clock = Arc::new(ManualClock::new(1_730_000_000_000));
    let rotating = RotatingVault::new(kms_vault, clock.clone(), 60_000);

    assert_eq!(
        rotating
            .get_secret("kms/branch-billing")
            .expect("v1")
            .expose_secret(),
        "kms-v1"
    );
    assert_eq!(
        rotating
            .get_secret("kms/branch-billing")
            .expect("cached v1")
            .expose_secret(),
        "kms-v1"
    );
    assert_eq!(kms.calls.load(Ordering::Relaxed), 1);

    *kms.current.lock().expect("unpoisoned") = "kms-v2".to_owned();
    rotating.invalidate_key("kms/branch-billing");
    assert_eq!(
        rotating
            .get_secret("kms/branch-billing")
            .expect("rotated v2")
            .expose_secret(),
        "kms-v2"
    );
    assert_eq!(kms.calls.load(Ordering::Relaxed), 2);
}

// spec: SEC-040, SEC-041, INV-15
// ADR-034
#[test]
fn sec_040_041_redacting_vault_registers_loaded_and_rotated_secrets_for_exact_scrubbing() {
    let redactor = Arc::new(Redactor::new());

    // 1. Default trait helper `Vault::get_secret_redacted` registers exact value automatically.
    let mut vars = BTreeMap::new();
    vars.insert(
        "GAP_SECRET_ERP_CRED".to_owned(),
        "opaque-erp-cred-without-prefix-9911".to_owned(),
    );
    let env = EnvVault::from_map("GAP_SECRET_", vars);
    let loaded = env
        .get_secret_redacted("erp.cred", &redactor)
        .expect("load erp cred");
    assert_eq!(
        loaded.expose_secret(),
        "opaque-erp-cred-without-prefix-9911"
    );
    assert_eq!(
        redactor.redact_error_message("failed with opaque-erp-cred-without-prefix-9911"),
        "failed with ***"
    );

    // 2. `RedactingVault` wrapping `RotatingVault` registers both initial and rotated secrets.
    let kms = Arc::new(CountingKms {
        calls: AtomicUsize::new(0),
        current: std::sync::Mutex::new("opaque-kms-v1-alpha\n".to_owned()),
    });
    let clock = Arc::new(ManualClock::new(1_730_000_000_000));
    let rotating = Arc::new(RotatingVault::new(
        Arc::new(ExternalKmsVault::new(kms.clone())),
        clock.clone(),
        10_000,
    ));
    let rv = RedactingVault::new(rotating.clone(), redactor.clone());

    let b1 = rv
        .get_secret_bytes("kms/branch-billing")
        .expect("get bytes v1");
    assert_eq!(b1.expose_secret(), b"opaque-kms-v1-alpha\n");
    assert_eq!(
        rv.redactor().redact_log("leaked opaque-kms-v1-alpha here"),
        "leaked *** here"
    );

    *kms.current.lock().expect("unpoisoned") = "opaque-kms-v2-beta".to_owned();
    rotating.invalidate_key("kms/branch-billing");
    let s2 = rv.get_secret("kms/branch-billing").expect("get rotated v2");
    assert_eq!(s2.expose_secret(), "opaque-kms-v2-beta");

    let combined = rv
        .redactor()
        .redact_log("old=opaque-kms-v1-alpha new=opaque-kms-v2-beta");
    assert!(!combined.contains("opaque-kms-v1-alpha"));
    assert!(!combined.contains("opaque-kms-v2-beta"));
}

// spec: SEC-041, SEC-042, INV-15, TM-18
// ADR-034
#[test]
fn sec_041_042_redactor_scrubs_all_adr_034_patterns_and_enricher_input() {
    let redactor = Redactor::new();
    let registered = SecretString::from_slice("CANARY_CUSTOM_SECRET_XYZ_9988");
    redactor.register_secret(&registered);
    // Substrings of `***` are ignored so exact scrubbing stays idempotent.
    redactor.register_secret(&SecretString::from_slice("*"));
    redactor.register_secret(&SecretString::from_slice("**"));
    redactor.register_secret(&SecretString::from_slice("***"));

    // 1. PEM private-key blocks (upper, lower, hyphenated, PGP, unclosed) vs public key/cert.
    for (label, raw, canary) in [
        (
            "pem_pkcs8",
            "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG\n-----END PRIVATE KEY-----",
            "MIIBVQIBADANBgkqhkiG",
        ),
        (
            "pem_rsa_lower",
            "-----begin rsa private key-----\nMIIEowIBAAK\n-----end rsa private key-----",
            "MIIEowIBAAK",
        ),
        (
            "pem_pgp",
            "pre -----BEGIN PGP PRIVATE KEY BLOCK-----\nmQENBFtest\n-----END PGP PRIVATE KEY BLOCK----- post",
            "mQENBFtest",
        ),
        (
            "pem_age",
            "-----BEGIN AGE-SECRET-KEY-----\nAGE-SECRET-KEY-1TEST\n-----END AGE-SECRET-KEY-----",
            "AGE-SECRET-KEY-1TEST",
        ),
        (
            "pem_unclosed",
            "agent:-----BEGIN PRIVATE KEY-----unclosed_body_99",
            "unclosed_body_99",
        ),
    ] {
        let out = redactor.redact_text(raw);
        assert!(!out.contains(canary), "{label}: leaked in `{out}`");
        assert!(contains_builtin_secret_pattern(raw), "{label}: missed");
        assert_eq!(redactor.redact_text(&out), out, "{label}: not idempotent");
    }
    let pub_pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----";
    assert_eq!(redactor.redact_text(pub_pem), pub_pem);
    let cert_pem = "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----";
    assert_eq!(redactor.redact_text(cert_pem), cert_pem);

    // 2. Whole `Authorization` and `Proxy-Authorization` header values + JSON form.
    for (raw, expected) in [
        ("Authorization: Basic dXNlcjpwYXNz", "Authorization: ***"),
        (
            "Authorization: Bearer topsecret_bearer_token_abc123\nHost: api.example.com",
            "Authorization: ***\nHost: api.example.com",
        ),
        (
            "Authorization: Digest username=\"Mufasa\", realm=\"r\", response=\"deadbeef\"\r\nX-Id: 1",
            "Authorization: ***\r\nX-Id: 1",
        ),
        (
            "Proxy-Authorization: AWS4-HMAC-SHA256 Credential=AKIA123, Signature=abcdef",
            "Proxy-Authorization: ***",
        ),
        (
            "{\"Authorization\": \"Bearer tok123\", \"ok\": true}",
            "{\"Authorization\": \"***\", \"ok\": true}",
        ),
        (
            "\"authorization\" : \"super-secret-value-123\"",
            "\"authorization\" : \"***\"",
        ),
    ] {
        let out = redactor.redact_text(raw);
        assert_eq!(out, expected, "raw=`{raw}`");
        assert_eq!(redactor.redact_text(&out), out, "not idempotent: `{out}`");
    }

    // 3. Standalone `Bearer <token68>` (all whitespace/control separators, quoted, partial `***`).
    for (raw, expected) in [
        ("Bearer supersecret123", "Bearer ***"),
        ("req-Bearer\tsecret_tab_token", "req-Bearer\t***"),
        ("req-Bearer\x0Bsecret_vtab_token", "req-Bearer\x0B***"),
        ("req-Bearer\x0Csecret_ff_token", "req-Bearer\x0C***"),
        (
            "req-Bearer\u{00A0}secret_nbsp_token",
            "req-Bearer\u{00A0}***",
        ),
        ("Bearer\nmysecret", "Bearer\n***"),
        ("Bearer \"tok1 tok2\"", "Bearer \"***\""),
        ("Bearer 'tok1 tok2'", "Bearer '***'"),
        ("Bearer ***mysecret123", "Bearer ***"),
        (
            "transport failed with Bearer secret!",
            "transport failed with Bearer ***!",
        ),
        ("Bearer ***", "Bearer ***"),
        ("Bearer \"***\"", "Bearer \"***\""),
    ] {
        let out = redactor.redact_text(raw);
        assert_eq!(out, expected, "raw=`{raw}`");
        assert_eq!(redactor.redact_text(&out), out, "not idempotent: `{out}`");
    }

    // 4. Compact JWS / JWE tokens (3-part JWS, `e30`, ws-prefixed, padded, 5-part & `dir` JWE).
    for (label, raw, canary) in [
        (
            "jws_std",
            "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.sigpart987",
            "sigpart987",
        ),
        (
            "jwt_e30",
            "req-eyJhbGciOiJIUzI1NiJ9.e30.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        (
            "jwt_ws_ih",
            "req-IHsiYWxnIjoiSFMyNTYifQ.IHsiaWQiOjF9.sig_ws_ih_canary",
            "sig_ws_ih_canary",
        ),
        (
            "jwt_prefixed_padded",
            "v1_eyJ0eXAiOiJKV1QifQ==.eyJzdWIiOiIxIn0.c2ln",
            "c2ln",
        ),
        (
            "jwe_dir",
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv1234.cipher1234.tag1234",
            "cipher1234",
        ),
        (
            "jwe_5part",
            "eyJhbGciOiJSU0EtT0FFUCJ9.encKey123.iv1234.cipher1234.tag1234",
            "encKey123",
        ),
    ] {
        let out = redactor.redact_text(raw);
        assert!(!out.contains(canary), "{label}: leaked in `{out}`");
        assert!(contains_builtin_secret_pattern(raw), "{label}: missed");
        assert_eq!(redactor.redact_text(&out), out, "{label}: not idempotent");
    }

    // 5. All 14 known cloud / API token prefixes (`ADR-034`).
    for token in [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdef1234567890",
        "github_pat_11AAAAAA00000000000000_BBBB",
        "gho_1234567890abcdef",
        "ghu_1234567890abcdef",
        "sk-proj_1234567890abcdef1234",
        "sk_live_1234567890abcdef",
        "xoxb-123456789012-abcdef",
        "xoxa-123456789012-abcdef",
        "xoxp-123456789012-abcdef",
        "xoxr-123456789012-abcdef",
        "xoxs-123456789012-abcdef",
        "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt",
    ] {
        let msg = format!("upstream rejected {token}.");
        let out = redactor.redact_text(&msg);
        assert_eq!(out, "upstream rejected ***.", "prefix token `{token}`");
        assert!(contains_builtin_secret_pattern(&msg));
    }

    // 6. URL userinfo (`scheme://user:pass@host`).
    assert_eq!(
        redactor.redact_text("https://alice:hunter2@db.internal:5432/prod"),
        "https://***@db.internal:5432/prod"
    );
    assert_eq!(
        redactor.redact_text("https://***:hunter2@db.internal/x"),
        "https://***@db.internal/x"
    );
    assert_eq!(
        redactor.redact_text("https://***@db.internal/x"),
        "https://***@db.internal/x"
    );

    // 7. Sensitive keys in `k=v`, `k: v`, JSON `"k":"v"`, query strings, and `Cookie`/`Set-Cookie`.
    for (raw, expected) in [
        (
            "client_secret=\"raw_client_sec_00\"",
            "client_secret=\"***\"",
        ),
        ("password=hunter2 user=alice", "password=*** user=alice"),
        ("x-api-key: raw_key_val, ok=1", "x-api-key: ***, ok=1"),
        (
            "https://api.example.com/v1?api_key=secret123&page=2#top",
            "https://api.example.com/v1?api_key=***&page=2#top",
        ),
        ("token=Bearer raw_tok_99 next=ok", "token=*** next=ok"),
        (
            "Cookie: sid=abc123; csrf=xyz789\nHost: example.com",
            "Cookie: ***\nHost: example.com",
        ),
        (
            "Set-Cookie: sid=abc123; Path=/; HttpOnly\r\nContent-Type: text/plain",
            "Set-Cookie: ***\r\nContent-Type: text/plain",
        ),
        (
            "{\"secret_key\": \"abc\", \"other\": \"keep\"}",
            "{\"secret_key\": \"***\", \"other\": \"keep\"}",
        ),
    ] {
        let out = redactor.redact_text(raw);
        assert_eq!(out, expected, "raw=`{raw}`");
        assert_eq!(redactor.redact_text(&out), out, "not idempotent: `{out}`");
    }

    // 8. Exact registered secret, trace/metric maps, and UTF-8-safe Enricher cap (`SEC-042`).
    let custom_out = redactor.redact_log("custom=CANARY_CUSTOM_SECRET_XYZ_9988");
    assert_eq!(custom_out, "custom=***");

    let map = BTreeMap::from([
        (
            "http.request.header.authorization".to_owned(),
            "raw".to_owned(),
        ),
        ("branch".to_owned(), "shop".to_owned()),
        ("detail".to_owned(), "AKIAIOSFODNN7EXAMPLE".to_owned()),
    ]);
    let attrs = redactor.redact_trace_attributes(&map);
    assert_eq!(attrs["http.request.header.authorization"], REDACTED_TOKEN);
    assert_eq!(attrs["branch"], "shop");
    assert_eq!(attrs["detail"], REDACTED_TOKEN);
    assert_eq!(redactor.redact_metric_labels(&map), attrs);

    let utf8_input = format!("café_prefix_{}_tail", "AKIAIOSFODNN7EXAMPLE");
    let capped = redactor.sanitize_enricher_input(&utf8_input, 10);
    assert!(capped.len() <= 10);
    assert!(!capped.contains("AKIA"));
}

// spec: INV-02, SEC-041, REC-005, FED-008
// ADR-034
#[test]
fn sec_041_inv_02_redactor_jose_and_pattern_scans_are_linear_time() {
    let redactor = Redactor::new();

    for seg in [
        "ICAgICAgIHsKICAiYWxnIjogIkhTMjU2Igp9",
        "CwkgIHsiYWxnIjoiSFMyNTYifQ==",
        "DQwgeyJhbGciOiJIUzI1NiJ9",
    ] {
        assert!(
            segment_starts_or_embeds_jose_header(seg),
            "expected JOSE header detection for `{seg}`"
        );
    }

    let padded_jwt = "CwkgIHsiYWxnIjoiSFMyNTYifQ==.eyJzdWIiOiIxIn0.sig_padded_ws";
    assert!(!redactor.redact_log(padded_jwt).contains("sig_padded_ws"));
    assert!(redactor.contains_secret_pattern(padded_jwt));

    // Pathological repeated whitespace / prefix inputs stay O(n).
    let spaces_only = format!("{}.bb.cc", "ICAg".repeat(4_000));
    assert!(!segment_starts_or_embeds_jose_header(&spaces_only));
    assert_eq!(redactor.redact_log(&spaces_only), spaces_only);

    let ws_plus_bad = format!("{}e31B.bb.cc", "ICAg".repeat(4_000));
    assert!(!segment_starts_or_embeds_jose_header(&ws_plus_bad));
    assert_eq!(redactor.redact_log(&ws_plus_bad), ws_plus_bad);
    assert!(!segment_starts_or_embeds_jose_header("wqAAAA.bb.cc"));

    let jwt = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ.c2lnbmF0dXJlMTIz";
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    for raw in [
        format!("{}{jwt}", "A".repeat(70)),
        format!("{}{jwt}", "A".repeat(20_000)),
        format!("{hex64}req01{jwt}"),
    ] {
        let scrubbed = redactor.redact_log(&raw);
        assert!(!scrubbed.contains("c2lnbmF0dXJlMTIz"));
        assert!(!redactor.contains_secret_pattern(&scrubbed));
    }

    let repeated_eyj = "eyJ".repeat(4_000);
    assert_eq!(redactor.redact_log(&repeated_eyj), repeated_eyj);
    assert!(!redactor.contains_secret_pattern(&repeated_eyj));
}

// spec: SEC-041, REC-005, REC-007, INV-15
// ADR-034
#[test]
fn inv_15_redactor_is_idempotent_across_adr_034_patterns_and_seeded_fuzz() {
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::from_slice("VAULT_CANARY_ALPHA_77"));
    redactor.register_secret(&SecretString::from_slice("VAULT_CANARY"));

    let explicit_edge_cases = [
        "Bearer password=\"mysecret\"",
        "Bearer token=secret_val",
        "token=Bearer secret_val",
        "token=Bearer\nsecret_val",
        "https://password:secret@host/path?api_key=abc&x=1",
        "https://authorization:secret@host/path",
        "\"password\":\"foo\\\\\" \"token\":\"bar\\\"baz\"",
        "\"password\":\"escaped_utf8_\\é_secret\"",
        "password=\"unclosed_quote\ntoken=second_secret",
        "Authorization: \"quoted\" trailing_secret",
        "Bearer \"unclosed_bearer\nBearer second_bearer",
        "token=***secret",
        "\"token\": \"***secret\"",
        "Bearer ***secret",
        "https://***:secret@host",
        "-----BEGIN PRIVATE KEY-----\nAuthorization: x\n-----END PRIVATE KEY-----",
        "secret://alice:pass@db.internal/app",
        "VAULT_CANARY_ALPHA_77 and VAULT_CANARY",
    ];
    for input in explicit_edge_cases {
        let once = redactor.redact_text(input);
        let twice = redactor.redact_text(&once);
        assert_eq!(once, twice, "non-idempotent on explicit input `{input}`");
        assert!(!redactor.contains_secret_pattern(&once));
    }

    // Deterministic xorshift64 seeded property test over 2,000 adversarial fragment combinations.
    let fragments = [
        "Authorization: ",
        "Proxy-Authorization: ",
        "Cookie: ",
        "Set-Cookie: ",
        "Bearer ",
        "bearer\t",
        "Bearer\u{00A0}",
        "token=",
        "password:",
        "\"api_key\" : ",
        "\"authorization\": ",
        "secret=",
        "***",
        "***secret",
        "\"secret_val\"",
        "'single_val'",
        "\"unclosed",
        "\\\"escaped\\\"",
        "\\é",
        "https://u:p@h.local/x?token=s&k=1",
        "https://***@h.local/",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123",
        "eyJhbGciOiJkaXIifQ..iv12.ct12.tag12",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-live-1234567890abcdef",
        "ghp_1234567890abcdef1234",
        "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----tail",
        "VAULT_CANARY_ALPHA_77",
        " ",
        "\n",
        "\r\n",
        "; ",
        ", ",
        "&",
        "=",
        ":",
        "\"",
        "'",
        "\\",
        "café",
        "ok_word",
    ];

    let mut state: u64 = 0x5EED_0340_A1B2_C3D4;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for case in 0..2_000 {
        let len = (next_u64() as usize % 8) + 1;
        let mut s = String::new();
        for _ in 0..len {
            let idx = next_u64() as usize % fragments.len();
            s.push_str(fragments[idx]);
        }
        let once = redactor.redact_text(&s);
        let twice = redactor.redact_text(&once);
        assert_eq!(
            once, twice,
            "seeded case {case} was not idempotent:\n  in:    {s:?}\n  once:  {once:?}\n  twice: {twice:?}"
        );
    }
}

// spec: SEC-041, INV-15
#[test]
fn inv_15_redactor_runs_builtin_patterns_before_exact_secrets_preventing_partial_survival() {
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::from_slice("123456"));

    let input = "sk-123456abcdef9876543210";
    let redacted = redactor.redact_text(input);
    assert_eq!(
        redacted, REDACTED_TOKEN,
        "built-in `sk-` pattern must consume the entire token before exact replacement of `123456`"
    );
    assert!(!redacted.contains("abcdef9876543210"));
    assert_eq!(redactor.redact_text(&redacted), redacted);

    // `TextRedactor` trait delegation matches `redact_log`.
    let via_trait = (&redactor as &dyn gap_core::telemetry::TextRedactor).redact_text(input);
    assert_eq!(via_trait, REDACTED_TOKEN);
}

// spec: SEC-040, TM-18
#[cfg(unix)]
#[test]
fn sec_040_read_secret_file_strict_enforces_0600_and_rejects_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir =
        std::env::temp_dir().join(format!("gap-sec-strict-secret-file-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let good_path = dir.join("good.secret");
    fs::write(&good_path, "opaque-secret-value\n").expect("write good");
    fs::set_permissions(&good_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let loaded = read_secret_file_strict(&good_path).expect("0600 file must load");
    assert_eq!(loaded.expose_secret(), "opaque-secret-value");

    let wide_path = dir.join("wide.secret");
    fs::write(&wide_path, "too-permissive-secret\n").expect("write wide");
    fs::set_permissions(&wide_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let wide_err = read_secret_file_strict(&wide_path).expect_err("0644 file must be rejected");
    assert!(matches!(
        wide_err,
        VaultError::InsecurePermissions { mode: 0o644, .. }
    ));

    let link_path = dir.join("link.secret");
    symlink(&good_path, &link_path).expect("create symlink");
    let link_err = read_secret_file_strict(&link_path).expect_err("symlink must be rejected");
    assert!(matches!(link_err, VaultError::InvalidKey { .. }));

    let _ = fs::remove_dir_all(&dir);
}

// spec: SEC-041, INV-15
#[test]
fn sec_041_redact_json_registered_secrets_scrubs_secrets_without_distorting_benign_data() {
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::from_slice("vault_secret_alpha"));
    redactor.register_secret(&SecretString::from_slice("vault_secret_alpha_extended"));

    let mut payload = serde_json::json!({
        "rows": [
            {
                "note": "upstream leaked vault_secret_alpha_extended and vault_secret_alpha",
                "benign": "Bearer not-a-secret display token=friendly",
                "count": 42,
                "active": true
            }
        ]
    });
    redactor.redact_json_registered_secrets(&mut payload);
    let note = payload["rows"][0]["note"].as_str().expect("string");
    assert!(!note.contains("vault_secret_alpha"));
    assert_eq!(note, "upstream leaked *** and ***");
    assert_eq!(
        payload["rows"][0]["benign"].as_str(),
        Some("Bearer not-a-secret display token=friendly")
    );
}

fn naive_leftmost_longest_replace(input: &str, patterns: &[&str], replacement: &str) -> String {
    let non_empty: Vec<&str> = patterns.iter().copied().filter(|p| !p.is_empty()).collect();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    while pos < input.len() {
        let mut best_len = 0_usize;
        for &pat in &non_empty {
            if input[pos..].starts_with(pat) && pat.len() > best_len {
                best_len = pat.len();
            }
        }
        if best_len > 0 {
            out.push_str(replacement);
            pos += best_len;
        } else {
            let ch = input[pos..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            pos += ch.len_utf8();
        }
    }
    out
}

// spec: OPT-008, SEC-041, SEC-042, INV-02, INV-15
#[test]
fn opt_008_automaton_leftmost_longest_utf8_csr_fallback_and_debug_safety() {
    use super::CompiledSecretAutomaton;
    use std::borrow::Cow;

    // Empty automaton borrows input with zero allocation.
    let empty = CompiledSecretAutomaton::empty();
    assert!(empty.is_empty());
    assert!(matches!(
        empty.replace_all_cow("clean log line", REDACTED_TOKEN),
        Cow::Borrowed("clean log line")
    ));

    // Overlapping, shifted-start, prefix, EOF-continuation, and UTF-8 multibyte cases.
    let cases: &[(&[&str], &str, &str)] = &[
        (&["ab", "bc"], "abc", "***c"),
        (&["abc", "bcdef"], "abcdef", "***def"),
        (&["a", "abcd", "bc"], "abcx", "******x"),
        (&["a", "abcd", "c"], "abc", "***b***"),
        (&["xab", "a", "abcd"], "xabcy", "***cy"),
        (&["xaz", "a", "abcd"], "xabcd", "x***"),
        (&["aa", "a"], "aaa", "******"),
        (&["a", "ab", "b"], "ab", "***"),
        (
            &["café_secret", "café_secret_订单", "bí_mật_🔒"],
            "msg café_secret_订单 and café_secret and bí_mật_🔒!",
            "msg *** and *** and ***!",
        ),
    ];
    for &(patterns, input, expected) in cases {
        let ac = CompiledSecretAutomaton::try_build(patterns.iter().copied())
            .expect("automaton compiles");
        assert!(ac.is_dense_dfa(), "small automaton should use dense DFA");
        let got = ac.replace_all_cow(input, REDACTED_TOKEN);
        let ref_out = naive_leftmost_longest_replace(input, patterns, REDACTED_TOKEN);
        assert_eq!(
            got.as_ref(),
            expected,
            "patterns={patterns:?} input={input:?}"
        );
        assert_eq!(got.as_ref(), ref_out.as_str());
        if patterns[0].len() >= 4 {
            assert!(
                !format!("{ac:?}").contains(patterns[0]),
                "Debug must never expose secret pattern text"
            );
        }
    }

    // Zero-allocation borrow on miss even when patterns are loaded.
    let ac = CompiledSecretAutomaton::try_build(["alpha_secret", "beta_secret"])
        .expect("automaton compiles");
    assert!(matches!(
        ac.replace_all_cow("ordinary non-matching payload 12345", REDACTED_TOKEN),
        Cow::Borrowed(_)
    ));

    // Seeded xorshift64 differential fuzz against naive leftmost-longest reference (500 cases).
    let alphabet = ["a", "b", "c", "x", "é"];
    let patterns = ["a", "ab", "abc", "bc", "bcd", "xab", "abcd", "aé", "éa"];
    let ac_fuzz = CompiledSecretAutomaton::try_build(patterns).expect("fuzz automaton builds");
    let mut state: u64 = 0x0008_F055_1234_5678;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for case in 0..500 {
        let len = (next_u64() as usize % 24) + 1;
        let mut s = String::new();
        for _ in 0..len {
            s.push_str(alphabet[next_u64() as usize % alphabet.len()]);
        }
        let got = ac_fuzz.replace_all_cow(&s, REDACTED_TOKEN);
        let expected = naive_leftmost_longest_replace(&s, &patterns, REDACTED_TOKEN);
        assert_eq!(got.as_ref(), expected.as_str(), "case {case}: input={s:?}");
    }

    // Force CSR NFA fallback path (`state_count * num_classes > 2_097_152`).
    let mut many_owned = Vec::with_capacity(820);
    for i in 0..820 {
        let mut s = format!("csr_{i:03}_");
        for k in 0..28_u8 {
            s.push((b'!' + ((i as u8).wrapping_mul(7).wrapping_add(k)) % 90) as char);
        }
        many_owned.push(s);
    }
    let ac_csr = CompiledSecretAutomaton::try_build(many_owned.iter().map(String::as_str))
        .expect("CSR automaton builds");
    assert!(
        !ac_csr.is_dense_dfa(),
        "large automaton should stay on compact flat CSR arrays"
    );
    let probe = format!(
        "prefix {} middle {} suffix",
        many_owned[17], many_owned[255]
    );
    assert_eq!(
        ac_csr.replace_all_cow(&probe, REDACTED_TOKEN).as_ref(),
        "prefix *** middle *** suffix"
    );
    assert!(matches!(
        ac_csr.replace_all_cow("clean text without secrets", REDACTED_TOKEN),
        Cow::Borrowed(_)
    ));
}

// spec: OPT-008, SEC-041, INV-15
#[test]
fn opt_008_redactor_automaton_scalar_parity_retrigger_eviction_and_concurrency() {
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::from_slice(""));
    redactor.register_secret(&SecretString::from_slice("**"));
    redactor.register_secret(&SecretString::from_slice("123456"));
    redactor.register_secret(&SecretString::from_slice("XX"));
    redactor.register_secret(&SecretString::from_slice("vault_secret_alpha"));
    redactor.register_secret(&SecretString::from_slice("vault_secret_alpha_extended"));
    redactor.register_secret(&SecretString::from_slice("p@ss\nw\"rd"));
    redactor.register_secret(&SecretString::from_slice("bí_mật_🔒"));

    let samples = [
        "",
        "completely clean text with no tokens or secrets",
        "sk-123456abcdef9876543210",
        "my_XXBearer supersecret",
        "a=vault_secret_alpha_extended b=vault_secret_alpha c=bí_mật_🔒",
        "raw=p@ss\nw\"rd enc=p%40ss%0Aw%22rd lower=p%40ss%0aw%22rd json=p@ss\\nw\\\"rd",
        "Authorization: Bearer tok123\nX-Note: vault_secret_alpha",
        "https://alice:hunter2@db.internal/x?api_key=abc&note=bí_mật_🔒",
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.sigpart987",
        "-----BEGIN PRIVATE KEY-----\nMIIBVQ\n-----END PRIVATE KEY-----",
    ];
    for sample in samples {
        let fast = redactor.redact_text(sample);
        let base = redactor.redact_text_scalar_baseline(sample);
        assert_eq!(fast, base, "parity mismatch for {sample:?}");
        assert_eq!(redactor.redact_with_automaton_enabled(sample, true), fast);
        assert_eq!(redactor.redact_with_automaton_enabled(sample, false), base);
        assert_eq!(
            redactor.redact_text(&fast),
            fast,
            "idempotency failed on {sample:?}"
        );
    }
    assert_eq!(
        redactor.redact_text("my_XXBearer supersecret"),
        "my_***Bearer ***"
    );

    // Concurrent register + scan smoke test (lock-free scan against cloned Arc).
    let shared = Arc::new(Redactor::new());
    shared.register_secret(&SecretString::from_slice("initial_canary_99"));
    let mut handles = Vec::new();
    for t in 0..4 {
        let r = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || {
            for i in 0..32 {
                let s = format!("thread_{t}_secret_{i}");
                r.register_secret(&SecretString::from_slice(&s));
                let out = r.redact_text(&format!("leak initial_canary_99 and {s}"));
                assert!(!out.contains("initial_canary_99"));
                assert!(!out.contains(&s));
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // 4096 FIFO eviction: registering 4100 simple secrets evicts the oldest 4 entries while
    // retaining the latest 4096 entries in both automaton and scalar baseline.
    let bounded = Redactor::new();
    for i in 0..4100 {
        let s = format!("evict_{i:04}");
        bounded.register_secret(&SecretString::from_slice(&s));
    }
    assert_eq!(bounded.redact_text("evict_0000"), "evict_0000");
    assert_eq!(bounded.redact_text("evict_0003"), "evict_0003");
    assert_eq!(bounded.redact_text("evict_0004"), REDACTED_TOKEN);
    assert_eq!(bounded.redact_text("evict_4099"), REDACTED_TOKEN);
    assert_eq!(
        bounded.redact_text("evict_0000 evict_0004 evict_4099"),
        bounded.redact_text_scalar_baseline("evict_0000 evict_0004 evict_4099")
    );
}

// spec: OPT-008, SEC-041, INV-15
// ADR-034
#[test]
fn opt_008_prefix2_dense_1000_and_zero_alloc_builtin_fast_paths() {
    use super::CompiledSecretAutomaton;
    use super::redactor::{contains_builtin_secret_pattern, scrub_builtin_patterns_cow};
    use std::borrow::Cow;

    // 1. 1,000 realistic vault secrets compile into the single-load dense DFA (<= 2_097_152 cells).
    let secrets: Vec<String> = (0..1_000)
        .map(|i| {
            format!(
                "m21vault_{i:04}_{:012x}",
                (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF
            )
        })
        .collect();
    let ac = CompiledSecretAutomaton::try_build(secrets.iter().map(String::as_str))
        .expect("1,000-secret automaton builds");
    assert!(
        ac.is_dense_dfa(),
        "1,000-secret vault automaton must compile to dense DFA"
    );
    let hit_payload = format!("ok {} middle {} tail", secrets[0], secrets[999]);
    assert_eq!(
        ac.replace_all_cow(&hit_payload, REDACTED_TOKEN).as_ref(),
        "ok *** middle *** tail"
    );
    assert!(matches!(
        ac.replace_all_cow(
            "metric=queue_depth item_summary completed m21v",
            REDACTED_TOKEN
        ),
        Cow::Borrowed(_)
    ));

    // 2. `prefix2_mask` handles trailing 1-byte miss, pair miss/hit, and `min_pattern_len == 1`.
    let ac_len2 = CompiledSecretAutomaton::try_build(["ab", "cd"]).expect("builds");
    assert!(matches!(
        ac_len2.replace_all_cow("xxa", REDACTED_TOKEN),
        Cow::Borrowed("xxa")
    ));
    assert_eq!(
        ac_len2.replace_all_cow("xabxcdx", REDACTED_TOKEN).as_ref(),
        "x***x***x"
    );
    let ac_len1 = CompiledSecretAutomaton::try_build(["z", "ab"]).expect("builds");
    assert_eq!(
        ac_len1.replace_all_cow("xxz", REDACTED_TOKEN).as_ref(),
        "xx***"
    );

    // 3. Zero-allocation `Cow::Borrowed` fast-paths on benign inputs hitting every hint bit.
    let benign_inputs = [
        "service=gateway region=us-east-1 op=orders_list status=ok latency_ms=12",
        "uuid=123e4567-e89b-12d3-a456-426614174000 flag-beta",
        "https://example.com/v1/graphql?page=2&limit=10",
        "version.1.2.3 and note.a.b",
        "task sk status=ok gh_note=1 AK_flag=0 xo_val=2",
        "bearer_enabled=true bearing=north",
        "token=",
        "token=***",
        "token=\"\"",
        "Bearer ***",
        "Bearer \"\"",
        "https://***@example.com/api",
    ];
    for input in benign_inputs {
        assert!(
            matches!(scrub_builtin_patterns_cow(input), Cow::Borrowed(_)),
            "expected zero-alloc Cow::Borrowed for benign input {input:?}"
        );
        assert!(!contains_builtin_secret_pattern(input));
    }

    // 4. Tricky ADR-034 edge cases preserve exact redaction semantics.
    let redactor = Redactor::new();
    redactor.register_secret(&SecretString::from_slice("123456"));
    let expected_cases = [
        (
            r#"{"x-goog-api-key":"AIzaSyD-1234567890abcdef"}"#,
            r#"{"x-goog-api-key":"***"}"#,
        ),
        (r#"\"password\":\"foo\\\"bar\""#, r#"\"password\":\"***\""#),
        (r#""password" = "abc""#, r#""password" = "***""#),
        ("Authorization: Bearer tok_secret_123", "Authorization: ***"),
        (
            "proxy-authorization: Basic dXNlcjpwYXNz",
            "proxy-authorization: ***",
        ),
        ("Bearer \"quoted_tok_123\"", "Bearer \"***\""),
        (
            "------BEGIN PRIVATE KEY-----\nMIIBVQ\n-----END PRIVATE KEY-----",
            "-***",
        ),
        ("secret=\"pass\"word=1", "secret=\"***\"word=1"),
        ("token=a_token=b", "token=***"),
        ("token=\"x\"password=y", "token=\"***\"password=***"),
        ("token=***secret", "token=***"),
        ("token=*** token=secret", "token=*** token=***"),
        ("my_token=val", "my_token=***"),
        (
            "foo=bar==.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "foo=bar==.***",
        ),
        (
            "foo===.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "foo===.***",
        ),
        ("foo===.eyJzdWIiOiIxIn0.sig", "foo===.eyJzdWIiOiIxIn0.sig"),
        ("CwkgIHsiYWxnIjoiSFMyNTYifQ==.eyJzdWIiOiIxIn0.sig", "***"),
        ("sk-123456abcdef9876543210", "***"),
        ("https://alice:hunter2@host/p?k=1", "https://***@host/p?k=1"),
    ];
    for (input, expected) in expected_cases {
        let got = redactor.redact_text(input);
        assert_eq!(got, expected, "input={input:?}");
        assert_eq!(
            got,
            redactor.redact_text_scalar_baseline(input),
            "parity for {input:?}"
        );
    }
}

// spec: OPT-008
// spec: INV-15
#[test]
fn opt_008_swar_automaton_1_2_3_and_many_first_bytes_and_hints_zero_fn() {
    use super::CompiledSecretAutomaton;
    use std::borrow::Cow;

    // 1. SWAR rare-first-byte path for 1, 2, 3 distinct first bytes + >3 fallback.
    let ac1 = CompiledSecretAutomaton::try_build(["m21secret_one"]).expect("builds");
    assert_eq!(
        ac1.replace_all_cow("clean 0123456789abcdef m21secret_one tail!", REDACTED_TOKEN)
            .as_ref(),
        "clean 0123456789abcdef *** tail!"
    );
    assert!(matches!(
        ac1.replace_all_cow("no match here m21x tail1", REDACTED_TOKEN),
        Cow::Borrowed(_)
    ));

    // Single-byte pattern across chunk boundary + tail < 8 bytes.
    let ac1_len1 = CompiledSecretAutomaton::try_build(["Q"]).expect("builds");
    assert_eq!(
        ac1_len1
            .replace_all_cow("01234567Q9abQ", REDACTED_TOKEN)
            .as_ref(),
        "01234567***9ab***"
    );

    let ac2 = CompiledSecretAutomaton::try_build(["alpha_tok", "beta_tok", "a"]).expect("builds");
    assert_eq!(
        ac2.replace_all_cow("zzzzzzzz beta_tok xxx", REDACTED_TOKEN)
            .as_ref(),
        "zzzzzzzz *** xxx"
    );
    let ac2_len2 = CompiledSecretAutomaton::try_build(["aa", "bb"]).expect("builds");
    assert!(matches!(
        ac2_len2.replace_all_cow("xxxxxxxa", REDACTED_TOKEN),
        Cow::Borrowed(_)
    ));

    let ac3 = CompiledSecretAutomaton::try_build(["alpha", "beta", "bí_mật_🔒"]).expect("builds");
    assert_eq!(
        ac3.replace_all_cow("prefix_0123456789 beta bí_mật_🔒 end", REDACTED_TOKEN)
            .as_ref(),
        "prefix_0123456789 *** *** end"
    );

    let ac5 = CompiledSecretAutomaton::try_build(["aa", "bb", "cc", "dd", "ee"]).expect("builds");
    assert_eq!(
        ac5.replace_all_cow("0123456789 ee zz aa", REDACTED_TOKEN)
            .as_ref(),
        "0123456789 *** zz ***"
    );

    // 2. Zero false negatives across all 14 TOKEN_PREFIXES, all 20 SENSITIVE_KEY_NAMES, PEM,
    // hyphenated non-PEM text, Bearer, URL userinfo, and compact JWS/JWE.
    let redactor = Redactor::new();
    let token_samples = [
        "AKIAIOSFODNN7EXAMPLE123",
        "ASIAIOSFODNN7EXAMPLE123",
        "ghp_1234567890abcdef1234",
        "github_pat_1234567890abcdef1234",
        "gho_1234567890abcdef1234",
        "ghu_1234567890abcdef1234",
        "sk-1234567890abcdef1234",
        "sk_1234567890abcdef1234",
        "xoxb-1234567890abcdef12",
        "xoxa-1234567890abcdef12",
        "xoxp-1234567890abcdef12",
        "xoxr-1234567890abcdef12",
        "xoxs-1234567890abcdef12",
        "AIzaSyD1234567890abcdef123456",
    ];
    for tok in token_samples {
        let input = format!("prefix_padding_01234567 {tok} tail");
        let fast = redactor.redact_text(&input);
        let base = redactor.redact_text_scalar_baseline(&input);
        assert_eq!(fast, base, "token prefix parity mismatch for {tok}");
        assert!(!fast.contains(tok), "token prefix leaked: {tok}");
    }

    let key_names = [
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "x-goog-api-key",
        "x-api-key",
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer_token",
        "client_secret",
        "private_key",
        "secret_key",
        "password",
        "passwd",
        "secret",
        "token",
    ];
    for key in key_names {
        let eq_in = format!("region=us-east-1 {key}=supersecret_val ok");
        let col_in = format!("service=api {key}: supersecret_val\n");
        for input in [eq_in, col_in] {
            let fast = redactor.redact_text(&input);
            let base = redactor.redact_text_scalar_baseline(&input);
            assert_eq!(fast, base, "key parity mismatch for {input:?}");
            assert!(!fast.contains("supersecret_val"), "key leaked: {input:?}");
        }
    }

    let structural_samples = [
        "service=gateway region=us-east-1 bucket=alpha-beta op=orders_list",
        "-----BEGIN PRIVATE KEY-----\nMIIBVQ\n-----END PRIVATE KEY-----",
        "note Bearer tok_xyz_987654 end",
        "https://alice:hunter2@db.internal:5432/app?ok=1",
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.sigpart987",
    ];
    for input in structural_samples {
        assert_eq!(
            redactor.redact_text(input),
            redactor.redact_text_scalar_baseline(input),
            "structural parity mismatch for {input:?}"
        );
    }
}
