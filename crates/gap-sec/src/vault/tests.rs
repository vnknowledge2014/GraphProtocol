#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gap_core::clock::ManualClock;

use super::{
    EnvVault, ExternalKmsBackend, ExternalKmsVault, FileVault, KeychainBackend, OsKeychainVault,
    REDACTED_TOKEN, Redactor, RotatingVault, SecretBytes, SecretString, Vault, VaultError,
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

// spec: SEC-041, SEC-042, INV-15
#[test]
fn sec_041_042_redactor_scrubs_bearer_jwt_pem_cloud_keys_userinfo_and_enricher_input() {
    let redactor = Redactor::new();
    let registered = SecretString::from_slice("CANARY_CUSTOM_SECRET_XYZ_9988");
    redactor.register_secret(&registered);

    let sample = concat!(
        "log line Authorization: Bearer topsecret_bearer_token_abc123 ",
        "jwt=eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.sigpart987 ",
        "aws=AKIAIOSFODNN7EXAMPLE ",
        "gh=ghp_1234567890abcdef1234567890 ",
        "oai=sk-proj_1234567890abcdef1234 ",
        "url=https://alice:hunter2@db.internal:5432/prod ",
        "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG\n-----END PRIVATE KEY----- ",
        "client_secret=\"raw_client_sec_00\" ",
        "custom=CANARY_CUSTOM_SECRET_XYZ_9988"
    );

    let scrubbed = redactor.redact_log(sample);
    for leaked in [
        "topsecret_bearer_token_abc123",
        "eyJhbGciOiJFZERTQSJ9",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdef1234567890",
        "sk-proj_1234567890abcdef1234",
        "alice:hunter2",
        "MIIBVQIBADANBgkqhkiG",
        "raw_client_sec_00",
        "CANARY_CUSTOM_SECRET_XYZ_9988",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "leaked `{leaked}` in `{scrubbed}`"
        );
    }

    let capped = redactor.sanitize_enricher_input(sample, 48);
    assert!(capped.len() <= 48);
    assert!(!capped.contains("topsecret"));
}

// spec: REC-005, SEC-041, INV-15
#[test]
fn sec_041_redactor_scrubs_bearer_ws_controls_nbsp_and_e30_ws_jwts() {
    let redactor = Redactor::new();
    let cases = [
        (
            "bearer_tab",
            "req-Bearer\tsecret_tab_token",
            "secret_tab_token",
        ),
        (
            "bearer_vtab",
            "req-Bearer\x0Bsecret_vtab_token",
            "secret_vtab_token",
        ),
        (
            "bearer_ff",
            "req-Bearer\x0Csecret_ff_token",
            "secret_ff_token",
        ),
        (
            "bearer_nbsp",
            "req-Bearer\u{00A0}secret_nbsp_token",
            "secret_nbsp_token",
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
    ];

    for (label, raw, canary) in cases {
        let scrubbed = redactor.redact_log(raw);
        assert!(
            !scrubbed.contains(canary),
            "{label}: canary `{canary}` leaked in `{scrubbed}`"
        );
        assert!(redactor.contains_secret_pattern(raw), "{label}: raw missed");
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed still flagged: {scrubbed}"
        );
    }
}

// spec: INV-02, SEC-041, FED-008
#[test]
fn sec_041_inv_02_redactor_jose_whitespace_scan_is_linear_time_and_detects_padded_jwt() {
    use super::segment_starts_or_embeds_jose_header;

    let redactor = Redactor::new();

    // Padded whitespace-prefixed JWT and UTF-8 / control whitespace variants must be detected.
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
    let scrubbed = redactor.redact_log(padded_jwt);
    assert!(!scrubbed.contains("sig_padded_ws"));
    assert!(redactor.contains_secret_pattern(padded_jwt));

    // Pathological repeated whitespace / non-ASCII candidate inputs remain O(n).
    let spaces_only = format!("{}.bb.cc", "ICAg".repeat(4_000));
    assert!(!segment_starts_or_embeds_jose_header(&spaces_only));
    assert_eq!(redactor.redact_log(&spaces_only), spaces_only);

    let ws_plus_bad_utf8 = format!("{}e31B.bb.cc", "ICAg".repeat(4_000));
    assert!(!segment_starts_or_embeds_jose_header(&ws_plus_bad_utf8));
    assert_eq!(redactor.redact_log(&ws_plus_bad_utf8), ws_plus_bad_utf8);

    let non_ws_utf8 = "wqAAAA.bb.cc";
    assert!(!segment_starts_or_embeds_jose_header(non_ws_utf8));
}

// spec: REC-005, SEC-041, INV-15
#[test]
fn sec_041_redactor_scrubs_jwts_after_long_alnum_prefix_in_linear_time() {
    let redactor = Redactor::new();
    let jwt = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ.c2lnbmF0dXJlMTIz";
    let hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    for (label, raw) in [
        ("70_A_jwt", format!("{}{jwt}", "A".repeat(70))),
        ("20k_A_jwt", format!("{}{jwt}", "A".repeat(20_000))),
        ("hex64_ident_jwt", format!("{hex64}req01{jwt}")),
    ] {
        let scrubbed = redactor.redact_log(&raw);
        for canary in [
            "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ",
            "c2lnbmF0dXJlMTIz",
        ] {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in {scrubbed}"
            );
        }
        assert!(redactor.contains_secret_pattern(&raw));
        assert!(!redactor.contains_secret_pattern(&scrubbed));
    }

    let repeated_eyj = "eyJ".repeat(4_000);
    assert_eq!(redactor.redact_log(&repeated_eyj), repeated_eyj);
    assert!(!redactor.contains_secret_pattern(&repeated_eyj));
}

// spec: REC-005, REC-007, SEC-041, INV-15
#[test]
fn sec_041_redactor_scrubs_jwe_prefixed_padded_jwt_spaced_kv_quoted_bearer_and_lower_pem() {
    let redactor = Redactor::new();
    let cases = [
        (
            "dir_jwe",
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv1234.cipher1234.tag1234",
            &["eyJhbGciOiJkaXIi", "iv1234", "cipher1234", "tag1234"][..],
        ),
        (
            "five_seg_jwe_valid_b64",
            "eyJhbGciOiJSU0EtT0FFUCJ9.encKey12.iv1234.cipher1234.tag1234",
            &[
                "eyJhbGciOiJSU0EtT0FFUCJ9",
                "encKey12",
                "iv1234",
                "cipher1234",
                "tag1234",
            ],
        ),
        (
            "five_seg_jwe_9char",
            "eyJhbGciOiJSU0EtT0FFUCJ9.encKey123.iv1234.cipher1234.tag1234",
            &[
                "eyJhbGciOiJSU0EtT0FFUCJ9",
                "encKey123",
                "iv1234",
                "cipher1234",
                "tag1234",
            ],
        ),
        (
            "prefixed_padded_jwt",
            "v1_eyJ0eXAiOiJKV1QifQ==.eyJzdWIiOiIxIn0.c2ln",
            &["eyJ0eXAiOiJKV1QifQ==", "eyJzdWIiOiIxIn0", "c2ln"],
        ),
        (
            "json_kv_spaced_colon",
            "\"authorization\" : \"super-secret-value-123\"",
            &["super-secret-value-123"],
        ),
        (
            "quoted_bearer_space",
            "Bearer \"tok1 tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "lowercase_pem",
            "-----begin private key-----\nMIIBVQIBADAN\n-----end private key-----",
            &["begin private key", "MIIBVQIBADAN", "end private key"],
        ),
    ];

    for (label, raw, canaries) in cases {
        let scrubbed = redactor.redact_log(raw);
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: canary `{canary}` leaked in {scrubbed}"
            );
        }
        assert!(redactor.contains_secret_pattern(raw));
        assert!(!redactor.contains_secret_pattern(&scrubbed));
    }
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_http_auth_schemes_without_prose_false_positives() {
    let redactor = Redactor::new();

    let scheme_cases = [
        (
            "basic",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            "Authorization: ***",
            &["Basic", "dXNlcjpwYXNzd29yZA=="][..],
        ),
        (
            "token",
            "Authorization: Token tok_secret_value_123",
            "Authorization: ***",
            &["Token", "tok_secret_value_123"],
        ),
        (
            "apikey",
            "Authorization: ApiKey key_secret_value_123",
            "Authorization: ***",
            &["ApiKey", "key_secret_value_123"],
        ),
        (
            "negotiate",
            "Authorization: Negotiate YIIF_secret_kerberos",
            "Authorization: ***",
            &["Negotiate", "YIIF_secret_kerberos"],
        ),
        (
            "ntlm",
            "Authorization: NTLM TlRMTVNTUAADAAA=",
            "Authorization: ***",
            &["NTLM", "TlRMTVNTUAADAAA="],
        ),
        (
            "dpop",
            "Authorization: DPoP dpop_proof_secret",
            "Authorization: ***",
            &["DPoP", "dpop_proof_secret"],
        ),
        (
            "digest_multi_param",
            "Authorization: Digest username=\"alice\", realm=\"api\", nonce=\"abc123\"",
            "Authorization: ***",
            &["Digest", "alice", "abc123"],
        ),
        (
            "aws4_multi_param",
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIA_FAKE/20261202/us-east-1/s3/aws4_request, Signature=deadbeef",
            "Authorization: ***",
            &["AWS4-HMAC-SHA256", "deadbeef"],
        ),
        (
            "proxy_oauth_with_next_header",
            "Proxy-Authorization: OAuth oauth_token=\"secret_oauth_123\", X-Safe: \"ok\"",
            "Proxy-Authorization: ***, X-Safe: \"ok\"",
            &["OAuth", "secret_oauth_123"],
        ),
    ];

    for (label, raw, expected, canaries) in scheme_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        for canary in canaries {
            assert!(!scrubbed.contains(canary), "{label}: leaked `{canary}`");
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(redactor.contains_secret_pattern(raw), "{label}: raw missed");
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed flagged: {scrubbed}"
        );
    }

    assert_eq!(
        redactor.redact_log("Authorization: Basic secret_123\nX-Safe: ok"),
        "Authorization: ***\nX-Safe: ok"
    );

    for prose in [
        "authorization: failed for user",
        "authorization: required",
        "Proxy-Authorization: required for upstream call",
    ] {
        assert_eq!(redactor.redact_log(prose), prose);
        assert!(!redactor.contains_secret_pattern(prose));
    }
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_json_escaped_multi_param_custom_quoted_and_base64_padded_auth() {
    let redactor = Redactor::new();

    let exact_cases = [
        (
            "json_digest_escaped",
            r#"{"err":"Authorization: Digest username=\"alice\", realm=\"api\""}"#,
            r#"{"err":"Authorization: ***"}"#,
            &["Digest", "alice"][..],
        ),
        (
            "json_oauth_escaped",
            r#"{"err":"Authorization: OAuth oauth_token=\"secret_123\""}"#,
            r#"{"err":"Authorization: ***"}"#,
            &["OAuth", "secret_123"],
        ),
        (
            "raw_digest_single_quote",
            "Authorization: Digest username='alice', realm='api'",
            "Authorization: ***",
            &["Digest", "alice"],
        ),
        (
            "json_digest_three_bs",
            r#"{"err":"Authorization: Digest username=\\\"alice\\\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "json_digest_unclosed_escaped",
            r#"{"err":"Authorization: Digest username=\"alice","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "raw_oauth_unquoted_eq",
            "Authorization: OAuth oauth_token=secret_123",
            "Authorization: ***",
            &["OAuth", "secret_123"],
        ),
        (
            "raw_oauth_unquoted_eq2",
            "Authorization: OAuth oauth_token==secret_123",
            "Authorization: ***",
            &["OAuth", "secret_123"],
        ),
        (
            "raw_custom_scheme_dquote",
            "Authorization: CustomScheme \"secret_123\"",
            "Authorization: ***",
            &["CustomScheme", "secret_123"],
        ),
        (
            "raw_custom_scheme_squote",
            "Authorization: CustomScheme 'secret_123'",
            "Authorization: ***",
            &["CustomScheme", "secret_123"],
        ),
        (
            "json_custom_scheme_escaped",
            r#"{"err":"Authorization: CustomScheme \"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["CustomScheme", "secret_123"],
        ),
        (
            "proxy_custom_scheme_quoted",
            "Proxy-Authorization: CustomScheme \"secret_123\"",
            "Proxy-Authorization: ***",
            &["CustomScheme", "secret_123"],
        ),
        (
            "raw_token_quoted",
            "Authorization: Token \"secret_123\"",
            "Authorization: ***",
            &["Token", "secret_123"],
        ),
        (
            "json_basic_b64_eq_no_sib",
            r#"{"err":"Authorization: Basic dG9rZW4="}"#,
            r#"{"err":"Authorization: ***"}"#,
            &["Basic", "dG9rZW4="],
        ),
        (
            "json_basic_b64_eq_with_sib",
            r#"{"err":"Authorization: Basic dG9rZW4=","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Basic", "dG9rZW4="],
        ),
        (
            "json_token_b64_eq2_with_sib",
            r#"{"err":"Authorization: Token c2VjcmV0==","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Token", "c2VjcmV0=="],
        ),
        (
            "rails_token_kv_params",
            "Authorization: Token token=\"secret_123\", nonce=\"abc\"",
            "Authorization: ***",
            &["Token", "secret_123", "abc"],
        ),
        (
            "json_custom_multi_param_escaped",
            r#"{"err":"Authorization: CustomScheme token=\"secret_123\", nonce=\"abc\""}"#,
            r#"{"err":"Authorization: ***"}"#,
            &["CustomScheme", "secret_123", "abc"],
        ),
        (
            "json_custom_b64_eq_with_sib",
            r#"{"err":"Authorization: CustomScheme dG9rZW4=","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["CustomScheme", "dG9rZW4="],
        ),
        (
            "json_bearer_b64_eq2_with_sib",
            r#"{"err":"Authorization: Bearer c2VjcmV0==","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Bearer", "c2VjcmV0=="],
        ),
    ];

    for (label, raw, expected, canaries) in exact_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        for canary in canaries {
            assert!(!scrubbed.contains(canary), "{label}: leaked `{canary}`");
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(redactor.contains_secret_pattern(raw), "{label}: raw missed");
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed flagged: {scrubbed}"
        );
    }

    for unchanged in [
        "Authorization: ***",
        "Authorization: *** realm=foo",
        "authorization: failed for user",
        "Proxy-Authorization: denied",
        r#"{"err":"Authorization: ***"}"#,
    ] {
        assert_eq!(redactor.redact_log(unchanged), unchanged);
        assert!(!redactor.contains_secret_pattern(unchanged));
    }
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_unclosed_quotes_bws_backslashes_and_json_delimiters() {
    let redactor = Redactor::new();

    let exact_cases = [
        (
            "raw_unclosed_dquote_digest",
            "Authorization: Digest username=\"alice",
            "Authorization: ***",
            &["Digest", "alice"][..],
        ),
        (
            "raw_unclosed_squote_digest",
            "Authorization: Digest username='alice",
            "Authorization: ***",
            &["Digest", "alice"],
        ),
        (
            "json_unclosed_dquote_digest_sib",
            r#"{"err":"Authorization: Digest username=\"alice","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "raw_unclosed_dquote_crlf",
            "Authorization: Digest username=\"alice\r\nX-Safe: ok",
            "Authorization: ***\r\nX-Safe: ok",
            &["Digest", "alice"],
        ),
        (
            "bws_eq_digest_raw",
            "Authorization: Digest username = \"alice\"",
            "Authorization: ***",
            &["Digest", "alice"],
        ),
        (
            "bws_eq_digest_json",
            r#"{"err":"Authorization: Digest username = \"alice\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "bws_eq_custom_scheme",
            "Authorization: CustomScheme token = \"secret_123\"",
            "Authorization: ***",
            &["CustomScheme", "secret_123"],
        ),
        (
            "formatted_json_space_after_b64_eq",
            r#"{"err": "Authorization: Basic dG9rZW4= " , "pub": "ok"}"#,
            r#"{"err": "Authorization: *** " , "pub": "ok"}"#,
            &["Basic", "dG9rZW4="],
        ),
        (
            "empty_oauth_token_before_close",
            r#"{"err":"Authorization: OAuth oauth_token=","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["OAuth"],
        ),
        (
            "four_bs_json_digest",
            r#"{"err":"Authorization: Digest username=\"alice\\\\\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "seven_bs_json_digest",
            r#"{"err":"Authorization: Digest username=\"alice\\\\\\\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "json_unclosed_squote_digest_sib",
            r#"{"err":"Authorization: Digest username='alice","pub":"don't"}"#,
            r#"{"err":"Authorization: ***","pub":"don't"}"#,
            &["Digest", "alice"],
        ),
        (
            "proxy_unclosed_escaped_quote",
            r#"{"err":"Proxy-Authorization: CustomScheme \"secret_123","pub":"ok"}"#,
            r#"{"err":"Proxy-Authorization: ***","pub":"ok"}"#,
            &["CustomScheme", "secret_123"],
        ),
        (
            "custom_scheme_bws_unclosed",
            "Authorization: CustomScheme token = \"secret_123",
            "Authorization: ***",
            &["CustomScheme", "secret_123"],
        ),
        (
            "digest_two_bs_unclosed",
            r#"{"err":"Authorization: Digest username=\"alice\\","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "bearer_unclosed_raw",
            "Authorization: Bearer \"secret_123",
            "Authorization: ***",
            &["Bearer", "secret_123"],
        ),
        (
            "basic_unclosed_squote",
            "Authorization: Basic 'secret_123",
            "Authorization: ***",
            &["Basic", "secret_123"],
        ),
        (
            "token_kv_bws_escaped",
            r#"{"err":"Authorization: Token token = \"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Token", "secret_123"],
        ),
        (
            "oauth_kv_tab_eq",
            "Authorization: OAuth token\t=\t\"secret_123\"",
            "Authorization: ***",
            &["OAuth", "secret_123"],
        ),
        (
            "custom_scheme_unclosed_squote_json",
            r#"{"err":"Authorization: CustomScheme 'secret_123","pub":"don't"}"#,
            r#"{"err":"Authorization: ***","pub":"don't"}"#,
            &["CustomScheme", "secret_123"],
        ),
        (
            "digest_comma_after_bws_kv",
            "Authorization: Digest token = \"secret_123\", realm=\"api\"",
            "Authorization: ***",
            &["Digest", "secret_123", "realm"],
        ),
        (
            "digest_trailing_bs_json",
            r#"{"err":"Authorization: Digest \"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["Digest", "secret_123"],
        ),
    ];

    for (label, raw, expected, canaries) in exact_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        for canary in canaries {
            assert!(!scrubbed.contains(canary), "{label}: leaked `{canary}`");
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(redactor.contains_secret_pattern(raw), "{label}: raw missed");
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed flagged: {scrubbed}"
        );
    }

    for unchanged in [
        "authorization: failed for user",
        "Authorization: denied",
        "Authorization: *** realm=foo",
        "Proxy-Authorization: required for upstream call",
        r#"{"err":"Authorization: ***","pub":"ok"}"#,
    ] {
        assert_eq!(redactor.redact_log(unchanged), unchanged);
        assert_eq!(redactor.redact_text(unchanged), unchanged);
        assert!(!redactor.contains_secret_pattern(unchanged));
    }
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_pretty_json_scheme_kv_three_backslashes_nul_double_eq_and_idem() {
    let redactor = Redactor::new();

    let exact_cases = [
        (
            "pretty_lf_json_basic",
            "{\n  \"err\": \"Authorization: Basic dG9rZW4=\",\n  \"pub\": \"ok\"\n}",
            "{\n  \"err\": \"Authorization: ***\",\n  \"pub\": \"ok\"\n}",
            &["Basic", "dG9rZW4="][..],
        ),
        (
            "pretty_crlf_json_basic",
            "{\r\n  \"err\": \"Authorization: Basic dG9rZW4=\",\r\n  \"pub\": \"ok\"\r\n}",
            "{\r\n  \"err\": \"Authorization: ***\",\r\n  \"pub\": \"ok\"\r\n}",
            &["Basic", "dG9rZW4="],
        ),
        (
            "raw_crlf_http_headers",
            "Authorization: Bearer secret_crlf\r\nHost: api.example.com\r\n",
            "Authorization: ***\r\nHost: api.example.com\r\n",
            &["Bearer", "secret_crlf"],
        ),
        (
            "raw_bearer_kv_quoted",
            r#"Authorization: Bearer token="secret_123""#,
            "Authorization: ***",
            &["Bearer", "secret_123"],
        ),
        (
            "json_bearer_kv_quoted",
            r#"{"err": "Authorization: Bearer token=\"secret_123\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Bearer", "secret_123"],
        ),
        (
            "raw_basic_kv_quoted",
            r#"Authorization: Basic username="alice_123""#,
            "Authorization: ***",
            &["Basic", "alice_123"],
        ),
        (
            "json_basic_kv_quoted",
            r#"{"err": "Authorization: Basic username=\"alice_123\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Basic", "alice_123"],
        ),
        (
            "raw_apikey_kv_quoted",
            r#"Authorization: ApiKey key="secret_api_123""#,
            "Authorization: ***",
            &["ApiKey", "secret_api_123"],
        ),
        (
            "json_apikey_kv_quoted",
            r#"{"err": "Authorization: ApiKey key=\"secret_api_123\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["ApiKey", "secret_api_123"],
        ),
        (
            "json_bearer_after_supplemental_scrub_escaped_quote",
            r#"{"err": "Authorization: Bearer ***\"secret_from_suppl\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Bearer", "secret_from_suppl"],
        ),
        (
            "json_bearer_b64_single_eq_preserved",
            r#"{"err": "Authorization: Bearer dXNlcjpwYXNzMTI="}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Bearer", "dXNlcjpwYXNzMTI="],
        ),
        // Finding 2b: 3 consecutive backslashes `\\\"` in Digest and CustomScheme.
        (
            "json_digest_three_backslashes",
            r#"{"err": "Authorization: Digest username=\\\"alice\\\""}"#,
            r#"{"err": "Authorization: ***"}"#,
            &["Digest", "alice"],
        ),
        (
            "json_digest_three_backslashes_trailing_seven_backslashes_with_sibling",
            r#"{"err": "Authorization: Digest username=\\\"alice\\\\\\\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["Digest", "alice"],
        ),
        (
            "json_custom_scheme_three_backslashes_with_sibling",
            r#"{"err": "Authorization: CustomScheme \\\"secret_3bs\\\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["CustomScheme", "secret_3bs"],
        ),
        // Finding 3: Multi-word Authorization idempotency, `\0`-truncated headers, and `==`.
        (
            "bearer_multi_word_idem",
            "Authorization: Bearer secret_tok trailing_word",
            "Authorization: *** trailing_word",
            &["Bearer", "secret_tok"],
        ),
        (
            "custom_scheme_multi_word_idem",
            "Authorization: CustomScheme secret_tok trailing_word",
            "Authorization: *** trailing_word",
            &["CustomScheme", "secret_tok"],
        ),
        (
            "basic_multi_word_realm_idem",
            "Authorization: Basic dXNlcjpwYXNz realm=foo",
            "Authorization: *** realm=foo",
            &["Basic", "dXNlcjpwYXNz"],
        ),
        (
            "basic_b64_eq_multi_word_idem",
            "Authorization: Basic dXNlcjpwYXNzMTI= trailing_word",
            "Authorization: *** trailing_word",
            &["Basic", "dXNlcjpwYXNzMTI="],
        ),
        (
            "nul_truncated_quoted_custom_scheme",
            "Authorization: CustomScheme \"unclosed_secret_123\0Host: api.example.com",
            "Authorization: ***\0Host: api.example.com",
            &["CustomScheme", "unclosed_secret_123"],
        ),
        (
            "nul_truncated_unquoted_custom_scheme",
            "Authorization: CustomScheme secret_nul\0Host: api.example.com",
            "Authorization: ***\0Host: api.example.com",
            &["CustomScheme", "secret_nul"],
        ),
        (
            "json_custom_scheme_double_eq_quoted",
            r#"{"err": "Authorization: CustomScheme token == \"secret_eq\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["CustomScheme", "secret_eq"],
        ),
        (
            "raw_custom_scheme_double_eq_quoted",
            r#"Authorization: CustomScheme token == "secret_eq""#,
            "Authorization: ***",
            &["CustomScheme", "secret_eq"],
        ),
        (
            "raw_custom_scheme_double_eq_no_ws",
            r#"Authorization: CustomScheme token=="secret_eq""#,
            "Authorization: ***",
            &["CustomScheme", "secret_eq"],
        ),
        (
            "raw_bearer_double_eq_quoted",
            r#"Authorization: Bearer token == "secret_eq""#,
            "Authorization: ***",
            &["Bearer", "secret_eq"],
        ),
    ];

    for (label, raw, expected, canaries) in exact_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected redacted output");
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: redact_log leaked `{canary}` in `{scrubbed}`"
            );
        }
        assert_eq!(
            redactor.redact_text(&scrubbed),
            scrubbed,
            "{label}: redact_text must be idempotent on `{scrubbed}`"
        );
        assert!(
            redactor.contains_secret_pattern(raw),
            "{label}: contains_secret_pattern returned false"
        );
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: contains_secret_pattern should be false on `{scrubbed}`"
        );
    }

    // Already-redacted & normal English prose controls must remain unchanged and idempotent.
    for unchanged in [
        "Authorization: *** trailing_word",
        "Authorization: *** realm=foo",
        "Authorization: ***\0Host: api.example.com",
        r#"{"err": "Authorization: *** ", "msg": "ok"}"#,
        "authorization: failed for user",
        "Proxy-Authorization: required for upstream call",
    ] {
        assert_eq!(redactor.redact_log(unchanged), unchanged);
        assert_eq!(redactor.redact_text(unchanged), unchanged);
        assert!(!redactor.contains_secret_pattern(unchanged));
    }
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_trailing_space_json_and_standalone_escaped_bearer() {
    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    // Primary Reviewer Finding 1: trailing-space `Authorization: <Scheme> "` inside compact & pretty JSON.
    let trailing_space_json_cases = [
        (
            "trailing_space_bearer_compact",
            r#"{"err": "Authorization: Bearer "}"#,
            r#"{"err": "Authorization: *** "}"#,
            &["Bearer"][..],
        ),
        (
            "trailing_space_bearer_sibling",
            r#"{"err": "Authorization: Bearer ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["Bearer"],
        ),
        (
            "trailing_space_basic_sibling",
            r#"{"err": "Authorization: Basic ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["Basic"],
        ),
        (
            "trailing_space_custom_sibling",
            r#"{"err": "Authorization: CustomScheme ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["CustomScheme"],
        ),
        (
            "trailing_space_token_sibling",
            r#"{"err": "Authorization: Token ", "pub": "ok"}"#,
            r#"{"err": "Authorization: *** ", "pub": "ok"}"#,
            &["Token"],
        ),
        (
            "trailing_space_bearer_pretty",
            "{\n  \"err\": \"Authorization: Bearer \"\n}",
            "{\n  \"err\": \"Authorization: *** \"\n}",
            &["Bearer"],
        ),
    ];

    for (label, raw, expected, canaries) in trailing_space_json_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        assert!(
            JsonValue::parse(&scrubbed).is_ok(),
            "{label}: invalid JSON after redaction: {scrubbed}"
        );
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in `{scrubbed}`"
            );
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(
            redactor.contains_secret_pattern(raw),
            "{label}: raw pattern"
        );
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed still flagged: `{scrubbed}`"
        );
    }

    // Primary Reviewer Finding 2 + Secondary Reviewer Finding 1 (Part A): standalone Bearer in JSON.
    let standalone_bearer_cases = [
        (
            "standalone_bearer_json_escaped",
            r#"{"err": "Bearer \"secret_123\""}"#,
            r#"{"err": "Bearer ***"}"#,
            &["secret_123"][..],
        ),
        (
            "standalone_upstream_bearer_json_escaped",
            r#"{"err": "upstream Bearer \"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "standalone_upstream_bearer_three_bs_escaped",
            r#"{"err": "upstream Bearer \\\"secret_123\\\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "standalone_upstream_bearer_json_escaped_sibling",
            r#"{"err": "upstream Bearer \"secret_123\"", "pub": "ok"}"#,
            r#"{"err": "upstream Bearer ***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "standalone_upstream_bearer_kv_escaped",
            r#"{"err": "upstream Bearer token=\"secret_123\""}"#,
            r#"{"err": "upstream Bearer ***"}"#,
            &["secret_123"],
        ),
        (
            "standalone_bearer_after_redacted_escaped",
            r#"{"err": "Bearer ***\"secret_after\""}"#,
            r#"{"err": "Bearer ***"}"#,
            &["secret_after"],
        ),
        (
            "standalone_bearer_after_redacted_raw_quote",
            r#"Bearer ***"secret_after""#,
            "Bearer ***",
            &["secret_after"],
        ),
        (
            "standalone_bearer_after_redacted_eq",
            r#"Bearer *** = "secret_after""#,
            "Bearer ***",
            &["secret_after"],
        ),
        (
            "standalone_bearer_unclosed_single_quote_with_sibling_apostrophe",
            r#"{"err": "Bearer 'secret_123", "pub": "don't"}"#,
            r#"{"err": "Bearer ***", "pub": "don't"}"#,
            &["secret_123"],
        ),
        (
            "standalone_bearer_raw_unclosed_double_quote",
            "Bearer \"secret_unclosed",
            "Bearer ***",
            &["secret_unclosed"],
        ),
    ];

    for (label, raw, expected, canaries) in standalone_bearer_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        if raw.starts_with('{') {
            assert!(
                JsonValue::parse(&scrubbed).is_ok(),
                "{label}: invalid JSON after redaction: {scrubbed}"
            );
        }
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in `{scrubbed}`"
            );
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(
            redactor.contains_secret_pattern(raw),
            "{label}: raw pattern"
        );
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed still flagged: `{scrubbed}`"
        );
    }

    // Trailing-space standalone Bearer in JSON must remain valid JSON and unchanged (no secret).
    for unchanged in [
        r#"{"err": "Bearer "}"#,
        r#"{"err": "Bearer ", "pub": "ok"}"#,
        "{\n  \"err\": \"Bearer \"\n}",
        r#"{"err": "Bearer ***"}"#,
    ] {
        let scrubbed = redactor.redact_log(unchanged);
        assert_eq!(scrubbed, unchanged);
        assert!(JsonValue::parse(&scrubbed).is_ok());
        assert!(!redactor.contains_secret_pattern(unchanged));
    }

    // Preserved test contract (`tests.rs:358`).
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
}

// spec: SEC-041, SEC-042, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_json_escaped_kv_post_redacted_trailing_empty_and_single_quotes() {
    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let redacted_cases = [
        (
            "kv_token_json_escaped_compact",
            r#"{"err":"token=\"secret_123\""}"#,
            r#"{"err":"token=***"}"#,
            &["secret_123"][..],
        ),
        (
            "kv_password_json_escaped_compact",
            r#"{"err":"password=\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"password=***","pub":"ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_password_multiword_json_escaped",
            r#"{"err": "password=\"my secret pass\"", "pub": "ok"}"#,
            r#"{"err": "password=***", "pub": "ok"}"#,
            &["my secret pass", "my", "secret"],
        ),
        (
            "kv_api_key_json_escaped",
            r#"{"err": "api_key=\"sk_test_xyz\"", "pub": "ok"}"#,
            r#"{"err": "api_key=***", "pub": "ok"}"#,
            &["sk_test_xyz"],
        ),
        (
            "kv_secret_json_escaped",
            r#"{"err": "secret=\"top_secret\"", "pub": "ok"}"#,
            r#"{"err": "secret=***", "pub": "ok"}"#,
            &["top_secret"],
        ),
        (
            "kv_cookie_json_escaped",
            r#"{"err": "cookie=\"sid=abc\"", "pub": "ok"}"#,
            r#"{"err": "cookie=***", "pub": "ok"}"#,
            &["sid=abc", "abc"],
        ),
        (
            "kv_token_three_bs_json_escaped",
            r#"{"err": "token=\\\"secret_123\\\"", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_token_single_quote_json_escaped",
            r#"{"err": "token=\'secret_123\'", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_auth_quoted_multiword_json_escaped",
            r#"{"err": "Authorization: \"a_sec b_sec c_sec\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["a_sec", "b_sec", "c_sec"],
        ),
        (
            "kv_token_escaped_already_redacted",
            r#"{"err": "token=\"***\"", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &[],
        ),
        (
            "kv_nested_json_escaped_key_and_val",
            r#"{"err": "{\"token\": \"secret_123\", \"pub\": \"ok\"}"}"#,
            r#"{"err": "{\"token\": ***, \"pub\": \"ok\"}"}"#,
            &["secret_123"],
        ),
        (
            "kv_pretty_json_escaped",
            "{\n  \"err\": \"token=\\\"secret_123\\\"\",\n  \"pub\": \"ok\"\n}",
            "{\n  \"err\": \"token=***\",\n  \"pub\": \"ok\"\n}",
            &["secret_123"],
        ),
        (
            "kv_unclosed_json_escaped_double_quote",
            r#"{"err": "token=\"secret_123", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_post_redacted_escaped_quote",
            r#"{"err": "token=***\"secret_123\"", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_post_redacted_raw_quote",
            r#"token=***"secret_123""#,
            "token=***",
            &["secret_123"],
        ),
        (
            "kv_post_redacted_eq_quoted",
            r#"token=*** = "secret_123""#,
            "token=***",
            &["secret_123"],
        ),
        (
            "kv_post_redacted_suffix",
            "token=***secret_123",
            "token=***",
            &["secret_123"],
        ),
        (
            "kv_auth_post_redacted_escaped",
            r#"{"err": "Authorization: ***\"secret_123\"", "pub": "ok"}"#,
            r#"{"err": "Authorization: ***", "pub": "ok"}"#,
            &["secret_123"],
        ),
        (
            "kv_unclosed_single_quote_with_sibling_apostrophe",
            r#"{"err": "token='secret_123", "pub": "don't"}"#,
            r#"{"err": "token=***", "pub": "don't"}"#,
            &["secret_123"],
        ),
        (
            "kv_unclosed_single_quote_sibling",
            r#"{"err": "token='secret", "pub": "ok"}"#,
            r#"{"err": "token=***", "pub": "ok"}"#,
            &["secret"],
        ),
        (
            "kv_json_key_empty_val_preserved",
            r#"{"token": "", "pub": "ok"}"#,
            r#"{"token": "***", "pub": "ok"}"#,
            &[],
        ),
    ];

    for (label, raw, expected, canaries) in redacted_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        if raw.trim_start().starts_with('{') {
            assert!(
                JsonValue::parse(&scrubbed).is_ok(),
                "{label}: invalid JSON after redaction: {scrubbed}"
            );
        }
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in `{scrubbed}`"
            );
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(
            redactor.contains_secret_pattern(raw),
            "{label}: contains_secret_pattern(raw) returned false"
        );
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: contains_secret_pattern(scrubbed) returned true: `{scrubbed}`"
        );
    }

    // Trailing empty/space KV before closing JSON `"` and already-redacted KV strings must remain
    // valid JSON, unchanged, idempotent, and clean.
    for unchanged in [
        r#"{"err": "token=", "pub": "ok"}"#,
        r#"{"err": "token= ", "pub": "ok"}"#,
        r#"{"err": "token="}"#,
        r#"{"err": "password=", "pub": "ok"}"#,
        r#"{"err": "password: ", "pub": "ok"}"#,
        r#"{"err": "Authorization:", "pub": "ok"}"#,
        r#"{"err": "Authorization: ", "pub": "ok"}"#,
        r#"{"err": "Authorization: "}"#,
        "{\n  \"err\": \"token= \"\n}",
        r#"{"err": "token=***", "pub": "ok"}"#,
        r#"{"err": "token=*** trailing", "pub": "ok"}"#,
        r#"{"token": "***", "pub": "ok"}"#,
        "authorization: failed for user",
    ] {
        let scrubbed = redactor.redact_log(unchanged);
        assert_eq!(scrubbed, unchanged, "unexpected mutation on `{unchanged}`");
        if unchanged.trim_start().starts_with('{') {
            assert!(JsonValue::parse(&scrubbed).is_ok());
        }
        assert!(!redactor.contains_secret_pattern(unchanged));
    }

    // Preserved test contract (`tests.rs:358`).
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_multilevel_json_escaped_kv_auth_and_bearer_stars() {
    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let redacted_cases = [
        (
            "double_json_kv_spaced",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\\\", \\\"password\\\": \\\"my secret pass\\\", \\\"pub\\\": \\\"ok\\\"}\"}","pub":"ok"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***, \\\"password\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}","pub":"ok"}"#,
            &["secret_123", "my secret pass", "my", "secret"][..],
        ),
        (
            "double_json_kv_compact",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\":\\\"secret_123\\\",\\\"pub\\\":\\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\":***,\\\"pub\\\":\\\"ok\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_auth_bearer_kv",
            r#"{"err":"{\"upstream\":\"{\\\"Authorization\\\": \\\"Bearer secret_123\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"Authorization\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_standalone_quoted_bearer",
            r#"{"err":"{\"upstream\":\"{\\\"err\\\": \\\"Bearer \\\\\\\"secret_123\\\\\\\"\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"err\\\": \\\"Bearer ***\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_digest_auth_params",
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: Digest username=\\\\\\\"admin\\\\\\\", realm=\\\\\\\"api\\\\\\\"\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: ***\\\"}\"}"}"#,
            &["Digest", "admin"],
        ),
        (
            "double_json_inner_unquoted_kv",
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"token=secret_123\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"token=***\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_inner_auth_bearer",
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: Bearer secret_123\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: ***\\\"}\"}"}"#,
            &["secret_123"],
        ),
        (
            "triple_json_kv",
            r#"{"err":"{\"l1\":\"{\\\"l2\\\":\\\"{\\\\\\\"token\\\\\\\": \\\\\\\"secret_123\\\\\\\", \\\\\\\"password\\\\\\\": \\\\\\\"my secret pass\\\\\\\", \\\\\\\"pub\\\\\\\": \\\\\\\"ok\\\\\\\"}\\\"}\"}"}"#,
            r#"{"err":"{\"l1\":\"{\\\"l2\\\":\\\"{\\\\\\\"token\\\\\\\": ***, \\\\\\\"password\\\\\\\": ***, \\\\\\\"pub\\\\\\\": \\\\\\\"ok\\\\\\\"}\\\"}\"}"}"#,
            &["secret_123", "my secret pass", "my", "secret"],
        ),
        (
            "double_json_inner_escaped_quote",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"sec\\\\\\\"ret\\\", \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["sec", "ret"],
        ),
        (
            "double_json_trailing_literal_backslash",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"sec\\\\\\\\\\\" , \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": *** , \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
            &["sec"],
        ),
        (
            "double_json_unclosed_quote_preserves_outer",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\",\"pub\":\"ok\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***\",\"pub\":\"ok\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_unclosed_quote_trailing_bs",
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": \\\"secret_123\\\\\\\\\"}"}"#,
            r#"{"err":"{\"upstream\":\"{\\\"token\\\": ***\"}"}"#,
            &["secret_123"],
        ),
        (
            "double_json_single_quote_unclosed",
            r#"{"err":"{\"msg\":\"token=\\\'secret_123\"}","pub":"don't"}"#,
            r#"{"err":"{\"msg\":\"token=***\"}","pub":"don't"}"#,
            &["secret_123"],
        ),
        (
            "bearer_four_stars_prefix",
            "Bearer ****tok_123",
            "Bearer ***",
            &["tok_123", "****"],
        ),
    ];

    for (label, raw, expected, canaries) in redacted_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        if raw.trim_start().starts_with('{') {
            assert!(
                JsonValue::parse(&scrubbed).is_ok(),
                "{label}: invalid JSON after redaction: {scrubbed}"
            );
        }
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in `{scrubbed}`"
            );
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(
            redactor.contains_secret_pattern(raw),
            "{label}: contains_secret_pattern(raw) returned false"
        );
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: contains_secret_pattern(scrubbed) returned true: `{scrubbed}`"
        );
    }

    for unchanged in [
        r#"{"err": "{\"msg\": \"token=***\"}"}"#,
        r#"{"err": "{\"msg\": \"Bearer ***\"}"}"#,
        r#"{"err": "{\"upstream\":\"{\\\"token\\\": ***, \\\"pub\\\": \\\"ok\\\"}\"}"}"#,
        r#"{"err": "{\"upstream\":\"{\\\"msg\\\": \\\"Authorization: ***\\\"}\"}"}"#,
        "authorization: failed for user",
        "Authorization: denied by policy",
        "Authorization: required for endpoint",
        "proxy-authorization: disabled",
        "Bearer ***",
    ] {
        let scrubbed = redactor.redact_log(unchanged);
        assert_eq!(scrubbed, unchanged, "unexpected mutation on `{unchanged}`");
        if unchanged.trim_start().starts_with('{') {
            assert!(JsonValue::parse(&scrubbed).is_ok());
        }
        assert!(!redactor.contains_secret_pattern(unchanged));
    }

    // Preserved decisions
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
    assert_eq!(
        redactor.redact_log(r#"{"token": "", "pub": "ok"}"#),
        r#"{"token": "***", "pub": "ok"}"#
    );
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_multiparam_post_stars_nested_single_quotes_and_clean_nested_empty()
{
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    // 1. Finding 1: MULTI_PARAM_AUTH_SCHEMES with post-`***` suffixes scrub in one pass.
    let multiparam_cases = [
        (
            "digest_post_stars_escaped",
            r#"{"err":"Authorization: Digest ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"][..],
        ),
        (
            "digest_post_stars_three_bs",
            r#"{"err":"Authorization: Digest ***\\\"secret_123\\\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"],
        ),
        (
            "oauth_post_stars_escaped",
            r#"{"err":"Authorization: OAuth ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "OAuth"],
        ),
        (
            "digest_post_stars_eq_quoted",
            r#"{"err":"Authorization: Digest *** = \"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"],
        ),
        (
            "aws4_post_stars_escaped",
            r#"{"err":"Authorization: AWS4-HMAC-SHA256 ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "AWS4"],
        ),
        (
            "scram_proxy_post_stars_escaped",
            r#"{"err":"Proxy-Authorization: SCRAM-SHA-256 ***\"secret_123\"","pub":"ok"}"#,
            r#"{"err":"Proxy-Authorization: ***","pub":"ok"}"#,
            &["secret_123", "SCRAM"],
        ),
        (
            "digest_post_stars_trailing_param",
            r#"{"err":"Authorization: Digest ***\"secret_123\", realm=\"api\"","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest", "realm"],
        ),
        (
            "digest_post_stars_unclosed_single_quote",
            r#"{"err":"Authorization: Digest ***'secret_123","pub":"ok"}"#,
            r#"{"err":"Authorization: ***","pub":"ok"}"#,
            &["secret_123", "Digest"],
        ),
        (
            "digest_post_stars_nested_d1",
            r#"{"err":"{\"msg\":\"Authorization: Digest ***\\\"secret_123\\\"\",\"pub\":\"ok\"}"}"#,
            r#"{"err":"{\"msg\":\"Authorization: ***\",\"pub\":\"ok\"}"}"#,
            &["secret_123", "Digest"],
        ),
    ];

    for (label, raw, expected, canaries) in multiparam_cases {
        let scrubbed = redactor.redact_log(raw);
        assert_eq!(scrubbed, expected, "{label}: unexpected output");
        assert!(
            JsonValue::parse(&scrubbed).is_ok(),
            "{label}: invalid JSON: {scrubbed}"
        );
        for canary in canaries {
            assert!(
                !scrubbed.contains(canary),
                "{label}: leaked `{canary}` in {scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed, "{label}: IDEM");
        assert!(redactor.contains_secret_pattern(raw), "{label}: raw detect");
        assert!(
            !redactor.contains_secret_pattern(&scrubbed),
            "{label}: scrubbed clean: {scrubbed}"
        );
    }

    // 2. Finding 2: Real JSON nesting (d = 1..4) of unclosed single-quoted values (`'` unescaped).
    let nest_json = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    for (label, inner) in [
        (
            "kv_unclosed_squote",
            r#"{"msg":"token='secret_123","pub":"ok"}"#,
        ),
        (
            "kv_unclosed_squote_sibling_apostrophe",
            r#"{"msg":"token='secret_123","pub":"don't"}"#,
        ),
        (
            "bearer_unclosed_squote",
            r#"{"msg":"Bearer 'secret_123","pub":"ok"}"#,
        ),
        (
            "bearer_unclosed_squote_sibling_apostrophe",
            r#"{"msg":"Bearer 'secret_123","pub":"don't"}"#,
        ),
        (
            "digest_unclosed_squote",
            r#"{"msg":"Authorization: Digest realm='secret_123","pub":"ok"}"#,
        ),
        (
            "kv_unclosed_squote_trailing_bs",
            r#"{"msg":"token='secret_123\\","pub":"ok"}"#,
        ),
        (
            "kv_unclosed_squote_pretty",
            "{\n  \"pub\": \"ok\",\n  \"msg\": \"token='secret_123\"\n}",
        ),
        (
            "bearer_unclosed_squote_pretty",
            "{\n  \"pub\": \"ok\",\n  \"msg\": \"Bearer 'secret_123\"\n}",
        ),
    ] {
        for depth in 1..=4 {
            let nested = nest_json(inner, depth);
            let scrubbed = redactor.redact_log(&nested);
            assert!(
                !scrubbed.contains("secret_123"),
                "{label} d={depth}: leaked secret_123 in {scrubbed}"
            );
            assert!(
                !scrubbed.contains("realm="),
                "{label} d={depth}: leaked digest param in {scrubbed}"
            );
            assert_eq!(
                redactor.redact_text(&scrubbed),
                scrubbed,
                "{label} d={depth}: IDEM"
            );
            assert!(
                !redactor.contains_secret_pattern(&scrubbed),
                "{label} d={depth}: contains_secret_pattern(scrubbed)"
            );
            verify_all_json_layers(label, &scrubbed, depth);
        }
    }

    // 3. Finding 3 + Nested empty values (`d = 1..4`): preserved clean nested `***` and nested empty values.
    for depth in 1..=4 {
        let clean_nested = nest_json(r#"{"token":"***","pub":"ok"}"#, depth);
        assert_eq!(
            redactor.redact_log(&clean_nested),
            clean_nested,
            "clean nested d={depth} mutated"
        );
        assert!(
            !redactor.contains_secret_pattern(&clean_nested),
            "clean nested d={depth} flagged"
        );
        verify_all_json_layers("clean_nested", &clean_nested, depth);

        let clean_pretty_nested =
            nest_json("{\n  \"pub\": \"ok\",\n  \"token\": \"***\"\n}", depth);
        assert_eq!(
            redactor.redact_log(&clean_pretty_nested),
            clean_pretty_nested,
            "clean pretty nested d={depth} mutated"
        );
        assert!(!redactor.contains_secret_pattern(&clean_pretty_nested));
        verify_all_json_layers("clean_pretty_nested", &clean_pretty_nested, depth);

        for (empty_label, empty_inner) in [
            ("empty_kv_with_pub", r#"{"token":"","pub":"ok"}"#),
            (
                "empty_kv_pretty",
                "{\n  \"pub\": \"ok\",\n  \"token\": \"\"\n}",
            ),
            ("empty_eq", r#"{"msg":"token=","pub":"ok"}"#),
            ("empty_auth", r#"{"msg":"Authorization: ","pub":"ok"}"#),
            ("empty_bearer", r#"{"msg":"Bearer ","pub":"ok"}"#),
        ] {
            let nested_empty = nest_json(empty_inner, depth);
            let scrubbed = redactor.redact_log(&nested_empty);
            assert_eq!(
                redactor.redact_text(&scrubbed),
                scrubbed,
                "{empty_label} d={depth}: IDEM"
            );
            assert!(
                !redactor.contains_secret_pattern(&scrubbed),
                "{empty_label} d={depth}: clean after redact"
            );
            verify_all_json_layers(empty_label, &scrubbed, depth);
        }
    }

    // Preserved `token=\"***\" -> token=***` contract (`tests.rs:1404`) must remain intact.
    assert_eq!(
        redactor.redact_log(r#"{"err": "token=\"***\"", "pub": "ok"}"#),
        r#"{"err": "token=***", "pub": "ok"}"#
    );
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_ws_comma_post_stars_auth_schemes_and_bearer_parity() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let mut payloads: Vec<(String, String, &[&str])> = Vec::new();
    for scheme in [
        "Digest",
        "OAuth",
        "AWS4-HMAC-SHA256",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
    ] {
        for hdr in ["Authorization", "Proxy-Authorization"] {
            payloads.push((
                format!("{hdr}_{scheme}_ws_dquote"),
                format!(r#"{{"err":"{hdr}: {scheme} *** \"secret_123\"","pub":"ok"}}"#),
                &["secret_123"],
            ));
            payloads.push((
                format!("{hdr}_{scheme}_ws_squote"),
                format!(r#"{{"err":"{hdr}: {scheme} *** 'secret_123","pub":"don't"}}"#),
                &["secret_123"],
            ));
            payloads.push((
                format!("{hdr}_{scheme}_ws_dquote_realm"),
                format!(
                    r#"{{"err":"{hdr}: {scheme} *** \"secret_123\", realm=\"api\"","pub":"ok"}}"#
                ),
                &["secret_123", "realm"],
            ));
            payloads.push((
                format!("{hdr}_{scheme}_comma_dquote"),
                format!(r#"{{"err":"{hdr}: {scheme} ***, \"secret_123\"","pub":"ok"}}"#),
                &["secret_123"],
            ));
            payloads.push((
                format!("{hdr}_{scheme}_realm_comma_stars_ws_dquote"),
                format!(
                    r#"{{"err":"{hdr}: {scheme} realm=\"api\", *** \"secret_123\"","pub":"ok"}}"#
                ),
                &["secret_123", "realm"],
            ));
        }
    }

    for hdr in ["Authorization", "Proxy-Authorization"] {
        payloads.push((
            format!("{hdr}_bearer_ws_dquote"),
            format!(r#"{{"err":"{hdr}: Bearer *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123", "Bearer"],
        ));
        payloads.push((
            format!("{hdr}_basic_ws_dquote"),
            format!(r#"{{"err":"{hdr}: Basic *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123", "Basic"],
        ));
        payloads.push((
            format!("{hdr}_bare_ws_dquote"),
            format!(r#"{{"err":"{hdr}: *** \"secret_123\"","pub":"ok"}}"#),
            &["secret_123"],
        ));
        payloads.push((
            format!("{hdr}_bare_ws_squote"),
            format!(r#"{{"err":"{hdr}: *** 'secret_123","pub":"don't"}}"#),
            &["secret_123"],
        ));
    }

    payloads.push((
        "standalone_bearer_ws_dquote".to_owned(),
        r#"{"err":"Bearer *** \"secret_123\"","pub":"ok"}"#.to_owned(),
        &["secret_123"],
    ));
    payloads.push((
        "standalone_bearer_ws_squote".to_owned(),
        r#"{"err":"Bearer *** 'secret_123","pub":"don't"}"#.to_owned(),
        &["secret_123"],
    ));
    payloads.push((
        "standalone_bearer_unclosed_stars_tok2".to_owned(),
        r#"{"err":"Bearer '*** tok2","pub":"ok"}"#.to_owned(),
        &["tok2"],
    ));

    for (label, inner, canaries) in &payloads {
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(inner, depth)),
                ("pretty", nest_pretty(inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(
                    redactor.redact_text(&scrubbed),
                    scrubbed,
                    "{label} ({fmt_name} d={depth}): not idempotent"
                );
                assert!(
                    redactor.contains_secret_pattern(&raw),
                    "{label} ({fmt_name} d={depth}): raw pattern missed"
                );
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Raw standalone forms + Finding 2 Bearer \\ parity.
    assert_eq!(
        redactor.redact_log("Bearer *** \"secret_123\""),
        "Bearer ***"
    );
    assert_eq!(redactor.redact_log("Bearer *** 'secret_123"), "Bearer ***");
    assert_eq!(redactor.redact_log("Bearer '*** tok2"), "Bearer ***");
    assert_eq!(
        redactor.redact_log(r#"{"err":"Bearer \\","pub":"ok"}"#),
        r#"{"err":"Bearer \\","pub":"ok"}"#
    );
    assert!(!redactor.contains_secret_pattern(r#"{"err":"Bearer \\","pub":"ok"}"#));
    assert!(!redactor.contains_secret_pattern(r#"Bearer \\"#));

    // Preserved contracts remain exact.
    for unchanged in [
        r#"{"err": "token=*** trailing", "pub": "ok"}"#,
        r#"{"err": "token=*** ", "pub": "ok"}"#,
        r#"{"err": "token=***", "pub": "ok"}"#,
        "Bearer ***",
    ] {
        assert_eq!(redactor.redact_log(unchanged), unchanged);
        assert!(!redactor.contains_secret_pattern(unchanged));
    }
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
    assert_eq!(
        redactor.redact_log(r#"{"token": "", "pub": "ok"}"#),
        r#"{"token": "***", "pub": "ok"}"#
    );
    assert_eq!(
        redactor.redact_log(r#"{"err": "token=\"***\"", "pub": "ok"}"#),
        r#"{"err": "token=***", "pub": "ok"}"#
    );
    for depth in 1..=4 {
        let clean_nested = nest_compact(r#"{"token":"***","pub":"ok"}"#, depth);
        assert_eq!(redactor.redact_log(&clean_nested), clean_nested);
        let empty_nested = nest_compact(r#"{"token":"","pub":"ok"}"#, depth);
        let scrubbed_empty = redactor.redact_log(&empty_nested);
        assert_eq!(redactor.redact_text(&scrubbed_empty), scrubbed_empty);
        verify_all_json_layers("empty_nested", &scrubbed_empty, depth);
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_escaped_tabs_delim_post_stars_bare_realm_and_multi_digest_quotes() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let mut payloads: Vec<(String, String, &[&str])> = Vec::new();
    let all_schemes = [
        "Digest",
        "OAuth",
        "AWS4-HMAC-SHA256",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
        "Bearer",
        "Basic",
        "",
    ];

    // Finding 1: JSON-escaped \t after *** (and before *** / after =) across all 11 schemes.
    for scheme in all_schemes {
        for hdr in ["Authorization", "Proxy-Authorization"] {
            let prefix = if scheme.is_empty() {
                format!("{hdr}: ")
            } else {
                format!("{hdr}: {scheme} ")
            };
            let sname = if scheme.is_empty() { "bare" } else { scheme };
            payloads.push((
                format!("f1_{hdr}_{sname}_tab_dquote"),
                json_err(&format!("{prefix}***\t\"secret_123\""), "ok"),
                &["secret_123"],
            ));
            payloads.push((
                format!("f1_{hdr}_{sname}_tab_squote"),
                json_err(&format!("{prefix}***\t'secret_123"), "don't"),
                &["secret_123"],
            ));
            if !scheme.is_empty() {
                payloads.push((
                    format!("f1_{hdr}_{sname}_tab_before_stars"),
                    json_err(&format!("{hdr}: {scheme}\t***\t\"secret_123\""), "ok"),
                    &["secret_123"],
                ));
            }
        }
    }
    payloads.push((
        "f1_standalone_bearer_tab_dquote".to_owned(),
        json_err("Bearer ***\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));
    payloads.push((
        "f1_standalone_bearer_tab_after".to_owned(),
        json_err("Bearer\t***\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));
    payloads.push((
        "f1_kv_token_tab_dquote".to_owned(),
        json_err("token=***\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));
    payloads.push((
        "f1_kv_token_eq_tab_dquote".to_owned(),
        json_err("token=\t\"secret_123\"", "ok"),
        &["secret_123"],
    ));

    // Finding 2: `,` / `;` before quoted credential after `***` across Bearer, Basic, bare, multi-param, standalone Bearer, and token=.
    for scheme in ["Bearer", "Basic", "", "Digest", "OAuth"] {
        for hdr in ["Authorization", "Proxy-Authorization"] {
            let prefix = if scheme.is_empty() {
                format!("{hdr}: ")
            } else {
                format!("{hdr}: {scheme} ")
            };
            let sname = if scheme.is_empty() { "bare" } else { scheme };
            for (dname, delim) in [("comma", ","), ("semi", ";")] {
                payloads.push((
                    format!("f2_{hdr}_{sname}_{dname}_dquote"),
                    json_err(&format!("{prefix}***{delim} \"secret_123\""), "ok"),
                    &["secret_123"],
                ));
                payloads.push((
                    format!("f2_{hdr}_{sname}_{dname}_tab_dquote"),
                    json_err(&format!("{prefix}***{delim}\t\"secret_123\""), "ok"),
                    &["secret_123"],
                ));
            }
        }
    }
    for (dname, delim) in [("comma", ","), ("semi", ";")] {
        payloads.push((
            format!("f2_standalone_bearer_{dname}"),
            json_err(&format!("Bearer ***{delim} \"secret_123\""), "ok"),
            &["secret_123"],
        ));
        payloads.push((
            format!("f2_kv_token_{dname}"),
            json_err(&format!("token=***{delim} \"secret_123\""), "ok"),
            &["secret_123"],
        ));
    }
    payloads.push((
        "f2_standalone_bearer_multi_comma".to_owned(),
        json_err("Bearer ***, \"tok1\", \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));
    payloads.push((
        "f2_kv_token_multi_comma".to_owned(),
        json_err("token=***, \"tok1\", \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));

    // Finding 3: Bare `Authorization: realm="api", *** "secret_123"` / `Proxy-Authorization:`
    for hdr in ["Authorization", "Proxy-Authorization"] {
        payloads.push((
            format!("f3_{hdr}_realm_comma_stars"),
            json_err(&format!("{hdr}: realm=\"api\", *** \"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
        payloads.push((
            format!("f3_{hdr}_realm_sp_eq_comma_stars"),
            json_err(&format!("{hdr}: realm = \"api\", *** \"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
        payloads.push((
            format!("f3_{hdr}_realm_semi_stars"),
            json_err(&format!("{hdr}: realm=\"api\"; *** \"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
        payloads.push((
            format!("f3_{hdr}_realm_comma_stars_tab"),
            json_err(&format!("{hdr}: realm=\"api\", ***\t\"secret_123\""), "ok"),
            &["secret_123", "realm"],
        ));
    }

    // Finding 4: `Digest *** "tok1", Basic "tok2"` and `Digest "tok1" "tok2"`
    payloads.push((
        "f4_digest_stars_basic".to_owned(),
        json_err("Authorization: Digest *** \"tok1\", Basic \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));
    payloads.push((
        "f4_digest_two_quoted".to_owned(),
        json_err("Authorization: Digest \"tok1\" \"tok2\"", "ok"),
        &["tok1", "tok2"],
    ));
    payloads.push((
        "f4_digest_stars_basic_stars".to_owned(),
        json_err(
            "Authorization: Digest *** \"tok1\", Basic *** \"tok2\"",
            "ok",
        ),
        &["tok1", "tok2"],
    ));

    for (label, inner, canaries) in &payloads {
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(inner, depth)),
                ("pretty", nest_pretty(inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(
                    redactor.redact_text(&scrubbed),
                    scrubbed,
                    "{label} ({fmt_name} d={depth}): not idempotent"
                );
                assert!(
                    redactor.contains_secret_pattern(&raw),
                    "{label} ({fmt_name} d={depth}): raw pattern missed"
                );
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Preserved contracts + next HTTP header boundary.
    assert_eq!(
        redactor.redact_log(
            r#"{"err":"Authorization: Digest *** \"tok1\", X-Safe: \"ok\"","pub":"ok"}"#
        ),
        r#"{"err":"Authorization: ***, X-Safe: \"ok\"","pub":"ok"}"#
    );
    for unchanged in [
        r#"{"token":"***","pub":"ok"}"#,
        r#"{"err": "token=***, retrying", "pub": "ok"}"#,
        r#"{"err": "token=*** trailing", "pub": "ok"}"#,
        "Bearer ***",
    ] {
        assert_eq!(redactor.redact_log(unchanged), unchanged);
        assert!(!redactor.contains_secret_pattern(unchanged));
    }
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
    assert_eq!(
        redactor.redact_log(r#"{"token": "", "pub": "ok"}"#),
        r#"{"token": "***", "pub": "ok"}"#
    );
    assert_eq!(
        redactor.redact_log(r#"{"err": "token=\"***\"", "pub": "ok"}"#),
        r#"{"err": "token=***", "pub": "ok"}"#
    );
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_squote_multi_quote_mixed_schemes_tab_eq_and_tab_trailing() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let raw_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: unescaped / single-quoted multi-quote & post-*** chains
        (
            "f1_bearer_squote_stars_comma",
            "Bearer '***', 'tok2'",
            &["tok2"],
        ),
        (
            "f1_bearer_squote_stars_semi",
            "Bearer '***'; 'tok2'",
            &["tok2"],
        ),
        (
            "f1_bearer_squote_stars_tab_comma",
            "Bearer '***',\t'tok2'",
            &["tok2"],
        ),
        (
            "f1_bearer_squote_tok1_comma",
            "Bearer 'tok1', 'tok2'",
            &["tok1", "tok2"],
        ),
        (
            "f1_bearer_dquote_tok1_comma",
            "Bearer \"tok1\", \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f1_bearer_dquote_tok1_semi",
            "Bearer \"tok1\"; \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f1_bearer_squote_ws_chain",
            "Bearer '***' 'tok2'",
            &["tok2"],
        ),
        (
            "f1_auth_squote_stars_comma",
            "Authorization: '***', 'tok2'",
            &["tok2"],
        ),
        (
            "f1_auth_dquote_stars_comma",
            "Authorization: \"***\", \"tok2\"",
            &["tok2"],
        ),
        (
            "f1_auth_dquote_tok1_comma",
            "Authorization: \"tok1\", \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f1_auth_squote_tok1_comma",
            "Authorization: 'tok1', 'tok2'",
            &["tok1", "tok2"],
        ),
        (
            "f1_proxy_dquote_stars_comma",
            "Proxy-Authorization: \"***\", \"tok2\"",
            &["tok2"],
        ),
        (
            "f1_token_squote_stars_comma",
            "token='***', 'tok2'",
            &["tok2"],
        ),
        (
            "f1_token_squote_tok1_comma",
            "token='tok1', 'tok2'",
            &["tok1", "tok2"],
        ),
        (
            "f1_token_dquote_stars_comma",
            "token=\"***\", \"tok2\"",
            &["tok2"],
        ),
        // Finding 2: mixed-scheme chains after Bearer / Basic / bare Authorization
        (
            "f2_bearer_stars_tok1_basic",
            "Authorization: Bearer *** \"tok1\", Basic \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_bearer_stars_basic",
            "Authorization: Bearer ***, Basic \"tok2\"",
            &["tok2"],
        ),
        (
            "f2_basic_stars_tok1_digest",
            "Authorization: Basic *** \"tok1\", Digest \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_basic_tok1_digest",
            "Authorization: Basic \"tok1\", Digest \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_bare_stars_tok1_basic",
            "Authorization: *** \"tok1\", Basic \"tok2\"",
            &["tok1", "tok2"],
        ),
        (
            "f2_bare_stars_basic",
            "Authorization: ***, Basic \"tok2\"",
            &["tok2"],
        ),
        (
            "f2_bare_squote_basic",
            "Authorization: '***', Basic 'tok2'",
            &["tok2"],
        ),
        (
            "f2_proxy_bearer_stars_basic",
            "Proxy-Authorization: Bearer ***, Basic \"tok2\"",
            &["tok2"],
        ),
        // Finding 3: JSON-escaped / raw \t before =
        (
            "f3_token_tab_eq_tab_dquote",
            "token\t=\t\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f3_token_tab_eq_tab_squote",
            "token\t=\t'secret_123'",
            &["secret_123"],
        ),
        (
            "f3_token_tab_eq_unquoted",
            "token\t=secret_123",
            &["secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in raw_cases {
        // Raw check
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(
            redactor.redact_text(&raw_scrubbed),
            raw_scrubbed,
            "{label} (raw): IDEM"
        );
        assert!(
            redactor.contains_secret_pattern(raw_msg),
            "{label} (raw): raw pattern missed"
        );
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed flagged"
        );

        // JSON d=0..4 compact & pretty
        let inner = json_err(raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(
                    redactor.redact_text(&scrubbed),
                    scrubbed,
                    "{label} ({fmt_name} d={depth}): not idempotent"
                );
                assert!(
                    redactor.contains_secret_pattern(&raw),
                    "{label} ({fmt_name} d={depth}): raw pattern missed"
                );
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Finding 4: `token=***\ttrailing` preserved across raw + JSON d=0..4 compact & pretty.
    let tab_trail_raw = "token=***\ttrailing";
    assert_eq!(redactor.redact_log(tab_trail_raw), tab_trail_raw);
    assert!(!redactor.contains_secret_pattern(tab_trail_raw));
    let tab_trail_inner = json_err(tab_trail_raw, "ok");
    for depth in 0..=4 {
        for raw in [
            nest_compact(&tab_trail_inner, depth),
            nest_pretty(&tab_trail_inner, depth),
        ] {
            assert_eq!(redactor.redact_log(&raw), raw);
            assert!(!redactor.contains_secret_pattern(&raw));
        }
    }

    // Preserved contracts remain exact.
    assert_eq!(
        redactor.redact_log("Authorization: Bearer *** \"tok1\", X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    assert_eq!(redactor.redact_log(r"token=C:\\temp"), "token=***");
    assert_eq!(redactor.redact_log(r"C:\token\temp"), r"C:\token\temp");
    assert_eq!(redactor.redact_log(r"C:\bearer\test"), r"C:\bearer\test");
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
    assert_eq!(
        redactor.redact_log(r#"{"token": "", "pub": "ok"}"#),
        r#"{"token": "***", "pub": "ok"}"#
    );
    assert_eq!(
        redactor.redact_log(r#"{"err": "token=\"***\"", "pub": "ok"}"#),
        r#"{"err": "token=***", "pub": "ok"}"#
    );
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_utf8_bearer_double_eq_and_space_mixed_schemes() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_err = |err_val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert("err".to_owned(), JsonValue::String(err_val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let raw_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Non-ASCII / UTF-8 Bearer tokens + post-*** UTF-8 suffixes
        (
            "f1_utf8_bearer_emoji",
            "Bearer 🔐secret_🔑_token",
            &["🔐", "secret_", "🔑", "token"],
        ),
        (
            "f1_utf8_bearer_cafe",
            "Bearer café_secret",
            &["caf", "é", "secret"],
        ),
        (
            "f1_utf8_bearer_stars_suffix",
            "Bearer ***é_secret",
            &["é_secret", "secret"],
        ),
        (
            "f1_utf8_auth_bearer_emoji",
            "Authorization: Bearer 🔐secret_🔑_token",
            &["🔐", "secret_", "🔑"],
        ),
        (
            "f1_utf8_auth_bearer_stars_suffix",
            "Authorization: Bearer ***é_secret",
            &["é_secret", "secret"],
        ),
        // Finding 2: Standalone == assignments
        (
            "f2_token_sp_eq2_sp_dquote",
            "token == \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_eq2_dquote",
            "token==\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_tab_eq2_tab_dquote",
            "token\t==\t\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_token_sp_eq2_sp_unquoted",
            "token == secret_123",
            &["secret_123"],
        ),
        (
            "f2_token_eq2_unquoted",
            "token==secret_123",
            &["secret_123"],
        ),
        (
            "f2_token_sp_eq2_sp_squote",
            "token == 'secret_123'",
            &["secret_123"],
        ),
        // Finding 3: Space-separated mixed-scheme chains
        (
            "f3_auth_bearer_stars_space_basic",
            "Authorization: Bearer *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bare_stars_space_basic",
            "Authorization: *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bearer_tok1_space_basic_tok2",
            "Authorization: Bearer \"tok1\" Basic \"tok2\"",
            &["tok1", "Basic", "tok2"],
        ),
        (
            "f3_auth_basic_tok1_space_digest_tok2",
            "Authorization: Basic \"tok1\" Digest \"tok2\"",
            &["tok1", "Digest", "tok2"],
        ),
        (
            "f3_proxy_bearer_stars_tab_basic",
            "Proxy-Authorization: Bearer ***\tBasic\t\"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bearer_stars_space_basic_unquoted",
            "Authorization: Bearer *** Basic tok2",
            &["Basic", "tok2"],
        ),
        (
            "f3_auth_bearer_quoted_stars_space_basic",
            "Authorization: Bearer \"***\" Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
    ];

    for (label, raw_msg, canaries) in raw_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(
            redactor.redact_text(&raw_scrubbed),
            raw_scrubbed,
            "{label} (raw): IDEM"
        );
        assert!(
            redactor.contains_secret_pattern(raw_msg),
            "{label} (raw): raw pattern missed"
        );
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_err(raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(
                    redactor.redact_text(&scrubbed),
                    scrubbed,
                    "{label} ({fmt_name} d={depth}): not idempotent"
                );
                assert!(
                    redactor.contains_secret_pattern(&raw),
                    "{label} ({fmt_name} d={depth}): raw pattern missed"
                );
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Exact expected forms & preserved contracts
    assert_eq!(
        redactor.redact_log("Bearer 🔐secret_🔑_token"),
        "Bearer ***"
    );
    assert_eq!(redactor.redact_log("Bearer café_secret"), "Bearer ***");
    assert_eq!(redactor.redact_log("Bearer ***é_secret"), "Bearer ***");
    assert_eq!(
        redactor.redact_log("Authorization: Bearer *** Basic \"tok2\", X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    for unchanged in [
        "token == ***",
        "token == \"***\"",
        "token === secret",
        "token === \"secret\"",
        "Authorization: *** X-Safe: \"ok\"",
        "Authorization: *** realm=foo",
        "Authorization: *** trailing_word",
        "Authorization: *** token failed",
        "authorization: failed for user",
        r"Bearer \\",
        r"C:\bearer\test",
        r"C:\token\temp",
        "Bearer ***",
        r#"{"err": "token=***, retrying", "pub": "ok"}"#,
        r#"{"err": "token=*** trailing", "pub": "ok"}"#,
        "{\"err\": \"token=***\ttrailing\", \"pub\": \"ok\"}",
        r#"{"token":"***","pub":"ok"}"#,
    ] {
        assert_eq!(
            redactor.redact_log(unchanged),
            unchanged,
            "unchanged contract mutated for `{unchanged}`"
        );
        assert!(
            !redactor.contains_secret_pattern(unchanged),
            "unchanged contract flagged for `{unchanged}`"
        );
    }
    assert_eq!(
        redactor.redact_log("Bearer \"tok1 tok2\""),
        "Bearer \"***\""
    );
    assert_eq!(
        redactor.redact_log(r#"{"token": "", "pub": "ok"}"#),
        r#"{"token": "***", "pub": "ok"}"#
    );
    assert_eq!(
        redactor.redact_log(r#"{"err": "token=\"***\"", "pub": "ok"}"#),
        r#"{"err": "token=***", "pub": "ok"}"#
    );
    assert_eq!(redactor.redact_log(r"token=C:\\temp"), "token=***");
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_json_tab_bearer_bearer_eq_and_escaped_ws_parity() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Standalone Bearer\t<unquoted> in raw and JSON d=0..4
        (
            "f1_bearer_tab_unquoted",
            "Bearer\tsecret_123",
            &["secret_123"],
        ),
        (
            "f1_bearer_tab_utf8",
            "Bearer\t🔐secret_🔑",
            &["🔐", "secret_"],
        ),
        (
            "f1_bearer_sp_tab_unquoted",
            "Bearer \tsecret_123",
            &["secret_123"],
        ),
        // Finding 2: Bearer = ... and Bearer == ...
        (
            "f2_bearer_eq_dquote",
            "Bearer = \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq_squote",
            "Bearer = 'secret_123'",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq_unquoted",
            "Bearer = secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq2_dquote",
            "Bearer == \"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_eq2_unquoted",
            "Bearer == secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_tab_eq_tab_unquoted",
            "Bearer\t=\tsecret_123",
            &["secret_123"],
        ),
        (
            "f2_auth_bearer_eq_stars_basic",
            "Authorization: Bearer = *** Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        // Finding 4: Authorization: "***" Basic "tok2"
        (
            "f4_auth_qstars_basic",
            "Authorization: \"***\" Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
        (
            "f4_proxy_qstars_basic",
            "Proxy-Authorization: \"***\" Basic \"tok2\"",
            &["Basic", "tok2"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(!redactor.contains_secret_pattern(&raw_scrubbed));

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(!redactor.contains_secret_pattern(&scrubbed));
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    assert_eq!(
        redactor.redact_log(r#"{"err":"Bearer\tsecret_123","pub":"ok"}"#),
        r#"{"err":"Bearer\t***","pub":"ok"}"#
    );
    assert_eq!(
        redactor.redact_log("Bearer = \"secret_123\""),
        "Bearer = \"***\""
    );
    assert_eq!(redactor.redact_log("Bearer = secret_123"), "Bearer = ***");

    // Finding 3 + preserved contracts across raw and JSON d=0..4
    for (label, key, clean_msg) in [
        ("f3_bearer_nl", "err", r"Bearer \n"),
        ("f3_bearer_tab", "err", r"Bearer \t"),
        ("f3_bearer_cr", "err", r"Bearer \r"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("win_token_path", "path", r"C:\token\temp"),
        ("bearer_two_bs", "err", r"Bearer \\"),
        ("bearer_eq3", "err", "Bearer === secret"),
        ("token_eq3", "err", "token === secret"),
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("token_tab_trailing", "err", "token=***\ttrailing"),
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg, "{label} raw");
        assert!(!redactor.contains_secret_pattern(clean_msg), "{label} raw");
        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for raw in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                assert_eq!(redactor.redact_log(&raw), raw, "{label} d={depth} mutated");
                assert!(
                    !redactor.contains_secret_pattern(&raw),
                    "{label} d={depth} flagged"
                );
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_handles_auth_scheme_eq3_tight_bearer_eq_and_leading_ws_quoted_bearer() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Authorization/Proxy-Authorization <scheme> === <val>
        (
            "f1_auth_bearer_eq3_unq",
            "Authorization: Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_basic_eq3_unq",
            "Authorization: Basic === secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f1_auth_token_upper_eq3_unq",
            "Authorization: Token === secret_123",
            &["Token", "secret_123"],
        ),
        (
            "f1_auth_token_lower_eq3_unq",
            "Authorization: token === secret_123",
            &["token", "secret_123"],
        ),
        (
            "f1_proxy_bearer_eq3_unq",
            "Proxy-Authorization: Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_eq3_dquote",
            "Authorization: Bearer === \"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_tight_eq3_dquote",
            "Authorization: Bearer===\"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_auth_bearer_eq3_stars_basic",
            "Authorization: Bearer === *** Basic \"tok2\"",
            &["Bearer", "Basic", "tok2"],
        ),
        (
            "f1_auth_bearer_eq3_multi_comma",
            "Authorization: Bearer === secret_123, Basic \"tok2\"",
            &["Bearer", "secret_123", "Basic", "tok2"],
        ),
        // Finding 2: Tight Bearer=... and Bearer==...
        (
            "f2_bearer_tight_eq_dquote",
            "Bearer=\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq_squote",
            "Bearer='secret_123'",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq_unq",
            "Bearer=secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq2_dquote",
            "Bearer==\"secret_123\"",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq2_unq",
            "Bearer==secret_123",
            &["secret_123"],
        ),
        (
            "f2_bearer_tight_eq_tab_unq",
            "Bearer=\tsecret_123",
            &["secret_123"],
        ),
        (
            "f2_auth_bearer_tight_eq_dquote",
            "Authorization: Bearer=\"secret_123\"",
            &["Bearer", "secret_123"],
        ),
        (
            "f2_auth_bearer_tight_eq_unq",
            "Authorization: Bearer=secret_123",
            &["Bearer", "secret_123"],
        ),
        // Finding 3: Quoted Bearer values starting with whitespace
        (
            "f3_bearer_dquote_leading_ws",
            "Bearer \"  secret_123\"",
            &["secret_123"],
        ),
        (
            "f3_bearer_squote_leading_ws",
            "Bearer '  secret_123'",
            &["secret_123"],
        ),
        (
            "f3_bearer_tight_eq_dquote_leading_ws",
            "Bearer=\"  secret_123\"",
            &["secret_123"],
        ),
        (
            "f3_bearer_unclosed_dquote_leading_ws",
            "Bearer \"  secret_123",
            &["secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(!redactor.contains_secret_pattern(&raw_scrubbed));

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(!redactor.contains_secret_pattern(&scrubbed));
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    assert_eq!(
        redactor.redact_log("Authorization: Bearer === secret_123, X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    assert_eq!(
        redactor.redact_log("Authorization: Basic === secret_123"),
        "Authorization: ***"
    );
    assert_eq!(
        redactor.redact_log("Bearer=\"secret_123\""),
        "Bearer=\"***\""
    );
    assert_eq!(redactor.redact_log("Bearer=secret_123"), "Bearer=***");
    assert_eq!(
        redactor.redact_log("Bearer==\"secret_123\""),
        "Bearer==\"***\""
    );
    assert_eq!(redactor.redact_log("Bearer==secret_123"), "Bearer==***");
    assert_eq!(
        redactor.redact_log("Bearer \"  secret_123\""),
        "Bearer \"***\""
    );

    // Preserved clean contracts across raw and JSON d=0..4 compact & pretty
    for (label, key, clean_msg) in [
        ("bearer_eq3", "err", "Bearer === secret"),
        ("bearer_tight_eq3", "err", "Bearer===secret"),
        ("token_eq3", "err", "token === secret"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("token_tab_trailing", "err", "token=***\ttrailing"),
        ("bearer_nl", "err", r"Bearer \n"),
        ("bearer_tab", "err", r"Bearer \t"),
        ("bearer_cr", "err", r"Bearer \r"),
        ("bearer_tight_eq_stars_raw", "err", "Bearer=\"***\""),
        ("bearer_tight_eq_stars", "err", "Bearer=***"),
        ("bearer_tight_eq2_stars", "err", "Bearer==***"),
        (
            "bearer_tight_eq_stars_tab_trail",
            "err",
            "Bearer=***\ttrailing",
        ),
        ("bearer_tight_eq_empty", "err", "Bearer="),
        ("bearer_dquote_ws_only", "err", "Bearer \"   \""),
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg, "{label} raw");
        assert!(!redactor.contains_secret_pattern(clean_msg), "{label} raw");
        if !matches!(label, "bearer_tight_eq_stars_raw" | "bearer_dquote_ws_only") {
            let inner = json_kv(key, clean_msg, "ok");
            for depth in 0..=4 {
                for raw in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                    assert_eq!(redactor.redact_log(&raw), raw, "{label} d={depth} mutated");
                    assert!(
                        !redactor.contains_secret_pattern(&raw),
                        "{label} d={depth} flagged"
                    );
                }
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_chained_auth_scheme_eq3_without_stranding_secrets() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // All 7 Wave #13 Finding 1 failure vectors
        (
            "w13_auth_bearer_eq3_basic",
            "Authorization: Bearer === Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_proxy_bearer_eq3_basic",
            "Proxy-Authorization: Bearer === Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_token",
            "Authorization: Bearer === Token secret_123",
            &["Bearer", "Token", "secret_123"],
        ),
        (
            "w13_auth_basic_eq3_basic",
            "Authorization: Basic === Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_eq3_secret",
            "Authorization: Bearer === === secret_123",
            &["Bearer", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_stars_secret",
            "Authorization: Bearer === *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_secret_eq3_secret",
            "Authorization: Bearer === secret_123 === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        // Tight, tabbed, quoted, multi-hop, Digest, and trailing-=== variants
        (
            "w13_auth_bearer_tight_eq3_basic",
            "Authorization: Bearer===Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_tight_eq3_basic_eq3_secret",
            "Authorization: Bearer===Basic === secret_123",
            &["Bearer", "Basic", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_tight_eq3_eq3_secret",
            "Authorization: Bearer=== === secret_123",
            &["Bearer", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_tight_eq3_stars_secret",
            "Authorization: Bearer=== *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_basic_quoted",
            "Authorization: Bearer === Basic \"secret_123\"",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_eq3_eq3_secret",
            "Authorization: Bearer === === === secret_123",
            &["Bearer", "===", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_stars_basic_secret",
            "Authorization: Bearer === *** Basic secret_123",
            &["Bearer", "Basic", "secret_123"],
        ),
        (
            "w13_auth_bearer_eq3_secret_basic_secret",
            "Authorization: Bearer === secret_123 Basic secret_456",
            &["Bearer", "secret_123", "Basic", "secret_456"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(!redactor.contains_secret_pattern(&raw_scrubbed));

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(!redactor.contains_secret_pattern(&scrubbed));
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    assert_eq!(
        redactor.redact_log("Authorization: Bearer === Basic secret_123, X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer === secret_123, X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    assert_eq!(
        redactor.redact_log("Proxy-Authorization: Bearer === Basic secret_123"),
        "Proxy-Authorization: ***"
    );

    // Preserved clean contracts remain unchanged across raw and JSON d=0..4
    for (label, key, clean_msg) in [
        ("bearer_eq3", "err", "Bearer === secret"),
        ("bearer_tight_eq3", "err", "Bearer===secret"),
        ("token_eq3", "err", "token === secret"),
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg, "{label} raw");
        assert!(!redactor.contains_secret_pattern(clean_msg), "{label} raw");
        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for raw in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                assert_eq!(redactor.redact_log(&raw), raw, "{label} d={depth} mutated");
                assert!(
                    !redactor.contains_secret_pattern(&raw),
                    "{label} d={depth} flagged"
                );
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_autheq_chains_quoted_eq_and_scheme_stars_trailing_secrets() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Reviewer #2 Finding 1: Authorization= / Proxy-Authorization= chained === / quoted / tight / multi-scheme (10 vectors)
        (
            "r2f1_autheq_bearer_eq3_qtok1_basic_qtok2",
            "Authorization=Bearer === \"tok1\" Basic \"tok2\"",
            &["Bearer", "tok1", "Basic", "tok2"],
        ),
        (
            "r2f1_proxyeq_bearer_eq3_qtok1_basic_qtok2",
            "Proxy-Authorization=Bearer === \"tok1\" Basic \"tok2\"",
            &["Bearer", "tok1", "Basic", "tok2"],
        ),
        (
            "r2f1_autheq_bearer_eq3_qtok1_eq3_secret",
            "Authorization=Bearer === \"tok1\" === secret_456",
            &["Bearer", "tok1", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_qsecret_eq3_secret",
            "Authorization=Bearer \"secret_123\" === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_secret_eq3_secret",
            "Authorization=Bearer secret_123 === secret_456",
            &["Bearer", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_stars_eq3_secret",
            "Authorization=Bearer *** === secret_456",
            &["Bearer", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_stars_eq3_secret",
            "Authorization=*** === secret_123",
            &["===", "secret_123"],
        ),
        (
            "r2f1_autheq_bearer_tight_eq3_basic_secret_eq3",
            "Authorization=Bearer===Basic secret_123 === secret_456",
            &["Bearer", "Basic", "secret_123", "===", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_eq3_secret_basic_secret",
            "Authorization=Bearer === secret_123 Basic secret_456",
            &["Bearer", "secret_123", "Basic", "secret_456"],
        ),
        (
            "r2f1_autheq_bearer_tight_eq3_secret_basic_secret",
            "Authorization=Bearer===secret_123 Basic secret_456",
            &["Bearer", "secret_123", "Basic", "secret_456"],
        ),
        // Reviewer #2 Finding 2: <scheme> "***" = / == / <secret>
        (
            "r2f2_auth_bearer_qstars_eq_secret",
            "Authorization: Bearer \"***\" = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qstars_eq2_secret",
            "Authorization: Bearer \"***\" == secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_basic_qstars_eq_secret",
            "Authorization: Basic \"***\" = secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qstars_secret",
            "Authorization: Bearer \"***\" secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_auth_bearer_qsecret_secret",
            "Authorization: Bearer \"secret_123\" secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "r2f2_auth_qstars_eq_secret",
            "Authorization: \"***\" = secret_123",
            &["secret_123"],
        ),
        (
            "r2f2_autheq_bearer_qstars_eq_secret",
            "Authorization=Bearer \"***\" = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r2f2_autheq_bearer_qstars_secret",
            "Authorization=Bearer \"***\" secret_123",
            &["Bearer", "secret_123"],
        ),
        // Reviewer #1 Finding 1: <scheme> *** <secret> and <scheme>== *** <secret>
        (
            "r1f1_auth_bearer_stars_secret",
            "Authorization: Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_proxy_bearer_stars_secret",
            "Proxy-Authorization: Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_auth_basic_stars_secret",
            "Authorization: Basic *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r1f1_auth_token_stars_secret",
            "Authorization: Token *** secret_123",
            &["Token", "secret_123"],
        ),
        (
            "r1f1_auth_bearer_eq2_stars_secret",
            "Authorization: Bearer== *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_auth_basic_eq2_stars_secret",
            "Authorization: Basic== *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "r1f1_auth_bearer_eq_stars_secret",
            "Authorization: Bearer= *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_autheq_bearer_stars_secret",
            "Authorization=Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "r1f1_autheq_bearer_eq2_stars_secret",
            "Authorization=Bearer== *** secret_123",
            &["Bearer", "secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Exact boundary preservation checks
    assert_eq!(
        redactor.redact_log("Authorization=Bearer secret_123&next=ok"),
        "Authorization=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer === secret_123&next=ok"),
        "Authorization=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer === secret_123, X-Safe: \"ok\""),
        "Authorization=***, X-Safe: \"ok\""
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer === secret_123; next=ok"),
        "Authorization=***; next=ok"
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer *** secret_123, X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer \"***\" = secret_123, X-Safe: \"ok\""),
        "Authorization: ***, X-Safe: \"ok\""
    );

    // Preserved clean contracts remain untouched across raw and JSON d=0..4
    for (label, key, clean_msg) in [
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("auth_xsafe", "err", "Authorization: *** X-Safe: \"ok\""),
        ("auth_trailing", "err", "Authorization: *** trailing_word"),
        ("auth_tok_failed", "err", "Authorization: *** token failed"),
        ("auth_prose_failed", "err", "authorization: failed for user"),
        ("bearer_eq3", "err", "Bearer === secret"),
        ("bearer_tight_eq3", "err", "Bearer===secret"),
        ("token_eq3", "err", "token === secret"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg, "{label} raw");
        assert!(!redactor.contains_secret_pattern(clean_msg), "{label} raw");
        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for raw in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                assert_eq!(redactor.redact_log(&raw), raw, "{label} d={depth} mutated");
                assert!(
                    !redactor.contains_secret_pattern(&raw),
                    "{label} d={depth} flagged"
                );
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_non_auth_bearer_kv_autheq_stars_b64_userpass_and_quoted_stars() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: non-auth sensitive KV + Bearer tight/spaced
        (
            "f1_token_eq_bearer_tight_eq_qsecret",
            r#"token=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_tight_eq2_qsecret",
            r#"token=Bearer=="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_col_bearer_tight_eq_qsecret",
            r#"token: Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_apikey_eq_bearer_tight_eq_qsecret",
            r#"api_key=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_password_eq_bearer_tight_eq_qsecret",
            r#"password=Bearer="secret_123""#,
            &["Bearer", "secret_123"],
        ),
        (
            "f1_secret_eq_bearer_sp_eq_secret",
            "secret=Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq_secret",
            "token=Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_col_bearer_sp_eq_secret",
            "token: Bearer = secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq2_secret",
            "token=Bearer == secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_sp_eq3_secret",
            "token=Bearer === secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f1_token_eq_bearer_stars_secret",
            "token=Bearer *** secret_123",
            &["Bearer", "secret_123"],
        ),
        // Finding 2: Authorization=Bearer=*** / Bearer==***
        (
            "f2_autheq_bearer_eq_stars_2sec",
            "Authorization=Bearer=*** secret_123 secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_bearer_eq2_stars_2sec",
            "Authorization=Bearer==*** secret_123 secret_456",
            &["Bearer", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_bearer_eq_stars_for_sec",
            "Authorization=Bearer=*** for secret_123",
            &["Bearer", "secret_123"],
        ),
        (
            "f2_autheq_bearer_eq2_stars_for_sec",
            "Authorization=Bearer== *** for secret_123",
            &["Bearer", "secret_123"],
        ),
        // Finding 3a: Base64-padded tokens after <scheme> *** / "***" / Authorization=Bearer *** / Authorization: ***
        (
            "f3a_auth_bearer_stars_b64_1",
            "Authorization: Bearer *** dG9rZW4=",
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_auth_bearer_stars_b64_2",
            "Authorization: Bearer *** c2VjcmV0==",
            &["Bearer", "c2VjcmV0=="],
        ),
        (
            "f3a_auth_bearer_qstars_b64_1",
            r#"Authorization: Bearer "***" dG9rZW4="#,
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_autheq_bearer_stars_b64_1",
            "Authorization=Bearer *** dG9rZW4=",
            &["Bearer", "dG9rZW4="],
        ),
        (
            "f3a_auth_bare_stars_b64_1",
            "Authorization: *** dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "f3a_auth_bare_stars_b64_2",
            "Authorization: *** c2VjcmV0==",
            &["c2VjcmV0=="],
        ),
        // Finding 3b: user:secret_pass after <scheme> *** / Authorization: ***
        (
            "f3b_auth_bearer_stars_userpass",
            "Authorization: Bearer *** user:secret_pass",
            &["Bearer", "user:secret_pass", "secret_pass"],
        ),
        (
            "f3b_auth_basic_stars_userpass",
            "Authorization: Basic *** user:secret_pass",
            &["Basic", "user:secret_pass", "secret_pass"],
        ),
        (
            "f3b_auth_bare_stars_userpass",
            "Authorization: *** user:secret_pass",
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f3b_autheq_bearer_stars_userpass",
            "Authorization=Bearer *** user:secret_pass",
            &["Bearer", "user:secret_pass", "secret_pass"],
        ),
        // Finding 3c: Quoted "***" directly under Authorization: followed by a secret
        (
            "f3c_auth_qstars_secret",
            r#"Authorization: "***" secret_123"#,
            &["secret_123"],
        ),
        (
            "f3c_proxy_qstars_secret",
            r#"Proxy-Authorization: "***" secret_123"#,
            &["secret_123"],
        ),
        (
            "f3c_autheq_qstars_secret",
            r#"Authorization="***" secret_123"#,
            &["secret_123"],
        ),
        (
            "f3c_auth_qstars_b64",
            r#"Authorization: "***" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f3c_auth_qstars_userpass",
            r#"Authorization: "***" user:secret_pass"#,
            &["user:secret_pass", "secret_pass"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Exact boundary and preserved clean contracts
    assert_eq!(
        redactor.redact_log(r#"token=Bearer="secret_123""#),
        "token=***"
    );
    assert_eq!(
        redactor.redact_log("token=Bearer = secret_123"),
        "token=***"
    );
    assert_eq!(
        redactor.redact_log("token=Bearer === secret_123"),
        "token=***"
    );
    assert_eq!(
        redactor.redact_log("token=Bearer *** secret_123"),
        "token=***"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer=*** secret_123 secret_456"),
        "Authorization=***"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer=*** for secret_123"),
        "Authorization=***"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer=***&next=ok"),
        "Authorization=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer *** dG9rZW4="),
        "Authorization: ***"
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer *** user:secret_pass"),
        "Authorization: ***"
    );
    assert_eq!(
        redactor.redact_log(r#"Authorization: "***" secret_123"#),
        "Authorization: ***"
    );
    assert_eq!(
        redactor.redact_log("Authorization: Bearer secret_tok trailing_word"),
        "Authorization: *** trailing_word"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer secret_123&next=ok"),
        "Authorization=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log("Authorization=Bearer === secret_123; next=ok"),
        "Authorization=***; next=ok"
    );
    for (label, key, clean_msg) in [
        ("auth_realm", "err", "Authorization: *** realm=foo"),
        ("auth_xsafe", "err", r#"Authorization: *** X-Safe: "ok""#),
        ("auth_trailing", "err", "Authorization: *** trailing_word"),
        ("auth_tok_failed", "err", "Authorization: *** token failed"),
        ("auth_prose_failed", "err", "authorization: failed for user"),
        ("bearer_eq3", "err", "Bearer === secret"),
        ("bearer_tight_eq3", "err", "Bearer===secret"),
        ("token_eq3", "err", "token === secret"),
        ("token_tab_trailing", "err", "token=***\ttrailing"),
        ("win_bearer_path", "path", r"C:\bearer\test"),
        ("bearer_two_bs", "err", r"Bearer \\"),
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg, "{label} raw");
        assert!(!redactor.contains_secret_pattern(clean_msg), "{label} raw");
        let inner = json_kv(key, clean_msg, "ok");
        for depth in 0..=4 {
            for raw in [nest_compact(&inner, depth), nest_pretty(&inner, depth)] {
                assert_eq!(redactor.redact_log(&raw), raw, "{label} d={depth} mutated");
                assert!(
                    !redactor.contains_secret_pattern(&raw),
                    "{label} d={depth} flagged"
                );
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_quoted_stars_bearer_and_non_auth_all_schemes_kv() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Quoted "***" under standalone Bearer
        (
            "f1_bearer_qstars_b64_1",
            r#"Bearer "***" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f1_bearer_qstars_b64_2",
            r#"Bearer "***" c2VjcmV0=="#,
            &["c2VjcmV0=="],
        ),
        (
            "f1_bearer_qstars_userpass",
            r#"Bearer "***" user:secret_pass"#,
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_sqstars_b64_1",
            "Bearer '***' dG9rZW4=",
            &["dG9rZW4="],
        ),
        (
            "f1_bearer_sqstars_userpass",
            "Bearer '***' user:secret_pass",
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_eq_qstars_b64",
            r#"Bearer="***" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f1_bearer_eq2_qstars_b64",
            r#"Bearer=="***" c2VjcmV0=="#,
            &["c2VjcmV0=="],
        ),
        (
            "f1_bearer_sp_eq_qstars_userpass",
            r#"Bearer = "***" user:secret_pass"#,
            &["user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_qstars_tab_b64",
            "Bearer \"***\"\tdG9rZW4=",
            &["dG9rZW4="],
        ),
        // Finding 2: Non-auth sensitive KV followed by non-Bearer HTTP_AUTH_SCHEMES
        (
            "f2_token_eq_basic_q",
            r#"token=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_eq2_q",
            r#"token=Basic=="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_col_basic_q",
            r#"token: Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_apikey_eq_basic_q",
            r#"api_key=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_secret_eq_basic_q",
            r#"secret=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_password_eq_basic_q",
            r#"password=Basic="secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq",
            "token=Basic = secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq2",
            "token=Basic == secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_sp_eq3",
            "token=Basic === secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_stars_sec",
            "token=Basic *** secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_basic_qstars_b64",
            r#"token=Basic "***" dG9rZW4="#,
            &["Basic", "dG9rZW4="],
        ),
        (
            "f2_token_eq_basic_sec",
            "token=Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_token_eq_token_q",
            r#"token=Token="secret_123""#,
            &["Token", "secret_123"],
        ),
        (
            "f2_token_eq_token_sp_eq",
            "token=Token = secret_123",
            &["Token", "secret_123"],
        ),
        (
            "f2_token_eq_token_sec",
            "token=Token secret_123",
            &["Token", "secret_123"],
        ),
        (
            "f2_token_eq_token_kv_multi",
            r#"token=Token token="secret_123", nonce="abc""#,
            &["Token", "secret_123", "abc"],
        ),
        (
            "f2_token_eq_digest_multi",
            r#"token=Digest username="alice", realm="api""#,
            &["Digest", "alice"],
        ),
        (
            "f2_token_eq_oauth_multi",
            r#"token=OAuth oauth_token="secret_123""#,
            &["OAuth", "secret_123"],
        ),
        (
            "f2_token_eq_dpop_sec",
            "token=DPoP dpop_secret_123",
            &["DPoP", "dpop_secret_123"],
        ),
        (
            "f2_token_eq_apikey_sec",
            "token=ApiKey key_secret_123",
            &["ApiKey", "key_secret_123"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Exact boundary and preserved clean contracts
    assert_eq!(
        redactor.redact_log(r#"Bearer "***" dG9rZW4="#),
        "Bearer ***"
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "***" c2VjcmV0=="#),
        "Bearer ***"
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "***" user:secret_pass"#),
        "Bearer ***"
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "***" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1 tok2""#),
        r#"Bearer "***""#
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1 tok2" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"token=Basic="secret_123""#),
        "token=***"
    );
    assert_eq!(redactor.redact_log("token=Basic = secret_123"), "token=***");
    assert_eq!(
        redactor.redact_log("token=Basic === secret_123"),
        "token=***"
    );
    assert_eq!(
        redactor.redact_log("token=Basic *** secret_123"),
        "token=***"
    );
    assert_eq!(redactor.redact_log("token=Basic secret_123"), "token=***");
    assert_eq!(
        redactor.redact_log(r#"token=Token="secret_123""#),
        "token=***"
    );
    assert_eq!(redactor.redact_log("token=Token secret_123"), "token=***");
    assert_eq!(
        redactor.redact_log("token=Basic secret_123&next=ok"),
        "token=***&next=ok"
    );
    for clean_msg in [
        "token === secret",
        "token=***\ttrailing",
        "token=***",
        "Authorization: *** realm=foo",
        "Bearer === secret",
        r"Bearer \\",
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg);
        assert!(!redactor.contains_secret_pattern(clean_msg));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_quoted_bearer_nbsp_hws_and_non_auth_kv_edge_variants() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let mut secret_cases: Vec<(String, String, Vec<&str>)> = vec![
        // Wave #17 Finding 1: Quoted non-*** Bearer + trailing b64/user:pass
        (
            "f1_bearer_q_b64_1".into(),
            r#"Bearer "tok1" dG9rZW4="#.into(),
            vec!["tok1", "dG9rZW4="],
        ),
        (
            "f1_bearer_q_b64_2".into(),
            r#"Bearer "tok1" c2VjcmV0=="#.into(),
            vec!["tok1", "c2VjcmV0=="],
        ),
        (
            "f1_bearer_q_userpass".into(),
            r#"Bearer "tok1" user:secret_pass"#.into(),
            vec!["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_q_b64_userpass".into(),
            r#"Bearer "tok1" dG9rZW4= user:secret_pass"#.into(),
            vec!["tok1", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_bearer_sq_b64".into(),
            "Bearer 'tok1' dG9rZW4=".into(),
            vec!["tok1", "dG9rZW4="],
        ),
        (
            "f1_bearer_eq_q_b64".into(),
            r#"Bearer="tok1" dG9rZW4="#.into(),
            vec!["tok1", "dG9rZW4="],
        ),
        (
            "f1_bearer_unq_b64".into(),
            "Bearer tok1 dG9rZW4=".into(),
            vec!["tok1", "dG9rZW4="],
        ),
        // Auditor NBSP & Unicode horizontal whitespace caveat
        (
            "nbsp_bearer_qstars_b64".into(),
            "Bearer \"***\"\u{00A0}dG9rZW4=".into(),
            vec!["dG9rZW4="],
        ),
        (
            "nbsp_bearer_stars_b64".into(),
            "Bearer ***\u{00A0}dG9rZW4=".into(),
            vec!["dG9rZW4="],
        ),
        (
            "nbsp_bearer_qtok_userpass".into(),
            "Bearer \"tok1\"\u{00A0}user:secret_pass".into(),
            vec!["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "thinsp_bearer_qstars_b64".into(),
            "Bearer \"***\"\u{2009}dG9rZW4=".into(),
            vec!["dG9rZW4="],
        ),
        (
            "nnbsp_bearer_stars_userpass".into(),
            "Bearer ***\u{202F}user:secret_pass".into(),
            vec!["user:secret_pass", "secret_pass"],
        ),
        (
            "ideosp_bearer_qstars_b64".into(),
            "Bearer \"***\"\u{3000}c2VjcmV0==".into(),
            vec!["c2VjcmV0=="],
        ),
        (
            "nbsp_kv_stars_b64".into(),
            "token=***\u{00A0}dG9rZW4=".into(),
            vec!["dG9rZW4="],
        ),
        (
            "nbsp_kv_stars_basic".into(),
            "token=***\u{00A0}Basic secret_123".into(),
            vec!["Basic", "secret_123"],
        ),
        // Wave #17 Finding 2: Non-auth KV + HTTP_AUTH_SCHEMES / MULTI_PARAM_AUTH_SCHEMES edge variants
        (
            "f2_token_basic_q_b64".into(),
            r#"token=Basic "tok1" dG9rZW4="#.into(),
            vec!["Basic", "tok1", "dG9rZW4="],
        ),
        (
            "f2_token_basic_q_userpass".into(),
            r#"token=Basic "tok1" user:secret_pass"#.into(),
            vec!["Basic", "tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_token_basic_q_sec".into(),
            r#"token=Basic "tok1" secret_123"#.into(),
            vec!["Basic", "tok1", "secret_123"],
        ),
        (
            "f2_token_bearer_q_b64".into(),
            r#"token=Bearer "tok1" dG9rZW4="#.into(),
            vec!["Bearer", "tok1", "dG9rZW4="],
        ),
        (
            "f2_token_bearer_q_sec".into(),
            r#"token=Bearer "tok1" secret_123"#.into(),
            vec!["Bearer", "tok1", "secret_123"],
        ),
        (
            "f2_token_basic_b64_userpass".into(),
            "token=Basic dG9rZW4= user:secret_pass".into(),
            vec!["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_token_basic_sec2".into(),
            "token=Basic secret_123 secret_456".into(),
            vec!["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_token_basic_eq_sec2".into(),
            "token=Basic=secret_123 secret_456".into(),
            vec!["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_token_digest_eq_multi".into(),
            r#"token=Digest="tok1", response="secret_123""#.into(),
            vec!["Digest", "tok1", "secret_123"],
        ),
        (
            "f2_token_digest_eq_stars_multi".into(),
            r#"token=Digest="***", response="secret_123""#.into(),
            vec!["Digest", "secret_123"],
        ),
        (
            "f2_token_oauth_eq_multi".into(),
            r#"token=OAuth="tok1", oauth_token="secret_123""#.into(),
            vec!["OAuth", "tok1", "secret_123"],
        ),
        (
            "f2_token_basic_colon_q".into(),
            r#"token=Basic: "secret_123""#.into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_basic_colon_unq".into(),
            "token=Basic: secret_123".into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_token_colon_q".into(),
            r#"token=Token: "secret_123""#.into(),
            vec!["Token", "secret_123"],
        ),
        (
            "f2_token_stars_basic".into(),
            "token=*** Basic secret_123".into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_qstars_basic".into(),
            r#"token="***" Basic secret_123"#.into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_stars_basic_eq".into(),
            r#"token=*** Basic="secret_123""#.into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_stars_basic_colon".into(),
            r#"token=*** Basic: "secret_123""#.into(),
            vec!["Basic", "secret_123"],
        ),
        (
            "f2_token_stars_b64".into(),
            "token=*** dG9rZW4=".into(),
            vec!["dG9rZW4="],
        ),
        (
            "f2_token_stars_userpass".into(),
            "token=*** user:secret_pass".into(),
            vec!["user:secret_pass", "secret_pass"],
        ),
    ];

    for scheme in [
        "DPoP",
        "Negotiate",
        "NTLM",
        "ApiKey",
        "Concealed",
        "Bot",
        "PAT",
    ] {
        secret_cases.push((
            format!("gen_apikey_{scheme}_q_b64"),
            format!(r#"api_key={scheme} "tok1" dG9rZW4="#),
            vec!["tok1", "dG9rZW4="],
        ));
        secret_cases.push((
            format!("gen_secret_{scheme}_colon_q"),
            format!(r#"secret={scheme}: "secret_123""#),
            vec!["secret_123"],
        ));
    }
    for mscheme in [
        "Digest",
        "AWS4-HMAC-SHA256",
        "OAuth",
        "SCRAM-SHA-256",
        "VAPID",
    ] {
        secret_cases.push((
            format!("gen_password_{mscheme}_eq_multi"),
            format!(r#"password={mscheme}="tok1", response="secret_123""#),
            vec!["tok1", "secret_123"],
        ));
    }

    for (label, raw_msg, canaries) in &secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        assert_eq!(redactor.redact_error_message(raw_msg), raw_scrubbed);
        for canary in canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(
            redactor.redact_text(&raw_scrubbed),
            raw_scrubbed,
            "{label} (raw): non-idempotent"
        );
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        if !label.starts_with("gen_") {
            let inner = json_kv("err", raw_msg, "ok");
            for depth in 0..=4 {
                for (fmt_name, raw) in [
                    ("compact", nest_compact(&inner, depth)),
                    ("pretty", nest_pretty(&inner, depth)),
                ] {
                    let scrubbed = redactor.redact_log(&raw);
                    for canary in canaries {
                        assert!(
                            !scrubbed.contains(canary),
                            "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                        );
                    }
                    assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                    assert!(redactor.contains_secret_pattern(&raw));
                    assert!(
                        !redactor.contains_secret_pattern(&scrubbed),
                        "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                    );
                    verify_all_json_layers(label, &scrubbed, depth);
                }
            }
        }
    }

    // Preserved clean and partial-clean contracts
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1 tok2" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"token=Basic="tok1", X-Safe: "ok""#),
        r#"token=***, X-Safe: "ok""#
    );
    assert_eq!(
        redactor.redact_log(r#"token=Basic="tok1"&next=ok"#),
        "token=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log(r#"{"err":"token=Digest="}"#),
        r#"{"err":"token=***"}"#
    );
    for clean_msg in [
        "token === secret",
        "token=***\ttrailing",
        "token=***\u{00A0}trailing",
        r#"token="***" trailing_word"#,
        "Authorization: *** realm=foo",
        "Bearer \"***\"\u{00A0}trailing_word",
        "Bearer ***\u{00A0}trailing_word",
        "Bearer === secret",
        r"Bearer \\",
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg);
        assert!(!redactor.contains_secret_pattern(clean_msg));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_auth_header_quoted_and_unquoted_trailing_credentials() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let secret_cases: &[(&str, &str, &[&str])] = &[
        // Finding 1: Quoted non-*** (and empty) credentials directly under Authorization / Proxy-Authorization
        (
            "f1_auth_q_b64",
            r#"Authorization: "tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_q_userpass",
            r#"Authorization: "tok1" user:secret_pass"#,
            &["tok1", "user:secret_pass", "secret_pass"],
        ),
        (
            "f1_auth_q_sec",
            r#"Authorization: "tok1" secret_123"#,
            &["tok1", "secret_123"],
        ),
        (
            "f1_proxy_q_b64",
            r#"Proxy-Authorization: "tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_sq_b64",
            "Authorization: 'tok1' dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_autheq_q_b64",
            r#"Authorization="tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_proxyeq_q_b64",
            r#"Proxy-Authorization="tok1" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_q_nbsp_b64",
            "Authorization: \"tok1\"\u{00A0}dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_empty_q_b64",
            r#"Authorization: "" dG9rZW4="#,
            &["dG9rZW4="],
        ),
        (
            "f1_auth_esc_dq_b64",
            r#"Authorization: \"tok1\" dG9rZW4="#,
            &["tok1", "dG9rZW4="],
        ),
        (
            "f1_auth_esc_sq_b64",
            r"Authorization: \'tok1\' dG9rZW4=",
            &["tok1", "dG9rZW4="],
        ),
        // Finding 2 (Option B): Unquoted scheme credentials + trailing b64/user:pass/chained schemes/assigns
        (
            "f2_auth_basic_b64_userpass",
            "Authorization: Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_proxy_basic_b64_userpass",
            "Proxy-Authorization: Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_colon_sp_b64_userpass",
            "Authorization: Basic: dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_colon_tight_b64_userpass",
            "Authorization: Basic:dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_dpop_sec_b64",
            "Authorization: DPoP secret_123 dG9rZW4=",
            &["DPoP", "secret_123", "dG9rZW4="],
        ),
        (
            "f2_auth_token_sec_userpass",
            "Authorization: Token secret_123 user:secret_pass",
            &["Token", "secret_123", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_autheq_basic_b64_userpass",
            "Authorization=Basic dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_sp_eq_b64_userpass",
            "Authorization: Basic = dG9rZW4= user:secret_pass",
            &["Basic", "dG9rZW4=", "user:secret_pass", "secret_pass"],
        ),
        (
            "f2_auth_basic_eq_sec2",
            "Authorization: Basic=secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_autheq_basic_eq_sec2",
            "Authorization=Basic=secret_123 secret_456",
            &["Basic", "secret_123", "secret_456"],
        ),
        (
            "f2_auth_basic_q_b64",
            r#"Authorization: Basic "tok1" dG9rZW4="#,
            &["Basic", "tok1", "dG9rZW4="],
        ),
        (
            "f2_auth_digest_eq_multi",
            r#"Authorization: Digest="tok1", response="secret_123""#,
            &["Digest", "tok1", "secret_123"],
        ),
        (
            "f2_auth_basic_colon_q",
            r#"Authorization: Basic: "secret_123""#,
            &["Basic", "secret_123"],
        ),
        (
            "f2_auth_stars_basic_sec",
            "Authorization: *** Basic secret_123",
            &["Basic", "secret_123"],
        ),
        (
            "f2_auth_basic_chained_dpop",
            "Authorization: Basic dG9rZW4= DPoP secret_456",
            &["Basic", "dG9rZW4=", "DPoP", "secret_456"],
        ),
    ];

    for (label, raw_msg, canaries) in secret_cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        assert_eq!(redactor.redact_error_message(raw_msg), raw_scrubbed);
        for canary in *canaries {
            assert!(
                !raw_scrubbed.contains(canary),
                "{label} (raw): leaked `{canary}` in {raw_scrubbed}"
            );
        }
        assert_eq!(
            redactor.redact_text(&raw_scrubbed),
            raw_scrubbed,
            "{label} (raw): non-idempotent"
        );
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        for cap in 0..=raw_msg.len() {
            let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
            for canary in *canaries {
                assert!(
                    !sanitized.contains(canary),
                    "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                );
            }
        }

        let inner = json_kv("err", raw_msg, "ok");
        for depth in 0..=4 {
            for (fmt_name, raw) in [
                ("compact", nest_compact(&inner, depth)),
                ("pretty", nest_pretty(&inner, depth)),
            ] {
                let scrubbed = redactor.redact_log(&raw);
                for canary in *canaries {
                    assert!(
                        !scrubbed.contains(canary),
                        "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                    );
                }
                assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                assert!(redactor.contains_secret_pattern(&raw));
                assert!(
                    !redactor.contains_secret_pattern(&scrubbed),
                    "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                );
                verify_all_json_layers(label, &scrubbed, depth);
            }
        }
    }

    // Preserved partial-clean and clean contracts
    assert_eq!(
        redactor.redact_log("Authorization: Basic secret_123 trailing_word"),
        "Authorization: *** trailing_word"
    );
    assert_eq!(
        redactor.redact_log("Authorization: Basic secret_123 realm=foo"),
        "Authorization: *** realm=foo"
    );
    assert_eq!(
        redactor.redact_log(r#"Authorization: Basic secret_123, X-Safe: "ok""#),
        r#"Authorization: ***, X-Safe: "ok""#
    );
    assert_eq!(
        redactor.redact_log("Authorization: Basic secret_123 token failed"),
        "Authorization: *** token failed"
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"Bearer "tok1 tok2" trailing_word"#),
        r#"Bearer "***" trailing_word"#
    );
    assert_eq!(
        redactor.redact_log(r#"token=Basic="tok1", X-Safe: "ok""#),
        r#"token=***, X-Safe: "ok""#
    );
    assert_eq!(
        redactor.redact_log(r#"token=Basic="tok1"&next=ok"#),
        "token=***&next=ok"
    );
    assert_eq!(
        redactor.redact_log(r#"{"err":"token=Digest="}"#),
        r#"{"err":"token=***"}"#
    );
    for clean_msg in [
        "Authorization: *** realm=foo",
        r#"Authorization: *** X-Safe: "ok""#,
        "Authorization: *** token failed",
        "Authorization: *** trailing_word",
        "token === secret",
        "token=***\ttrailing",
        r#"token="***" trailing_word"#,
    ] {
        assert_eq!(redactor.redact_log(clean_msg), clean_msg);
        assert!(!redactor.contains_secret_pattern(clean_msg));
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_all_auth_schemes_tight_colon_chained_and_eq_param_kv() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let all_schemes = [
        "Basic",
        "Bearer",
        "Token",
        "ApiKey",
        "Api-Key",
        "Api_Key",
        "Digest",
        "Negotiate",
        "NTLM",
        "AWS4-HMAC-SHA256",
        "OAuth",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
        "DPoP",
        "GNAP",
        "Concealed",
        "Private-Token",
        "PAT",
        "Bot",
    ];

    for scheme in all_schemes {
        let cases = [
            (
                format!("{scheme}_auth_colon_param_kv"),
                format!(r#"Authorization: {scheme}:username="alice", response="secret_mp""#),
                "Authorization: ***",
                vec!["alice", "secret_mp"],
            ),
            (
                format!("{scheme}_proxy_colon_param_kv"),
                format!(r#"Proxy-Authorization: {scheme}:username="alice", response="secret_mp""#),
                "Proxy-Authorization: ***",
                vec!["alice", "secret_mp"],
            ),
            (
                format!("{scheme}_autheq_colon_param_kv"),
                format!(r#"Authorization={scheme}:username="alice", response="secret_mp""#),
                "Authorization=***",
                vec!["alice", "secret_mp"],
            ),
            (
                format!("{scheme}_autheq_colon_q_param_kv"),
                format!(r#"Authorization={scheme}:"tok1", response="secret_mp""#),
                "Authorization=***",
                vec!["tok1", "secret_mp"],
            ),
            (
                format!("{scheme}_autheq_eq3_param_kv"),
                format!(r#"Authorization={scheme} === username="alice", response="secret_mp""#),
                "Authorization=***",
                vec!["alice", "secret_mp"],
            ),
            (
                format!("{scheme}_tokeneq_eq3_param_kv"),
                format!(r#"token={scheme} === username="alice", response="secret_mp""#),
                "token=***",
                vec!["alice", "secret_mp"],
            ),
        ];

        for (label, raw_msg, expected_raw, canaries) in cases {
            let raw_scrubbed = redactor.redact_log(&raw_msg);
            assert_eq!(
                raw_scrubbed, expected_raw,
                "{label} (raw): unexpected output `{raw_scrubbed}`"
            );
            assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
            assert!(redactor.contains_secret_pattern(&raw_msg));
            assert!(!redactor.contains_secret_pattern(&raw_scrubbed));

            for cap in 0..=raw_msg.len() {
                let sanitized = redactor.sanitize_enricher_input(&raw_msg, cap);
                for canary in &canaries {
                    assert!(
                        !sanitized.contains(canary),
                        "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                    );
                }
            }

            let inner = json_kv("err", &raw_msg, "ok");
            for depth in 0..=4 {
                for (fmt_name, raw) in [
                    ("compact", nest_compact(&inner, depth)),
                    ("pretty", nest_pretty(&inner, depth)),
                ] {
                    let scrubbed = redactor.redact_log(&raw);
                    for canary in &canaries {
                        assert!(
                            !scrubbed.contains(canary),
                            "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                        );
                    }
                    assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                    assert!(redactor.contains_secret_pattern(&raw));
                    assert!(!redactor.contains_secret_pattern(&scrubbed));
                    verify_all_json_layers(&label, &scrubbed, depth);
                }
            }
        }
    }

    let edge_cases: &[(&str, &str, &str, &[&str])] = &[
        (
            "basic_colon_dpop",
            "Authorization: Basic:DPoP secret_456",
            "Authorization: ***",
            &["DPoP", "secret_456"],
        ),
        (
            "basic_sp_token_colon_param",
            r#"Authorization: Basic Token:username="alice", response="secret_mp""#,
            "Authorization: ***",
            &["Token", "alice", "secret_mp"],
        ),
        (
            "basic_colon_eq3_secret",
            "Authorization: Basic:=== secret_123",
            "Authorization: ***",
            &["secret_123"],
        ),
        (
            "basic_colon_eq_q_b64",
            r#"Authorization: Basic:="tok1" dG9rZW4="#,
            "Authorization: ***",
            &["tok1", "dG9rZW4="],
        ),
        (
            "basic_colon_sp_eq_param",
            r#"Authorization: Basic: = username="alice", response="secret_mp""#,
            "Authorization: ***",
            &["alice", "secret_mp"],
        ),
        (
            "token_basic_colon_sp_eq_param",
            r#"token=Basic: = username="alice", response="secret_mp""#,
            "token=***",
            &["alice", "secret_mp"],
        ),
        (
            "token_basic_colon_tight_eq_param",
            r#"token=Basic:=username="alice", response="secret_mp""#,
            "token=***",
            &["alice", "secret_mp"],
        ),
        (
            "gnap_colon_sq_param",
            "Authorization: GNAP:username='alice', response='secret_mp'",
            "Authorization: ***",
            &["alice", "secret_mp"],
        ),
        (
            "gnap_colon_nbsp_param",
            "Authorization: GNAP:\u{00A0}username=\"alice\", response=\"secret_mp\"",
            "Authorization: ***",
            &["alice", "secret_mp"],
        ),
        (
            "gnap_colon_nbsp_around_eq",
            "Authorization: GNAP:username\u{00A0}=\u{00A0}\"alice\", response=\"secret_mp\"",
            "Authorization: ***",
            &["alice", "secret_mp"],
        ),
        (
            "gnap_colon_param_x_safe",
            r#"Authorization: GNAP:username="alice", response="secret_mp", X-Safe: "ok""#,
            r#"Authorization: ***, X-Safe: "ok""#,
            &["alice", "secret_mp"],
        ),
        (
            "gnap_option_b_trailing_word",
            "Authorization: GNAP secret_tok trailing_word",
            "Authorization: *** trailing_word",
            &["GNAP", "secret_tok"],
        ),
    ];

    for (label, raw_msg, expected, canaries) in edge_cases {
        let scrubbed = redactor.redact_log(raw_msg);
        assert_eq!(scrubbed, *expected, "{label}: unexpected `{scrubbed}`");
        assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
        for canary in *canaries {
            assert!(!scrubbed.contains(canary), "{label}: leaked `{canary}`");
        }
        // Exercise UTF-8 cap boundary around multi-byte NBSP
        for cap in 0..=raw_msg.len() {
            let capped = redactor.sanitize_enricher_input(raw_msg, cap);
            assert!(capped.len() <= cap);
            for canary in *canaries {
                assert!(
                    !capped.contains(canary),
                    "{label} cap={cap}: leaked `{canary}`"
                );
            }
        }
    }
}

// spec: SEC-041, SEC-042, REC-005, INV-15, TM-18
#[test]
fn sec_041_042_redactor_scrubs_space_separated_auth_param_kv_after_quoted_stars_and_schemes() {
    use std::collections::BTreeMap;

    use crate::authn::json::JsonValue;

    let redactor = Redactor::new();

    let json_kv = |k: &str, val: &str, pub_val: &str| -> String {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), JsonValue::String(val.to_owned()));
        map.insert("pub".to_owned(), JsonValue::String(pub_val.to_owned()));
        JsonValue::Object(map).to_jcs_string()
    };

    let nest_compact = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let mut map = BTreeMap::new();
            map.insert(format!("l{d}"), JsonValue::String(cur));
            map.insert("pub".to_owned(), JsonValue::String("ok".to_owned()));
            cur = JsonValue::Object(map).to_jcs_string();
        }
        cur
    };

    let nest_pretty = |inner: &str, depth: usize| -> String {
        let mut cur = inner.to_owned();
        for d in 0..depth {
            let encoded = JsonValue::String(cur).to_jcs_string();
            cur = format!("{{\n  \"pub\": \"ok\",\n  \"l{d}\": {encoded}\n}}");
        }
        cur
    };

    let verify_all_json_layers = |label: &str, s: &str, depth: usize| {
        let mut cur = s.to_owned();
        for d in (0..=depth).rev() {
            let parsed = JsonValue::parse(&cur).unwrap_or_else(|e| {
                panic!("{label} d={depth} layer={d}: invalid JSON: {e} ({cur})")
            });
            if d > 0 {
                assert_eq!(
                    parsed.get_str("pub"),
                    Some("ok"),
                    "{label} d={depth} layer={d}: lost sibling pub=ok ({cur})"
                );
                cur = parsed
                    .get_str(&format!("l{}", d - 1))
                    .expect("layer key")
                    .to_owned();
            } else {
                assert!(
                    parsed.get_str("pub").is_some(),
                    "{label} d={depth} layer=0: lost inner sibling pub ({cur})"
                );
            }
        }
    };

    let mut cases: Vec<(String, String, &'static str, Vec<&'static str>, bool)> = vec![
        (
            "v1_auth_q_sp_param".to_owned(),
            r#"Authorization: "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "v2_auth_stars_sp_param".to_owned(),
            r#"Authorization: *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "v3_auth_qstars_sp_param".to_owned(),
            r#"Authorization: "***" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "v4_auth_bearer_stars_sp_param".to_owned(),
            r#"Authorization: Bearer *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["Bearer", "alice", "secret_mp"],
            true,
        ),
        (
            "v5_auth_gnap_stars_sp_param".to_owned(),
            r#"Authorization: GNAP *** username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["GNAP", "alice", "secret_mp"],
            true,
        ),
        (
            "v6_auth_gnap_q_sp_param".to_owned(),
            r#"Authorization: GNAP "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["GNAP", "tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "v7_auth_bearer_q_sp_param".to_owned(),
            r#"Authorization: Bearer "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["Bearer", "tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_single_quoted_param".to_owned(),
            r#"Authorization: *** username="alice""#.to_owned(),
            "Authorization: ***",
            vec!["alice"],
            true,
        ),
        (
            "auth_stars_sq_param".to_owned(),
            "Authorization: *** username='alice', response='secret_mp'".to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_esc_q_param".to_owned(),
            r#"Authorization: *** username=\"alice\""#.to_owned(),
            "Authorization: ***",
            vec!["alice"],
            false,
        ),
        (
            "auth_stars_sp_eq_param".to_owned(),
            r#"Authorization: *** username = "alice", response = "secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_eq2_param".to_owned(),
            r#"Authorization: *** username=="alice", response=="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_unquoted_comma_multi".to_owned(),
            "Authorization: *** username=alice, response=secret_mp".to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_unquoted_sp_multi".to_owned(),
            "Authorization: *** username=alice response=secret_mp".to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_realm_comma_response".to_owned(),
            r#"Authorization: *** realm=foo, response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["secret_mp"],
            true,
        ),
        (
            "auth_stars_quoted_realm".to_owned(),
            r#"Authorization: *** realm="secret_realm""#.to_owned(),
            "Authorization: ***",
            vec!["secret_realm"],
            true,
        ),
        (
            "auth_q_tight_param".to_owned(),
            r#"Authorization: "tok1"username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_tight_param".to_owned(),
            r#"Authorization: ***username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "auth_stars_b64_then_param".to_owned(),
            r#"Authorization: *** dG9rZW4= username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["dG9rZW4=", "alice", "secret_mp"],
            true,
        ),
        (
            "auth_unquoted_cred_sp_param".to_owned(),
            r#"Authorization: secret_tok username="alice", response="secret_mp""#.to_owned(),
            "Authorization: ***",
            vec!["secret_tok", "alice", "secret_mp"],
            true,
        ),
        (
            "token_unquoted_cred_sp_param".to_owned(),
            r#"token=secret_tok username="alice", response="secret_mp""#.to_owned(),
            "token=***",
            vec!["secret_tok", "alice", "secret_mp"],
            true,
        ),
        (
            "token_stars_sp_param".to_owned(),
            r#"token=*** username="alice", response="secret_mp""#.to_owned(),
            "token=***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "token_qstars_sp_param".to_owned(),
            r#"token="***" username="alice", response="secret_mp""#.to_owned(),
            "token=***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_q_sp_param".to_owned(),
            r#"Bearer "tok1" username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["tok1", "alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_qstars_sp_param".to_owned(),
            r#"Bearer "***" username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_stars_sp_param".to_owned(),
            r#"Bearer *** username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_stars_nbsp_param".to_owned(),
            "Bearer ***\u{00A0}username=\"alice\", response=\"secret_mp\"".to_owned(),
            "Bearer ***",
            vec!["alice", "secret_mp"],
            true,
        ),
        (
            "standalone_bearer_unq_sp_param".to_owned(),
            r#"Bearer secret_tok username="alice", response="secret_mp""#.to_owned(),
            "Bearer ***",
            vec!["secret_tok", "alice", "secret_mp"],
            true,
        ),
    ];

    let all_schemes = [
        "Basic",
        "Bearer",
        "Token",
        "ApiKey",
        "Api-Key",
        "Api_Key",
        "Digest",
        "Negotiate",
        "NTLM",
        "AWS4-HMAC-SHA256",
        "OAuth",
        "HOBA",
        "Mutual",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "VAPID",
        "DPoP",
        "GNAP",
        "Concealed",
        "Private-Token",
        "PAT",
        "Bot",
    ];
    for scheme in all_schemes {
        for (hdr_name, prefix, exp) in [
            ("auth", "Authorization: ", "Authorization: ***"),
            ("proxy", "Proxy-Authorization: ", "Proxy-Authorization: ***"),
            ("autheq", "Authorization=", "Authorization=***"),
            ("proxyeq", "Proxy-Authorization=", "Proxy-Authorization=***"),
            ("tokeneq", "token=", "token=***"),
        ] {
            for (sep_name, sep) in [
                ("sp", " "),
                ("tab", "\t"),
                ("nbsp", "\u{00A0}"),
                ("colon", ":"),
                ("eq", "="),
                ("eq2", "=="),
                ("eq3", " === "),
            ] {
                let deep = (scheme == "Bearer" || scheme == "GNAP" || scheme == "Basic")
                    && (sep_name == "sp" || sep_name == "colon");
                cases.push((
                    format!("{hdr_name}_{scheme}_{sep_name}_stars_sp_param"),
                    format!(r#"{prefix}{scheme}{sep}*** username="alice", response="secret_mp""#),
                    exp,
                    vec!["alice", "secret_mp"],
                    deep,
                ));
                cases.push((
                    format!("{hdr_name}_{scheme}_{sep_name}_q_sp_param"),
                    format!(
                        r#"{prefix}{scheme}{sep}"tok1" username="alice", response="secret_mp""#
                    ),
                    exp,
                    vec!["tok1", "alice", "secret_mp"],
                    deep,
                ));
            }
        }
    }

    for (label, raw_msg, expected_raw, canaries, check_deep) in &cases {
        let raw_scrubbed = redactor.redact_log(raw_msg);
        assert_eq!(
            raw_scrubbed, *expected_raw,
            "{label} (raw): unexpected `{raw_scrubbed}`"
        );
        assert_eq!(redactor.redact_text(&raw_scrubbed), raw_scrubbed);
        assert!(redactor.contains_secret_pattern(raw_msg));
        assert!(
            !redactor.contains_secret_pattern(&raw_scrubbed),
            "{label} (raw): scrubbed still flagged: {raw_scrubbed}"
        );

        if *check_deep {
            for cap in 0..=raw_msg.len() {
                let sanitized = redactor.sanitize_enricher_input(raw_msg, cap);
                for canary in canaries {
                    assert!(
                        !sanitized.contains(canary),
                        "{label} (cap={cap}): leaked `{canary}` in {sanitized}"
                    );
                }
            }
            let inner = json_kv("err", raw_msg, "ok");
            for depth in 0..=4 {
                for (fmt_name, raw) in [
                    ("compact", nest_compact(&inner, depth)),
                    ("pretty", nest_pretty(&inner, depth)),
                ] {
                    let scrubbed = redactor.redact_log(&raw);
                    for canary in canaries {
                        assert!(
                            !scrubbed.contains(canary),
                            "{label} ({fmt_name} d={depth}): leaked `{canary}` in {scrubbed}"
                        );
                    }
                    assert_eq!(redactor.redact_text(&scrubbed), scrubbed);
                    assert!(redactor.contains_secret_pattern(&raw));
                    assert!(
                        !redactor.contains_secret_pattern(&scrubbed),
                        "{label} ({fmt_name} d={depth}): scrubbed still flagged: {scrubbed}"
                    );
                    verify_all_json_layers(label, &scrubbed, depth);
                }
            }
        }
    }

    // Preserved Option B, delimiter-bounded, and clean contracts
    for (raw, expected) in [
        (
            "Authorization: Bearer secret_tok trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization: Basic dXNlcjpwYXNzMTI= trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization: GNAP secret_tok trailing_word",
            "Authorization: *** trailing_word",
        ),
        (
            "Authorization: Basic secret_123 realm=foo",
            "Authorization: *** realm=foo",
        ),
        (
            r#"Authorization: "tok1" username="alice", X-Safe: "ok""#,
            r#"Authorization: ***, X-Safe: "ok""#,
        ),
        (
            r#"Authorization: *** username="alice", X-Safe: "ok""#,
            r#"Authorization: ***, X-Safe: "ok""#,
        ),
        (
            r#"Authorization=*** username="alice"&next=ok"#,
            "Authorization=***&next=ok",
        ),
        (
            "Authorization=Bearer === secret_123; next=ok",
            "Authorization=***; next=ok",
        ),
    ] {
        assert_eq!(redactor.redact_log(raw), expected, "preserved {raw}");
    }
    for clean in [
        "Authorization: *** realm=foo",
        r#"Authorization: "***" realm=foo"#,
        r#"Authorization: *** X-Safe: "ok""#,
        "Authorization: *** trailing_word",
        "Authorization: *** token failed",
        "token=***\ttrailing",
        "Bearer ***\u{00A0}trailing_word",
        r#"Bearer "***" trailing_word"#,
    ] {
        assert_eq!(redactor.redact_log(clean), clean, "clean {clean}");
        assert!(!redactor.contains_secret_pattern(clean), "clean {clean}");
    }
}
