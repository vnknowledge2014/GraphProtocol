//! Peer mTLS SPIFFE verification, `Vault` secret loading, zero bearer passthrough, `EgressGuard`
//! DNS-pinning, and `gap-net`-backed RFC 8693 Token Exchange (`ADR-033`, `FED-008`, `SEC-001`,
//! `SEC-011`, `SEC-012`, `SEC-075`, `INV-09`, `INV-15`, `ARC-010`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gap_core::clock::Clock;
use gap_core::config::{PeerBranchSpec, PeerMtlsConfig, SecretRef};
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo};
use gap_core::ids::TenantId;
use gap_core::secret::Secret;
use gap_net::{HttpClient, HttpRequest, TlsClientConfig};
use gap_ngc_sdk::connector::{CallScope, NgcResult, is_sensitive_metadata_key};
use gap_sec::authn::{
    ExchangedToken, MtlsAuthenticator, RFC8693_ACCESS_TOKEN_TYPE, SpiffeBinding,
    TokenExchangeClient, TokenExchangeRequest, TokenExchangeTransport, VerifiedClientCert,
    intersect_delegated_scopes,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::egress::{DnsResolver, EgressPolicy, StdDnsResolver};
use gap_sec::vault::{
    Redactor, SecretBytes, SecretString, Vault, VaultError, contains_builtin_secret_pattern,
};
use http::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use serde_json::Value;
use tokio::time::sleep_until;

use crate::config::is_valid_spiffe_uri;
use crate::error::{forbidden_error, sanitize_message};

const MAX_STS_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_TOKEN_MARGIN_SECS: i64 = 30;
const MAX_TOKEN_CACHE_ENTRIES: usize = 4096;

/// Resolved zeroizing mTLS material loaded from [`Vault`] (`FED-008`, `SEC-040`, `INV-15`).
#[derive(Debug)]
pub struct PeerMtlsMaterial {
    /// CA certificate PEM/DER bundle.
    pub ca_cert: Option<SecretBytes>,
    /// Client mTLS certificate chain PEM/DER.
    pub client_cert: Option<SecretBytes>,
    /// Client mTLS private key PEM/DER.
    pub client_key: Option<SecretBytes>,
}

impl PeerMtlsMaterial {
    /// Resolves mTLS material from [`Vault`] using branch overrides if present or `[federation.mtls]`
    /// fallback, registering any UTF-8 secret material with [`Redactor`] (`SEC-040`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::Unauthenticated`] if required cert/key secrets are missing, unpaired,
    /// or fail basic PEM sanity checks.
    pub fn load_from_vault(
        vault: &dyn Vault,
        mtls: &PeerMtlsConfig,
        branch_spec: Option<&PeerBranchSpec>,
        redactor: &Redactor,
    ) -> NgcResult<Self> {
        let ca_ref = branch_spec
            .and_then(|b| b.tls_ca_secret.as_ref())
            .or(mtls.ca_cert_secret.as_ref());
        let cert_ref = branch_spec
            .and_then(|b| b.tls_cert_secret.as_ref())
            .or(mtls.cert_secret.as_ref());
        let key_ref = branch_spec
            .and_then(|b| b.tls_key_secret.as_ref())
            .or(mtls.key_secret.as_ref());

        if cert_ref.is_some() != key_ref.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "mTLS client cert and key secret references must both be configured",
            ));
        }
        if mtls.require_client_cert && cert_ref.is_none() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "mTLS requires client certificate and key secrets",
            ));
        }

        let ca_cert = ca_ref
            .map(|r| resolve_vault_secret_bytes(r, vault, redactor))
            .transpose()?;
        let client_cert = cert_ref
            .map(|r| resolve_vault_secret_bytes(r, vault, redactor))
            .transpose()?;
        let client_key = key_ref
            .map(|r| resolve_vault_secret_bytes(r, vault, redactor))
            .transpose()?;

        for (label, maybe_bytes) in [
            ("ca_cert", ca_cert.as_ref()),
            ("client_cert", client_cert.as_ref()),
            ("client_key", client_key.as_ref()),
        ] {
            if let Some(bytes) = maybe_bytes {
                let raw = bytes.expose_secret();
                if raw.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        format!("mTLS {label} material from Vault must not be empty"),
                    ));
                }
                if let Ok(text) = std::str::from_utf8(raw)
                    && text.trim_start().starts_with("-----")
                    && !text.contains("-----BEGIN ")
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        format!("mTLS {label} PEM material is malformed"),
                    ));
                }
            }
        }

        Ok(Self {
            ca_cert,
            client_cert,
            client_key,
        })
    }
}

fn is_vault_key_miss(err: &VaultError) -> bool {
    matches!(
        err,
        VaultError::NotFound { .. } | VaultError::InvalidKey { .. }
    )
}

/// Resolves a [`SecretRef`] from [`Vault`] into zeroizing [`SecretBytes`] and registers UTF-8
/// material with [`Redactor`] (`SEC-040`, `INV-15`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::Unauthenticated`] if the secret cannot be resolved.
pub fn resolve_vault_secret_bytes(
    secret_ref: &SecretRef,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<SecretBytes> {
    let resolved = match secret_ref {
        SecretRef::Vault { provider, name } => {
            let composite = format!("{provider}/{name}");
            vault
                .get_secret_bytes(&composite)
                .or_else(|_| vault.get_secret_bytes(name))
        }
        SecretRef::Env { var } => match vault.get_secret_bytes(&format!("env://{var}")) {
            Ok(bytes) => Ok(bytes),
            Err(err) if is_vault_key_miss(&err) => vault.get_secret_bytes(var),
            Err(err) => Err(err),
        },
        SecretRef::File { path } => match vault.get_secret_bytes(&format!("file://{path}")) {
            Ok(bytes) => Ok(bytes),
            Err(err) if is_vault_key_miss(&err) => vault.get_secret_bytes(path),
            Err(err) => Err(err),
        },
    };

    let bytes = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "peer credential could not be resolved from Vault",
        )
    })?;
    if let Ok(text) = std::str::from_utf8(bytes.expose_secret()) {
        redactor.register_secret(&SecretString::from_slice(text));
    }
    Ok(bytes)
}

/// Resolves a [`SecretRef`] string (`env://...`, `file:///...`, `secret://...`, or key name)
/// into a [`SecretString`] and registers it with [`Redactor`] (`INV-15`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::Unauthenticated`] if parsing or Vault lookup fails.
pub fn resolve_vault_secret_str(
    secret_ref: &str,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<SecretString> {
    let resolved = if secret_ref.contains("://") {
        let parsed = SecretRef::from_str(secret_ref).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "invalid secret reference for peer adapter",
            )
        })?;
        match parsed {
            SecretRef::Vault { provider, name } => {
                let composite = format!("{provider}/{name}");
                vault
                    .get_secret(&composite)
                    .or_else(|_| vault.get_secret(&name))
            }
            SecretRef::Env { var } => match vault.get_secret(&format!("env://{var}")) {
                Ok(sec) => Ok(sec),
                Err(err) if is_vault_key_miss(&err) => vault.get_secret(&var),
                Err(err) => Err(err),
            },
            SecretRef::File { path } => match vault.get_secret(&format!("file://{path}")) {
                Ok(sec) => Ok(sec),
                Err(err) if is_vault_key_miss(&err) => vault.get_secret(&path),
                Err(err) => Err(err),
            },
        }
    } else {
        vault.get_secret(secret_ref)
    };
    let secret = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "peer secret could not be resolved from Vault",
        )
    })?;
    redactor.register_secret(&secret);
    Ok(secret)
}

/// Verifies an mTLS peer certificate via [`MtlsAuthenticator`] and exact `pinned_spiffe_id` SAN URI
/// pinning, failing closed on unverified chains or identity mismatch (`FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::Unauthenticated`] when `cert.chain_verified == false` or binding fails,
/// and [`NgcErrorCode::PermissionDenied`] when `pinned_spiffe_id` does not match any SAN URI.
pub fn verify_peer_cert(
    cert: &VerifiedClientCert,
    pinned_spiffe_id: Option<&str>,
    allowed_bindings: &[SpiffeBinding],
) -> NgcResult<Principal> {
    if !cert.chain_verified {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "mTLS peer certificate chain is not verified",
        ));
    }

    if let Some(expected) = pinned_spiffe_id {
        if !is_valid_spiffe_uri(expected) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "configured pinned_spiffe_id is not a valid SPIFFE URI",
            ));
        }
        if !cert.san_uris.iter().any(|u| u == expected) {
            return Err(forbidden_error());
        }
    }

    if !allowed_bindings.is_empty() {
        let authn = MtlsAuthenticator::new(allowed_bindings.iter().cloned());
        if let Some(expected) = pinned_spiffe_id {
            let mut pinned_cert = cert.clone();
            pinned_cert.san_uris = vec![expected.to_owned()];
            let derived = authn
                .authenticate(&pinned_cert, None)
                .map_err(NgcErrorInfo::from)?;
            return Ok(derived.principal);
        }
        let derived = authn.authenticate(cert, None).map_err(NgcErrorInfo::from)?;
        return Ok(derived.principal);
    }

    let spiffe_subject = pinned_spiffe_id
        .map(str::to_owned)
        .or_else(|| {
            cert.san_uris
                .iter()
                .find(|u| is_valid_spiffe_uri(u))
                .cloned()
        })
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "mTLS peer certificate lacks a valid SPIFFE SAN URI",
            )
        })?;

    let mut principal = Principal::new(
        spiffe_subject,
        PrincipalKind::Service,
        TenantId::default_tenant(),
    );
    principal.attrs.insert(
        "cert_thumbprint".to_owned(),
        AttrValue::Text(cert.sha256_thumbprint.clone()),
    );
    Ok(principal)
}

/// Returns `true` if `key` matches any sensitive credential/auth/session/JWT metadata or
/// principal attribute key (`SEC-011`, `FED-008`, `INV-15`).
#[must_use]
pub(crate) fn is_sensitive_header_or_attr_key(key: &str) -> bool {
    if is_sensitive_metadata_key(key) {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    lower.contains("jwt")
        || lower.contains("auth")
        || lower.contains("session")
        || lower.contains("bearer")
        || lower.contains("credential")
        || lower.contains("pass")
}

/// Returns `true` if `key` is an HTTP framing or hop-by-hop header that MUST NOT be forwarded
/// from caller `CallScope.metadata` onto outbound HTTP peer requests (`SEC-075`).
#[must_use]
pub(crate) fn is_framing_or_hop_by_hop_header(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-type"
            | "accept"
    )
}

/// Returns `true` if `val` contains a `Bearer` prefix/token, a compact JWS/JWE token, or any
/// `SEC-041` built-in credential pattern (cloud/API keys, URL userinfo, PEM private keys,
/// embedded JWTs, or sensitive `key=value` assignments) (`SEC-011`, `SEC-041`, `FED-008`, `INV-15`).
#[must_use]
pub(crate) fn contains_sensitive_credential_value(val: &str) -> bool {
    contains_bearer_prefix(val) || contains_compact_jws(val) || contains_builtin_secret_pattern(val)
}

fn contains_bearer_prefix(val: &str) -> bool {
    let bytes = val.as_bytes();
    let mut i = 0_usize;
    while i + 6 < bytes.len() {
        if bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && let Some(next_ch) = val[i + 6..].chars().next()
            && (next_ch.is_whitespace() || next_ch.is_control())
        {
            return true;
        }
        if let Some(ch) = val[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn is_valid_b64url_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let trimmed = seg.trim_end_matches('=');
    let pad_len = seg.len() - trimmed.len();
    if pad_len > 2 || trimmed.is_empty() {
        return false;
    }
    if pad_len > 0 && !seg.len().is_multiple_of(4) {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_jose_run_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.')
}

fn is_valid_b64url_or_eq_prefix(seg: &str) -> bool {
    if is_valid_b64url_segment(seg) {
        return true;
    }
    if let Some((before_eq, _)) = seg.split_once('=') {
        return !before_eq.is_empty() && is_valid_b64url_segment(before_eq);
    }
    false
}

fn run_contains_compact_jose(run: &str) -> bool {
    let segs: Vec<&str> = run.split('.').collect();
    if segs.len() < 3 {
        return false;
    }
    for (i, &seg) in segs.iter().enumerate() {
        if i + 2 >= segs.len() {
            break;
        }
        if !gap_sec::vault::segment_starts_or_embeds_jose_header(seg) {
            continue;
        }
        // 1. 3-segment JWS (`h.p.s`, including suffixed/wrapped/`=`-delimited runs like `jwt=h.p.s=1`)
        if is_valid_b64url_or_eq_prefix(segs[i + 1]) && is_valid_b64url_or_eq_prefix(segs[i + 2]) {
            return true;
        }
        // 2. 5-segment RFC 7516 JWE (`h.ek.iv.ct.tag`, including `dir` mode `h..iv.ct.tag`)
        if i + 4 < segs.len()
            && (segs[i + 1].is_empty() || is_valid_b64url_or_eq_prefix(segs[i + 1]))
            && is_valid_b64url_or_eq_prefix(segs[i + 2])
            && is_valid_b64url_or_eq_prefix(segs[i + 3])
            && is_valid_b64url_or_eq_prefix(segs[i + 4])
        {
            return true;
        }
        // 3. Unsecured RFC 7519 §6 JWT (`alg=none`, `h.p.` including dot-wrapped `v1.h.p..end` or `h.p.=1`)
        if is_valid_b64url_or_eq_prefix(segs[i + 1])
            && (segs[i + 2].is_empty() || segs[i + 2].starts_with('='))
        {
            return true;
        }
    }
    false
}

fn contains_compact_jws(val: &str) -> bool {
    let bytes = val.as_bytes();
    let mut pos = 0_usize;
    while pos < bytes.len() {
        while pos < bytes.len() && !is_jose_run_byte(bytes[pos]) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let run_start = pos;
        while pos < bytes.len() && is_jose_run_byte(bytes[pos]) {
            pos += 1;
        }
        if run_contains_compact_jose(&val[run_start..pos]) {
            return true;
        }
    }
    false
}

/// Strips all sensitive inbound metadata keys (`authorization`, `proxy-authorization`, `cookie`,
/// `*-bin`, `*token*`, `*secret*`, `*key*`, `*jwt*`, `*auth*`, `*session*`, `*bearer*`,
/// `*credential*`, `*pass*`), framing/hop-by-hop headers, and `Bearer `/compact-JWS values from
/// `CallScope.metadata` so caller credentials NEVER traverse outbound peer RPCs (`FED-008`, `SEC-011`, `TM-04`).
#[must_use]
pub fn sanitize_outbound_metadata(scope: &CallScope) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in &scope.metadata {
        if is_sensitive_header_or_attr_key(k)
            || is_framing_or_hop_by_hop_header(k)
            || contains_sensitive_credential_value(v)
        {
            continue;
        }
        if is_safe_header_name(k) && is_safe_header_val(v) {
            out.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if !scope.traceparent.is_empty()
        && is_safe_header_val(&scope.traceparent)
        && !contains_sensitive_credential_value(&scope.traceparent)
    {
        out.insert("traceparent".to_owned(), scope.traceparent.clone());
    }
    if !scope.request_id.is_empty()
        && is_safe_header_val(&scope.request_id)
        && !contains_sensitive_credential_value(&scope.request_id)
    {
        out.insert("x-request-id".to_owned(), scope.request_id.clone());
    }
    out
}

pub(crate) fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn is_safe_header_val(val: &str) -> bool {
    val.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Returns `true` if `egress_allow` explicitly grants `"localhost"` hostname access (`SEC-075`).
#[must_use]
pub fn egress_allows_localhost(egress_allow: &[String]) -> bool {
    egress_allow.iter().any(|e| {
        e.trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    })
}

/// Builds an SSRF-hardened [`EgressPolicy`] delegating directly to [`EgressPolicy::for_branch`]
/// (`ADR-033`, `SEC-075`).
///
/// Permits cleartext `http://` ONLY for loopback addresses (`127.0.0.0/8`, `::1/128`) or
/// loopback-pinned `"localhost"` when `allow_insecure == true`; never allow-lists arbitrary IPs
/// such as `169.254.169.254`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] or [`NgcErrorCode::PermissionDenied`] if any
/// `egress_allow` entry is invalid.
pub fn build_egress_policy(
    endpoint: &str,
    allow_insecure: bool,
    egress_allow: &[String],
) -> NgcResult<EgressPolicy> {
    EgressPolicy::for_branch(endpoint, allow_insecure, egress_allow)
        .map_err(|e| NgcErrorInfo::from(e.into_gap_error()))
}

/// `gap-net`-backed (`EgressGuard` + `hyper` + `tokio-rustls`) RFC 8693 STS transport (`ADR-033`,
/// `FED-008`, `SEC-011`, `SEC-075`).
///
/// Implements [`TokenExchangeTransport`] via `gap-net`'s bounded blocking bridge and runs inside
/// `tokio::task::spawn_blocking` via [`PeerTokenExchanger`] (`ARC-010`).
pub struct EgressStsTransport<R: DnsResolver = StdDnsResolver> {
    token_endpoint: String,
    client: HttpClient<R>,
    client_id: Option<String>,
    client_secret: Option<gap_core::secret::Secret<String>>,
    redactor: Arc<Redactor>,
}

impl EgressStsTransport<StdDnsResolver> {
    /// Creates an [`EgressStsTransport`] using [`StdDnsResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `egress_allow` entries fail egress policy parsing.
    pub fn new(
        token_endpoint: impl Into<String>,
        allow_insecure: bool,
        egress_allow: Vec<String>,
        client_id: Option<String>,
        client_secret: Option<gap_core::secret::Secret<String>>,
        timeout: Duration,
    ) -> NgcResult<Self> {
        Self::with_resolver(
            token_endpoint,
            allow_insecure,
            egress_allow,
            StdDnsResolver,
            client_id,
            client_secret,
            timeout,
        )
    }
}

impl<R: DnsResolver> EgressStsTransport<R> {
    /// Creates an [`EgressStsTransport`] with a custom [`DnsResolver`] (e.g. `SequenceResolver`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if `egress_allow` entries fail policy parsing.
    pub fn with_resolver(
        token_endpoint: impl Into<String>,
        allow_insecure: bool,
        egress_allow: Vec<String>,
        resolver: R,
        client_id: Option<String>,
        client_secret: Option<gap_core::secret::Secret<String>>,
        timeout: Duration,
    ) -> NgcResult<Self> {
        let ep = token_endpoint.into();
        let policy = build_egress_policy(&ep, allow_insecure, &egress_allow)?;
        let client = HttpClient::with_resolver(policy, resolver)
            .with_timeout(timeout)
            .with_max_response_bytes(MAX_STS_BODY_BYTES)
            .with_max_redirects(0);
        let redactor = Arc::new(Redactor::new());
        if let Some(ref csec) = client_secret {
            redactor.register_secret(&SecretString::from_slice(csec.expose_secret()));
        }
        Ok(Self {
            token_endpoint: ep,
            client,
            client_id,
            client_secret,
            redactor,
        })
    }

    /// Attaches a shared gateway [`Redactor`] and registers `client_secret` (if present) into it
    /// (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        if let Some(ref csec) = self.client_secret {
            redactor.register_secret(&SecretString::from_slice(csec.expose_secret()));
        }
        self.redactor = redactor;
        self
    }

    /// Configures a `gap-net` [`TlsClientConfig`] for `https://` STS endpoints (`ADR-033`, `FED-008`, `SEC-075`).
    #[must_use]
    pub fn with_tls_config(mut self, tls: TlsClientConfig) -> Self {
        self.client = self.client.with_tls(tls);
        self
    }

    /// Configures an optional `gap-net` [`TlsClientConfig`].
    #[must_use]
    pub fn with_optional_tls_config(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.client = self.client.with_optional_tls(tls);
        self
    }
}

impl<R: DnsResolver + 'static> TokenExchangeTransport for EgressStsTransport<R> {
    fn exchange(&self, req: &TokenExchangeRequest) -> GapResult<ExchangedToken> {
        let mut form_pairs: Vec<(&str, &str)> = vec![
            ("grant_type", req.grant_type.as_str()),
            ("subject_token", req.subject_token.expose_secret()),
            ("subject_token_type", req.subject_token_type.as_str()),
            ("resource", req.resource.as_str()),
            ("requested_token_type", req.requested_token_type.as_str()),
        ];
        if let Some(aud) = req.audience.as_deref() {
            form_pairs.push(("audience", aud));
        }
        if let Some(sc) = req.scope.as_deref() {
            form_pairs.push(("scope", sc));
        }
        if let Some(actor) = req.actor_subject.as_deref() {
            form_pairs.push(("actor_subject", actor));
        }
        if let Some(cid) = self.client_id.as_deref() {
            form_pairs.push(("client_id", cid));
        }
        if let Some(csec) = self.client_secret.as_ref() {
            form_pairs.push(("client_secret", csec.expose_secret()));
        }

        let body = encode_form_urlencoded(&form_pairs);
        let http_req = HttpRequest::post(&self.token_endpoint, Bytes::from(body.into_bytes()))
            .with_header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_max_response_bytes(MAX_STS_BODY_BYTES)
            .with_max_redirects(0);

        let resp = self.client.send_blocking(http_req).map_err(|err| {
            let ge = err.into_gap_error();
            GapError::new(ge.code(), self.redactor.redact_error_message(ge.message()))
        })?;
        let status = resp.status.as_u16();
        if !(200..300).contains(&status) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                format!("RFC 8693 token exchange rejected with HTTP {status}"),
            ));
        }

        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            GapError::new(
                ErrorCode::Unauthenticated,
                self.redactor
                    .redact_error_message(&format!("invalid JSON from STS endpoint: {e}")),
            )
        })?;
        let Some(access_token) = parsed
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "STS response missing non-empty access_token",
            ));
        };
        // Do not permanently register ephemeral STS access tokens in the shared Redactor
        // (which is bounded FIFO and would evict long-lived secrets); rely on built-in
        // Bearer/JWT scrubbing and per-request scoped scrubbing instead.

        let issued_token_type = parsed
            .get("issued_token_type")
            .and_then(Value::as_str)
            .unwrap_or(RFC8693_ACCESS_TOKEN_TYPE)
            .to_owned();
        let token_type = parsed
            .get("token_type")
            .and_then(Value::as_str)
            .unwrap_or("Bearer")
            .to_owned();
        let expires_in = parsed
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(300)
            .max(1);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let scopes: BTreeSet<String> = parsed
            .get("scope")
            .and_then(Value::as_str)
            .map(|s| {
                s.split_whitespace()
                    .filter(|w| !w.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        Ok(ExchangedToken {
            access_token: Secret::new(access_token.to_owned()),
            issued_token_type,
            token_type,
            scopes,
            expires_at_unix_secs: now_secs.saturating_add(expires_in),
        })
    }
}

fn encode_form_urlencoded(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_pct_encoded(k, &mut out);
        out.push('=');
        push_pct_encoded(v, &mut out);
    }
    out
}

fn push_pct_encoded(raw: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PeerExchangeCacheKey {
    tenant: TenantId,
    subject_id: String,
    delegation_digest: String,
    resource: String,
    scope_key: String,
}

/// Async-safe RFC 8693 token exchange coordinator wrapping [`TokenExchangeClient`] inside
/// `tokio::task::spawn_blocking` (`ARC-010`) with tenant-isolated caching (`INV-09`, `FED-008`, `SEC-011`, `SEC-012`).
pub struct PeerTokenExchanger {
    transport: Arc<dyn TokenExchangeTransport>,
    clock: Arc<dyn Clock>,
    redactor: Arc<Redactor>,
    gateway_subject_assertion: gap_core::secret::Secret<String>,
    cache: Arc<Mutex<HashMap<PeerExchangeCacheKey, ExchangedToken>>>,
}

impl std::fmt::Debug for PeerTokenExchanger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTokenExchanger")
            .field("gateway_subject_assertion", &self.gateway_subject_assertion)
            .finish_non_exhaustive()
    }
}

impl PeerTokenExchanger {
    /// Creates a new [`PeerTokenExchanger`] using `gateway_subject_assertion` (never caller JWT!).
    #[must_use]
    pub fn new(
        transport: Arc<dyn TokenExchangeTransport>,
        clock: Arc<dyn Clock>,
        redactor: Arc<Redactor>,
        gateway_subject_assertion: gap_core::secret::Secret<String>,
    ) -> Self {
        redactor.register_secret(&SecretString::from_slice(
            gateway_subject_assertion.expose_secret(),
        ));
        Self {
            transport,
            clock,
            redactor,
            gateway_subject_assertion,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Obtains an audience-restricted, scope-attenuated RFC 8693 token for `principal` targeting
    /// `target_resource`, isolating the cache by `(TenantId, subject_id, delegation_digest, resource, scopes)` (`FED-008`, `INV-09`, `SEC-012`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::InvalidArgument`] if `target_resource` is empty,
    /// [`NgcErrorCode::Cancelled`]/[`NgcErrorCode::DeadlineExceeded`] if `scope` cancels/expires, or
    /// [`NgcErrorCode::Unauthenticated`] if token exchange fails.
    pub async fn exchange_for_peer(
        &self,
        principal: &Principal,
        target_resource: &str,
        configured_scopes: &BTreeSet<String>,
        scope: &CallScope,
    ) -> NgcResult<ExchangedToken> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        if target_resource.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "RFC 8693 resource_indicator must not be empty",
            ));
        }

        // Attenuate scopes (SEC-012): strict intersection of principal scopes and configured peer scopes.
        // Never escalate an explicit principal with empty scopes to configured_scopes.
        let effective_scopes = if principal.scopes.is_empty() {
            BTreeSet::new()
        } else if configured_scopes.is_empty() {
            principal.scopes.clone()
        } else {
            intersect_delegated_scopes(&[principal.scopes.clone(), configured_scopes.clone()])
        };

        let mut del_buf = String::new();
        for actor in &principal.delegation {
            del_buf.push_str(&actor.id);
            del_buf.push(':');
            del_buf.push_str(actor.kind.as_str());
            del_buf.push(';');
        }
        let delegation_digest = hex_encode(&blake3_hash(del_buf.as_bytes()));
        let scope_key = effective_scopes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let cache_key = PeerExchangeCacheKey {
            tenant: principal.tenant.clone(),
            subject_id: principal.id.clone(),
            delegation_digest,
            resource: target_resource.to_owned(),
            scope_key,
        };

        let now_secs = self.clock.unix_millis() / 1000;
        {
            let mut guard = self.cache.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "token exchange cache lock poisoned")
            })?;
            if let Some(cached) = guard.get(&cache_key)
                && cached
                    .expires_at_unix_secs
                    .saturating_sub(DEFAULT_TOKEN_MARGIN_SECS)
                    > now_secs
            {
                return Ok(cached.clone());
            }
            guard.remove(&cache_key);
        }

        let transport = Arc::clone(&self.transport);
        let principal_owned = principal.clone();
        let assertion = self.gateway_subject_assertion.clone();
        let resource_owned = target_resource.to_owned();
        let scopes_owned = effective_scopes;

        let join_fut = tokio::task::spawn_blocking(move || {
            let client = TokenExchangeClient::new(&*transport);
            client.exchange_for_target(
                &principal_owned,
                &assertion,
                &resource_owned,
                &scopes_owned,
                now_secs,
            )
        });

        let exchanged = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled during token exchange"));
            }
            () = sleep_until(scope.deadline) => {
                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "deadline exceeded during token exchange"));
            }
            res = join_fut => {
                res.map_err(|e| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        sanitize_message(&format!("token exchange task failed: {e}"), &self.redactor, None),
                    )
                })?
                .map_err(|err| {
                    let info = NgcErrorInfo::from(err);
                    NgcErrorInfo::new(
                        info.code,
                        sanitize_message(info.message(), &self.redactor, None),
                    )
                })?
            }
        };

        // Do not permanently register ephemeral per-request STS tokens in the shared Redactor;
        // callers scrub the active exchanged token per request and rely on built-in pattern scrubbing.

        {
            let mut guard = self.cache.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "token exchange cache lock poisoned")
            })?;
            if guard.len() >= MAX_TOKEN_CACHE_ENTRIES {
                guard.retain(|_, v| {
                    v.expires_at_unix_secs
                        .saturating_sub(DEFAULT_TOKEN_MARGIN_SECS)
                        > now_secs
                });
                if guard.len() >= MAX_TOKEN_CACHE_ENTRIES
                    && let Some(evict) = guard.keys().next().cloned()
                {
                    guard.remove(&evict);
                }
            }
            guard.insert(cache_key, exchanged.clone());
        }

        Ok(exchanged)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::time::Duration;

    use gap_core::secret::Secret;
    use gap_sec::authn::{
        RFC8693_ACCESS_TOKEN_TYPE, RFC8693_GRANT_TYPE, TokenExchangeRequest,
        TokenExchangeTransport as _,
    };

    use super::{EgressStsTransport, contains_sensitive_credential_value};

    fn run_raw_sts_exchange(raw_response: Vec<u8>) -> gap_core::error::GapResult<String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut req_buf = [0_u8; 4096];
                let _ = sock.read(&mut req_buf);
                let _ = sock.write_all(&raw_response);
                let _ = sock.flush();
            }
        });
        let transport = EgressStsTransport::new(
            format!("http://{addr}/token"),
            true,
            Vec::new(),
            Some("gw".to_owned()),
            None,
            Duration::from_secs(5),
        )
        .unwrap();
        let req = TokenExchangeRequest {
            grant_type: RFC8693_GRANT_TYPE.to_owned(),
            subject_token: Secret::new("urn:gap:node:agg".to_owned()),
            subject_token_type: RFC8693_ACCESS_TOKEN_TYPE.to_owned(),
            resource: "https://peer.internal".to_owned(),
            audience: None,
            scope: None,
            requested_token_type: RFC8693_ACCESS_TOKEN_TYPE.to_owned(),
            actor_subject: None,
        };
        let res = transport
            .exchange(&req)
            .map(|t| t.access_token.expose_secret().to_owned());
        let _ = srv.join();
        res
    }

    // spec: FED-008
    #[test]
    fn contains_sensitive_credential_value_rejects_bearer_with_ascii_control_chars() {
        assert!(contains_sensitive_credential_value(
            "Bearer\x0Copaque-canary-secret"
        ));
        assert!(contains_sensitive_credential_value(
            "bearer\x0Bopaque-canary-secret"
        ));
        assert!(contains_sensitive_credential_value(
            "BEARER\x00opaque-canary-secret"
        ));
        assert!(contains_sensitive_credential_value(
            "Bearer\x1Fopaque-canary-secret"
        ));
        assert!(!contains_sensitive_credential_value(
            "BearerTokenWithoutSeparator"
        ));
    }

    // spec: FED-008, SEC-011, SEC-075
    #[test]
    fn sts_http_response_reader_rejects_truncated_chunked_and_content_length_bodies() {
        let valid_json = br#"{"access_token":"tok123","token_type":"Bearer"}"#;
        let chunk_hdr = format!("{:x}\r\n", valid_json.len());

        // 1. Chunked missing 0\r\n\r\n terminator -> must fail closed.
        let mut missing_zero = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        missing_zero.extend_from_slice(chunk_hdr.as_bytes());
        missing_zero.extend_from_slice(valid_json);
        missing_zero.extend_from_slice(b"\r\n");
        assert!(
            run_raw_sts_exchange(missing_zero).is_err(),
            "chunked response missing 0\\r\\n\\r\\n must fail"
        );

        // 2. Chunked missing trailing \r\n after payload and terminator -> must fail closed.
        let mut missing_crlf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        missing_crlf.extend_from_slice(chunk_hdr.as_bytes());
        missing_crlf.extend_from_slice(valid_json);
        assert!(
            run_raw_sts_exchange(missing_crlf).is_err(),
            "chunked response missing trailing \\r\\n must fail"
        );

        // 3. Chunked with truncated next chunk size line (no \r\n) -> must fail closed.
        let mut partial_hdr = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        partial_hdr.extend_from_slice(chunk_hdr.as_bytes());
        partial_hdr.extend_from_slice(valid_json);
        partial_hdr.extend_from_slice(b"\r\n5");
        assert!(
            run_raw_sts_exchange(partial_hdr).is_err(),
            "chunked response with partial next chunk header must fail"
        );

        // 4. Chunked with `0\r\n` missing final `\r\n` -> must fail closed.
        let mut missing_trailer_end =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        missing_trailer_end.extend_from_slice(chunk_hdr.as_bytes());
        missing_trailer_end.extend_from_slice(valid_json);
        missing_trailer_end.extend_from_slice(b"\r\n0\r\n");
        assert!(
            run_raw_sts_exchange(missing_trailer_end).is_err(),
            "chunked response missing final trailer \\r\\n must fail"
        );

        // 5. Content-Length truncated at premature EOF -> must fail closed.
        let mut truncated_cl =
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec();
        truncated_cl.extend_from_slice(valid_json);
        assert!(
            run_raw_sts_exchange(truncated_cl).is_err(),
            "Content-Length response truncated before expected length must fail"
        );

        // 6. Ambiguous Transfer-Encoding: chunked + Content-Length -> must fail closed.
        let smuggled =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
                .to_vec();
        assert!(
            run_raw_sts_exchange(smuggled).is_err(),
            "ambiguous TE+CL response must fail"
        );

        // 7. Complete chunked response with 0\r\n\r\n and complete Content-Length response succeed.
        let mut ok_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        ok_chunked.extend_from_slice(chunk_hdr.as_bytes());
        ok_chunked.extend_from_slice(valid_json);
        ok_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let tok_chunked = run_raw_sts_exchange(ok_chunked).expect("complete chunked response");
        assert_eq!(tok_chunked, "tok123");

        let mut ok_cl = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            valid_json.len()
        )
        .into_bytes();
        ok_cl.extend_from_slice(valid_json);
        let tok_cl = run_raw_sts_exchange(ok_cl).expect("complete Content-Length response");
        assert_eq!(tok_cl, "tok123");
    }
}
