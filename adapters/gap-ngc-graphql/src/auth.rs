//! Outbound GraphQL authentication strategies (`Static`, `HasuraClaims`, `TokenExchange`)
//! with `Vault` resolution, `Redactor` registration, and zero bearer passthrough
//! (`GQLX-001`, `GQLX-002`, `SEC-011`, `SEC-041`, `ADR-033`, `INV-09`, `INV-15`).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gap_core::config::SecretRef;
use gap_core::context::{Principal, PrincipalKind};
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo};
use gap_core::ids::TenantId;
use gap_core::secret::{Secret, SecretBytes};
use gap_net::{HttpClient, HttpRequest as NetHttpRequest, TlsClientConfig};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_proto::ngc::v1::CallContext;
use gap_sec::authn::exchange::{
    ExchangedToken, RFC8693_ACCESS_TOKEN_TYPE, RFC8693_GRANT_TYPE, TokenExchangeClient,
    TokenExchangeRequest, TokenExchangeTransport,
};
use gap_sec::crypto::{
    Ed25519SigningKey, base64_decode, base64url_decode, base64url_encode, blake3_hash, hex_decode,
    hex_encode, hmac_sha256,
};
use gap_sec::egress::{DnsResolver, EgressPolicy, StdDnsResolver};
use gap_sec::vault::{Redactor, SecretString as VaultSecretString, Vault, read_secret_file_strict};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep_until};
use url::{Host, Url};

use crate::config::{
    GraphqlAuthStrategy, GraphqlConfig, GraphqlCredential, HasuraJwtAlgorithm,
    MAX_HASURA_JWT_TTL_SECS, resolve_auth_headers, validate_auth_header_name,
};

const HASURA_CLAIMS_NAMESPACE: &str = "https://hasura.io/jwt/claims";
const DEFAULT_USER_ID_CLAIM_KEY: &str = "x-hasura-user-id";
const DEFAULT_TENANT_ID_CLAIM_KEY: &str = "x-hasura-tenant-id";
const MAX_STS_BODY_BYTES: usize = 256 * 1024;
const TOKEN_EXPIRY_MARGIN_SECS: i64 = 30;
const MAX_TOKEN_CACHE_ENTRIES: usize = 4096;

/// RFC 8410 Ed25519 PKCS#8 v1 ASN.1 DER prefix (16 bytes preceding the 32-byte seed).
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Resolves a secret reference (`secret://`, `env://`, `file:///`, or raw Vault key) via
/// `vault` and registers the resolved value with `redactor` (`GQLX-001`, `GQLX-002`, `SEC-041`).
///
/// # Errors
///
/// Returns `UNAUTHENTICATED` if the secret reference is malformed or absent from `vault`.
pub fn resolve_vault_secret(
    secret_ref: &str,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<VaultSecretString> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "secret reference must not be empty",
        ));
    }

    let resolved = if trimmed.contains("://") {
        let parsed = SecretRef::from_str(trimmed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "invalid secret reference URI for GraphQL connector",
            )
        })?;
        match parsed {
            SecretRef::Vault { provider, name } => {
                let composite = format!("{provider}/{name}");
                vault
                    .get_secret(&composite)
                    .or_else(|_| vault.get_secret(&name))
            }
            SecretRef::Env { var } => vault
                .get_secret(&format!("env://{var}"))
                .or_else(|_| vault.get_secret(&var)),
            SecretRef::File { path } => vault
                .get_secret(&path)
                .or_else(|_| read_secret_file_strict(Path::new(&path))),
        }
    } else {
        vault.get_secret(trimmed)
    };

    let secret = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "GraphQL credential secret could not be resolved from Vault",
        )
    })?;
    if secret.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "GraphQL credential secret resolved from Vault must not be empty",
        ));
    }
    redactor.register_secret(&secret);
    Ok(secret)
}

fn register_legacy_credentials(credentials: &[GraphqlCredential], redactor: &Redactor) {
    for cred in credentials {
        match cred {
            GraphqlCredential::Bearer { token } => {
                redactor.register_secret(&VaultSecretString::from_slice(token.expose_secret()));
            }
            GraphqlCredential::Header { value, .. } => {
                redactor.register_secret(&VaultSecretString::from_slice(value.expose_secret()));
            }
        }
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Clone)]
enum HasuraSigningMaterial {
    EdDsa(Ed25519SigningKey),
    Hs256(SecretBytes),
}

impl std::fmt::Debug for HasuraSigningMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EdDsa(sk) => f.debug_tuple("EdDsa").field(sk).finish(),
            Self::Hs256(bytes) => f.debug_tuple("Hs256").field(bytes).finish(),
        }
    }
}

/// Mints short-lived (`1..=60 s`) Hasura JWT credentials signed with `EdDSA` or `HS256`
/// (`GQLX-001`, `GQLX-002`, `SEC-011`, `SEC-041`).
#[derive(Debug, Clone)]
pub struct HasuraClaimsSigner {
    material: HasuraSigningMaterial,
    issuer: String,
    default_role: String,
    allowed_roles: Vec<String>,
    user_id_claim_key: String,
    tenant_id_claim_key: String,
    ttl_secs: u64,
    #[allow(dead_code)]
    redactor: Arc<Redactor>,
}

impl HasuraClaimsSigner {
    /// Builds a [`HasuraClaimsSigner`] from Vault-backed key material and registers the key with `redactor`.
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT`, `UNAUTHENTICATED`, or `FAILED_PRECONDITION` on invalid TTL or key material.
    #[allow(clippy::too_many_arguments)]
    pub fn from_vault(
        algorithm: HasuraJwtAlgorithm,
        signing_key_secret: &str,
        issuer: String,
        default_role: String,
        allowed_roles: Vec<String>,
        user_id_claim_key: String,
        tenant_id_claim_key: String,
        ttl_secs: u64,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        if ttl_secs == 0 || ttl_secs > MAX_HASURA_JWT_TTL_SECS {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "HasuraClaims ttl_secs must be in 1..={MAX_HASURA_JWT_TTL_SECS}, got {ttl_secs}"
                ),
            ));
        }
        if default_role.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "HasuraClaims default_role must not be empty",
            ));
        }

        let secret = resolve_vault_secret(signing_key_secret, vault, &redactor)?;
        let material = match algorithm {
            HasuraJwtAlgorithm::EdDsa => {
                let sk = parse_ed25519_signing_key(secret.expose_secret())?;
                HasuraSigningMaterial::EdDsa(sk)
            }
            HasuraJwtAlgorithm::Hs256 => {
                let bytes = secret.expose_secret().as_bytes().to_vec();
                if bytes.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "HasuraClaims HS256 signing key must not be empty",
                    ));
                }
                HasuraSigningMaterial::Hs256(SecretBytes::new(bytes))
            }
        };

        let normalized_allowed = if allowed_roles.is_empty() {
            vec![default_role.clone()]
        } else if allowed_roles.iter().any(|r| r == &default_role) {
            allowed_roles
        } else {
            let mut out = allowed_roles;
            out.push(default_role.clone());
            out
        };

        let user_key = if user_id_claim_key.trim().is_empty() {
            DEFAULT_USER_ID_CLAIM_KEY.to_owned()
        } else {
            user_id_claim_key
        };
        let tenant_key = if tenant_id_claim_key.trim().is_empty() {
            DEFAULT_TENANT_ID_CLAIM_KEY.to_owned()
        } else {
            tenant_id_claim_key
        };

        Ok(Self {
            material,
            issuer,
            default_role,
            allowed_roles: normalized_allowed,
            user_id_claim_key: user_key,
            tenant_id_claim_key: tenant_key,
            ttl_secs,
            redactor,
        })
    }

    /// Mints a signed compact JWT carrying `https://hasura.io/jwt/claims` derived from `scope`
    /// (and optional `ctx`), registering the minted token with `Redactor` (`GQLX-001`, `GQLX-002`).
    ///
    /// Never reads `scope.metadata["authorization"]` or caller bearer tokens (`SEC-011`).
    ///
    /// # Errors
    ///
    /// Returns `INTERNAL` if JSON serialization or Ed25519 signing fails.
    pub fn mint_token(
        &self,
        scope: &CallScope,
        ctx: Option<&CallContext>,
        now_unix_secs: i64,
    ) -> NgcResult<Secret<String>> {
        let user_id = derive_safe_user_id(ctx)?;
        let tenant_id = derive_safe_tenant_id(scope, ctx)?;

        let alg_str = match &self.material {
            HasuraSigningMaterial::EdDsa(_) => "EdDSA",
            HasuraSigningMaterial::Hs256(_) => "HS256",
        };
        let header_json = serde_json::to_vec(&json!({
            "alg": alg_str,
            "typ": "JWT",
        }))
        .map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("failed to serialize Hasura JWT header: {err}"),
            )
        })?;

        let exp = now_unix_secs.saturating_add(i64::try_from(self.ttl_secs).unwrap_or(60));
        let mut hasura_claims = Map::new();
        hasura_claims.insert(
            "x-hasura-default-role".to_owned(),
            Value::String(self.default_role.clone()),
        );
        hasura_claims.insert(
            "x-hasura-allowed-roles".to_owned(),
            Value::Array(
                self.allowed_roles
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        hasura_claims.insert(
            self.user_id_claim_key.clone(),
            Value::String(user_id.clone()),
        );
        hasura_claims.insert(self.tenant_id_claim_key.clone(), Value::String(tenant_id));

        let mut payload = Map::new();
        if !self.issuer.trim().is_empty() {
            payload.insert("iss".to_owned(), Value::String(self.issuer.clone()));
        }
        payload.insert("sub".to_owned(), Value::String(user_id));
        payload.insert("iat".to_owned(), Value::Number(now_unix_secs.into()));
        payload.insert("exp".to_owned(), Value::Number(exp.into()));
        payload.insert(
            HASURA_CLAIMS_NAMESPACE.to_owned(),
            Value::Object(hasura_claims),
        );

        let payload_json = serde_json::to_vec(&Value::Object(payload)).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("failed to serialize Hasura JWT claims: {err}"),
            )
        })?;

        let signing_input = format!(
            "{}.{}",
            base64url_encode(&header_json),
            base64url_encode(&payload_json)
        );

        let signature_bytes: Vec<u8> = match &self.material {
            HasuraSigningMaterial::EdDsa(sk) => {
                let sig = sk.sign(signing_input.as_bytes()).map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("Ed25519 signing failed for Hasura JWT: {}", err.message()),
                    )
                })?;
                sig.to_vec()
            }
            HasuraSigningMaterial::Hs256(key) => {
                hmac_sha256(key.expose_secret(), signing_input.as_bytes()).to_vec()
            }
        };

        let jwt = format!("{signing_input}.{}", base64url_encode(&signature_bytes));
        // Do not permanently register ephemeral per-request JWTs in the shared Redactor;
        // built-in JWS/Bearer detectors and per-request response scrubbing cover them (`SEC-041`).
        Ok(Secret::new(jwt))
    }
}

fn parse_ed25519_signing_key(raw: &str) -> NgcResult<Ed25519SigningKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            "Ed25519 signing key secret must not be empty",
        ));
    }

    if let Some(seed) = parse_pkcs8_ed25519_pem(trimmed) {
        return Ed25519SigningKey::from_seed(seed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "invalid Ed25519 PKCS#8 PEM signing key in Vault",
            )
        });
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex_decode(trimmed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "invalid hex Ed25519 signing key in Vault",
            )
        })?;
        if let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ed25519SigningKey::from_seed(seed).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "invalid Ed25519 seed bytes in Vault",
                )
            });
        }
    }

    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex_decode(trimmed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "invalid hex Ed25519 keypair in Vault",
            )
        })?;
        if let Ok(seed) = <[u8; 32]>::try_from(&bytes[..32]) {
            return Ed25519SigningKey::from_seed(seed).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "invalid Ed25519 keypair seed in Vault",
                )
            });
        }
    }

    if let Ok(bytes) = base64_decode(trimmed)
        && let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ed25519SigningKey::from_seed(seed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "invalid base64 Ed25519 signing key in Vault",
            )
        });
    }

    if let Ok(bytes) = base64url_decode(trimmed)
        && let Ok(seed) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ed25519SigningKey::from_seed(seed).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "invalid base64url Ed25519 signing key in Vault",
            )
        });
    }

    Err(NgcErrorInfo::new(
        NgcErrorCode::FailedPrecondition,
        "unsupported Ed25519 signing key format in Vault (expected 32-byte seed hex/base64/base64url or PKCS#8 PEM)",
    ))
}

fn parse_pkcs8_ed25519_pem(pem: &str) -> Option<[u8; 32]> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let after_begin = pem.strip_prefix(BEGIN)?;
    let body = after_begin.strip_suffix(END)?;
    let clean_b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean_b64.is_empty() {
        return None;
    }
    let der = base64_decode(&clean_b64).ok()?;
    if der.len() == 48 && der[..16] == ED25519_PKCS8_V1_PREFIX {
        let seed: [u8; 32] = der[16..48].try_into().ok()?;
        return Some(seed);
    }
    None
}

/// Derives the verified caller subject identifier exclusively from [`CallContext::principal`].
/// Never reads untrusted `CallScope::metadata` headers and never falls back to `"anonymous"`
/// (`GQLX-001`, `GQLX-002`, `INV-04`, `SEC-011`).
fn derive_safe_user_id(ctx: Option<&CallContext>) -> NgcResult<String> {
    ctx.and_then(|c| c.principal.as_ref())
        .map(|p| p.id.trim())
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "verified CallContext.principal.id is required for upstream GraphQL auth (INV-04, SEC-011)",
            )
        })
}

/// Derives the verified tenant identifier exclusively from [`CallScope::tenant_id`] and
/// [`CallContext::tenant_id`]. Never reads untrusted `CallScope::metadata` headers and never falls
/// back to `"default"` (`GQLX-001`, `GQLX-002`, `INV-04`, `INV-09`).
fn derive_safe_tenant_id(scope: &CallScope, ctx: Option<&CallContext>) -> NgcResult<String> {
    let scope_tenant = scope.tenant_id.trim();
    let ctx_tenant = ctx.map(|c| c.tenant_id.trim()).unwrap_or("");
    if !scope_tenant.is_empty() && !ctx_tenant.is_empty() && scope_tenant != ctx_tenant {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "CallScope.tenant_id does not match verified CallContext.tenant_id (INV-09)",
        ));
    }
    let resolved = if !scope_tenant.is_empty() {
        scope_tenant
    } else {
        ctx_tenant
    };
    if resolved.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "verified non-empty tenant_id is required on CallScope or CallContext (INV-09)",
        ));
    }
    Ok(resolved.to_owned())
}

/// `gap-net`-backed RFC 8693 OAuth 2.0 Token Exchange transport (`GQLX-001`, `ADR-033`, `SEC-011`).
pub struct HttpTokenExchangeTransport<R: DnsResolver = StdDnsResolver> {
    endpoint: String,
    client: HttpClient<R>,
    client_id: String,
    client_secret: Secret<String>,
    redactor: Arc<Redactor>,
}

impl<R: DnsResolver> std::fmt::Debug for HttpTokenExchangeTransport<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTokenExchangeTransport")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .finish_non_exhaustive()
    }
}

impl HttpTokenExchangeTransport<StdDnsResolver> {
    /// Builds a `gap-net` RFC 8693 transport using [`StdDnsResolver`] and `EgressPolicy::for_branch`.
    ///
    /// # Errors
    ///
    /// Returns `PERMISSION_DENIED` or `INVALID_ARGUMENT` if `egress_allow` or literal IP fails `EgressGuard`.
    pub fn new(
        endpoint: impl Into<String>,
        allow_insecure: bool,
        egress_allow: &[String],
        client_id: String,
        client_secret: Secret<String>,
        timeout: Duration,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::with_resolver(
            endpoint,
            allow_insecure,
            egress_allow,
            StdDnsResolver,
            client_id,
            client_secret,
            timeout,
            redactor,
        )
    }
}

impl<R: DnsResolver> HttpTokenExchangeTransport<R> {
    /// Builds a `gap-net` RFC 8693 transport with a custom [`DnsResolver`].
    ///
    /// # Errors
    ///
    /// Returns `PERMISSION_DENIED` or `INVALID_ARGUMENT` on policy or IP literal egress denial.
    #[allow(clippy::too_many_arguments)]
    pub fn with_resolver(
        endpoint: impl Into<String>,
        allow_insecure: bool,
        egress_allow: &[String],
        resolver: R,
        client_id: String,
        client_secret: Secret<String>,
        timeout: Duration,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let ep = endpoint.into();
        let policy = EgressPolicy::for_branch(&ep, allow_insecure, egress_allow)
            .map_err(|err| NgcErrorInfo::from(err.into_gap_error()))?;
        let client = HttpClient::with_resolver(policy, resolver)
            .with_timeout(timeout)
            .with_max_response_bytes(MAX_STS_BODY_BYTES)
            .with_max_redirects(0);
        // Fail closed eagerly if the endpoint uses an IP literal blocked by EgressGuard.
        if let Ok(parsed) = Url::parse(&ep)
            && matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
        {
            let _ = client
                .guard()
                .check_and_pin(&ep)
                .map_err(|err| NgcErrorInfo::from(err.into_gap_error()))?;
        }
        redactor.register_secret(&VaultSecretString::from_slice(
            client_secret.expose_secret(),
        ));
        Ok(Self {
            endpoint: ep,
            client,
            client_id,
            client_secret,
            redactor,
        })
    }

    /// Attaches a custom [`TlsClientConfig`] for `https://` STS endpoints (`ADR-033`, `SEC-075`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.client = self.client.with_tls(tls);
        self
    }

    /// Attaches an optional [`TlsClientConfig`] for `https://` STS endpoints (`ADR-033`, `SEC-075`).
    #[must_use]
    pub fn with_optional_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.client = self.client.with_optional_tls(tls);
        self
    }
}

impl<R: DnsResolver + 'static> TokenExchangeTransport for HttpTokenExchangeTransport<R> {
    fn exchange(&self, req: &TokenExchangeRequest) -> GapResult<ExchangedToken> {
        let mut form_pairs: Vec<(&str, &str)> = vec![
            ("grant_type", req.grant_type.as_str()),
            ("subject_token", req.subject_token.expose_secret()),
            ("subject_token_type", req.subject_token_type.as_str()),
            ("resource", req.resource.as_str()),
            ("requested_token_type", req.requested_token_type.as_str()),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.expose_secret()),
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

        let body = encode_form_urlencoded(&form_pairs);
        let http_req = NetHttpRequest::post(&self.endpoint, Bytes::from(body.into_bytes()))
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

        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|err| {
            GapError::new(
                ErrorCode::Unauthenticated,
                self.redactor.redact_error_message(&format!(
                    "invalid JSON from token exchange endpoint: {err}"
                )),
            )
        })?;
        let Some(access_token) = parsed
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "token exchange response missing non-empty access_token",
            ));
        };

        // Do not permanently register ephemeral STS access tokens in the shared Redactor (`SEC-041`).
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
        let now_secs = current_unix_secs();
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GraphqlExchangeCacheKey {
    tenant_raw: String,
    subject_id: String,
    delegation_digest: String,
    audience: String,
    scope_key: String,
}

/// Async-safe RFC 8693 token exchange coordinator wrapping [`TokenExchangeClient`] inside
/// `tokio::task::spawn_blocking` with tenant-isolated caching (`GQLX-001`, `GQLX-002`, `INV-09`).
pub struct GraphqlTokenExchanger {
    transport: Arc<dyn TokenExchangeTransport>,
    gateway_subject_assertion: Secret<String>,
    audience: String,
    target_scopes: BTreeSet<String>,
    redactor: Arc<Redactor>,
    cache: Mutex<HashMap<GraphqlExchangeCacheKey, ExchangedToken>>,
}

impl std::fmt::Debug for GraphqlTokenExchanger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphqlTokenExchanger")
            .field("audience", &self.audience)
            .field("gateway_subject_assertion", &self.gateway_subject_assertion)
            .finish_non_exhaustive()
    }
}

impl GraphqlTokenExchanger {
    /// Creates a [`GraphqlTokenExchanger`] backed by `transport` and registers `gateway_subject_assertion`.
    #[must_use]
    pub fn new(
        transport: Arc<dyn TokenExchangeTransport>,
        gateway_subject_assertion: Secret<String>,
        audience: String,
        target_scope: Option<&str>,
        redactor: Arc<Redactor>,
    ) -> Self {
        redactor.register_secret(&VaultSecretString::from_slice(
            gateway_subject_assertion.expose_secret(),
        ));
        let target_scopes: BTreeSet<String> = target_scope
            .map(|s| {
                s.split_whitespace()
                    .filter(|w| !w.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            transport,
            gateway_subject_assertion,
            audience,
            target_scopes,
            redactor,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Obtains an audience-scoped RFC 8693 access token for `scope` without forwarding any
    /// inbound caller bearer token (`SEC-011`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns `CANCELLED`, `DEADLINE_EXCEEDED`, or `UNAUTHENTICATED` if cancelled, timed out,
    /// or token exchange fails.
    pub async fn exchange_for_scope(
        &self,
        scope: &CallScope,
        ctx: Option<&CallContext>,
    ) -> NgcResult<ExchangedToken> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        if Instant::now() >= scope.deadline {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let tenant_raw = derive_safe_tenant_id(scope, ctx)?;
        let subject_id = derive_safe_user_id(ctx)?;
        let tenant_id = TenantId::new(tenant_raw.to_ascii_lowercase()).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "tenant_id violates GAP TenantId format (INV-09)",
            )
        })?;
        let mut principal = Principal::new(subject_id.clone(), PrincipalKind::Service, tenant_id);
        let mut del_buf = String::new();
        if let Some(proto_principal) = ctx.and_then(|c| c.principal.as_ref()) {
            let pkind = gap_proto::ngc::v1::PrincipalKind::try_from(proto_principal.kind)
                .unwrap_or(gap_proto::ngc::v1::PrincipalKind::Service);
            principal.kind = match pkind {
                gap_proto::ngc::v1::PrincipalKind::Human => PrincipalKind::Human,
                gap_proto::ngc::v1::PrincipalKind::Agent => PrincipalKind::Agent,
                gap_proto::ngc::v1::PrincipalKind::Service
                | gap_proto::ngc::v1::PrincipalKind::Unspecified => PrincipalKind::Service,
            };
            principal.scopes = proto_principal.scopes.iter().cloned().collect();
            del_buf.push_str(match pkind {
                gap_proto::ngc::v1::PrincipalKind::Human => "human",
                gap_proto::ngc::v1::PrincipalKind::Agent => "agent",
                gap_proto::ngc::v1::PrincipalKind::Service
                | gap_proto::ngc::v1::PrincipalKind::Unspecified => "service",
            });
            del_buf.push(';');
            for hop in &proto_principal.delegation_chain {
                del_buf.push_str(hop);
                del_buf.push(';');
                principal.delegation.push(gap_core::context::ActorRef {
                    id: hop.clone(),
                    kind: PrincipalKind::Agent,
                });
            }
        }
        let delegation_digest = hex_encode(&blake3_hash(del_buf.as_bytes()));
        let scope_key = self
            .target_scopes
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");

        let cache_key = GraphqlExchangeCacheKey {
            tenant_raw,
            subject_id,
            delegation_digest,
            audience: self.audience.clone(),
            scope_key,
        };

        let now_secs = current_unix_secs();
        {
            let mut guard = self.cache.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "token exchange cache lock poisoned")
            })?;
            if let Some(cached) = guard.get(&cache_key)
                && cached
                    .expires_at_unix_secs
                    .saturating_sub(TOKEN_EXPIRY_MARGIN_SECS)
                    > now_secs
            {
                return Ok(cached.clone());
            }
            guard.remove(&cache_key);
        }

        let transport = Arc::clone(&self.transport);
        let assertion = self.gateway_subject_assertion.clone();
        let audience = self.audience.clone();
        let scopes = self.target_scopes.clone();

        let join_fut = tokio::task::spawn_blocking(move || {
            let client = TokenExchangeClient::new(&*transport);
            let _ = RFC8693_GRANT_TYPE;
            client.exchange_for_target(&principal, &assertion, &audience, &scopes, now_secs)
        });

        let exchanged = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Cancelled,
                    "call cancelled during RFC 8693 token exchange",
                ));
            }
            () = sleep_until(scope.deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "deadline exceeded during RFC 8693 token exchange",
                ));
            }
            res = join_fut => {
                res.map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        self.redactor.redact_error_message(&format!(
                            "RFC 8693 token exchange task failed: {err}"
                        )),
                    )
                })?
                .map_err(|err| {
                    let info = NgcErrorInfo::from(err);
                    NgcErrorInfo::new(
                        info.code,
                        self.redactor.redact_error_message(info.message()),
                    )
                })?
            }
        };

        // Do not permanently register ephemeral exchanged access tokens in the shared Redactor (`SEC-041`).
        {
            let mut guard = self.cache.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "token exchange cache lock poisoned")
            })?;
            if guard.len() >= MAX_TOKEN_CACHE_ENTRIES {
                guard.retain(|_, v| {
                    v.expires_at_unix_secs
                        .saturating_sub(TOKEN_EXPIRY_MARGIN_SECS)
                        > now_secs
                });
                while guard.len() >= MAX_TOKEN_CACHE_ENTRIES {
                    let Some(evict) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.expires_at_unix_secs)
                        .map(|(k, _)| k.clone())
                    else {
                        break;
                    };
                    guard.remove(&evict);
                }
            }
            guard.insert(cache_key, exchanged.clone());
        }

        Ok(exchanged)
    }
}

/// Runtime credential resolver supporting `Static`, `HasuraClaims`, and `TokenExchange`
/// (`GQLX-001`, `GQLX-002`, `SEC-011`).
#[derive(Debug, Clone)]
pub enum GraphqlAuthRuntime {
    /// Static resolved headers from `GraphqlConfig::credentials` and `GraphqlAuthStrategy::Static`.
    Static {
        headers: Vec<(HeaderName, HeaderValue)>,
    },
    /// Gateway-minted Hasura JWT + optional extra non-auth static headers.
    HasuraClaims {
        base_headers: Vec<(HeaderName, HeaderValue)>,
        signer: Arc<HasuraClaimsSigner>,
    },
    /// RFC 8693 token exchange + optional extra non-auth static headers.
    TokenExchange {
        base_headers: Vec<(HeaderName, HeaderValue)>,
        exchanger: Arc<GraphqlTokenExchanger>,
    },
}

impl GraphqlAuthRuntime {
    /// Resolves and validates outbound auth runtime from `config`, `vault`, and `redactor`.
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT`, `UNAUTHENTICATED`, or `FAILED_PRECONDITION` when secret lookup
    /// or key/endpoint validation fails.
    pub fn from_config(
        config: &GraphqlConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        register_legacy_credentials(&config.credentials, &redactor);
        let mut base_headers = resolve_auth_headers(
            &config.credentials,
            &config.endpoint,
            config.allow_insecure_non_loopback,
        )?;

        match &config.auth_strategy {
            GraphqlAuthStrategy::Static {
                bearer_secret_ref,
                header_secret_refs,
            } => {
                if let Some(bearer_ref) = bearer_secret_ref {
                    let secret = resolve_vault_secret(bearer_ref, vault, &redactor)?;
                    let val = bearer_header_value(secret.expose_secret())?;
                    base_headers.push((AUTHORIZATION, val));
                }
                for (name, sref) in header_secret_refs {
                    let hdr_name = validate_auth_header_name(name)?;
                    let secret = resolve_vault_secret(sref, vault, &redactor)?;
                    let mut val = HeaderValue::from_str(secret.expose_secret()).map_err(|_| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "Vault secret for HTTP header `{}` contains invalid header bytes",
                                hdr_name.as_str()
                            ),
                        )
                    })?;
                    val.set_sensitive(true);
                    base_headers.push((hdr_name, val));
                }
                Ok(Self::Static {
                    headers: base_headers,
                })
            }
            GraphqlAuthStrategy::HasuraClaims {
                algorithm,
                signing_key_secret,
                issuer,
                default_role,
                allowed_roles,
                user_id_claim_key,
                tenant_id_claim_key,
                ttl_secs,
            } => {
                let signer = HasuraClaimsSigner::from_vault(
                    *algorithm,
                    signing_key_secret,
                    issuer.clone(),
                    default_role.clone(),
                    allowed_roles.clone(),
                    user_id_claim_key.clone(),
                    tenant_id_claim_key.clone(),
                    *ttl_secs,
                    vault,
                    redactor,
                )?;
                Ok(Self::HasuraClaims {
                    base_headers: strip_authorization_headers(base_headers),
                    signer: Arc::new(signer),
                })
            }
            GraphqlAuthStrategy::TokenExchange {
                endpoint,
                client_id,
                client_secret_ref,
                audience,
                target_scope,
                allow_insecure,
            } => {
                let client_secret = resolve_vault_secret(client_secret_ref, vault, &redactor)?;
                let timeout = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
                let transport = HttpTokenExchangeTransport::new(
                    endpoint.clone(),
                    *allow_insecure,
                    &config.egress_allow,
                    client_id.clone(),
                    Secret::new(client_secret.expose_secret().to_owned()),
                    timeout,
                    Arc::clone(&redactor),
                )?
                .with_optional_tls(config.tls.clone());
                let exchanger = GraphqlTokenExchanger::new(
                    Arc::new(transport),
                    Secret::new(client_secret.expose_secret().to_owned()),
                    audience.clone(),
                    target_scope.as_deref(),
                    redactor,
                );
                Ok(Self::TokenExchange {
                    base_headers: strip_authorization_headers(base_headers),
                    exchanger: Arc::new(exchanger),
                })
            }
        }
    }

    /// Resolves outbound auth headers for a specific request `CallScope` (never forwarding caller
    /// bearer tokens from `scope.metadata`, `SEC-011`).
    ///
    /// # Errors
    ///
    /// Propagates JWT minting or RFC 8693 token exchange failures.
    pub async fn resolve_headers(
        &self,
        scope: &CallScope,
        ctx: Option<&CallContext>,
    ) -> NgcResult<Vec<(HeaderName, HeaderValue)>> {
        match self {
            Self::Static { headers } => Ok(headers.clone()),
            Self::HasuraClaims {
                base_headers,
                signer,
            } => {
                let jwt = signer.mint_token(scope, ctx, current_unix_secs())?;
                let mut out = base_headers.clone();
                out.push((AUTHORIZATION, bearer_header_value(jwt.expose_secret())?));
                Ok(out)
            }
            Self::TokenExchange {
                base_headers,
                exchanger,
            } => {
                let token = exchanger.exchange_for_scope(scope, ctx).await?;
                let mut out = base_headers.clone();
                out.push((
                    AUTHORIZATION,
                    bearer_header_value(token.access_token.expose_secret())?,
                ));
                Ok(out)
            }
        }
    }

    /// Resolves startup discovery headers when probing `__schema` or `{ _service { sdl } }`.
    ///
    /// # Errors
    ///
    /// Propagates credential minting or exchange errors.
    pub async fn resolve_startup_headers(
        &self,
        timeout: Duration,
    ) -> NgcResult<Vec<(HeaderName, HeaderValue)>> {
        let mut scope = CallScope::for_test(Instant::now() + timeout);
        scope.tenant_id = "default".to_owned();
        let startup_ctx = CallContext {
            tenant_id: "default".to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "gap-gateway-startup".to_owned(),
                kind: gap_proto::ngc::v1::PrincipalKind::Service as i32,
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..CallContext::default()
        };
        self.resolve_headers(&scope, Some(&startup_ctx)).await
    }
}

fn strip_authorization_headers(
    headers: Vec<(HeaderName, HeaderValue)>,
) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .into_iter()
        .filter(|(name, _)| *name != AUTHORIZATION)
        .collect()
}

fn bearer_header_value(token: &str) -> NgcResult<HeaderValue> {
    let raw = format!("Bearer {token}");
    let mut val = HeaderValue::from_str(&raw).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "minted GraphQL bearer token contains invalid HTTP header bytes",
        )
    })?;
    val.set_sensitive(true);
    Ok(val)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, ct_eq, hex_encode, hmac_sha256};
    use gap_sec::vault::EnvVault;

    use super::*;
    use crate::config::validate_auth_strategy;

    // spec: GQLX-002
    #[test]
    fn graphql_auth_strategy_validation_rejects_invalid_ttl_empty_secrets_and_insecure_sts() {
        // TTL == 0 rejected
        let zero_ttl = GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::Hs256,
            signing_key_secret: "HASURA_SECRET".to_owned(),
            issuer: "gap".to_owned(),
            default_role: "user".to_owned(),
            allowed_roles: vec!["user".to_owned()],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 0,
        };
        assert_eq!(
            validate_auth_strategy(&zero_ttl, "https://api.example/graphql", false)
                .expect_err("ttl == 0 must fail")
                .code,
            NgcErrorCode::InvalidArgument
        );

        // TTL > 60 rejected
        let over_ttl = GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::EdDsa,
            signing_key_secret: "HASURA_ED_KEY".to_owned(),
            issuer: "gap".to_owned(),
            default_role: "user".to_owned(),
            allowed_roles: vec!["user".to_owned()],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 61,
        };
        assert_eq!(
            validate_auth_strategy(&over_ttl, "https://api.example/graphql", false)
                .expect_err("ttl > 60 must fail")
                .code,
            NgcErrorCode::InvalidArgument
        );

        // Empty signing key secret rejected
        let empty_secret = GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::Hs256,
            signing_key_secret: "   ".to_owned(),
            issuer: "gap".to_owned(),
            default_role: "user".to_owned(),
            allowed_roles: vec![],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 30,
        };
        assert_eq!(
            validate_auth_strategy(&empty_secret, "https://api.example/graphql", false)
                .expect_err("empty signing key secret must fail")
                .code,
            NgcErrorCode::InvalidArgument
        );

        // Non-loopback plain HTTP TokenExchange endpoint rejected unless allow_insecure = true
        let insecure_sts = GraphqlAuthStrategy::TokenExchange {
            endpoint: "http://auth.internal/oauth/token".to_owned(),
            client_id: "gap-gw".to_owned(),
            client_secret_ref: "STS_SECRET".to_owned(),
            audience: "https://api.example/graphql".to_owned(),
            target_scope: Some("graphql:read".to_owned()),
            allow_insecure: false,
        };
        assert_eq!(
            validate_auth_strategy(&insecure_sts, "https://api.example/graphql", false)
                .expect_err("non-loopback HTTP STS must fail")
                .code,
            NgcErrorCode::FailedPrecondition
        );

        // Empty client_secret_ref rejected
        let empty_sts_secret = GraphqlAuthStrategy::TokenExchange {
            endpoint: "https://auth.internal/oauth/token".to_owned(),
            client_id: "gap-gw".to_owned(),
            client_secret_ref: String::new(),
            audience: "https://api.example/graphql".to_owned(),
            target_scope: None,
            allow_insecure: false,
        };
        assert_eq!(
            validate_auth_strategy(&empty_sts_secret, "https://api.example/graphql", false)
                .expect_err("empty STS secret ref must fail")
                .code,
            NgcErrorCode::InvalidArgument
        );

        // Valid TTL = 60 succeeds
        let valid_hasura = GraphqlAuthStrategy::HasuraClaims {
            algorithm: HasuraJwtAlgorithm::EdDsa,
            signing_key_secret: "HASURA_ED_KEY".to_owned(),
            issuer: "gap".to_owned(),
            default_role: "user".to_owned(),
            allowed_roles: vec!["user".to_owned()],
            user_id_claim_key: "x-hasura-user-id".to_owned(),
            tenant_id_claim_key: "x-hasura-tenant-id".to_owned(),
            ttl_secs: 60,
        };
        validate_auth_strategy(&valid_hasura, "https://api.example/graphql", false)
            .expect("ttl == 60 must succeed");
    }

    // spec: GQLX-001, GQLX-002, SEC-011
    #[test]
    fn hasura_claims_mints_verifiable_eddsa_and_hs256_jwts_and_registers_with_redactor() {
        let ed_seed = [0x42_u8; 32];
        let ed_sk = Ed25519SigningKey::from_seed(ed_seed).expect("ed25519 key");
        let ed_vk: Ed25519VerifyingKey = ed_sk.verifying_key().expect("vk");
        let hs_secret = "canary-hs256-signing-key-32-bytes!";

        let mut env_vars = BTreeMap::new();
        env_vars.insert("HASURA_ED_SEED".to_owned(), hex_encode(&ed_seed));
        env_vars.insert("HASURA_HS_KEY".to_owned(), hs_secret.to_owned());
        let vault = EnvVault::from_map("", env_vars);

        let redactor = Arc::new(Redactor::new());
        let ed_signer = HasuraClaimsSigner::from_vault(
            HasuraJwtAlgorithm::EdDsa,
            "HASURA_ED_SEED",
            "https://gap.local".to_owned(),
            "analyst".to_owned(),
            vec!["analyst".to_owned(), "viewer".to_owned()],
            "x-hasura-user-id".to_owned(),
            "x-hasura-tenant-id".to_owned(),
            45,
            &vault,
            Arc::clone(&redactor),
        )
        .expect("build EdDSA signer");

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
        scope.tenant_id = "acme-corp".to_owned();
        // Inject spoofed metadata headers alongside verified CallContext to prove metadata is ignored.
        scope
            .metadata
            .insert("x-gap-user-id".to_owned(), "spoofed-admin".to_owned());
        scope
            .metadata
            .insert("x-gap-tenant".to_owned(), "spoofed-tenant".to_owned());
        scope.metadata.insert(
            "authorization".to_owned(),
            "Bearer caller-raw-token-must-never-leak".to_owned(),
        );
        let verified_ctx = CallContext {
            tenant_id: "acme-corp".to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "user-77".to_owned(),
                kind: gap_proto::ngc::v1::PrincipalKind::Human as i32,
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..CallContext::default()
        };

        let now = 1_760_000_000_i64;
        let ed_jwt = ed_signer
            .mint_token(&scope, Some(&verified_ctx), now)
            .expect("mint EdDSA JWT");
        let jwt_str = ed_jwt.expose_secret();
        assert!(!jwt_str.contains("caller-raw-token-must-never-leak"));

        let parts: Vec<&str> = jwt_str.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&base64url_decode(parts[0]).expect("hdr b64"))
            .expect("hdr json");
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["typ"], "JWT");

        let claims: Value = serde_json::from_slice(&base64url_decode(parts[1]).expect("pay b64"))
            .expect("pay json");
        assert_eq!(claims["iss"], "https://gap.local");
        assert_eq!(claims["sub"], "user-77");
        assert_eq!(claims["iat"], now);
        assert_eq!(claims["exp"], now + 45);
        assert_eq!(
            claims["https://hasura.io/jwt/claims"]["x-hasura-default-role"],
            "analyst"
        );
        assert_eq!(
            claims["https://hasura.io/jwt/claims"]["x-hasura-allowed-roles"],
            json!(["analyst", "viewer"])
        );
        assert_eq!(
            claims["https://hasura.io/jwt/claims"]["x-hasura-user-id"],
            "user-77"
        );
        assert_eq!(
            claims["https://hasura.io/jwt/claims"]["x-hasura-tenant-id"],
            "acme-corp"
        );

        let sig = base64url_decode(parts[2]).expect("sig b64");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        ed_vk
            .verify(signing_input.as_bytes(), &sig)
            .expect("Ed25519 JWT signature must verify");

        // Redactor must scrub both the signing key and minted JWT (GQLX-002 / SEC-041).
        let ed_seed_hex = hex_encode(&ed_seed);
        assert_eq!(
            redactor.redact_text(&format!("leak {ed_seed_hex} and {jwt_str}")),
            "leak *** and ***"
        );

        // HS256 verification
        let hs_signer = HasuraClaimsSigner::from_vault(
            HasuraJwtAlgorithm::Hs256,
            "HASURA_HS_KEY",
            "https://gap.local".to_owned(),
            "reader".to_owned(),
            Vec::new(),
            "x-hasura-user-id".to_owned(),
            "x-hasura-tenant-id".to_owned(),
            60,
            &vault,
            Arc::clone(&redactor),
        )
        .expect("build HS256 signer");
        let hs_jwt = hs_signer
            .mint_token(&scope, Some(&verified_ctx), now)
            .expect("mint HS256 JWT");
        let hs_parts: Vec<&str> = hs_jwt.expose_secret().split('.').collect();
        assert_eq!(hs_parts.len(), 3);
        let hs_hdr: Value =
            serde_json::from_slice(&base64url_decode(hs_parts[0]).expect("hs hdr")).expect("json");
        assert_eq!(hs_hdr["alg"], "HS256");
        let expected_mac = hmac_sha256(
            hs_secret.as_bytes(),
            format!("{}.{}", hs_parts[0], hs_parts[1]).as_bytes(),
        );
        let got_mac = base64url_decode(hs_parts[2]).expect("mac b64");
        assert!(ct_eq(&expected_mac, &got_mac));
        assert_eq!(
            redactor.redact_text(&format!("hs={hs_secret} jwt={}", hs_jwt.expose_secret())),
            "hs=*** jwt=***",
            "HS256 signing key and minted JWT must be scrubbed by Redactor"
        );
    }

    // spec: GQLX-001, GQLX-002, SEC-041
    #[test]
    fn resolve_vault_secret_supports_secret_uri_env_uri_and_pkcs8_ed25519_pem() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "GQL_BEARER_KEY".to_owned(),
            "super-vault-token-xyz".to_owned(),
        );
        let vault = EnvVault::from_map("", vars);
        let redactor = Arc::new(Redactor::new());

        let from_secret_uri =
            resolve_vault_secret("secret://vault/GQL_BEARER_KEY", &vault, &redactor)
                .expect("secret:// lookup");
        assert_eq!(from_secret_uri.expose_secret(), "super-vault-token-xyz");

        let from_env_uri =
            resolve_vault_secret("env://GQL_BEARER_KEY", &vault, &redactor).expect("env:// lookup");
        assert_eq!(from_env_uri.expose_secret(), "super-vault-token-xyz");

        assert_eq!(
            redactor.redact_text("header Bearer super-vault-token-xyz leaked"),
            "header Bearer *** leaked"
        );

        let missing = resolve_vault_secret("secret://vault/MISSING_SECRET_KEY", &vault, &redactor)
            .expect_err("missing secret must fail closed");
        assert_eq!(missing.code, NgcErrorCode::Unauthenticated);

        let malformed = resolve_vault_secret("secret://no-provider", &vault, &redactor)
            .expect_err("malformed secret:// without provider must fail closed");
        assert_eq!(malformed.code, NgcErrorCode::InvalidArgument);

        // Build valid RFC 8410 PKCS#8 DER wrapped in PEM and verify Ed25519 signing loads cleanly.
        let seed = [0x99_u8; 32];
        let mut pkcs8_der = Vec::with_capacity(48);
        pkcs8_der.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        pkcs8_der.extend_from_slice(&seed);
        let b64 = gap_sec::crypto::base64_encode(&pkcs8_der);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----");

        let mut pem_vars = BTreeMap::new();
        pem_vars.insert("PEM_ED_KEY".to_owned(), pem);
        let pem_vault = EnvVault::from_map("", pem_vars);
        let pem_signer = HasuraClaimsSigner::from_vault(
            HasuraJwtAlgorithm::EdDsa,
            "PEM_ED_KEY",
            "gap".to_owned(),
            "user".to_owned(),
            vec!["user".to_owned()],
            "x-hasura-user-id".to_owned(),
            "x-hasura-tenant-id".to_owned(),
            30,
            &pem_vault,
            Arc::clone(&redactor),
        )
        .expect("PKCS#8 PEM Ed25519 signing key");
        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        scope.tenant_id = "acme-corp".to_owned();
        let pem_ctx = CallContext {
            tenant_id: "acme-corp".to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "pem-user".to_owned(),
                kind: gap_proto::ngc::v1::PrincipalKind::Human as i32,
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..CallContext::default()
        };
        let token = pem_signer
            .mint_token(&scope, Some(&pem_ctx), 1_760_000_000)
            .expect("mint from PEM");
        assert_eq!(token.expose_secret().split('.').count(), 3);
    }

    // spec: GQLX-001, GQLX-002, INV-04, INV-09, SEC-011
    #[test]
    fn hasura_claims_fails_closed_without_verified_principal_or_tenant_and_rejects_mismatch() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "HASURA_HS_KEY".to_owned(),
            "hs256-test-signing-key-32-bytes!!".to_owned(),
        );
        let vault = EnvVault::from_map("", vars);
        let redactor = Arc::new(Redactor::new());
        let signer = HasuraClaimsSigner::from_vault(
            HasuraJwtAlgorithm::Hs256,
            "HASURA_HS_KEY",
            "gap".to_owned(),
            "user".to_owned(),
            vec!["user".to_owned()],
            "x-hasura-user-id".to_owned(),
            "x-hasura-tenant-id".to_owned(),
            30,
            &vault,
            redactor,
        )
        .expect("signer");

        let mut spoof_only_scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        spoof_only_scope.tenant_id = "acme".to_owned();
        spoof_only_scope
            .metadata
            .insert("x-gap-user-id".to_owned(), "spoofed-admin".to_owned());
        spoof_only_scope
            .metadata
            .insert("x-hasura-user-id".to_owned(), "spoofed-hasura".to_owned());

        let err_missing_ctx = signer
            .mint_token(&spoof_only_scope, None, 1_760_000_000)
            .expect_err("missing verified CallContext.principal must fail closed");
        assert_eq!(err_missing_ctx.code, NgcErrorCode::Unauthenticated);

        let mut empty_tenant_scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        empty_tenant_scope
            .metadata
            .insert("x-gap-tenant".to_owned(), "spoofed-tenant".to_owned());
        let ctx_no_tenant = CallContext {
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "alice".to_owned(),
                kind: gap_proto::ngc::v1::PrincipalKind::Human as i32,
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..CallContext::default()
        };
        let err_missing_tenant = signer
            .mint_token(&empty_tenant_scope, Some(&ctx_no_tenant), 1_760_000_000)
            .expect_err("empty tenant_id must fail closed instead of falling back to default");
        assert_eq!(err_missing_tenant.code, NgcErrorCode::InvalidArgument);

        let mut mismatched_scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        mismatched_scope.tenant_id = "tenant-a".to_owned();
        let ctx_other_tenant = CallContext {
            tenant_id: "tenant-b".to_owned(),
            principal: Some(gap_proto::ngc::v1::Principal {
                id: "alice".to_owned(),
                kind: gap_proto::ngc::v1::PrincipalKind::Human as i32,
                ..gap_proto::ngc::v1::Principal::default()
            }),
            ..CallContext::default()
        };
        let err_mismatch = signer
            .mint_token(&mismatched_scope, Some(&ctx_other_tenant), 1_760_000_000)
            .expect_err("mismatched scope/ctx tenant must fail closed");
        assert_eq!(err_mismatch.code, NgcErrorCode::PermissionDenied);
    }

    // spec: GQLX-001, INV-12
    #[tokio::test]
    async fn token_exchanger_cache_is_bounded_by_max_entries() {
        struct CountingStsTransport;

        impl TokenExchangeTransport for CountingStsTransport {
            fn exchange(&self, req: &TokenExchangeRequest) -> GapResult<ExchangedToken> {
                Ok(ExchangedToken {
                    access_token: Secret::new(format!("tok-{}", req.resource)),
                    issued_token_type: RFC8693_ACCESS_TOKEN_TYPE.to_owned(),
                    token_type: "Bearer".to_owned(),
                    scopes: BTreeSet::new(),
                    expires_at_unix_secs: current_unix_secs().saturating_add(600),
                })
            }
        }

        let exchanger = GraphqlTokenExchanger::new(
            Arc::new(CountingStsTransport),
            Secret::new("client-secret".to_owned()),
            "https://graphql.internal/api".to_owned(),
            None,
            Arc::new(Redactor::new()),
        );

        let total = MAX_TOKEN_CACHE_ENTRIES + 32;
        for idx in 0..total {
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
            scope.tenant_id = format!("tenant-{idx}");
            let ctx = CallContext {
                tenant_id: format!("tenant-{idx}"),
                principal: Some(gap_proto::ngc::v1::Principal {
                    id: format!("user-{idx}"),
                    kind: gap_proto::ngc::v1::PrincipalKind::Service as i32,
                    ..gap_proto::ngc::v1::Principal::default()
                }),
                ..CallContext::default()
            };
            exchanger
                .exchange_for_scope(&scope, Some(&ctx))
                .await
                .expect("exchange");
        }
        let len = exchanger.cache.lock().expect("lock").len();
        assert!(
            len <= MAX_TOKEN_CACHE_ENTRIES,
            "cache grew past cap: {len} > {MAX_TOKEN_CACHE_ENTRIES}"
        );
    }
}
