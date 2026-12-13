//! Multi-mode transport origins, validated `EndpointUri` parser, `[transport_modes]`
//! listener collision checks, `[gateway.response_cache]`, and `[limits.cluster_quota]` (`L0`,
//! `OPS-050`, `OPS-052`, `OPS-056`, `FED-020`..`FED-026`, `RUN-096`..`RUN-099`).

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::config::{ConfigError, PqcTlsMode, ServerConfig, check_range, validate_local_cidr_for};
use crate::snapshot::TrustTier;

/// `Principal.attrs` key storing the server-verified [`TransportOrigin`] (`OPS-056`).
pub const ATTR_TRANSPORT_ORIGIN: &str = "transport_origin";

/// `Principal.attrs` key storing the kernel-verified peer OS UID on local IPC (`FED-020`).
pub const ATTR_TRANSPORT_UID: &str = "transport_uid";

/// `Principal.attrs` key storing the pinned peer cryptographic fingerprint (`FED-023`, `FED-024`).
pub const ATTR_TRANSPORT_FINGERPRINT: &str = "transport_fingerprint";

/// Default idle TTL in milliseconds for spawned stdio workers (`300 s`, `FED-021`).
pub const DEFAULT_STDIO_IDLE_TTL_MS: u64 = 300_000;

/// Default listen address when `[transport_modes.offline_lan]` is enabled (`FED-023`).
pub const DEFAULT_OFFLINE_LAN_LISTEN: &str = "127.0.0.1:9444";

/// Default maximum entry capacity for `[gateway.response_cache]` (`RUN-097`).
pub const DEFAULT_RESPONSE_CACHE_MAX_ENTRIES: u64 = 10_000;

/// Default TTL in seconds for `[gateway.response_cache]` entries (`RUN-097`).
pub const DEFAULT_RESPONSE_CACHE_TTL_SECS: u64 = 60;

/// Default maximum response payload size cached per entry (`256 KiB`, `RUN-098`).
pub const DEFAULT_RESPONSE_CACHE_MAX_ENTRY_BYTES: usize = 256 * 1024;

/// Default replica divisor for `[limits.cluster_quota]` (`1`, `RUN-096`).
pub const DEFAULT_CLUSTER_REPLICAS: u32 = 1;

/// Authenticated transport channel on which a request arrived (`OPS-056`, `FED-020`..`FED-023`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TransportOrigin {
    /// Direct in-process call through `EmbeddedGateway` (`FED-014`).
    InProcess,
    /// Local Unix Domain Socket (`unix://`, `FED-020`).
    LocalUnixSocket,
    /// Local Windows Named Pipe (`npipe://`, `FED-020`).
    LocalNamedPipe,
    /// Local sandboxed stdio pipe (`stdio://`, `FED-021`).
    LocalStdio,
    /// Local allow-listed binary execution (`exec://`, `FED-021`).
    LocalExec,
    /// Fixed-argv SSH local/remote tunnel (`ssh://`, `FED-022`).
    SshTunnel,
    /// Offline LAN peer connection over hybrid PQC mTLS/QUIC (`lan+pqc://`, `FED-023`).
    OfflineLanPqc,
    /// Inbound HTTP/1.1, HTTP/2, or HTTP/3 server (`OPS-002`, `OPS-005`).
    HttpServer,
    /// Inbound gRPC server (`OPS-002`).
    GrpcServer,
}

impl TransportOrigin {
    /// Canonical lowercase snake_case label stored in [`ATTR_TRANSPORT_ORIGIN`] (`OPS-056`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProcess => "in_process",
            Self::LocalUnixSocket => "local_unix_socket",
            Self::LocalNamedPipe => "local_named_pipe",
            Self::LocalStdio => "local_stdio",
            Self::LocalExec => "local_exec",
            Self::SshTunnel => "ssh_tunnel",
            Self::OfflineLanPqc => "offline_lan_pqc",
            Self::HttpServer => "http_server",
            Self::GrpcServer => "grpc_server",
        }
    }

    /// Returns `true` if the origin is a host-local IPC or in-process channel (`OPS-050`, `FED-020`).
    #[must_use]
    pub const fn is_local_ipc(self) -> bool {
        matches!(
            self,
            Self::InProcess
                | Self::LocalUnixSocket
                | Self::LocalNamedPipe
                | Self::LocalStdio
                | Self::LocalExec
        )
    }

    /// Returns `true` if the origin is an offline LAN PQC peer channel (`FED-023`).
    #[must_use]
    pub const fn is_offline_lan(self) -> bool {
        matches!(self, Self::OfflineLanPqc)
    }

    /// Returns `true` if the origin is a network HTTP or gRPC server listener (`OPS-002`).
    #[must_use]
    pub const fn is_http_or_grpc(self) -> bool {
        matches!(self, Self::HttpServer | Self::GrpcServer)
    }
}

impl fmt::Display for TransportOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unrecognized [`TransportOrigin`] string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid transport origin `{value}`")]
pub struct TransportOriginParseError {
    /// Rejected origin value.
    pub value: String,
}

impl FromStr for TransportOrigin {
    type Err = TransportOriginParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "in_process" => Ok(Self::InProcess),
            "local_unix_socket" => Ok(Self::LocalUnixSocket),
            "local_named_pipe" => Ok(Self::LocalNamedPipe),
            "local_stdio" => Ok(Self::LocalStdio),
            "local_exec" => Ok(Self::LocalExec),
            "ssh_tunnel" => Ok(Self::SshTunnel),
            "offline_lan_pqc" => Ok(Self::OfflineLanPqc),
            "http_server" => Ok(Self::HttpServer),
            "grpc_server" => Ok(Self::GrpcServer),
            _ => Err(TransportOriginParseError {
                value: s.to_owned(),
            }),
        }
    }
}

/// Supported transport schemes for [`EndpointUri`] (`OPS-052`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EndpointScheme {
    /// Local allow-listed executable (`exec://`).
    Exec,
    /// Local sandboxed stdio worker (`stdio://`).
    Stdio,
    /// Local Unix Domain Socket (`unix://`).
    Unix,
    /// Local Windows Named Pipe (`npipe://`).
    Npipe,
    /// Fixed-argv SSH transport (`ssh://`).
    Ssh,
    /// Offline LAN hybrid PQC transport (`lan+pqc://`).
    #[serde(rename = "lan+pqc")]
    LanPqc,
    /// TLS 1.3 HTTPS transport (`https://`).
    Https,
    /// HTTP/3 over QUIC transport (`h3://`).
    H3,
    /// gRPC transport (`grpc://`).
    Grpc,
}

impl EndpointScheme {
    /// Canonical lowercase URI scheme string without `://` (`OPS-052`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Stdio => "stdio",
            Self::Unix => "unix",
            Self::Npipe => "npipe",
            Self::Ssh => "ssh",
            Self::LanPqc => "lan+pqc",
            Self::Https => "https",
            Self::H3 => "h3",
            Self::Grpc => "grpc",
        }
    }

    /// Maps this URI scheme to its corresponding [`TransportOrigin`] (`OPS-056`).
    #[must_use]
    pub const fn default_transport_origin(self) -> TransportOrigin {
        match self {
            Self::Exec => TransportOrigin::LocalExec,
            Self::Stdio => TransportOrigin::LocalStdio,
            Self::Unix => TransportOrigin::LocalUnixSocket,
            Self::Npipe => TransportOrigin::LocalNamedPipe,
            Self::Ssh => TransportOrigin::SshTunnel,
            Self::LanPqc => TransportOrigin::OfflineLanPqc,
            Self::Https | Self::H3 => TransportOrigin::HttpServer,
            Self::Grpc => TransportOrigin::GrpcServer,
        }
    }

    /// Returns the default network port for network-addressed schemes, or `None` for local IPC.
    #[must_use]
    pub const fn default_port(self) -> Option<u16> {
        match self {
            Self::Ssh => Some(22),
            Self::LanPqc => Some(9444),
            Self::Https | Self::H3 | Self::Grpc => Some(443),
            Self::Exec | Self::Stdio | Self::Unix | Self::Npipe => None,
        }
    }
}

impl fmt::Display for EndpointScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure returned by [`EndpointUri::parse`] (`OPS-052`, `INV-15`, `TM-08`).
///
/// Intentionally omits the raw input string in its error text so embedded secret mistakes cannot
/// leak into logs (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid endpoint URI: {reason}")]
pub struct EndpointUriError {
    /// Structural or security failure reason.
    pub reason: &'static str,
}

impl EndpointUriError {
    const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

/// Validated, injection-safe and traversal-free endpoint URI across all GAP transports (`OPS-052`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointUri {
    scheme: EndpointScheme,
    user: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    canonical: String,
}

impl EndpointUri {
    /// Parses and validates an endpoint URI across the 9 canonical schemes (`OPS-052`).
    ///
    /// Rejects shell metacharacters, `..` path traversal (including percent-encoded variants),
    /// embedded `user:pass@` secrets (`INV-15`), leading-`-` option injection (`TM-08`), control
    /// characters, whitespace, and malformed host/port specifications.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointUriError`] when the scheme is unsupported or validation fails.
    pub fn parse(raw: &str) -> Result<Self, EndpointUriError> {
        validate_common_uri_safety(raw)?;
        let Some((scheme_str, rest)) = raw.split_once("://") else {
            return Err(EndpointUriError::new("expected `<scheme>://<target>`"));
        };
        let scheme = match scheme_str.to_ascii_lowercase().as_str() {
            "exec" => EndpointScheme::Exec,
            "stdio" => EndpointScheme::Stdio,
            "unix" => EndpointScheme::Unix,
            "npipe" => EndpointScheme::Npipe,
            "ssh" => EndpointScheme::Ssh,
            "lan+pqc" => EndpointScheme::LanPqc,
            "https" => EndpointScheme::Https,
            "h3" => EndpointScheme::H3,
            "grpc" => EndpointScheme::Grpc,
            _ => {
                return Err(EndpointUriError::new(
                    "unsupported scheme (expected exec, stdio, unix, npipe, ssh, lan+pqc, https, h3, or grpc)",
                ));
            }
        };
        if rest.is_empty() {
            return Err(EndpointUriError::new(
                "endpoint target after `://` is empty",
            ));
        }

        match scheme {
            EndpointScheme::Unix => parse_unix_uri(rest),
            EndpointScheme::Npipe => parse_npipe_uri(rest),
            EndpointScheme::Exec | EndpointScheme::Stdio => parse_exec_or_stdio_uri(scheme, rest),
            EndpointScheme::Ssh => parse_ssh_uri(rest),
            EndpointScheme::LanPqc
            | EndpointScheme::Https
            | EndpointScheme::H3
            | EndpointScheme::Grpc => parse_network_uri(scheme, rest),
        }
    }

    /// Canonical [`EndpointScheme`].
    #[must_use]
    pub const fn scheme(&self) -> EndpointScheme {
        self.scheme
    }

    /// Optional validated username (only populated for `ssh://`).
    #[must_use]
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// Optional target host or identifier.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Optional explicit port number (`1..=65535`).
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Optional socket, pipe, executable, or URL path component.
    #[must_use]
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Normalized canonical URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Default [`TransportOrigin`] implied by this URI's scheme (`OPS-056`).
    #[must_use]
    pub const fn default_transport_origin(&self) -> TransportOrigin {
        self.scheme.default_transport_origin()
    }
}

impl fmt::Display for EndpointUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl FromStr for EndpointUri {
    type Err = EndpointUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for EndpointUri {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EndpointUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Cow::<'de, str>::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for EndpointUri {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("EndpointUri")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^(exec|stdio|unix|npipe|ssh|lan\\+pqc|https|h3|grpc)://[^\\s]+$",
            "description": "Validated endpoint URI across local IPC, SSH, offline PQC LAN, and HTTP/gRPC transports (`OPS-052`)."
        })
    }
}

fn validate_common_uri_safety(raw: &str) -> Result<(), EndpointUriError> {
    if raw.is_empty() {
        return Err(EndpointUriError::new("endpoint URI must not be empty"));
    }
    if raw.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|'
                    | b'&'
                    | b'$'
                    | b'`'
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'*'
                    | b'?'
                    | b'!'
                    | b'~'
                    | b'\''
                    | b'"'
                    | b'\\'
                    | b'#'
            )
    }) || raw.chars().any(char::is_whitespace)
    {
        return Err(EndpointUriError::new(
            "contains whitespace, control characters, or forbidden shell metacharacters",
        ));
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(EndpointUriError::new("path traversal `..` is forbidden"));
    }
    let lower = raw.to_ascii_lowercase();
    for encoded in ["%00", "%0a", "%0d", "%2e", "%2f", "%5c"] {
        if lower.contains(encoded) {
            return Err(EndpointUriError::new(
                "percent-encoded traversal or control sequence is forbidden",
            ));
        }
    }
    Ok(())
}

fn reject_percent_encoding(s: &str) -> Result<(), EndpointUriError> {
    if s.contains('%') {
        return Err(EndpointUriError::new(
            "percent-encoding is forbidden in local/ssh endpoint URIs",
        ));
    }
    Ok(())
}

fn parse_unix_uri(rest: &str) -> Result<EndpointUri, EndpointUriError> {
    reject_percent_encoding(rest)?;
    if rest.contains('@') {
        return Err(EndpointUriError::new(
            "userinfo is forbidden in unix:// URI",
        ));
    }
    if !rest.starts_with('/') || rest.len() < 2 || rest.ends_with('/') {
        return Err(EndpointUriError::new(
            "unix:// URI requires an absolute non-directory socket path (`unix:///path/to.sock`)",
        ));
    }
    if rest.contains("//") {
        return Err(EndpointUriError::new(
            "unix:// socket path must be normalized without empty `//` segments",
        ));
    }
    if rest
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg.starts_with('-'))
    {
        return Err(EndpointUriError::new(
            "unix:// socket path contains invalid `.` or leading-`-` segment",
        ));
    }
    Ok(EndpointUri {
        scheme: EndpointScheme::Unix,
        user: None,
        host: None,
        port: None,
        path: Some(rest.to_owned()),
        canonical: format!("unix://{rest}"),
    })
}

fn parse_npipe_uri(rest: &str) -> Result<EndpointUri, EndpointUriError> {
    reject_percent_encoding(rest)?;
    if rest.contains('@') {
        return Err(EndpointUriError::new(
            "userinfo is forbidden in npipe:// URI",
        ));
    }
    let name = rest
        .strip_prefix("//./pipe/")
        .or_else(|| rest.strip_prefix("./pipe/"))
        .or_else(|| rest.strip_prefix("/pipe/"))
        .or_else(|| rest.strip_prefix("pipe/"))
        .unwrap_or(rest.trim_start_matches('/'));
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('-')
        || name == "."
        || name.contains('/')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EndpointUriError::new(
            "npipe:// URI requires a valid pipe identifier (`npipe://./pipe/<name>`)",
        ));
    }
    let normalized_path = format!("/pipe/{name}");
    Ok(EndpointUri {
        scheme: EndpointScheme::Npipe,
        user: None,
        host: None,
        port: None,
        path: Some(normalized_path),
        canonical: format!("npipe://./pipe/{name}"),
    })
}

fn parse_exec_or_stdio_uri(
    scheme: EndpointScheme,
    rest: &str,
) -> Result<EndpointUri, EndpointUriError> {
    reject_percent_encoding(rest)?;
    if rest.contains('@') {
        return Err(EndpointUriError::new(
            "userinfo is forbidden in exec:///stdio:// URI",
        ));
    }
    if rest.starts_with('/') {
        if rest.len() < 2 || rest.ends_with('/') || rest.contains("//") {
            return Err(EndpointUriError::new(
                "executable path must be normalized and non-empty",
            ));
        }
        if rest
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg.starts_with('-'))
        {
            return Err(EndpointUriError::new(
                "executable path contains invalid `.` or leading-`-` segment",
            ));
        }
        return Ok(EndpointUri {
            scheme,
            user: None,
            host: None,
            port: None,
            path: Some(rest.to_owned()),
            canonical: format!("{scheme}://{rest}"),
        });
    }

    let (target, path_opt) = match rest.split_once('/') {
        Some((t, p)) => (t, Some(format!("/{p}"))),
        None => (rest, None),
    };
    if target.is_empty()
        || target == "."
        || target.starts_with('-')
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(EndpointUriError::new(
            "invalid exec/stdio target identifier",
        ));
    }
    if let Some(p) = &path_opt
        && (p == "/"
            || p.contains("//")
            || p.split('/')
                .skip(1)
                .any(|seg| seg == "." || seg.starts_with('-')))
    {
        return Err(EndpointUriError::new("invalid exec/stdio subpath"));
    }
    let canonical = match &path_opt {
        Some(p) => format!("{scheme}://{target}{p}"),
        None => format!("{scheme}://{target}"),
    };
    Ok(EndpointUri {
        scheme,
        user: None,
        host: Some(target.to_owned()),
        port: None,
        path: path_opt,
        canonical,
    })
}

fn parse_authority_host_port(authority: &str) -> Result<(String, Option<u16>), EndpointUriError> {
    if authority.is_empty() {
        return Err(EndpointUriError::new("missing host in URI authority"));
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_inner, tail)) = after_open.split_once(']') else {
            return Err(EndpointUriError::new("unclosed bracketed IPv6 host"));
        };
        if ipv6_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(EndpointUriError::new("invalid bracketed IPv6 address"));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_nonzero_port(port_str)?)
        } else {
            return Err(EndpointUriError::new(
                "unexpected trailing authority characters",
            ));
        };
        (format!("[{ipv6_inner}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(EndpointUriError::new(
                "unbracketed IPv6 literal must be wrapped in `[...]`",
            ));
        }
        (validate_host(h)?, Some(parse_nonzero_port(p)?))
    } else {
        (validate_host(authority)?, None)
    };
    Ok((host, port_opt))
}

fn parse_nonzero_port(raw: &str) -> Result<u16, EndpointUriError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EndpointUriError::new("invalid numeric port"));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| EndpointUriError::new("port out of range 1..=65535"))?;
    if port == 0 {
        return Err(EndpointUriError::new("port 0 is forbidden"));
    }
    Ok(port)
}

fn validate_host(raw: &str) -> Result<String, EndpointUriError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw == "."
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.contains("..")
    {
        return Err(EndpointUriError::new(
            "host must be a valid hostname or IPv4 literal without leading `-`",
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(EndpointUriError::new("host contains invalid characters"));
    }
    Ok(raw.to_ascii_lowercase())
}

fn parse_ssh_uri(rest: &str) -> Result<EndpointUri, EndpointUriError> {
    reject_percent_encoding(rest)?;
    let (authority, path_opt) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(format!("/{p}"))),
        None => (rest, None),
    };
    let (user_opt, host_port) = match authority.split_once('@') {
        Some((u, hp)) => {
            if hp.contains('@') {
                return Err(EndpointUriError::new("multiple `@` in ssh:// authority"));
            }
            if u.contains(':') {
                return Err(EndpointUriError::new(
                    "embedded ssh password (`user:pass@`) is forbidden (INV-15)",
                ));
            }
            if u.is_empty()
                || u.len() > 64
                || u.starts_with('-')
                || !u
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(EndpointUriError::new("invalid ssh username"));
            }
            (Some(u.to_owned()), hp)
        }
        None => (None, authority),
    };

    let (host, port) = parse_authority_host_port(host_port)?;
    if let Some(p) = &path_opt
        && (p.contains("//")
            || p.split('/')
                .skip(1)
                .any(|seg| seg == "." || seg.starts_with('-')))
    {
        return Err(EndpointUriError::new(
            "ssh:// path contains invalid `.` or leading-`-` segment",
        ));
    }
    let auth = match &user_opt {
        Some(u) => format!("{u}@{host}"),
        None => host.clone(),
    };
    let auth_port = match port {
        Some(p) => format!("{auth}:{p}"),
        None => auth,
    };
    let canonical = match &path_opt {
        Some(p) => format!("ssh://{auth_port}{p}"),
        None => format!("ssh://{auth_port}"),
    };
    Ok(EndpointUri {
        scheme: EndpointScheme::Ssh,
        user: user_opt,
        host: Some(host),
        port,
        path: path_opt,
        canonical,
    })
}

fn parse_network_uri(scheme: EndpointScheme, rest: &str) -> Result<EndpointUri, EndpointUriError> {
    let (authority, path_opt) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(format!("/{p}"))),
        None => (rest, None),
    };
    if authority.contains('@') {
        return Err(EndpointUriError::new(
            "embedded userinfo is forbidden in endpoint URI (INV-15)",
        ));
    }
    let (host, port) = parse_authority_host_port(authority)?;
    let port_suffix = match port {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    let path_suffix = path_opt.as_deref().unwrap_or("");
    Ok(EndpointUri {
        scheme,
        user: None,
        host: Some(host),
        port,
        canonical: format!(
            "{scheme}://{}{port_suffix}{path_suffix}",
            authority_host_display(authority)
        ),
        path: path_opt,
    })
}

fn authority_host_display(authority: &str) -> String {
    if let Some(after_open) = authority.strip_prefix('[')
        && let Some((inner, _)) = after_open.split_once(']')
    {
        return format!("[{inner}]");
    }
    match authority.rsplit_once(':') {
        Some((h, _)) => h.to_ascii_lowercase(),
        None => authority.to_ascii_lowercase(),
    }
}

/// `[transport_modes.local_ipc]` settings (`OPS-050`, `FED-020`, `FED-021`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LocalIpcModeConfig {
    /// Enable local IPC listener(s) (`false` by default).
    pub enabled: bool,
    /// Optional Unix domain socket path (`0700` dir / `0600` socket, `FED-020`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
    /// Optional Windows Named Pipe path (`npipe://./pipe/<name>`, `FED-020`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_pipe: Option<String>,
    /// Enable stdio JSON-RPC / GAP-QL pipe transport (`FED-021`).
    pub stdio_enabled: bool,
    /// Additional local OS UIDs allowed to connect alongside the server process UID (`FED-020`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_peer_uids: Vec<u32>,
    /// Idle reap timeout in milliseconds for spawned `StdioPeerTransport` workers (`1_000..=86_400_000`, `FED-021`).
    pub stdio_idle_ttl_ms: u64,
}

impl Default for LocalIpcModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            unix_socket: None,
            named_pipe: None,
            stdio_enabled: false,
            allowed_peer_uids: Vec::new(),
            stdio_idle_ttl_ms: DEFAULT_STDIO_IDLE_TTL_MS,
        }
    }
}

/// `[transport_modes.offline_lan]` settings (`OPS-050`, `FED-023`..`FED-026`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OfflineLanModeConfig {
    /// Enable offline hybrid-PQC LAN mesh listener & scoped LAN egress (`false` by default).
    pub enabled: bool,
    /// Bind address for the offline LAN `lan+pqc://` listener (`FED-023`).
    pub listen: String,
    /// Post-quantum TLS 1.3 / QUIC key-exchange policy (`SEC-112`, `FED-023`).
    pub pqc_tls_mode: PqcTlsMode,
    /// Default trust tier assigned to newly paired TOFU LAN peers (`T2` default, `FED-025`).
    pub default_peer_trust: TrustTier,
    /// Private/RFC1918/RFC4193/RFC6598 CIDR ranges allowed for pinned LAN peers (`FED-026`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan_allow_cidrs: Vec<String>,
    /// Require BLAKE3 SAS / QR confirmation before pinning a TOFU peer (`true` default, `FED-024`).
    pub require_sas_pairing: bool,
}

impl Default for OfflineLanModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_OFFLINE_LAN_LISTEN.to_owned(),
            pqc_tls_mode: PqcTlsMode::HybridPreferred,
            default_peer_trust: TrustTier::T2,
            lan_allow_cidrs: Vec::new(),
            require_sas_pairing: true,
        }
    }
}

/// `[transport_modes.http_server]` settings (`OPS-050`, `OPS-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HttpServerModeConfig {
    /// Enable the HTTP/gRPC server listeners defined in `[server]` (`true` default for backwards compatibility).
    pub enabled: bool,
    /// Optional bind address override when toggling HTTP server listeners (`OPS-050`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_override: Option<String>,
}

impl Default for HttpServerModeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_override: None,
        }
    }
}

/// `[transport_modes]` 0/1/2/3 hot-toggle runtime mode configuration (`OPS-050`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TransportModesConfig {
    /// Local IPC transport mode (`unix://`, `npipe://`, `stdio://`, `exec://`, `ssh://`).
    #[serde(default)]
    pub local_ipc: LocalIpcModeConfig,
    /// Offline hybrid-PQC LAN mesh mode (`lan+pqc://`).
    #[serde(default)]
    pub offline_lan: OfflineLanModeConfig,
    /// Standard HTTP/1.1, HTTP/2, HTTP/3 QUIC, and gRPC server mode (`[server]`).
    #[serde(default)]
    pub http_server: HttpServerModeConfig,
}

impl TransportModesConfig {
    /// Number of currently enabled transport modes (`0..=3`, `OPS-050`).
    #[must_use]
    pub const fn active_mode_count(&self) -> u8 {
        (self.local_ipc.enabled as u8)
            + (self.offline_lan.enabled as u8)
            + (self.http_server.enabled as u8)
    }

    /// Validates mode-specific bounds, local IPC paths, LAN CIDRs, and `(ip, port)` listener
    /// collisions across active transport modes (`OPS-050`, `FED-020`..`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] on out-of-range settings, invalid socket/pipe paths,
    /// unsafe LAN CIDRs, or colliding listener `(ip, port)` bindings.
    pub fn validate_against_server(&self, server: &ServerConfig) -> Result<(), ConfigError> {
        check_range(
            "transport_modes.local_ipc.stdio_idle_ttl_ms",
            self.local_ipc.stdio_idle_ttl_ms,
            1_000,
            86_400_000,
        )?;

        if let Some(sock) = &self.local_ipc.unix_socket {
            let candidate = if sock.starts_with("unix://") {
                sock.clone()
            } else {
                format!("unix://{sock}")
            };
            EndpointUri::parse(&candidate).map_err(|e| ConfigError::Validation {
                field: "transport_modes.local_ipc.unix_socket",
                reason: format!("invalid Unix socket path: {} (`OPS-052`)", e.reason),
            })?;
        }
        if let Some(pipe) = &self.local_ipc.named_pipe {
            let candidate = if pipe.starts_with("npipe://") {
                pipe.clone()
            } else {
                format!("npipe://{pipe}")
            };
            EndpointUri::parse(&candidate).map_err(|e| ConfigError::Validation {
                field: "transport_modes.local_ipc.named_pipe",
                reason: format!("invalid Windows named pipe path: {} (`OPS-052`)", e.reason),
            })?;
        }

        for cidr in &self.offline_lan.lan_allow_cidrs {
            validate_local_cidr_for("transport_modes.offline_lan.lan_allow_cidrs", cidr)?;
        }

        if let Some(over) = &self.http_server.listen_override
            && over.parse::<SocketAddr>().is_err()
        {
            return Err(ConfigError::Validation {
                field: "transport_modes.http_server.listen_override",
                reason: "must be a valid `<ip>:<port>` socket address (`OPS-050`)".to_owned(),
            });
        }

        let lan_addr = if self.offline_lan.enabled {
            let addr: SocketAddr =
                self.offline_lan
                    .listen
                    .parse()
                    .map_err(|_| ConfigError::Validation {
                        field: "transport_modes.offline_lan.listen",
                        reason: "must be a valid `<ip>:<port>` socket address (`OPS-050`)"
                            .to_owned(),
                    })?;
            Some(addr)
        } else {
            None
        };

        let mut tcp_listeners: Vec<(&'static str, SocketAddr)> = Vec::new();
        let mut udp_listeners: Vec<(&'static str, SocketAddr)> = Vec::new();

        if self.http_server.enabled {
            let primary_raw = self
                .http_server
                .listen_override
                .as_deref()
                .unwrap_or(&server.listen);
            // Only collide-check parseable `ServerConfig` strings so `gap doctor` keeps reporting
            // friendly diagnostics on malformed `server.listen` strings (`OPS-044`).
            if let Ok(addr) = primary_raw.parse::<SocketAddr>() {
                tcp_listeners.push(("server.listen", addr));
            }
            if let Ok(addr) = server.admin_listen.parse::<SocketAddr>() {
                tcp_listeners.push(("server.admin_listen", addr));
            }
            if let Ok(addr) = server.grpc_listen.parse::<SocketAddr>() {
                tcp_listeners.push(("server.grpc_listen", addr));
            }
            if let Some(h3_raw) = &server.http3_listen
                && let Ok(addr) = h3_raw.parse::<SocketAddr>()
            {
                udp_listeners.push(("server.http3_listen", addr));
            }
        }

        validate_listener_collisions(&tcp_listeners)?;

        if let Some(lan) = lan_addr {
            // `offline_lan` MUST NOT collide with any active TCP or UDP HTTP/3 listener (`OPS-050`).
            for &(other_field, other_addr) in tcp_listeners.iter().chain(udp_listeners.iter()) {
                if addrs_collide(lan, other_addr) {
                    return Err(ConfigError::Validation {
                        field: "transport_modes.offline_lan.listen",
                        reason: format!(
                            "listener `{lan}` collides with `{other_field}` (`{other_addr}`) (`OPS-050`)"
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

/// Validates pairwise `(ip, port)` listener collisions across a slice of `(field, SocketAddr)` pairs
/// (`OPS-050`), skipping OS-assigned ephemeral `:0` ports and treating wildcard `0.0.0.0`/`::` as
/// overlapping specific addresses on the same port.
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] naming the later conflicting field when two listeners
/// collide.
pub fn validate_listener_collisions(
    listeners: &[(&'static str, SocketAddr)],
) -> Result<(), ConfigError> {
    for (i, &(field_a, addr_a)) in listeners.iter().enumerate() {
        for &(field_b, addr_b) in &listeners[i + 1..] {
            if addrs_collide(addr_a, addr_b) {
                return Err(ConfigError::Validation {
                    field: field_b,
                    reason: format!(
                        "listener `{addr_b}` collides with `{field_a}` (`{addr_a}`) (`OPS-050`)"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    ips_overlap(a.ip(), b.ip())
}

fn ips_overlap(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.is_unspecified() || vb.is_unspecified(),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.is_unspecified() || vb.is_unspecified(),
        // `::` binds dual-stack IPv4+IPv6 on default Unix/Windows stacks unless IPV6_V6ONLY is set.
        (IpAddr::V6(v6), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

/// `[gateway.response_cache]` opt-in Cedar-scoped GraphQL query response cache settings
/// (`RUN-097`, `RUN-098`, `RUN-099`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseCacheConfig {
    /// Enable Cedar-scoped query response caching (`false` default per `RUN-097`).
    pub enabled: bool,
    /// Maximum cached response entries (`1..=1_000_000`, default `10_000`).
    pub max_entries: u64,
    /// Entry time-to-live in seconds (`1..=86_400`, default `60`).
    pub ttl_secs: u64,
    /// Maximum serialized GraphQL response payload cached per entry (`1_024..=16_777_216`, default `262_144`, `RUN-098`).
    pub max_entry_bytes: usize,
}

impl Default for ResponseCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: DEFAULT_RESPONSE_CACHE_MAX_ENTRIES,
            ttl_secs: DEFAULT_RESPONSE_CACHE_TTL_SECS,
            max_entry_bytes: DEFAULT_RESPONSE_CACHE_MAX_ENTRY_BYTES,
        }
    }
}

impl ResponseCacheConfig {
    /// Validates response cache bounds (`RUN-097`, `RUN-098`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any limit falls outside its allowed range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_range(
            "gateway.response_cache.max_entries",
            self.max_entries,
            1,
            1_000_000,
        )?;
        check_range("gateway.response_cache.ttl_secs", self.ttl_secs, 1, 86_400)?;
        check_range(
            "gateway.response_cache.max_entry_bytes",
            self.max_entry_bytes,
            1_024,
            16 * 1024 * 1024,
        )?;
        Ok(())
    }
}

/// `[limits.cluster_quota]` horizontal replica quota divisor settings (`RUN-096`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterQuotaConfig {
    /// Number of stateless gateway replicas sharing the cluster budget (`1..=10_000`, default `1`, `RUN-096`).
    pub cluster_replicas: u32,
}

impl Default for ClusterQuotaConfig {
    fn default() -> Self {
        Self {
            cluster_replicas: DEFAULT_CLUSTER_REPLICAS,
        }
    }
}

impl ClusterQuotaConfig {
    /// Validates cluster quota bounds (`cluster_replicas >= 1`, `RUN-096`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `cluster_replicas` is out of range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_range(
            "limits.cluster_quota.cluster_replicas",
            self.cluster_replicas,
            1,
            10_000,
        )
    }

    /// Computes effective per-replica integer rate limit `max(1, global / cluster_replicas)` (`RUN-096`).
    #[must_use]
    pub const fn effective_per_replica_u32(&self, global_limit: u32) -> u32 {
        let replicas = if self.cluster_replicas == 0 {
            1
        } else {
            self.cluster_replicas
        };
        let divided = global_limit / replicas;
        if divided == 0 { 1 } else { divided }
    }

    /// Computes effective per-replica 64-bit budget `max(1, global / cluster_replicas)` (`RUN-096`).
    #[must_use]
    pub const fn effective_per_replica_u64(&self, global_limit: u64) -> u64 {
        let replicas = if self.cluster_replicas == 0 {
            1
        } else {
            self.cluster_replicas as u64
        };
        let divided = global_limit / replicas;
        if divided == 0 { 1 } else { divided }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GapConfig;

    // spec: OPS-052, INV-15, TM-08
    #[test]
    fn endpoint_uri_parses_all_nine_schemes_and_rejects_injection_and_traversal() {
        let valid_cases = [
            (
                "exec:///usr/local/bin/gap-tool",
                EndpointScheme::Exec,
                TransportOrigin::LocalExec,
                None,
                None,
                Some("/usr/local/bin/gap-tool"),
            ),
            (
                "stdio://local-worker",
                EndpointScheme::Stdio,
                TransportOrigin::LocalStdio,
                Some("local-worker"),
                None,
                None,
            ),
            (
                "unix:///run/gap/gateway.sock",
                EndpointScheme::Unix,
                TransportOrigin::LocalUnixSocket,
                None,
                None,
                Some("/run/gap/gateway.sock"),
            ),
            (
                "npipe://./pipe/gap-ipc",
                EndpointScheme::Npipe,
                TransportOrigin::LocalNamedPipe,
                None,
                None,
                Some("/pipe/gap-ipc"),
            ),
            (
                "ssh://ops@bastion.internal:2222/run/gap.sock",
                EndpointScheme::Ssh,
                TransportOrigin::SshTunnel,
                Some("bastion.internal"),
                Some(2222),
                Some("/run/gap.sock"),
            ),
            (
                "lan+pqc://192.168.1.42:9444",
                EndpointScheme::LanPqc,
                TransportOrigin::OfflineLanPqc,
                Some("192.168.1.42"),
                Some(9444),
                None,
            ),
            (
                "https://gateway.example.com:8443/graphql",
                EndpointScheme::Https,
                TransportOrigin::HttpServer,
                Some("gateway.example.com"),
                Some(8443),
                Some("/graphql"),
            ),
            (
                "h3://[::1]:8443/graphql",
                EndpointScheme::H3,
                TransportOrigin::HttpServer,
                Some("[::1]"),
                Some(8443),
                Some("/graphql"),
            ),
            (
                "grpc://peer.internal:50051",
                EndpointScheme::Grpc,
                TransportOrigin::GrpcServer,
                Some("peer.internal"),
                Some(50051),
                None,
            ),
        ];

        for (raw, exp_scheme, exp_origin, exp_host, exp_port, exp_path) in valid_cases {
            let parsed =
                EndpointUri::parse(raw).unwrap_or_else(|e| panic!("expected valid `{raw}`: {e}"));
            assert_eq!(parsed.scheme(), exp_scheme);
            assert_eq!(parsed.default_transport_origin(), exp_origin);
            assert_eq!(parsed.host(), exp_host);
            assert_eq!(parsed.port(), exp_port);
            assert_eq!(parsed.path(), exp_path);
            assert_eq!(
                parsed
                    .to_string()
                    .parse::<EndpointUri>()
                    .expect("roundtrip"),
                parsed
            );
        }

        let canary = "super-secret-pass";
        let secret_ssh = format!("ssh://alice:{canary}@host.internal");
        let secret_err = EndpointUri::parse(&secret_ssh).expect_err("ssh password must fail");
        assert!(
            !secret_err.to_string().contains(canary),
            "EndpointUriError must never echo userinfo password (INV-15)"
        );

        for bad in [
            "",
            "http://127.0.0.1:8080",
            "ftp://example.com/file",
            "unix://relative.sock",
            "unix:///var/run/../etc/passwd",
            "unix:///var/run/%2e%2e/etc/passwd",
            "unix:///var/run/gap.sock;rm -rf /",
            "exec:///usr/bin/tool|cat",
            "exec:///usr/bin/tool$(id)",
            "exec:///usr/bin/tool`whoami`",
            "exec://-oProxyCommand=evil",
            "stdio://worker&nc",
            "npipe://./pipe/../evil",
            "ssh://-oProxyCommand=id@host",
            "ssh://ops@-oProxyCommand=id",
            "ssh://ops@host/-badarg",
            "lan+pqc://user@192.168.1.5:9444",
            "https://gateway.example.com:0/graphql",
            "https://gateway.example.com/../../secret",
            "h3://[::1]:99999/graphql",
            "grpc://peer.internal\n",
        ] {
            assert!(
                EndpointUri::parse(bad).is_err(),
                "expected invalid endpoint URI `{bad}` to be rejected"
            );
        }
    }

    // spec: OPS-050, FED-020, FED-025, FED-026
    #[test]
    fn transport_modes_support_zero_to_three_modes_and_reject_port_collisions() {
        let zero_modes = GapConfig::from_toml_str(
            r#"
[transport_modes.http_server]
enabled = false
"#,
        )
        .expect("0 active listener modes valid for in-process EmbeddedGateway");
        assert_eq!(zero_modes.transport_modes.active_mode_count(), 0);

        let three_modes = GapConfig::from_toml_and_env(
            r#"
[transport_modes.local_ipc]
enabled = true
unix_socket = "/run/gap/gap.sock"
stdio_enabled = true
allowed_peer_uids = [1000]

[transport_modes.offline_lan]
enabled = true
listen = "192.168.10.5:9444"
lan_allow_cidrs = ["192.168.10.0/24"]
"#,
            [("GAP_TRANSPORT_MODES__HTTP_SERVER__ENABLED", "true")],
        )
        .expect("3 concurrent modes on distinct sockets/ports validate");
        assert_eq!(three_modes.transport_modes.active_mode_count(), 3);
        assert_eq!(
            three_modes.transport_modes.offline_lan.default_peer_trust,
            TrustTier::T2
        );

        // Dual-stack HTTP/2 TCP + HTTP/3 QUIC UDP on same port must remain allowed (`OPS-005`).
        GapConfig::from_toml_str(
            r#"
profile = "dev"
[server]
listen = "127.0.0.1:8443"
http3_listen = "127.0.0.1:8443"
"#,
        )
        .expect("TCP listen + UDP http3_listen share port cleanly");

        // TCP listener collision (server.listen vs server.admin_listen) must fail (`OPS-050`).
        let tcp_collision = GapConfig::from_toml_str(
            r#"
[server]
listen = "127.0.0.1:9090"
admin_listen = "127.0.0.1:9090"
"#,
        )
        .expect_err("colliding TCP listeners must fail");
        assert!(matches!(
            tcp_collision,
            ConfigError::Validation {
                field: "server.admin_listen",
                ..
            }
        ));

        // Wildcard `0.0.0.0` vs specific IP on the same port with offline_lan must fail (`OPS-050`).
        let lan_wildcard_collision = GapConfig::from_toml_str(
            r#"
[server]
listen = "127.0.0.1:8080"

[transport_modes.offline_lan]
enabled = true
listen = "0.0.0.0:8080"
"#,
        )
        .expect_err("wildcard offline_lan collision against server.listen must fail");
        assert!(matches!(
            lan_wildcard_collision,
            ConfigError::Validation {
                field: "transport_modes.offline_lan.listen",
                ..
            }
        ));

        // Disabling http_server releases 127.0.0.1:8080 cleanly for offline_lan (`OPS-050`).
        GapConfig::from_toml_str(
            r#"
[transport_modes.http_server]
enabled = false

[transport_modes.offline_lan]
enabled = true
listen = "127.0.0.1:8080"
"#,
        )
        .expect("disabled http_server frees port for offline_lan");

        // Reject cloud IMDS CIDR in lan_allow_cidrs (`FED-026`).
        let imds_lan = GapConfig::from_toml_str(
            r#"
[transport_modes.offline_lan]
enabled = true
lan_allow_cidrs = ["169.254.169.254/32"]
"#,
        )
        .expect_err("IMDS CIDR in lan_allow_cidrs must fail");
        assert!(matches!(
            imds_lan,
            ConfigError::Validation {
                field: "transport_modes.offline_lan.lan_allow_cidrs",
                ..
            }
        ));
    }

    // spec: RUN-096, RUN-097, RUN-098
    #[test]
    fn response_cache_and_cluster_quota_defaults_validation_and_env_overrides() {
        let defaults = GapConfig::from_toml_str("").expect("default config validates");
        assert!(!defaults.gateway.response_cache.enabled);
        assert_eq!(defaults.gateway.response_cache.max_entries, 10_000);
        assert_eq!(defaults.gateway.response_cache.ttl_secs, 60);
        assert_eq!(defaults.gateway.response_cache.max_entry_bytes, 256 * 1024);
        assert_eq!(defaults.limits.cluster_quota.cluster_replicas, 1);
        assert_eq!(
            defaults.limits.cluster_quota.effective_per_replica_u32(50),
            50
        );

        let overridden = GapConfig::from_toml_and_env(
            "",
            [
                ("GAP_GATEWAY__RESPONSE_CACHE__ENABLED", "true"),
                ("GAP_GATEWAY__RESPONSE_CACHE__MAX_ENTRIES", "5000"),
                ("GAP_GATEWAY__RESPONSE_CACHE__TTL_SECS", "120"),
                ("GAP_GATEWAY__RESPONSE_CACHE__MAX_ENTRY_BYTES", "65536"),
                ("GAP_LIMITS__CLUSTER_QUOTA__CLUSTER_REPLICAS", "4"),
            ],
        )
        .expect("env overrides for response_cache & cluster_quota validate");
        assert!(overridden.gateway.response_cache.enabled);
        assert_eq!(overridden.gateway.response_cache.max_entries, 5_000);
        assert_eq!(overridden.gateway.response_cache.ttl_secs, 120);
        assert_eq!(overridden.gateway.response_cache.max_entry_bytes, 65_536);
        assert_eq!(overridden.limits.cluster_quota.cluster_replicas, 4);
        assert_eq!(
            overridden
                .limits
                .cluster_quota
                .effective_per_replica_u32(50),
            12
        );
        assert_eq!(
            overridden.limits.cluster_quota.effective_per_replica_u32(2),
            1
        );
        assert_eq!(
            overridden
                .limits
                .cluster_quota
                .effective_per_replica_u64(600_000),
            150_000
        );

        let zero_replicas =
            GapConfig::from_toml_str("[limits.cluster_quota]\ncluster_replicas = 0\n")
                .expect_err("cluster_replicas = 0 must fail");
        assert!(matches!(
            zero_replicas,
            ConfigError::Validation {
                field: "limits.cluster_quota.cluster_replicas",
                ..
            }
        ));

        let bad_entry_bytes =
            GapConfig::from_toml_str("[gateway.response_cache]\nmax_entry_bytes = 512\n")
                .expect_err("max_entry_bytes < 1024 must fail");
        assert!(matches!(
            bad_entry_bytes,
            ConfigError::Validation {
                field: "gateway.response_cache.max_entry_bytes",
                ..
            }
        ));
    }
}
