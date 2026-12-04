//! Offline W3C VC v2.0 (`eddsa-jcs-2022`) execution receipt verification and signing public-key
//! export commands (`REC-010`, `REC-002`, `REC-004`).
//!
//! Backs:
//! - `gap receipt verify <file> --pubkey <pem|jwk> [--anchor <anchor.json>] [--require-anchor] [--expected-spec-hash <hex>] [--expected-policy-version <hex>]`
//! - `gap receipt pubkey export [--config <gap.toml>] [--key <key_file>] [--format <pem|jwk>] [--kid <id>] [--out <file>]`

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use gap_core::config::SecretRef;
use gap_sec::audit::{
    AuditAnchorV2, ReceiptVerifyErrorKind, ReceiptVerifyOptions, decode_ed25519_pubkey_auto,
    encode_ed25519_jwk, encode_ed25519_spki_pem, verify_execution_receipt_json,
};
use gap_sec::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, base64_decode, base64url_decode, hex_decode, hex_encode,
};
use gap_sec::vault::{VaultError, read_secret_file_strict};
use gap_server::ServerFile;
use serde_json::json;

use super::{
    EXIT_CONFIG_ERROR, EXIT_NOT_FOUND, EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_SECURITY_DENIED, emit_err,
    emit_json,
};

/// Default shared signing-key filename inside `<state_dir>` (`WP-M8-04` ↔ `WP-M8-10` contract).
pub const RECEIPT_SIGNING_KEY_FILENAME: &str = "receipt-signing.key";

/// RFC 8410 Ed25519 PKCS#8 v1 ASN.1 DER prefix (16 bytes preceding the 32-byte seed).
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Arguments for `gap receipt`.
#[derive(Debug, Args)]
pub struct ReceiptCmdArgs {
    /// Receipt action (`verify` or `pubkey`).
    #[command(subcommand)]
    pub sub: ReceiptSubCmd,
}

/// Subcommands of `gap receipt`.
#[derive(Debug, Subcommand)]
pub enum ReceiptSubCmd {
    /// Offline verification of a W3C VC v2.0 `GapExecutionReceipt` (`REC-010`).
    Verify(ReceiptVerifyCmdArgs),
    /// Public-key operations for execution receipt verification (`REC-010`).
    Pubkey(ReceiptPubkeyCmdArgs),
}

/// Arguments for `gap receipt verify`.
#[derive(Debug, Args)]
pub struct ReceiptVerifyCmdArgs {
    /// Path to the serialized `GapExecutionReceipt` JSON-LD file.
    pub file: PathBuf,
    /// Path to the gateway's Ed25519 public key file (SPKI PEM or OKP JWK).
    #[arg(long)]
    pub pubkey: PathBuf,
    /// Optional external trusted `AuditAnchor` v2 checkpoint JSON file.
    #[arg(long)]
    pub anchor: Option<PathBuf>,
    /// Require both `--anchor` and `credentialSubject.anchorProof` to verify (`REC-004`).
    #[arg(long)]
    pub require_anchor: bool,
    /// Require at least one branch binding to match this 64-char lowercase hex `specHash`.
    #[arg(long)]
    pub expected_spec_hash: Option<String>,
    /// Require `policyVersionHex` (64-char lowercase hex) or `policyVersionU64` (canonical u64) to match.
    #[arg(long)]
    pub expected_policy_version: Option<String>,
    /// Accept `u<base64url>` multibase `proofValue` in addition to `z<base58btc>`.
    #[arg(long)]
    pub allow_base64url_multibase: bool,
}

/// Arguments for `gap receipt pubkey`.
#[derive(Debug, Args)]
pub struct ReceiptPubkeyCmdArgs {
    /// Public-key action (`export`).
    #[command(subcommand)]
    pub sub: ReceiptPubkeySubCmd,
}

/// Subcommands of `gap receipt pubkey`.
#[derive(Debug, Subcommand)]
pub enum ReceiptPubkeySubCmd {
    /// Export the gateway's Ed25519 receipt verification public key (`REC-010`).
    Export(ReceiptPubkeyExportArgs),
}

/// Arguments for `gap receipt pubkey export`.
#[derive(Debug, Args)]
pub struct ReceiptPubkeyExportArgs {
    /// Path to `gap.toml` (defaults to `GAP_CONFIG` env var if set, otherwise `gap.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Direct path to an Ed25519 public or private key file (PEM, JWK, 64-hex seed, or base64/base64url seed).
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Output key format (`pem` or `jwk`).
    #[arg(long, default_value = "pem")]
    pub format: PubkeyExportFormat,
    /// Optional key identifier (`kid`) embedded when `--format jwk` is selected.
    #[arg(long, alias = "key-id")]
    pub kid: Option<String>,
    /// Optional output file path (writes to stdout when omitted).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

/// Supported public-key output formats for `gap receipt pubkey export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PubkeyExportFormat {
    /// RFC 8410 SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`).
    Pem,
    /// RFC 8037 OKP Ed25519 JSON Web Key (`{"crv":"Ed25519","kty":"OKP","x":"..."}`).
    Jwk,
}

impl PubkeyExportFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pem => "pem",
            Self::Jwk => "jwk",
        }
    }
}

/// Dispatches `gap receipt` subcommands (`REC-010`).
pub fn handle_receipt(
    cmd: ReceiptCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match cmd.sub {
        ReceiptSubCmd::Verify(args) => handle_verify(args, json_mode, stdout, stderr),
        ReceiptSubCmd::Pubkey(pk_cmd) => match pk_cmd.sub {
            ReceiptPubkeySubCmd::Export(args) => {
                handle_pubkey_export(args, json_mode, stdout, stderr)
            }
        },
    }
}

fn read_text_input(path: &Path, label: &str) -> Result<String, (i32, String)> {
    fs::read_to_string(path).map_err(|err| {
        let code = if err.kind() == io::ErrorKind::NotFound {
            EXIT_NOT_FOUND
        } else {
            EXIT_RUNTIME_ERROR
        };
        (
            code,
            if code == EXIT_NOT_FOUND {
                format!("{label} `{}` not found", path.display())
            } else {
                format!("failed reading {label} `{}`: {err}", path.display())
            },
        )
    })
}

fn handle_verify(
    args: ReceiptVerifyCmdArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let receipt_raw = match read_text_input(&args.file, "receipt file") {
        Ok(raw) => raw,
        Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
    };

    let pub_raw = match read_text_input(&args.pubkey, "public key file") {
        Ok(raw) => raw,
        Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
    };

    let verifying_key = match decode_ed25519_pubkey_auto(&pub_raw) {
        Ok(vk) => vk,
        Err(err) => {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!(
                    "invalid Ed25519 public key in `{}`: {}",
                    args.pubkey.display(),
                    err.message()
                ),
            );
        }
    };

    let anchor = match args.anchor {
        Some(ref anchor_path) => {
            let anchor_raw = match read_text_input(anchor_path, "anchor file") {
                Ok(raw) => raw,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            match AuditAnchorV2::from_json_str(&anchor_raw) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!(
                            "invalid AuditAnchor v2 in `{}`: {}",
                            anchor_path.display(),
                            err.message()
                        ),
                    );
                }
            }
        }
        None => None,
    };

    let opts = ReceiptVerifyOptions {
        anchor,
        require_anchor: args.require_anchor,
        expected_spec_hash: args.expected_spec_hash,
        expected_policy_version: args.expected_policy_version,
        allow_base64url_multibase: args.allow_base64url_multibase,
    };

    match verify_execution_receipt_json(&receipt_raw, &verifying_key, &opts) {
        Ok(info) => {
            let cs = &info.receipt.credential_subject;
            if json_mode {
                emit_json(
                    stdout,
                    stderr,
                    &json!({
                        "ok": true,
                        "valid": true,
                        "anchor_verified": info.anchor_verified,
                        "id": info.receipt.id,
                        "receipt_id": info.receipt.id,
                        "request_id": cs.request_id,
                        "decision": cs.decision.as_str(),
                        "snapshot_generation": cs.snapshot_generation.to_string(),
                        "policy_version_hex": cs.policy_version_hex,
                        "policy_version_u64": cs.policy_version_u64.to_string(),
                        "audit_seq": cs.audit_seq.to_string(),
                        "branches_count": cs.branches.len(),
                    }),
                )
            } else {
                let _ = writeln!(
                    stdout,
                    "ok: receipt `{}` valid (decision={}, snapshot_generation={}, audit_seq={}, anchor_verified={})",
                    info.receipt.id,
                    cs.decision.as_str(),
                    cs.snapshot_generation,
                    cs.audit_seq,
                    info.anchor_verified
                );
                EXIT_OK
            }
        }
        Err(err) => {
            let code = match err.kind {
                ReceiptVerifyErrorKind::ParseError => EXIT_RUNTIME_ERROR,
                ReceiptVerifyErrorKind::InvalidKeyOrConfig => EXIT_CONFIG_ERROR,
                ReceiptVerifyErrorKind::VerificationFailed => EXIT_SECURITY_DENIED,
            };
            if code == EXIT_SECURITY_DENIED && json_mode {
                let _ = emit_json(
                    stdout,
                    stderr,
                    &json!({
                        "ok": false,
                        "valid": false,
                        "exit_code": code,
                        "error": err.message,
                    }),
                );
                EXIT_SECURITY_DENIED
            } else {
                emit_err(stderr, json_mode, code, &err.message)
            }
        }
    }
}

fn handle_pubkey_export(
    args: ReceiptPubkeyExportArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let (verifying_key, resolved_kid) = if let Some(ref key_path) = args.key {
        let raw = match read_text_input(key_path, "key file") {
            Ok(text) => text,
            Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
        };
        let Some(vk) = parse_public_or_private_ed25519(&raw) else {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                &format!("invalid Ed25519 key material in `{}`", key_path.display()),
            );
        };
        (vk, args.kid)
    } else {
        let config_path = args
            .config
            .or_else(|| {
                std::env::var_os("GAP_CONFIG")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("gap.toml"));

        match fs::metadata(&config_path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_NOT_FOUND,
                    &format!("config file `{}` not found", config_path.display()),
                );
            }
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_RUNTIME_ERROR,
                    &format!(
                        "failed inspecting config `{}`: {err}",
                        config_path.display()
                    ),
                );
            }
        }

        let server_file = match ServerFile::load_with_env(
            &config_path,
            std::env::vars().filter(|(k, _)| k != "GAP_CONFIG"),
        ) {
            Ok(sf) => sf,
            Err(err) => {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &format!("invalid config `{}`: {err}", config_path.display()),
                );
            }
        };

        let cfg = server_file.config();
        let kid = args.kid.or_else(|| cfg.audit.key_id.clone());

        let vk = if let Some(ref secret_ref) = cfg.audit.signing_key_secret {
            if let SecretRef::File { ref path } = *secret_ref
                && let Ok(meta) = fs::symlink_metadata(path)
                && meta.file_type().is_symlink()
            {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    "refusing symlink in `audit.signing_key_secret`",
                );
            }
            let secret = match server_file.resolve_secret(secret_ref, "audit.signing_key_secret") {
                Ok(s) => s,
                Err(err) => {
                    return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, &err.to_string());
                }
            };
            let Some(sk) = parse_private_ed25519(secret.expose_secret()) else {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    "invalid Ed25519 private key material in `audit.signing_key_secret`",
                );
            };
            match sk.verifying_key() {
                Ok(vk) => vk,
                Err(err) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!("failed deriving Ed25519 public key: {}", err.message()),
                    );
                }
            }
        } else {
            let state_dir = resolve_state_dir(&server_file);
            let key_path = state_dir.join(RECEIPT_SIGNING_KEY_FILENAME);
            let sk = match load_or_create_csprng_signing_key(&key_path) {
                Ok(key) => key,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            match sk.verifying_key() {
                Ok(vk) => vk,
                Err(err) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!("failed deriving Ed25519 public key: {}", err.message()),
                    );
                }
            }
        };

        (vk, kid)
    };

    let formatted = match args.format {
        PubkeyExportFormat::Pem => encode_ed25519_spki_pem(&verifying_key),
        PubkeyExportFormat::Jwk => encode_ed25519_jwk(&verifying_key, resolved_kid.as_deref()),
    };

    if let Some(ref out_path) = args.out {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Err(err) = fs::create_dir_all(parent)
        {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &format!("failed creating `{}`: {err}", parent.display()),
            );
        }
        let mut to_write = formatted;
        if !to_write.ends_with('\n') {
            to_write.push('\n');
        }
        if let Err(err) = fs::write(out_path, to_write.as_bytes()) {
            return emit_err(
                stderr,
                json_mode,
                EXIT_RUNTIME_ERROR,
                &format!("failed writing `{}`: {err}", out_path.display()),
            );
        }
        if json_mode {
            emit_json(
                stdout,
                stderr,
                &json!({
                    "ok": true,
                    "format": args.format.as_str(),
                    "key_id": resolved_kid,
                    "path": out_path.display().to_string(),
                }),
            )
        } else {
            let _ = writeln!(
                stdout,
                "ok: exported {} public key to `{}`",
                args.format.as_str(),
                out_path.display()
            );
            EXIT_OK
        }
    } else if json_mode {
        emit_json(
            stdout,
            stderr,
            &json!({
                "ok": true,
                "format": args.format.as_str(),
                "key_id": resolved_kid,
                "public_key": formatted,
            }),
        )
    } else {
        if formatted.ends_with('\n') {
            let _ = write!(stdout, "{formatted}");
        } else {
            let _ = writeln!(stdout, "{formatted}");
        }
        EXIT_OK
    }
}

fn resolve_state_dir(server_file: &ServerFile) -> PathBuf {
    let sqlite_full = server_file
        .base_dir()
        .join(&server_file.config().storage.sqlite_path);
    sqlite_full
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| server_file.base_dir().join(".gap"))
}

fn load_or_create_csprng_signing_key(key_path: &Path) -> Result<Ed25519SigningKey, (i32, String)> {
    match fs::symlink_metadata(key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err((
                    EXIT_CONFIG_ERROR,
                    format!(
                        "receipt signing key path `{}` must be a regular non-symlink file",
                        key_path.display()
                    ),
                ));
            }
            read_hex_seed_key_file(key_path)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(|e| {
                    (
                        EXIT_RUNTIME_ERROR,
                        format!(
                            "failed creating receipt key directory `{}`: {e}",
                            parent.display()
                        ),
                    )
                })?;
            }
            let seed = generate_csprng_seed_32().map_err(|msg| (EXIT_RUNTIME_ERROR, msg))?;
            let sk = Ed25519SigningKey::from_seed(seed).map_err(|e| {
                (
                    EXIT_RUNTIME_ERROR,
                    format!(
                        "failed deriving Ed25519 key from CSPRNG seed: {}",
                        e.message()
                    ),
                )
            })?;
            let hex_seed = format!("{}\n", hex_encode(&seed));

            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }

            match opts.open(key_path) {
                Ok(mut file) => {
                    file.write_all(hex_seed.as_bytes()).map_err(|e| {
                        (
                            EXIT_RUNTIME_ERROR,
                            format!(
                                "failed writing receipt signing key `{}`: {e}",
                                key_path.display()
                            ),
                        )
                    })?;
                    file.sync_all().map_err(|e| {
                        (
                            EXIT_RUNTIME_ERROR,
                            format!(
                                "failed syncing receipt signing key `{}`: {e}",
                                key_path.display()
                            ),
                        )
                    })?;
                    Ok(sk)
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    read_hex_seed_key_file(key_path)
                }
                Err(e) => Err((
                    EXIT_RUNTIME_ERROR,
                    format!(
                        "failed creating receipt signing key `{}`: {e}",
                        key_path.display()
                    ),
                )),
            }
        }
        Err(err) => Err((
            EXIT_RUNTIME_ERROR,
            format!(
                "failed inspecting receipt signing key `{}`: {err}",
                key_path.display()
            ),
        )),
    }
}

fn read_hex_seed_key_file(key_path: &Path) -> Result<Ed25519SigningKey, (i32, String)> {
    let secret = read_secret_file_strict(key_path).map_err(|err| {
        let code = match err {
            VaultError::InvalidKey { .. }
            | VaultError::InsecurePermissions { .. }
            | VaultError::InvalidUtf8 { .. } => EXIT_CONFIG_ERROR,
            VaultError::NotFound { .. } | VaultError::ProviderUnavailable { .. } => {
                EXIT_RUNTIME_ERROR
            }
        };
        (
            code,
            format!(
                "failed reading receipt signing key `{}`: {err}",
                key_path.display()
            ),
        )
    })?;
    parse_private_ed25519(secret.expose_secret()).ok_or_else(|| {
        (
            EXIT_CONFIG_ERROR,
            format!(
                "invalid Ed25519 signing key format in `{}`",
                key_path.display()
            ),
        )
    })
}

fn generate_csprng_seed_32() -> Result<[u8; 32], String> {
    #[cfg(unix)]
    {
        let mut file = fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed opening /dev/urandom for CSPRNG key generation: {e}"))?;
        let mut seed = [0_u8; 32];
        file.read_exact(&mut seed)
            .map_err(|e| format!("failed reading 32 bytes from /dev/urandom: {e}"))?;
        Ok(seed)
    }
    #[cfg(not(unix))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};

        let mut buf = [0_u8; 64];
        for chunk in buf.chunks_exact_mut(8) {
            let mut h = RandomState::new().build_hasher();
            h.write_u128(gap_core::ids::TaskId::new_v7().as_u128());
            chunk.copy_from_slice(&h.finish().to_le_bytes());
        }
        Ok(gap_sec::crypto::blake3_hash(&buf))
    }
}

fn parse_public_or_private_ed25519(raw: &str) -> Option<Ed25519VerifyingKey> {
    if let Ok(vk) = decode_ed25519_pubkey_auto(raw) {
        return Some(vk);
    }
    let sk = parse_private_ed25519(raw)?;
    sk.verifying_key().ok()
}

fn parse_private_ed25519(raw: &str) -> Option<Ed25519SigningKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(seed) = parse_pkcs8_ed25519_pem(trimmed) {
        return Ed25519SigningKey::from_seed(seed).ok();
    }

    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let lower = trimmed.to_ascii_lowercase();
        let bytes = hex_decode(&lower).ok()?;
        let seed: [u8; 32] = bytes.try_into().ok()?;
        return Ed25519SigningKey::from_seed(seed).ok();
    }

    if let Ok(bytes) = base64_decode(trimmed)
        && bytes.len() == 32
    {
        let seed: [u8; 32] = bytes.try_into().ok()?;
        return Ed25519SigningKey::from_seed(seed).ok();
    }

    if let Ok(bytes) = base64url_decode(trimmed)
        && bytes.len() == 32
    {
        let seed: [u8; 32] = bytes.try_into().ok()?;
        return Ed25519SigningKey::from_seed(seed).ok();
    }

    None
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
