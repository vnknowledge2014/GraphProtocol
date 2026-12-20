//! Offline W3C VC v2.0 (`eddsa-jcs-2022`) execution receipt verification and signing public-key
//! export commands (`REC-010`, `REC-002`, `REC-004`).
//!
//! Backs:
//! - `gap receipt verify <file> --pubkey <pem|jwk> [--anchor <anchor.json>] [--require-anchor] [--expected-spec-hash <hex>] [--expected-policy-version <hex>]`
//! - `gap receipt pubkey export [--config <gap.toml>] [--key <key_file>] [--format <pem|jwk>] [--kid <id>] [--out <file>]`

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use gap_core::config::SecretRef;
use gap_sec::audit::{
    AuditAnchorV2, PqcReceiptVerifyOptions, ReceiptVerifyErrorKind, ReceiptVerifyOptions,
    decode_ed25519_pubkey_auto, decode_mldsa65_jwk, encode_ed25519_jwk, encode_ed25519_spki_pem,
    encode_mldsa65_jwk, verify_execution_receipt_pqc_json,
};
use gap_sec::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, MlDsa65SigningKey, MlDsa65VerifyingKey, base64_decode,
    base64url_decode, hex_decode, hex_encode,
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
    pub pubkey: Option<PathBuf>,
    /// Path to the gateway's FIPS 204 `ML-DSA-65` public key file (AKP JWK JSON, `REC-011`).
    #[arg(long)]
    pub pqc_pubkey: Option<PathBuf>,
    /// Require a verified FIPS 204 `mldsa65-jcs-2026` post-quantum proof (`REC-011`).
    #[arg(long)]
    pub require_pqc: bool,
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
    /// Export the gateway's Ed25519 (or FIPS 204 `ML-DSA-65` with `--pqc`) receipt verification public key (`REC-010`, `REC-011`).
    Export(ReceiptPubkeyExportArgs),
}

/// Arguments for `gap receipt pubkey export`.
#[derive(Debug, Args)]
pub struct ReceiptPubkeyExportArgs {
    /// Path to `gap.toml` (defaults to `GAP_CONFIG` env var if set, otherwise `gap.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Direct path to an Ed25519 (or `ML-DSA-65` with `--pqc`) public or private key file.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Export the FIPS 204 `ML-DSA-65` post-quantum JWK (`kty: "AKP"`, `alg: "ML-DSA-65"`, `REC-011`).
    #[arg(long)]
    pub pqc: bool,
    /// Output key format (`pem` or `jwk`; PQC keys always emit JWK).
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
    if args.pubkey.is_none() && args.pqc_pubkey.is_none() {
        return emit_err(
            stderr,
            json_mode,
            EXIT_CONFIG_ERROR,
            "at least one of `--pubkey` (Ed25519) or `--pqc-pubkey` (ML-DSA-65) is required",
        );
    }

    let receipt_raw = match read_text_input(&args.file, "receipt file") {
        Ok(raw) => raw,
        Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
    };

    let verifying_key = match args.pubkey {
        Some(ref pubkey_path) => {
            let pub_raw = match read_text_input(pubkey_path, "public key file") {
                Ok(raw) => raw,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            match decode_ed25519_pubkey_auto(&pub_raw) {
                Ok(vk) => Some(vk),
                Err(err) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!(
                            "invalid Ed25519 public key in `{}`: {}",
                            pubkey_path.display(),
                            err.message()
                        ),
                    );
                }
            }
        }
        None => None,
    };

    let pqc_verifying_key = match args.pqc_pubkey {
        Some(ref pqc_path) => {
            let pqc_raw = match read_text_input(pqc_path, "PQC public key file") {
                Ok(raw) => raw,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            match parse_pqc_pubkey_text(&pqc_raw) {
                Ok(vk) => Some(vk),
                Err(msg) => {
                    return emit_err(
                        stderr,
                        json_mode,
                        EXIT_CONFIG_ERROR,
                        &format!(
                            "invalid ML-DSA-65 public key in `{}`: {msg}",
                            pqc_path.display()
                        ),
                    );
                }
            }
        }
        None => None,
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

    let opts = PqcReceiptVerifyOptions {
        base: ReceiptVerifyOptions {
            anchor,
            require_anchor: args.require_anchor,
            expected_spec_hash: args.expected_spec_hash,
            expected_policy_version: args.expected_policy_version,
            allow_base64url_multibase: args.allow_base64url_multibase,
        },
        pqc_pubkey: pqc_verifying_key,
        require_pqc: args.require_pqc,
    };

    match verify_execution_receipt_pqc_json(&receipt_raw, verifying_key.as_ref(), &opts) {
        Ok((ed_info, pqc_proof)) => {
            let pqc_verified = pqc_proof.is_some();
            let pqc_fallback = if ed_info.is_none() {
                serde_json::from_str::<serde_json::Value>(&receipt_raw).ok()
            } else {
                None
            };
            let (
                id,
                request_id,
                decision,
                snapshot_gen,
                pol_hex,
                pol_u64,
                audit_seq,
                branches_cnt,
                anchor_verified,
            ) = if let Some(ref info) = ed_info {
                let cs = &info.receipt.credential_subject;
                (
                    info.receipt.id.clone(),
                    cs.request_id.clone(),
                    cs.decision.as_str().to_owned(),
                    cs.snapshot_generation.to_string(),
                    cs.policy_version_hex.clone(),
                    cs.policy_version_u64.to_string(),
                    cs.audit_seq.to_string(),
                    cs.branches.len(),
                    info.anchor_verified,
                )
            } else {
                let cs = pqc_fallback
                    .as_ref()
                    .and_then(|v| v.get("credentialSubject"));
                let str_field = |obj: Option<&serde_json::Value>, key: &str, default: &str| {
                    obj.and_then(|o| o.get(key))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(default)
                        .to_owned()
                };
                let num_or_str = |obj: Option<&serde_json::Value>, key: &str| {
                    obj.and_then(|o| o.get(key)).map_or_else(
                        || "0".to_owned(),
                        |v| {
                            v.as_u64()
                                .map(|n| n.to_string())
                                .or_else(|| v.as_str().map(str::to_owned))
                                .unwrap_or_else(|| "0".to_owned())
                        },
                    )
                };
                (
                    str_field(pqc_fallback.as_ref(), "id", "unknown"),
                    str_field(cs, "requestId", "unknown"),
                    str_field(cs, "decision", "UNKNOWN"),
                    num_or_str(cs, "snapshotGeneration"),
                    str_field(cs, "policyVersionHex", ""),
                    num_or_str(cs, "policyVersionU64"),
                    num_or_str(cs, "auditSeq"),
                    cs.and_then(|o| o.get("branches"))
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len),
                    false,
                )
            };
            if json_mode {
                emit_json(
                    stdout,
                    stderr,
                    &json!({
                        "ok": true,
                        "valid": true,
                        "pqc_verified": pqc_verified,
                        "anchor_verified": anchor_verified,
                        "id": id,
                        "receipt_id": id,
                        "request_id": request_id,
                        "decision": decision,
                        "snapshot_generation": snapshot_gen,
                        "policy_version_hex": pol_hex,
                        "policy_version_u64": pol_u64,
                        "audit_seq": audit_seq,
                        "branches_count": branches_cnt,
                    }),
                )
            } else {
                let _ = writeln!(
                    stdout,
                    "ok: receipt `{id}` valid (decision={decision}, snapshot_generation={snapshot_gen}, audit_seq={audit_seq}, anchor_verified={anchor_verified}, pqc_verified={pqc_verified})"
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

fn parse_pqc_pubkey_text(raw: &str) -> Result<MlDsa65VerifyingKey, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return decode_mldsa65_jwk(trimmed).map_err(|e| e.message().to_owned());
    }
    if let Ok(bytes) = base64_decode(trimmed).or_else(|_| base64url_decode(trimmed)) {
        if let Ok(vk) = MlDsa65VerifyingKey::from_bytes(&bytes) {
            return Ok(vk);
        }
        if let Ok(sk) = MlDsa65SigningKey::from_sk_bytes(&bytes) {
            return Ok(sk.verifying_key());
        }
    }
    Err("expected AKP ML-DSA-65 JWK or raw ML-DSA-65 public/private key bytes".to_owned())
}

fn handle_pubkey_export(
    args: ReceiptPubkeyExportArgs,
    json_mode: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if args.pqc {
        let pqc_vk = if let Some(ref key_path) = args.key {
            let raw = match read_text_input(key_path, "key file") {
                Ok(text) => text,
                Err((code, msg)) => return emit_err(stderr, json_mode, code, &msg),
            };
            if let Ok(vk) = parse_pqc_pubkey_text(&raw) {
                vk
            } else if raw.trim().len() == 64 && raw.trim().bytes().all(|b| b.is_ascii_hexdigit()) {
                let bytes = match hex_decode(&raw.trim().to_ascii_lowercase()) {
                    Ok(b) => b,
                    Err(e) => {
                        return emit_err(stderr, json_mode, EXIT_CONFIG_ERROR, e.message());
                    }
                };
                let seed: [u8; 32] = match bytes.try_into() {
                    Ok(s) => s,
                    Err(_) => {
                        return emit_err(
                            stderr,
                            json_mode,
                            EXIT_CONFIG_ERROR,
                            "invalid 32-byte seed",
                        );
                    }
                };
                MlDsa65SigningKey::from_seed(&seed).verifying_key()
            } else {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_CONFIG_ERROR,
                    &format!("invalid ML-DSA-65 key material in `{}`", key_path.display()),
                );
            }
        } else {
            return emit_err(
                stderr,
                json_mode,
                EXIT_CONFIG_ERROR,
                "`--pqc` requires `--key <mldsa65-key-or-seed>`",
            );
        };
        let formatted = encode_mldsa65_jwk(&pqc_vk, args.kid.as_deref());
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
            let to_write = format!("{formatted}\n");
            if let Err(err) = fs::write(out_path, to_write.as_bytes()) {
                return emit_err(
                    stderr,
                    json_mode,
                    EXIT_RUNTIME_ERROR,
                    &format!("failed writing `{}`: {err}", out_path.display()),
                );
            }
        } else if !json_mode {
            let _ = writeln!(stdout, "{formatted}");
            return EXIT_OK;
        }
        return if json_mode {
            emit_json(
                stdout,
                stderr,
                &json!({
                    "ok": true,
                    "format": "akp-jwk",
                    "alg": "ML-DSA-65",
                    "key_id": args.kid,
                    "public_key": formatted,
                }),
            )
        } else {
            EXIT_OK
        };
    }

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
    Ok(gap_core::csprng_bytes_32())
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
