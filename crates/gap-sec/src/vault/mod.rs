//! Secret vaulting, zeroize-on-drop wrappers, and multi-sink redaction (`SEC-040`..`SEC-042`, `INV-15`).

pub mod automaton;
pub mod provider;
pub mod redactor;
pub mod secret;

#[cfg(test)]
mod tests;

pub use automaton::CompiledSecretAutomaton;

pub use provider::{
    DEFAULT_SECRET_TTL_MS, EnvVault, ExternalKmsBackend, ExternalKmsVault, FileVault,
    KeychainBackend, MacOsSecurityCliBackend, OsKeychainVault, RedactingVault, RotatingVault,
    SecretKey, Vault, VaultError, read_secret_file_bytes_strict, read_secret_file_strict,
};
pub use redactor::{
    REDACTED_TOKEN, Redactor, contains_builtin_secret_pattern, segment_starts_or_embeds_jose_header,
};
pub use secret::{SecretBytes, SecretString};
