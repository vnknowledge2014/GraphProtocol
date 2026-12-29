//! In-process pure-compute sandboxed WASM grammar loader (`gap_wasm_grammar_v1`,
//! `KGR-014`..`KGR-016`, `ADR-067`, `SEC-061`, `ARC-003`).
//!
//! Preserves `#![forbid(unsafe_code)]` via `wasmi` when feature `wasm-grammars` is enabled,
//! enforces zero host/WASI imports, constant-time `sha256` verification prior to compilation,
//! deterministic fuel exhaustion, and `StoreLimits` memory/table/instance caps.

#[cfg(feature = "wasm-grammars")]
use std::collections::HashMap;
use std::path::Path;
#[cfg(feature = "wasm-grammars")]
use std::path::PathBuf;
#[cfg(feature = "wasm-grammars")]
use std::sync::{Arc, Mutex};

use gap_core::config::WasmGrammarPluginSpec;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};

use crate::extract::plugin::PluginExtractedFileGraph;
use crate::model::{CodeNgcError, MAX_PLUGIN_STDIN_BYTES, MAX_PLUGIN_STDOUT_BYTES};

/// Maximum `.wasm` module binary size permitted on disk (`32 MiB`, `KGR-015`).
pub const MAX_WASM_MODULE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum WASM table elements permitted by the sandbox limiter (`KGR-015`).
pub const MAX_WASM_TABLE_ELEMENTS: usize = 10_000;

/// Maximum compiled `(Engine, Module)` entries cached per runner (`M11`).
#[cfg(feature = "wasm-grammars")]
const MAX_CACHED_WASM_MODULES: usize = 64;

#[cfg(feature = "wasm-grammars")]
type CompiledModuleCache = Arc<Mutex<HashMap<(PathBuf, String), (wasmi::Engine, wasmi::Module)>>>;

/// Runner executing pinned opt-in pure-compute `gap_wasm_grammar_v1` modules (`KGR-014`..`KGR-016`).
#[derive(Clone)]
pub struct WasmGrammarRunner {
    max_stdin_bytes: usize,
    max_stdout_bytes: usize,
    #[cfg(feature = "wasm-grammars")]
    module_cache: CompiledModuleCache,
}

impl std::fmt::Debug for WasmGrammarRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmGrammarRunner")
            .field("max_stdin_bytes", &self.max_stdin_bytes)
            .field("max_stdout_bytes", &self.max_stdout_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for WasmGrammarRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmGrammarRunner {
    /// Creates a [`WasmGrammarRunner`] with default request/response JSON caps.
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_stdin_bytes: MAX_PLUGIN_STDIN_BYTES,
            max_stdout_bytes: MAX_PLUGIN_STDOUT_BYTES,
            #[cfg(feature = "wasm-grammars")]
            module_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Overrides the maximum UTF-8 JSON request byte size passed to `gap_alloc`.
    #[must_use]
    pub const fn with_max_stdin_bytes(mut self, bytes: usize) -> Self {
        self.max_stdin_bytes = bytes;
        self
    }

    /// Overrides the maximum UTF-8 JSON response byte size returned by `gap_extract`.
    #[must_use]
    pub const fn with_max_stdout_bytes(mut self, bytes: usize) -> Self {
        self.max_stdout_bytes = bytes;
        self
    }

    /// Validates `spec`, verifies symlink-free canonical path + `sha256` digest, enforces zero
    /// host/WASI imports, fuel & memory limits, and returns a validated [`PluginExtractedFileGraph`].
    ///
    /// # Errors
    ///
    /// Returns [`CodeNgcError::Plugin`] on validation failure, hash mismatch, imports present,
    /// missing exports, fuel exhaustion, memory limit trap, oversized JSON, or disabled feature.
    #[cfg(feature = "wasm-grammars")]
    pub fn extract(
        &self,
        spec: &WasmGrammarPluginSpec,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<PluginExtractedFileGraph, CodeNgcError> {
        use std::fs;
        use std::time::{Duration, Instant};
        use wasmi::{Linker, Store, StoreLimits, StoreLimitsBuilder};

        use crate::extract::plugin::{PluginExtractRequest, validate_plugin_output};

        let started = Instant::now();
        validate_wasm_plugin_spec(spec)?;
        if raw_bytes.contains(&0) {
            return Err(CodeNgcError::Plugin(
                "binary NUL byte encountered in WASM grammar input".to_owned(),
            ));
        }
        let source = std::str::from_utf8(raw_bytes)
            .map_err(|err| CodeNgcError::Plugin(format!("invalid UTF-8 input: {err}")))?;

        let module_path = Path::new(&spec.module_path);
        let canonical = fs::canonicalize(module_path).map_err(|err| {
            CodeNgcError::Plugin(format!(
                "cannot canonicalize WASM module `{}`: {err}",
                spec.module_path
            ))
        })?;
        let cache_key = (canonical, spec.sha256.to_ascii_lowercase());
        let (engine, module) = self.load_or_compile_module(module_path, cache_key, &spec.sha256)?;

        let req_payload = serde_json::to_vec(&PluginExtractRequest {
            rel_path: rel_path.to_owned(),
            language: spec.language.clone(),
            source: source.to_owned(),
        })?;
        if req_payload.len() > self.max_stdin_bytes {
            return Err(CodeNgcError::Plugin(format!(
                "WASM grammar input {} bytes exceeds cap {} bytes",
                req_payload.len(),
                self.max_stdin_bytes
            )));
        }

        let max_mem = usize::try_from(spec.max_memory_bytes).unwrap_or(16 * 1024 * 1024);
        let limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(max_mem)
            .table_elements(MAX_WASM_TABLE_ELEMENTS)
            .instances(1)
            .tables(4)
            .memories(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&engine, limits);
        store.limiter(|state| state);
        store
            .set_fuel(spec.max_fuel)
            .map_err(|err| CodeNgcError::Plugin(format!("failed setting WASM fuel: {err}")))?;

        let linker = Linker::<StoreLimits>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|err| {
                CodeNgcError::Plugin(format!("WASM instantiation trapped/failed: {err}"))
            })?;

        let memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            CodeNgcError::Plugin(
                "WASM module missing required `memory` export (KGR-014)".to_owned(),
            )
        })?;
        let gap_alloc = instance
            .get_typed_func::<i32, i32>(&store, "gap_alloc")
            .map_err(|_| {
                CodeNgcError::Plugin(
                    "WASM module missing required `gap_alloc(i32) -> i32` export (KGR-014)"
                        .to_owned(),
                )
            })?;
        let gap_extract = instance
            .get_typed_func::<(i32, i32), i64>(&store, "gap_extract")
            .map_err(|_| {
                CodeNgcError::Plugin(
                    "WASM module missing required `gap_extract(i32, i32) -> i64` export (KGR-014)"
                        .to_owned(),
                )
            })?;

        let req_len_i32 = i32::try_from(req_payload.len()).map_err(|_| {
            CodeNgcError::Plugin("WASM request payload exceeds i32::MAX".to_owned())
        })?;
        let in_ptr = gap_alloc
            .call(&mut store, req_len_i32)
            .map_err(|err| CodeNgcError::Plugin(format!("WASM gap_alloc trapped: {err}")))?;
        let in_ptr_usize = usize::try_from(in_ptr).map_err(|_| {
            CodeNgcError::Plugin("WASM gap_alloc returned negative pointer".to_owned())
        })?;
        memory
            .write(&mut store, in_ptr_usize, &req_payload)
            .map_err(|err| {
                CodeNgcError::Plugin(format!("WASM memory write out of bounds: {err}"))
            })?;

        let packed = gap_extract
            .call(&mut store, (in_ptr, req_len_i32))
            .map_err(|err| CodeNgcError::Plugin(format!("WASM gap_extract trapped: {err}")))?;
        let packed_u64 = packed as u64;
        let out_ptr = usize::try_from(packed_u64 >> 32).unwrap_or(usize::MAX);
        let out_len = usize::try_from(packed_u64 & 0xFFFF_FFFF).unwrap_or(usize::MAX);
        if out_len > self.max_stdout_bytes {
            return Err(CodeNgcError::Plugin(format!(
                "WASM grammar output {out_len} bytes exceeds cap {} bytes (KGR-015)",
                self.max_stdout_bytes
            )));
        }
        let mut out_buf = vec![0u8; out_len];
        memory.read(&store, out_ptr, &mut out_buf).map_err(|err| {
            CodeNgcError::Plugin(format!("WASM output slice out of bounds: {err}"))
        })?;

        let mut parsed: PluginExtractedFileGraph = serde_json::from_slice(&out_buf)?;
        validate_plugin_output(&parsed)?;
        if parsed.rel_path.is_empty() {
            parsed.rel_path = rel_path.to_owned();
        }
        if parsed.language.is_empty() {
            parsed.language = spec.language.clone();
        }
        parsed.nodes.sort_by(|a, b| {
            a.start_line
                .cmp(&b.start_line)
                .then_with(|| a.local_key.cmp(&b.local_key))
        });
        if let Some(ms) = spec.timeout_ms
            && started.elapsed() > Duration::from_millis(ms)
        {
            return Err(CodeNgcError::Plugin(format!(
                "WASM grammar execution exceeded timeout_ms={ms} (KGR-015)"
            )));
        }
        Ok(parsed)
    }

    #[cfg(feature = "wasm-grammars")]
    fn load_or_compile_module(
        &self,
        module_path: &Path,
        cache_key: (PathBuf, String),
        expected_sha256: &str,
    ) -> Result<(wasmi::Engine, wasmi::Module), CodeNgcError> {
        if let Ok(guard) = self.module_cache.lock()
            && let Some((eng, m)) = guard.get(&cache_key)
        {
            return Ok((eng.clone(), m.clone()));
        }
        let wasm_bytes = read_regular_non_symlink_bounded(module_path, MAX_WASM_MODULE_BYTES)?;
        verify_bytes_sha256(&wasm_bytes, expected_sha256)?;

        let mut cfg = wasmi::Config::default();
        cfg.consume_fuel(true);
        let engine = wasmi::Engine::new(&cfg);
        let module = wasmi::Module::new(&engine, &wasm_bytes)
            .map_err(|err| CodeNgcError::Plugin(format!("WASM module validation failed: {err}")))?;
        if let Some(first_import) = module.imports().next() {
            return Err(CodeNgcError::Plugin(format!(
                "WASM grammar module declares forbidden import `{}::{}` (zero imports allowed, KGR-014)",
                first_import.module(),
                first_import.name()
            )));
        }
        if let Ok(mut guard) = self.module_cache.lock() {
            if guard.len() >= MAX_CACHED_WASM_MODULES {
                guard.clear();
            }
            guard.insert(cache_key, (engine.clone(), module.clone()));
        }
        Ok((engine, module))
    }

    /// Graceful disabled-feature stub returning `GAP_UNSUPPORTED_FEATURE` when `wasm-grammars` is off (`KGR-016`).
    ///
    /// # Errors
    ///
    /// Always returns [`CodeNgcError::Plugin`] describing the missing `wasm-grammars` feature.
    #[cfg(not(feature = "wasm-grammars"))]
    pub fn extract(
        &self,
        spec: &WasmGrammarPluginSpec,
        _rel_path: &str,
        _raw_bytes: &[u8],
    ) -> Result<PluginExtractedFileGraph, CodeNgcError> {
        let _ = (self.max_stdin_bytes, self.max_stdout_bytes);
        Err(CodeNgcError::Plugin(format!(
            "GAP_UNSUPPORTED_FEATURE: WASM grammar plugin `{}` requires `gap-ngc-code` feature `wasm-grammars` (KGR-016)",
            spec.language
        )))
    }
}

/// Maps a disabled `wasm-grammars` error into `NgcErrorInfo` with `GAP_UNSUPPORTED_FEATURE`.
#[must_use]
pub fn wasm_unsupported_error(language: &str) -> NgcErrorInfo {
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String("GAP_UNSUPPORTED_FEATURE".to_owned()),
    );
    NgcErrorInfo::new(
        NgcErrorCode::Unimplemented,
        format!("WASM grammar `{language}` requires feature `wasm-grammars` (KGR-016)"),
    )
    .with_details(details)
}

/// Validates a [`WasmGrammarPluginSpec`] fail-closed (`KGR-014`, `KGR-015`).
///
/// # Errors
///
/// Rejects empty language slugs, relative or unsafe module paths, malformed `sha256`, or
/// out-of-bounds `max_fuel`/`max_memory_bytes`.
pub fn validate_wasm_plugin_spec(spec: &WasmGrammarPluginSpec) -> Result<(), CodeNgcError> {
    if spec.language.trim().is_empty()
        || spec
            .language
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CodeNgcError::Plugin(
            "WASM plugin language must be non-empty without whitespace or control chars (KGR-014)"
                .to_owned(),
        ));
    }
    if spec.module_path.is_empty()
        || !spec.module_path.starts_with('/')
        || spec.module_path.split('/').any(|s| s == "..")
        || spec
            .module_path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CodeNgcError::Plugin(
            "WASM module_path must be a normalized absolute path without whitespace or `..` (KGR-015)"
                .to_owned(),
        ));
    }
    if spec.sha256.len() != 64 || !spec.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CodeNgcError::Plugin(
            "WASM plugin requires a 64-hex-character sha256 digest (KGR-015)".to_owned(),
        ));
    }
    if !(gap_core::config::MIN_WASM_GRAMMAR_FUEL..=gap_core::config::MAX_WASM_GRAMMAR_FUEL)
        .contains(&spec.max_fuel)
    {
        return Err(CodeNgcError::Plugin(
            "WASM plugin max_fuel out of bounds (KGR-015)".to_owned(),
        ));
    }
    if !(gap_core::config::MIN_WASM_GRAMMAR_MEMORY_BYTES
        ..=gap_core::config::MAX_WASM_GRAMMAR_MEMORY_BYTES)
        .contains(&spec.max_memory_bytes)
    {
        return Err(CodeNgcError::Plugin(
            "WASM plugin max_memory_bytes out of bounds (KGR-015)".to_owned(),
        ));
    }
    if spec.timeout_ms == Some(0) {
        return Err(CodeNgcError::Plugin(
            "WASM plugin timeout_ms must be >= 1 when set (KGR-015)".to_owned(),
        ));
    }
    let _ = Path::new(&spec.module_path);
    Ok(())
}

#[cfg(feature = "wasm-grammars")]
fn read_regular_non_symlink_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, CodeNgcError> {
    use std::fs;
    use std::io::Read as _;

    let meta_pre = fs::symlink_metadata(path).map_err(|err| {
        CodeNgcError::Plugin(format!(
            "cannot stat WASM module `{}`: {err}",
            path.display()
        ))
    })?;
    if meta_pre.file_type().is_symlink() || !meta_pre.file_type().is_file() {
        return Err(CodeNgcError::Plugin(format!(
            "WASM module `{}` must be a regular non-symlink file (KGR-015)",
            path.display()
        )));
    }
    let file = fs::File::open(path).map_err(|err| {
        CodeNgcError::Plugin(format!(
            "cannot open WASM module `{}`: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        CodeNgcError::Plugin(format!(
            "cannot fstat WASM module `{}`: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CodeNgcError::Plugin(format!(
            "WASM module `{}` must be a regular non-symlink file (KGR-015)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta_pre.dev() != meta.dev() || meta_pre.ino() != meta.ino() {
            return Err(CodeNgcError::Plugin(
                "WASM module changed between lstat and open (TOCTOU rejected, KGR-015)".to_owned(),
            ));
        }
    }
    if meta.len() > max_bytes {
        return Err(CodeNgcError::Plugin(format!(
            "WASM module `{}` exceeds {} bytes (KGR-015)",
            path.display(),
            max_bytes
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            CodeNgcError::Plugin(format!(
                "cannot read WASM module `{}`: {err}",
                path.display()
            ))
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(CodeNgcError::Plugin(format!(
            "WASM module `{}` grew past {} bytes cap (KGR-015)",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

#[cfg(feature = "wasm-grammars")]
fn verify_bytes_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), CodeNgcError> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hasher.finalize();
    let expected = decode_hex32(expected_hex)
        .ok_or_else(|| CodeNgcError::Plugin("invalid 64-hex sha256 digest".to_owned()))?;
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(CodeNgcError::Plugin(
            "WASM module sha256 mismatch (KGR-015, SEC-061)".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "wasm-grammars")]
fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[idx * 2] {
            b'0'..=b'9' => bytes[idx * 2] - b'0',
            b'a'..=b'f' => bytes[idx * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[idx * 2] - b'A' + 10,
            _ => return None,
        };
        let lo = match bytes[idx * 2 + 1] {
            b'0'..=b'9' => bytes[idx * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[idx * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[idx * 2 + 1] - b'A' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}
