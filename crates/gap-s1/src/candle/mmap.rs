//! Safe bounded read-only file loader for `.safetensors` model weights (`ADR-002`, `ARC-003`, `WP-M5-02`).
//!
//! Retired all `unsafe` POSIX `mmap`/`munmap` blocks (`UNS-001`..`UNS-005` in `docs/UNSAFE.md`) in
//! M20 / v1.5.1 in favor of symlink-hardened, bounded `std::fs` reads under `#![forbid(unsafe_code)]`.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use gap_core::error::{ErrorCode, GapError, GapResult};

/// Maximum permitted model weight file size loaded into memory (`2 GiB`).
pub const MAX_MMAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Owned read-only byte buffer backed by a bounded, symlink-rejected regular file read.
#[derive(Debug)]
pub struct MmapBytes {
    bytes: Vec<u8>,
}

impl MmapBytes {
    /// Reads the regular file at `path` into memory with symlink rejection (`O_NOFOLLOW`),
    /// Unix `(dev, ino)` identity verification, and a hard [`MAX_MMAP_BYTES`] ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] with [`ErrorCode::DiscoveryDegraded`] if the path is a symlink,
    /// cannot be opened, is not a regular non-empty file, changes identity during open,
    /// exceeds [`MAX_MMAP_BYTES`], or fails to read.
    pub fn open(path: &Path) -> GapResult<Self> {
        let lmeta = fs::symlink_metadata(path).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("failed to stat S1 weights `{}`: {err}", path.display()),
            )
        })?;
        if lmeta.file_type().is_symlink() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights path `{}` must not be a symlink", path.display()),
            ));
        }
        if !lmeta.file_type().is_file() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights path `{}` is not a regular file", path.display()),
            ));
        }

        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            const O_NOFOLLOW: i32 = 0x0100;
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                not(any(target_arch = "aarch64", target_arch = "arm"))
            ))]
            const O_NOFOLLOW: i32 = 0o0400_000;
            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                any(target_arch = "aarch64", target_arch = "arm")
            ))]
            const O_NOFOLLOW: i32 = 0o0100_000;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
                target_os = "linux",
                target_os = "android"
            ))]
            open_opts.custom_flags(O_NOFOLLOW);
        }

        let file = open_opts.open(path).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("failed to open S1 weights `{}`: {err}", path.display()),
            )
        })?;
        let fmeta = file.metadata().map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("failed to stat open S1 weights `{}`: {err}", path.display()),
            )
        })?;
        if !fmeta.is_file() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights path `{}` is not a regular file", path.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!(
                        "S1 weights path `{}` changed identity while opening",
                        path.display()
                    ),
                ));
            }
        }
        let len_u64 = fmeta.len();
        if len_u64 == 0 {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights file `{}` is empty", path.display()),
            ));
        }
        if len_u64 > MAX_MMAP_BYTES {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "S1 weights file `{}` exceeds {MAX_MMAP_BYTES}-byte limit",
                    path.display()
                ),
            ));
        }
        let initial_cap = usize::try_from(len_u64).unwrap_or(0).min(16 * 1024 * 1024);
        let mut bytes = Vec::with_capacity(initial_cap);
        file.take(MAX_MMAP_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("failed to read S1 weights `{}`: {err}", path.display()),
                )
            })?;
        if bytes.is_empty() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights file `{}` is empty", path.display()),
            ));
        }
        if (bytes.len() as u64) > MAX_MMAP_BYTES {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "S1 weights file `{}` grew past {MAX_MMAP_BYTES}-byte limit while reading",
                    path.display()
                ),
            ));
        }
        Ok(Self { bytes })
    }

    /// Returns the loaded file contents as an immutable byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Opens `path` after confirming via `symlink_metadata` that the path exists without following symlinks.
    pub fn open_verified(path: &Path) -> GapResult<Self> {
        let _ = fs::symlink_metadata(path).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("S1 weights file `{}` is unavailable: {err}", path.display()),
            )
        })?;
        Self::open(path)
    }

    /// Returns the loaded byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn temp_file_path(suffix: &str) -> std::path::PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "gap_s1_mmap_test_{}_{}_{suffix}",
            std::process::id(),
            id
        ))
    }

    // spec: ARC-003
    // Design ref: ADR-002
    #[test]
    fn mmap_bytes_reads_exact_payload_and_rejects_empty_file() {
        let path = temp_file_path("ok.bin");
        let payload = b"GAP-S1-MMAP-HEADER-0123456789ABCDEF";
        fs::write(&path, payload).expect("write temp file");
        let mapped = MmapBytes::open(&path).expect("load temp file");
        assert_eq!(mapped.len(), payload.len());
        assert_eq!(mapped.as_slice(), payload);
        drop(mapped);
        let _ = fs::remove_file(&path);

        let empty_path = temp_file_path("empty.bin");
        fs::write(&empty_path, []).expect("write empty file");
        let err = MmapBytes::open(&empty_path).expect_err("empty file must fail");
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
        let _ = fs::remove_file(&empty_path);
    }

    // spec: ARC-003
    // Design ref: ADR-002
    #[cfg(unix)]
    #[test]
    fn mmap_bytes_rejects_symlinks() {
        let target = temp_file_path("target.bin");
        let link = temp_file_path("link.bin");
        fs::write(&target, b"real-weights").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = MmapBytes::open(&link).expect_err("symlink must be rejected");
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }

    // spec: ARC-003
    // Design ref: ADR-002
    #[test]
    fn mmap_bytes_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MmapBytes>();
    }
}
