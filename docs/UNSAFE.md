# Unsafe Code Ledger

Normative policy: `ADR-002` ([01-DECISIONS.md](01-DECISIONS.md)), `ARC-003` ([01-architecture.md](../spec/01-architecture.md)), release gate `G-5` ([03-VERIFICATION.md](03-VERIFICATION.md) §9).

## Policy

1. **Workspace-wide prohibition (`ADR-002`, `ARC-003`):** Every production crate in the GAP workspace — including `gap-s1` as of **M20 / v1.5.1** — carries `#![forbid(unsafe_code)]` at crate root. There are **zero active `unsafe` blocks** in the workspace.
2. **Historical exemption retired:** Previously, `gap-s1` held the sole permitted exception for POSIX `mmap`/`munmap` of `.safetensors` model weights (`WP-M5-02`). `MmapBytes` now uses safe bounded `std::fs` reads with `O_NOFOLLOW`, `symlink_metadata` rejection, and Unix `(dev, ino)` verification.
3. **Mandatory verification (`VER-020`, `G-5`):** Any future change proposing an `unsafe` block MUST re-open an entry in this ledger in the same change set with `// SAFETY:` justification and sanitizer (`ASan`/`TSan`) coverage.
4. **Same-change-set ledger update:** No PR introducing, modifying, or removing an `unsafe` block may merge without updating the ledger table below in the same change set.

## Active `unsafe` Blocks

_None. All workspace crates enforce `#![forbid(unsafe_code)]` (M20 / v1.5.1)._

## Retired `unsafe` Blocks

| ID | Crate & Location | Operation | Status & Retirement Notes | Verification | Work Package |
|---|---|---|---|---|---|
| `UNS-001` | `crates/gap-s1/src/candle/mmap.rs` (`extern "C"` block) | POSIX `mmap` / `munmap` FFI declarations | **Retired (M20 / v1.5.1)** — removed; `MmapBytes` now performs safe bounded `std::fs` reads with `#![forbid(unsafe_code)]` | `gap-s1` unit tests (`mmap::tests`), `golden` tests | `WP-M5-02` / `M20` |
| `UNS-002` | `crates/gap-s1/src/candle/mmap.rs` (`MmapBytes::open`) | Call `mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0)` | **Retired (M20 / v1.5.1)** — replaced with `symlink_metadata` check, `O_NOFOLLOW` open, `(dev, ino)` validation, and bounded `take(MAX_MMAP_BYTES + 1).read_to_end` | `golden_safetensors_mmap_f32_and_f16_parity_over_210_cases`, `mmap::tests` | `WP-M5-02` / `M20` |
| `UNS-003` | `crates/gap-s1/src/candle/mmap.rs` (`MmapBytes::as_slice`) | Construct `&[u8]` via `core::slice::from_raw_parts` | **Retired (M20 / v1.5.1)** — replaced with `&self.bytes` borrowing owned `Vec<u8>` | `golden_safetensors_mmap_f32_and_f16_parity_over_210_cases`, `mmap::tests` | `WP-M5-02` / `M20` |
| `UNS-004` | `crates/gap-s1/src/candle/mmap.rs` (`<MmapBytes as Drop>::drop`) | Unmap region via `munmap(ptr, len)` | **Retired (M20 / v1.5.1)** — removed; standard `Vec<u8>` drop releases memory safely | `golden_safetensors_mmap_f32_and_f16_parity_over_210_cases`, `mmap::tests` | `WP-M5-02` / `M20` |
| `UNS-005` | `crates/gap-s1/src/candle/mmap.rs` (`Send`/`Sync` impls for `MmapBytes`) | Implement `Send` and `Sync` for `MmapBytes` | **Retired (M20 / v1.5.1)** — removed; `Send`/`Sync` are auto-derived safely from `Vec<u8>` | `mmap::tests::mmap_bytes_is_send_and_sync` | `WP-M5-02` / `M20` |
