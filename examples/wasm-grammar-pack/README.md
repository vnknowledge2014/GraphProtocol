# Reproducible `gap_wasm_grammar_v1` Grammar Pack (`ADR-067`, `KGR-014`..`KGR-016`)

This pack ships two pure-compute, zero-import WebAssembly grammar plugins compiled reproducibly from readable `.wat` sources using the workspace-vendored `wat` crate:

| Plugin | Extensions | Extracted constructs | ABI & limits |
| --- | --- | --- | --- |
| [`starlark.wasm`](./starlark.wasm) ([`starlark.wat`](./starlark.wat)) | `.bzl`, `BUILD`, `WORKSPACE` | `def <name>(` functions, `load("<path>"` imports | `gap_wasm_grammar_v1`, zero imports, `no_wasi` |
| [`scheme.wasm`](./scheme.wasm) ([`scheme.wat`](./scheme.wat)) | `.scm`, `.rkt` | `(define (<name>` functions, `(define <name>` constants, `(require <mod>` imports | `gap_wasm_grammar_v1`, zero imports, `no_wasi` |

## Security guarantees

- **Zero host or WASI imports (`KGR-014`):** `WasmGrammarRunner` rejects any module with imports before instantiation.
- **Pinned `sha256` & TOCTOU guard (`KGR-015`):** Each module must be referenced by normalized absolute path and exact 64-hex `sha256` digest from [`manifest.json`](./manifest.json).
- **Deterministic fuel & memory caps (`KGR-015`, `ARC-003`):** Executed in pure safe Rust (`wasmi`, `#![forbid(unsafe_code)]`).
- **Heuristic provenance (`KGR-005`):** Any `CALLS`/`REFERENCES` edges emitted by plugins remain labeled `HEURISTIC`.

## Verify reproducibility

The `gap-ngc-code` test suite (`adapters/gap-ngc-code/tests/m23_grammars_wasm.rs`) verifies:
1. `wat::parse_file(wat_path) == fs::read(wasm_path)` byte-for-byte.
2. `sha256(wasm) == manifest.json` entry.
3. Dynamic parsing across multiple distinct `.bzl` and `.scm`/`.rkt` inputs (no hardcoded fixtures).

## Using with `gap`

Replace `/abs/path/to/omni-graph-protocol` in [`gap.toml`](./gap.toml) with your checkout path and run:

```bash
gap config check examples/wasm-grammar-pack/gap.toml
```
