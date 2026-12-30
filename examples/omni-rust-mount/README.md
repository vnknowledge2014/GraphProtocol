# Zero-Coupling `omni-rust` Rust Toolchain Supergraph

This example mounts [`omni-rust`](https://github.com/vnknowledge2014/omni-rust) alongside GAP's native `rust-analyzer` LSP bridge, vectorless Rust AST graph, and documentation vault — **without adding any `omni-rust-*` crates to `GraphProtocol`'s workspace**.

## Why zero-coupling mounting beats compile-time embedding

| Concern | Compile-time embedding in `GraphProtocol` | Zero-coupling mount (`examples/omni-rust-mount/`) |
| --- | --- | --- |
| Architecture layering (`ARC-001`) | Mixes Rust-toolchain domain logic into a general protocol core | Keeps all `43/43` crates domain-agnostic with `0` new deps |
| Circular dependencies | Creates a cycle as soon as `omni-rust` depends on `gap-ngc-sdk` | Completely acyclic across repositories |
| Supply chain & CI speed | Inflates binary size and `macos-15-intel` build time | Zero impact on `GraphProtocol` CI/release builds |
| Isolation & governance | Shares process memory and env | `sha256` binary pin, `env_clear()`, `<gap:untrusted>` spotlighting & Cedar default-deny |

## Branches

1. **`omni_rust` (`protocol = "mcp"`, `trust = "T1"`):** Runs `omni-rust serve-mcp` over hash-pinned `stdio://`, exposing the 6 compact static tools (`omni_rust_toolchain`, `omni_rust_architect`, `omni_rust_compiler`, `omni_rust_verify`, `omni_rust_silicon`, `omni_rust_upstream` — ~600 tokens total). GAP negotiates MCP `2024-11-05` automatically via `CMP-010` stateful fallback.
2. **`rust_lsp` (`protocol = "lsp"`, `trust = "T1"`):** Exact compiler-backed `rust-analyzer` queries (`allow_writes = false`).
3. **`code` (`protocol = "code"`, `trust = "T1"`):** Always-available vectorless Tree-sitter AST fallback (`enabled_languages = ["rust"]`).
4. **`docs` (`protocol = "docs"`, `trust = "T1"`):** Vectorless docs & architecture playbook vault.

## Wire contract matrix (today vs future native NGC peer)

| Integration mode | GAP branch config | Handshake & RPC contract | Status |
| --- | --- | --- | --- |
| **Immediate (MCP stdio)** | `protocol = "mcp"`, `args = ["serve-mcp"]` | `server/discover` → `-32601` → `initialize` (`2025-11-25` req, `2024-11-05` negotiated per `CMP-010`) → `notifications/initialized` → `tools/list` / `tools/call` | **Works today** |
| **Future native NGC peer** | `protocol = "peer"`, `args = ["serve-ngc"]` | `gap-ngc-sdk` JSON-RPC 2.0 methods `gap.ngc.Describe` (returning typed `DescribeResponse` with `schema_sdl`), `gap.ngc.Health`, `gap.ngc.Query` (streaming `gap.ngc.item` frames), `gap.ngc.Mutate`, or optional `GAPB` v1 binary framing (`OPS-057`) | **Requires `omni-rust` update** (current `serve-ngc` uses unprefixed `"Describe"`/`"Query"` JSON) |

> Moving `omni-rust serve-ngc` onto `gap-ngc-sdk` (or emitting the `gap.ngc.*` contract directly) lets operators switch the `omni_rust` branch to `protocol = "peer"` without weakening GAP's typed protobuf wire contract.

## Setup & verification

1. Compute SHA-256 digests of the executables on your machine:
   ```bash
   shasum -a 256 /usr/local/bin/omni-rust
   shasum -a 256 /usr/local/bin/rust-analyzer
   ```
2. Replace the placeholder paths and `0000...` `sha256` entries in [`gap.toml`](./gap.toml) and compute a real `blake3` digest for `[[api_keys]].key_hash`.
3. Validate configuration and Cedar policy:
   ```bash
   gap config check examples/omni-rust-mount/gap.toml
   gap policy check --schema policies/schema.cedarschema --policy examples/omni-rust-mount/policy.cedar
   ```

## Optional local audit recipe (`just omni-rust-audit`)

`GraphProtocol`'s [`justfile`](../../justfile) provides an optional `omni-rust-audit` recipe (intentionally **outside** `just verify` so hosts without `omni-rust` are unaffected):

```bash
just omni-rust-audit
# or specify a custom binary path:
OMNI_RUST_BIN=/path/to/omni-rust just omni-rust-audit
```

It runs `doctor --json`, `lint crates --json`, and `lint adapters --json` (excluding `.local/vendor/` third-party crates).
