# Offline vendoring recipe (reviewer-run, local only)

Written 2026-10-27 by the reviewer (Claude Code), revised the same day for WP-M0-09, WP-M2-01 and
WP-M3-01. It records how the third-party crates that the implementing agent may use are made
available **offline**, because the agent's sandbox has no network and nothing may be installed in it.

## What exists on the reviewer's machine (never committed)

| Path | Purpose |
|---|---|
| `.local/vendor/` | Output of `cargo vendor`: 328 crates, about 468 MB (`.gitignore`: `/.local/`) |
| `.cargo/config.toml` | Source replacement pointing at the vendor directory plus `net.offline = true` (`.gitignore`: `/.cargo/`) |

`.cargo/config.toml` (do not commit; it would break online builds elsewhere):

```toml
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = ".local/vendor"

[net]
offline = true
```

## Recipe to (re)build the vendor directory

The method changed on 2026-10-27: vendor from a **scratch copy of the real workspace** instead of a
hand-made `vendorset` crate. This way cargo keeps every version already recorded in `Cargo.lock`
(a separately resolved crate can pick newer transitive versions, and the repository lock would then
miss them offline) and only adds what the new dependencies need.

1. Copy the repository to a scratch directory outside it, without `.git`, `.local`, `target`,
   `.cargo` (`rsync -a --exclude ...`).
2. In the copy, edit the root `[workspace.dependencies]` (pins, `default-features = false` where members
   must be able to choose features) and add the **intended dependency set of each upcoming WP** to
   the manifests of its crates (the sets are listed below; they are exactly what the agent is later
   allowed to declare).
3. Resolve and vendor with a throw-away `CARGO_HOME` (network, needs the human's approval):
   `CARGO_HOME=<scratch>/cargo-home cargo vendor --locked <scratch>/vendor-new`
   (`cargo metadata` first extends `Cargo.lock`; compare it with the repository lock: **no existing
   (name, version) may disappear**, and axum/hyper/prost/tower must stay single-version).
4. Check that every `(name, version)` of the old vendor directory is still present in the new one.
5. Prove completeness offline: in the scratch copy add a `.cargo/config.toml` that points at
   the new vendor directory with `net.offline = true` and build with an **empty** `CARGO_HOME`:
   `cargo build --workspace --all-targets --all-features --locked --offline`. Then run capability probes
   (see "Probes") and `cargo deny --offline check`.
6. Move the old vendor aside, copy the new one to `<repo>/.local/vendor`, apply the root-catalogue
   changes to the real `Cargo.toml` (own commit), and re-run on the real repository: `cargo build
   --workspace --locked --offline`, `cargo nextest run`, `cargo fmt --check`, `check_layers.py`,
   `wp.py validate`, `cargo deny check`. `Cargo.lock` must be unchanged by this step.

## Intended dependency sets (vendored on 2026-10-27)

Each crate declares these as `name.workspace = true` (features as shown); anything else needs a stop-and-ask.

| WP / crate | `[dependencies]` | `[dev-dependencies]` |
|---|---|---|
| WP-M0-09 `gap-conformance` | gap-core, gap-ngc-sdk, gap-proto, anyhow, clap (`derive`), reqwest (`json`; no TLS), serde (`derive`), serde_json, thiserror, tokio (`io-util`, `macros`, `net`, `process`, `rt-multi-thread`, `time`), tracing | axum, proptest, tempfile |
| WP-M0-09 `gap-testkit` | gap-core, gap-ngc-sdk, gap-proto, serde (`derive`), serde_json, thiserror, tokio (`macros`, `rt`, `sync`, `test-util`, `time`), tracing, tracing-subscriber, uuid (`v4`) | proptest, tempfile |
| WP-M2-01 `gap-store` | gap-core, blake3, rusqlite (`backup`, `blob`, `bundled`, `functions`, `limits`, `serde_json`, `uuid`), serde (`derive`), serde_json, thiserror, tokio (`rt`, `sync`), tracing, uuid (`serde`, `v4`, `v7`) | proptest, tempfile, tokio (`macros`, `rt-multi-thread`) |
| WP-M3-01 `gap-balance` | gap-core, arc-swap, crossbeam-utils, metrics, thiserror, tokio (`rt`, `sync`, `time`), tracing | criterion (`cargo_bench_support`), hdrhistogram, loom, proptest, shuttle, tokio (`macros`, `rt-multi-thread`, `test-util`, `time`) |
| WP-M0-06 `gap-proto` | gap-core, prost, prost-types, tonic, tonic-prost; `[build-dependencies]` protox, tonic-prost-build | proptest, prost-reflect, sha2 |

Result: 328 crates (199 before; 129 added, none removed), `Cargo.lock` of the scratch copy 359 packages.

Revised 2026-10-28 for WP-M0-06 (user approved the crates.io access for it): 356 crates (328 before; 28 added: protox, protox-parse,
prost-build, prost-reflect, tonic-build 0.14.8, tonic-prost-build 0.14.8, sha2 0.11.1 and its `digest` family, miette, logos, petgraph,
fixedbitset, multimap, pulldown-cmark, prettyplease, unicase, unicode-width 0.1.14, foldhash, hashbrown 0.15.5, typenum). Three
crates of the old set (`loom`, `generator`, `windows-result`) are kept in the vendor directory although no manifest uses them any more.
`cargo deny --offline check bans licenses sources` ok, `cargo build --workspace --all-targets --all-features --locked --offline` ok with an empty
`CARGO_HOME`, and a probe `build.rs` compiled `proto/gap/ngc/v1/ngc.proto`, `proto/gap/gateway/v1/gateway.proto` and the vendored `a2a.proto`
(with the five `google/api/*.proto` files of `third_party/specs/googleapis-646596e286b4/`) through `protox::compile` +
`tonic_prost_build::configure().compile_fds(..)` without any system `protoc`. The real `Cargo.lock` is unchanged by the vendoring itself;
the agent extends it offline (28 new packages). Root catalogue gained `prost-reflect = "0.16.5"` and `prost-types = "0.14.4"`.

Revised 2026-10-29 for WP-M1-03 (user approved the crates.io access for it): only 2 packages were missing, `serde-value 0.7.0` and
`ordered-float 2.10.1` (the optional dependencies behind prost-reflect's `serde` feature, which the SDK needs for the protobuf JSON mapping
of NGC-002/003). Vendored from a scratch copy of the workspace with the intended `gap-ngc-sdk` manifest (`cargo metadata`, then `cargo vendor
--locked` with a throw-away `CARGO_HOME`): the scratch lock gained exactly those 2 packages and lost none. The two crate directories were added
to `.local/vendor` (358 crates; the three unused old ones `loom`, `generator`, `windows-result` are still kept). Root catalogue gained
`futures-util 0.3.34`, `http-body-util 0.1.5`, `hyper-util 0.1.21`, `tokio-util 0.7.20` (all already in the lockfile). Not vendored and not needed:
`async-stream`, `tokio-test`, `rustls` (TLS is out of scope for M1-03; the server refuses plaintext off-host instead, NGC-093 g).

| WP / crate | `[dependencies]` | `[dev-dependencies]` |
|---|---|---|
| WP-M1-03 `gap-ngc-sdk` | axum, bytes, futures-util, gap-core, gap-proto, http, hyper-util (`tokio`), prost, prost-reflect (`serde`), prost-types, serde (`derive`), serde_json, thiserror, tokio (`io-std`, `io-util`, `macros`, `net`, `rt`, `sync`, `time`), tokio-stream (`net`), tokio-util, tonic, tonic-prost, tracing | http-body-util, proptest, tokio (`macros`, `rt-multi-thread`, `test-util`, `time`), tower (`util`) |

Revised 2026-12-03 for WP-M8-14 / ADR-033 (user approved crates.io access): re-vendored from a scratch copy of the workspace (`url 2.5.8 -> 2.5.9` for `RUSTSEC-2026-0592`, `form_urlencoded 1.2.2 -> 1.2.3`, `pin-project-lite 0.2.17 -> 0.2.19` replacing yanked `0.2.17`, and `tokio-rustls 0.26.6` with `default-features = false, features = ["ring", "tls12"]`; `x509-parser 0.18.1` was already locked and vendored). Verified zero `aws-lc-rs`/`aws-lc-sys`/`webpki-roots`, single-version `axum 0.8.9`, `hyper 1.12.0`, `prost 0.14.4`, `tower 0.5.3`, 406 vendored crates, offline `cargo check --workspace --all-targets --locked --offline` with empty `CARGO_HOME`, and `cargo deny check advisories bans licenses sources` passing. Root `Cargo.toml` gained `url = "2.5.9"`, `tokio-rustls = { version = "0.26.6", default-features = false, features = ["ring", "tls12"] }`, and `x509-parser = "0.18.1"`.

Revised 2026-12-06 for WP-M12-01 (PRs #1-#5 resolution): updated `rusqlite 0.41.0 -> 0.41.1`, `tonic` family `0.14.6/0.14.8 -> 0.14.9` (`tonic`, `tonic-build`, `tonic-prost`, `tonic-prost-build`, `tonic-types`), `prost` family `0.14.4 -> 0.14.6` (`prost`, `prost-derive`, `prost-build`, `prost-types`), `uuid 1.29.0 -> 1.29.3`, and added `prettyplease 0.3.0` alongside `.local/vendor/prettyplease` (`0.2.37` kept for `tonic-build`). Verified `cargo check --workspace --all-targets --offline --locked` and `cargo deny --offline --locked check` green with single-version `axum 0.8.9`, `hyper 1.12.0`, `prost 0.14.6`, and `tower 0.5.3`.

## Probes that were run offline on the vendored set (scratch copy, 2026-10-27)

- bundled SQLite (rusqlite `bundled`): FTS5 `MATCH`, recursive CTE, `json_extract`, `PRAGMA journal_mode=WAL` on a
  file database, the online backup API (`backup::Backup`), `blake3` and `uuid` v7: pass.
- shuttle `check_random` and loom `model`, hdrhistogram without default features, arc-swap, crossbeam `CachePadded`,
  `metrics` macro, tokio paused clock (`start_paused`): pass.
- clap derive + `--help` (`ErrorKind::DisplayHelp`), axum server + reqwest `json` client round trip on `127.0.0.1`: pass.
- `cargo bench -p gap-balance -- --quick` with criterion (`cargo_bench_support`): works **only** when the crate sets
  `[lib] bench = false`; without it the `--quick` flag reaches the libtest harness of the lib target
  (`Unrecognized option: 'quick'`). WP-M3-01 now says so.
- `cargo deny --offline check` on the new lockfile: advisories ok, bans ok, licenses ok, sources ok.
  Not verified offline: yanked status (`index-failure` warnings; the versions were resolved the same day) and
  advisories newer than the cached database (commit of 2026-10-26).

## Rules learned

- A member crate cannot turn default features off when the root catalogue entry leaves them on:
  put `default-features = false` in the root `[workspace.dependencies]` (the `opentelemetry-otlp` incident;
  done on 2026-10-27 for `reqwest`, `criterion`, `hdrhistogram`).
- `reqwest` has **no TLS backend** in the catalogue on purpose: the default TLS stacks pull `aws-lc`/`ring`, whose
  licences are not in the `deny.toml` allow-list. The first WP that needs HTTPS must pick a backend and settle the licence gate.
- A crate that is not vendored cannot be resolved offline; the agent must stop and ask. Not vendored
  today (pinned in the root catalogue): `candle-*`, `cedar-policy`, `dashmap`, `ed25519-dalek`, `fastembed`, `governor`,
  `hnsw_rs`, `im`, `jsonschema`, `jsonwebtoken`, `llguidance`, `moka`, `ort`, `redb`, `rmcp`,
  `rustls`, `safetensors`, `sqlparser`, `tokenizers`, `tower-http` (as a direct dependency), `tree-sitter`,
  `usearch` and others. Re-vendor with the union of the old and new sets (steps above).
- Seatbelt sandbox: the agent cannot read `~/.cargo/config.toml` or `~/.config/git/config`; it works around this with
  `CARGO_HOME=.git/tmp-cargo-home` and `GIT_CONFIG_GLOBAL=/dev/null`. Whether binding `127.0.0.1` is allowed inside it
  is untested: a WP whose tests open loopback sockets (WP-M0-09) must report those tests NOT RUN if the sandbox refuses,
  and the reviewer runs them.
- Reviewer tools live outside the repository: `cargo install cargo-deny --version 0.20.2 --locked --root <scratch>/tools`
  and `cargo install cargo-nextest --version 0.9.149 --locked --root <scratch>/tools`, each with a
  throw-away `CARGO_HOME` and `--target-dir`; run them with `PATH=<scratch>/tools/bin:$PATH`.
  `cargo deny --offline check` (the flag belongs to `cargo deny`, not to `check`) uses the advisory database cached in that `CARGO_HOME`.
  Each network action needs the human's approval.

## Dependabot PRs #6–#11 Audit Entry (2026-12-06)

- **PR #6 merged**: `chore(deps): bump sigstore/cosign-installer from 3.9.1 to 3.9.2` (6/6 CI green) squash-merged into `main` as `e1c53f7d82259cab63c93acf9bd6e3783b7fef56`; branch `chore/dependabot-pr-6-to-11` branched from `origin/main` (`e1c53f7`).
- **PRs #8–#11 offline-vendored & locked** (`.local/vendor/syn-2.0.119` preserved untouched):
  - `anyhow 1.0.105` (PR #11): `2cb931c189b85683d69a5cfad41d4d418671e1ac413dd209f3f2fc31e3cfd902`
  - `arc-swap 1.9.5` (PR #9): `84a22b5d51209f6de83d37a0b33d320acb8da88823e42a94c075140708f032a5`
  - `bytes 1.12.2` (PR #8): `776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c`
  - `clap 4.6.10` (PR #10): `50066ca966813ca8957ee15361752f19424a8ff620dbe9c8993d9f99d99b04b3`
  - `clap_builder 4.6.10` (PR #10): `a0ed97c96ef4efb3cc84e09fa388df4463e7cc3224ec38d7b1d9e45749333590`
  - `clap_derive 4.6.9` (PR #10): `b4c174f11f949b9ca8c60580925e282b9cbd5454750e506f08648b2038080cd7`
  - `syn 3.0.10` (PR #10 transitive): `4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79`
- **PR #7 (`rustls`) pin retained at `=0.23.46`**: `rustls 0.23.47+` `CryptoProvider::quic_initial()` requires `TLS13_AES_128_GCM_SHA256` in `provider.cipher_suites`, conflicting with `SEC-112` / `ADR-041` (`0-RTT` is disabled via `max_early_data_size = 0`, `0` RUSTSEC advisories on `0.23.46`). Restored `.local/vendor/rustls` to `0.23.46` (`48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`), pinned `rustls = "=0.23.46"` in `Cargo.toml`, and added `rustls >= 0.23.47` ignore rule in `.github/dependabot.yml`.
- **Verification**: `CARGO_INCREMENTAL=0 cargo update --offline`, `CARGO_INCREMENTAL=0 cargo metadata --offline --locked --format-version 1`, and `cargo deny --offline --locked check` (`advisories ok, bans ok, licenses ok, sources ok`) all exited 0; `Cargo.lock` SHA-256 `f27f82ace796f9695c215debabd40b63ca56ae6c2ec33097146baf0c49a14f14` (454 packages; `0` `aws-lc-rs`, `0` `webpki-roots`, `0` BSL `surrealdb`).

## Dependabot PRs #12–#17 & Remaining Patch Queue Audit Entry (2026-12-07)

- **Branch**: `chore/dependabot-pr-12-to-17` branched from `origin/main` (`030267d9ef091fb2f1d844ae678eee8cc0fa9380`).
- **Offline-vendored & locked (12 crates)** (`.local/vendor/syn-2.0.119` and all other vendor directories preserved untouched):
  - `blake3 1.8.9`: `68fe79e887dd9b3d00ffb29973ff39df3d99b81e6fefbde49636989bd56264d6`
  - `constant_time_eq 0.6.2`: `144e7f1de087984240b7816d47f698b414979faa6f40839c5b86d6bd47db57b7`
  - `zeroize 1.9.2`: `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa`
  - `regex 1.13.2`: `9807af0e638c12e753aa1b4e601791bf2a8f71274023c8bbeec12fc149950857`
  - `regex-automata 0.4.19`: `41d60ef07df457506a0a1a2073112eb4aae5733dbd2813c3da77d1b0fd441158`
  - `regex-syntax 0.8.12`: `d902046e6a28a1e4c3cab97258a0ce11e994903f01c2d97a9447a0b3df85f4f6`
  - `sha2 0.11.3`: `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c`
  - `shuttle 0.9.11`: `ab4592014347e98a97c65ee0910d442f9b7fbdcb95aa20571b5f0919042fc807`
  - `shuttle-engine 0.1.9`: `bd7943045405bed0b9b330a93b0077985e329446507457dfcda8fd0112e5dceb`
  - `shuttle-std 0.1.6`: `7d7d2b53bdcf9b28735ca6cf448a5ac7643ccca26bd2523d80b233292fd60c33`
  - `rcgen 0.14.11`: `83cc7c8e8367375810f3aaec74e67c1eeecbd2a32efabeaaa7fd210dc61f0ceb`
  - `serde_json 1.0.156`: `5ff6772e1658675ee7446b4443a9723add91340a1081c4e31432767c910f7cc3`
- **`rustls = "=0.23.46"` `/fuzz` ignore & Dependabot grouping (`.github/dependabot.yml`)**: Retained `rustls = "=0.23.46"` in `Cargo.toml`; added `rustls >= 0.23.47` ignore rule (`SEC-112` / `ADR-041`) under `/fuzz` so PR #12 does not recur; added catch-all patch groups `rust-patch-updates` (`/`), `fuzz-patch-updates` (`/fuzz`), and `github-actions-patches` (`github-actions`).
- **`fuzz/Cargo.toml` sync**: Updated standalone `[dependencies]` to `prost = "0.14.6"`, `serde_json = "1.0.156"`, and `tokio = { version = "1.54.1", features = ["time"] }`.
- **Verification**: `CARGO_INCREMENTAL=0 cargo update --offline`, `CARGO_INCREMENTAL=0 cargo metadata --offline --locked --format-version 1`, and `CARGO_INCREMENTAL=0 cargo deny --offline --locked check` (`advisories ok, bans ok, licenses ok, sources ok`) all exited 0; `Cargo.lock` SHA-256 `a0c096099b688ede3995433d5c5b62eace90ae7c7f59c3fba7476b0e638290e9` (454 packages; single-version `axum 0.8.9`, `hyper 1.12.0`, `prost 0.14.6`, `tower 0.5.3`; `0` `aws-lc-rs`, `0` `aws-lc-sys`, `0` `webpki-roots`, `0` `surrealdb*`).

## M15 SQLite / `rusqlite 0.43.0` Sync Entry (2026-12-08)

- **Branch**: `feat/m15-embed-dynamic-mesh` branched from `35b4b501ad` (`origin/main`).
- **Offline-vendored & locked (3 crates)** (from local cargo cache, zero network access):
  - `rusqlite 0.43.0`: `f172c4812a19b26d1c23cdb0070e69db335503dfa378b910eb857386e5b8beba`
  - `libsqlite3-sys 0.40.0`: `b06e69070b7e12262b0cd90832f0a7396f142a2b330181255562decf9f0c6215`
  - `sqlite-wasm-rs 0.6.3`: `a6cd504cecbfe7eef649988840f9a6cb768d11085efec138f8e99f160632d867`
- **`rustls = "=0.23.46"` preserved (`SEC-112` / `ADR-041`):** Unchanged in `Cargo.toml` for HTTP/3 QUIC profiles while `embed-minimal` makes `http3` optional on `gap-transport` and `gap-server` (`ADR-047`).
- **Verification**: `CARGO_INCREMENTAL=0 cargo update --offline` and `cargo deny --offline --locked check` (`advisories ok, bans ok, licenses ok, sources ok`) exited 0; `Cargo.lock` SHA-256 `d6b7392185ae34213aea6c5fb114983150bd18dde707378569c3463668f29b50` (`0` new `[[package]]` entries; `0` `aws-lc-rs`, `0` `webpki-roots`, `0` BSL `surrealdb*`).

