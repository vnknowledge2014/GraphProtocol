# Draft Architecture / ADR (v1.1 / M8): Portable Execution Receipts (`DRAFT-M8-01`)

- **Date:** `2026-11-21`
- **Status:** Accepted (`ADR-029`; promoted to `spec/10-receipts.md`, `WP-M8-01`)
- **Draft ID:** `DRAFT-M8-01`
- **Related ADRs:** `ADR-009`, `ADR-014`, `ADR-015`, `ADR-016`, `ADR-018`, `ADR-021`, `ADR-023`, `ADR-024`, `ADR-027`
- **Normative Anchors & Invariants:** `INV-01`, `INV-02`, `INV-04`, `INV-08`, `INV-09`, `INV-11`, `INV-14`, `INV-15`; `ARC-001`, `ARC-002`, `ARC-005`; `SEC-011`, `SEC-012`, `SEC-020`, `SEC-023`, `SEC-024`, `SEC-060`, `SEC-082`, `SEC-090`, `SEC-091`, `SEC-092`, `SEC-093`, `SEC-110`, `SEC-111`; `NGC-011`, `NGC-032`; `GQL-050`; `RUN-013`, `RUN-071`, `RUN-075`; `CMP-004`, `CMP-020`, `CMP-026`; `TM-02`, `TM-15`, `TM-16`, `TM-17`, `TM-18`, `TM-22`

---

## 1. Context & Motivation (v1.1 / M8 Gap)

In GAP `1.0`, every execution request already rests on strong internal cryptographic and deterministic guarantees:
- **Snapshot & Schema Pinning (`INV-01`, `INV-08`, `SEC-082`, `NGC-011`):** Each request pins a single immutable `Arc<Snapshot>` (`crates/gap-core/src/snapshot/mod.rs`) carrying `generation: u64`, `branch_set_hash: [u8; 32]`, and `policy_version: u64`, while each `BranchDescriptor` pins `uid` (`BranchUid`), `id` (`BranchId`), `trust` (`TrustTier`), `spec_hash: [u8; 32]`, and `pinned_desc_hash: [u8; 32]`, and each `OperationDescriptor` pins `desc_hash: [u8; 32]` (BLAKE3 over RFC 8785 JCS metadata).
- **Deterministic Cedar Policy Versioning (`INV-04`, `SEC-020`, `TM-22`):** `CompiledPolicySet` (`crates/gap-sec/src/authz/engine.rs`) computes both `policy_version_hex` (full 64-char BLAKE3 hex over canonical schema and sorted policy sources) and `policy_version_u64` (`Snapshot.policy_version`), recording `EvalDecision { decision, determining_policies, policy_version_hex, policy_version_u64, evaluated_actors }`.
- **Approval & Audit Integrity (`SEC-090`..`SEC-093`, `NGC-032`):** High-risk mutations bind an Ed25519-signed `ApprovalProof` (`gap-approval-v1` domain separator over `(approval_id, operation, args_hash, idempotency_key)`), while `AuditLog` maintains append-only per-tenant and system BLAKE3 linear hash chains (`hash = blake3(prev_hash || canonical_json(record_without_hash))` in `crates/gap-store/src/audit/canonical.rs:155-171`) periodically checkpointed by Ed25519-signed `1.0` `AuditAnchor` records (`gap.audit.anchor.v1:` over 5 RFC 8785 JCS fields `{ anchored_at, chain_id, head_hash_hex, head_seq, key_id }` in `crates/gap-sec/src/audit/anchor.rs:26-81`) and exportable as W3C `PROV-O` JSON-LD (`SEC-093`). Because `1.0` `AuditAnchor` signs only a linear `head_hash_hex` and plaintext `chain_id`, `DRAFT-M8-01` also specifies an additive `v1.1` `AuditAnchor` v2 checkpoint format committing an epoch Merkle root and keyed chain commitment.

**The `v1.1` (`M8`) gap:** All of those proofs remain *internal* to the gateway and its `AuditLog`. When an AI agent, enterprise compliance workflow, or peer GAP/A2A caller needs to prove to an **independent third party** (an auditor, downstream counterparty, or external verifier) that a specific tool/query/pipeline execution occurred under an approved `spec_hash`, `pinned_desc_hash`, and `policy_version`, and was committed into the gateway's hash-chained audit log, `1.0` requires granting that third party direct query/export access to `AuditLog` (`gap audit verify` / `gap audit export`). Sharing raw `AuditLog` slices across organizational boundaries creates operational friction, risks cross-tenant or metadata exposure (`INV-09`, `INV-15`), and forces online coupling to the gateway.

`DRAFT-M8-01` proposes **Portable Execution Receipts**: an opt-in, privacy-preserving, offline-verifiable attestation envelope following the **W3C Verifiable Credentials Data Model v2.0** and **Data Integrity `eddsa-jcs-2022`** pattern, binding snapshot, branch/operation hashes, policy version, canonical argument/result digests, and audit-chain membership (plus an optional compact inclusion proof to a signed `AuditAnchor`) so any third party holding only the gateway's Ed25519 public key can verify execution provenance without `AuditLog` read access.

---

## 2. Options Considered & Trade-offs

| Option | Format & Proof Mechanism | Pros | Cons / Risks | Decision |
|---|---|---|---|---|
| **Option 1: Raw `AuditRecord` + `PROV-O` slice export** | Return raw `AuditRecord` + preceding chain suffix + `AuditAnchor` (`SEC-090`, `SEC-093`). | Zero new schema; reuses `verify_ordered_records`. | Leaks intermediate `seq` gap records from the same tenant chain; requires shipping O(N) records between anchors; non-standard outside GAP. | **Rejected** |
| **Option 2: Compact JOSE JWS / COSE-Sign1 custom JSON** | Sign custom `{generation, spec_hash, ...}` payload with EdDSA JWS (`CMP-020` style) or CBOR COSE. | Very small wire overhead; fast verification. | Non-standard credential semantics; lacks W3C VC v2 / `PROV-O` interoperability with enterprise SSI/attestation verifiers. | **Deferred as optional compact encoding** |
| **Option 3 (Selected): W3C Verifiable Credential v2.0 + Data Integrity `eddsa-jcs-2022`** | Standard VC v2.0 JSON-LD document (`type: ["VerifiableCredential", "GapExecutionReceipt"]`) aligned with `PROV-O` (`SEC-093`), signed with Ed25519 over RFC 8785 JCS (`ed25519-dalek` `3.0.0`) + optional compact BLAKE3 Merkle/chain inclusion proof to an `AuditAnchor`. | Standard W3C VC v2.0 verifiable envelope; reuses GAP's existing RFC 8785 JCS + `ed25519-dalek` + BLAKE3 + `PROV-O` stack (`spec/00` §7, `SEC-091`, `SEC-093`); zero plaintext PII/secrets (`INV-15`); offline verification with zero `AuditLog` access. | Slightly larger JSON-LD envelope (~1–2 KiB) than raw JWS; requires careful non-blocking audit sequencing for read queries (`INV-02`, `SEC-090`). | **Selected** |

**Design rationale:** Option 3 leverages exact primitives already present in `Cargo.toml` (`ed25519-dalek = "3.0.0"`, `blake3 = "1.8.7"`, `serde_json`, `JsonValue::to_jcs_string()`), requires no new cryptographic primitives or external JSON-LD RDF expansion engine at verification time (because `eddsa-jcs-2022` canonicalizes directly via RFC 8785 JCS rather than URDNA2015), and preserves `ADR-002` license hygiene.

---

## 3. Proposed Design / Wire & Schema Contracts

### 3.1 Normative Proposal Requirements (`REC-001`..`REC-010`)

- **REC-001 (W3C VC v2.0 Envelope & Proof Suite):** An Execution Receipt MUST be serialized as a W3C Verifiable Credential v2.0 JSON-LD object with `@context` pinning `https://www.w3.org/ns/credentials/v2` and the immutable GAP receipt/PROV-O context (`https://gap.protocol/ns/receipt/v1`, `http://www.w3.org/ns/prov#`), `type: ["VerifiableCredential", "GapExecutionReceipt"]`, `id` (`urn:uuid:<UUIDv7>`), `issuer` (gateway DID/URI matching the `key_id` namespace of `SEC-091`), `validFrom` (RFC 3339 UTC timestamp), `credentialSubject`, and `proof` (`DataIntegrityProof` with `cryptosuite: "eddsa-jcs-2022"`, `proofPurpose: "assertionMethod"`, `verificationMethod` referencing `key_id`, `created`, and multibase/base64url `proofValue`).
- **REC-002 (Canonical Signing Input):** Signing and verification MUST conform strictly to the W3C Data Integrity `eddsa-jcs-2022` specification (`sha2 = "0.11.1"`, `ed25519-dalek = "3.0.0"`), canonicalizing both `proofOptions` (`{type, cryptosuite, verificationMethod, proofPurpose, created}`) and `unsecuredDocument` (credential without `proof`) via RFC 8785 JCS (`spec/00` §7) and signing the exact 64-byte message `SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))`. No custom prefix (such as `"gap.receipt.vc.v1:"`) is prepended to the Ed25519 signing input, ensuring both `gap receipt verify` and unmodified third-party W3C VC v2.0 `eddsa-jcs-2022` verifiers validate the identical signature bytes.
- **REC-003 (Cryptographic Binding Tuple in `credentialSubject`):** Every finalized `GapExecutionReceipt` MUST bind the following immutable execution facts. All BLAKE3-256 digests in `credentialSubject` (and `anchorProof`) MUST be encoded uniformly as unprefixed 64-character lowercase hexadecimal (`^[0-9a-f]{64}$`). All `u64` fields (`snapshotGeneration`, `policyVersionU64`, `auditSeq`, `epochStartSeq`, `headSeq`) MUST be encoded as **canonical base-10 decimal strings** in JSON-LD so neither `gap_sec::authn::json::JsonValue` (which represents integers `> i64::MAX` as `f64`, rounding ~50% of BLAKE3 `policy_version_u64` values from `crates/gap-sec/src/authz/engine.rs:218`) nor ECMAScript/JS JCS verifiers (precision limit `2^53 - 1`) corrupt JCS signatures:
  1. **Request & Snapshot Identity (`INV-01`):** `requestId`, `snapshotGeneration` (base-10 string of `Snapshot.generation`), `branchSetHash` (64-char BLAKE3 hex of `Snapshot.branch_set_hash`), and `planHash` (`RUN-013`, 64-char BLAKE3 hex of the compiled `Plan` or `PipelinePlan`).
  2. **Per-Branch & Operation Pinning (`INV-08`, `SEC-082`, `NGC-011`):** `branches[]` ordered deterministically by `(branchId, operationId)` — each entry carrying `{ branchUid, branchId, trustTier, specHash, pinnedDescHash, operationId, operationDescHash }` (all hashes 64-char lowercase BLAKE3 hex). Multi-branch joins and `DRAFT-M8-03` pipelines record one entry per touched `(branch, operation)` pair.
  3. **Deterministic Policy & Approval Binding (`INV-04`, `SEC-020`, `TM-22`):** `policyVersionHex` (primary canonical policy binding: full 64-char lowercase BLAKE3 digest from `CompiledPolicySet`), `policyVersionU64` (canonical base-10 string of `Snapshot.policy_version`), `decision` (`"ALLOW"` | `"PARTIAL_ALLOW"` | `"DENY"`), `actorChain` (`SEC-012` outermost-first opaque/pseudonymized non-PII principal IDs, never raw bearer tokens or raw email addresses), and optional `approvalProofRef` (`{ approvalId, decidedBy, decidedAt, approvalSignatureHash }` referencing `NGC-032` / `RUN-071` when an approval gate executed).
  4. **Payload Digests (`INV-15`, `SEC-110`):** `argsHash` (`canonical_args_hash` 64-char BLAKE3 hex over operation name + RFC 8785 JCS arguments) and `resultHash` (64-char BLAKE3 hex over RFC 8785 JCS `{ data, errors }` response). Raw arguments, raw response data, `@pii` values, and credentials MUST NOT appear.
  5. **Audit Chain & Anchor Membership (`SEC-090`, `SEC-091`, `TM-17`):** `auditChainCommitment` (64-char BLAKE3 hex `blake3(tenant_salt || chain_storage_key)` when `pseudonymous_chain_id = true` per `REC-008`, or explicit `chain_id` when internal/non-pseudonymous), `auditSeq` (canonical base-10 string), `auditPrevHash` (64-char hex), `auditRecordHash` (64-char hex), and optional `anchorProof` (see `REC-004`).
- **REC-004 (Offline Anchor Inclusion Proof via `v1.1` `AuditAnchor` v2):** In `1.0`, `AuditAnchor` (`crates/gap-sec/src/audit/anchor.rs:26-81`) signs only 5 fields (`anchored_at`, `chain_id`, `head_hash_hex`, `head_seq`, `key_id`) under `"gap.audit.anchor.v1:"`, where `head_hash_hex` is the sequential linear hash-chain tip (`crates/gap-store/src/audit/canonical.rs:155-171`) rather than a Merkle root. A Merkle inclusion path therefore CANNOT verify against `1.0` `anchor.head_hash_hex`. To enable verifiable offline `anchorProof`s without `AuditLog` access, `M8` introduces an additive **`v1.1` `AuditAnchor` v2** checkpoint format (`anchorFormat: "gap.audit.anchor.v2"`):
  - **Signed `AuditAnchor` v2 payload:** Domain-separated `"gap.audit.anchor.v2:" + JCS(anchorPayload)` signing `{ anchored_at, chain_commitment, chain_id, epoch_merkle_root_hex, epoch_start_seq, head_hash_hex, head_seq, key_id }`, where:
    - `epoch_start_seq` (`prev_anchor_seq + 1`) and `head_seq` are canonical base-10 strings in JCS;
    - `epoch_merkle_root_hex` is the 64-char lowercase BLAKE3 Merkle tree root over leaf hashes `auditRecordHash_i` for `i in [epoch_start_seq ..= head_seq]`;
    - `chain_commitment` is the 64-char lowercase BLAKE3 hex `blake3(tenant_salt || chain_storage_key)` and `chain_id` is omitted/`null` when externalized under `receipt.pseudonymous_chain_id = true` (or populated when `pseudonymous_chain_id = false`).
  - **Structured `anchorProof` object:** Carries `anchorFormat: "gap.audit.anchor.v2"`, `anchor` (all signed `AuditAnchor` v2 fields + `anchorSignatureB64`), and `inclusion` (`{ leafIndex, siblingHashes[] }` of 64-char BLAKE3 hex nodes for `auditSeq` within `[epochStartSeq ..= headSeq]`).
  - **Verification property:** A third-party verifier checks (a) the VC `eddsa-jcs-2022` signature, (b) the `AuditAnchor` v2 Ed25519 signature (`gap.audit.anchor.v2:` + JCS) matching `auditChainCommitment`, and (c) the `O(log W)` BLAKE3 Merkle path from `auditRecordHash` at `leafIndex` to the signed `anchor.epochMerkleRootHex` (and `epochStartSeq <= auditSeq <= headSeq`), proving non-truncation and chain membership in `O(log W)` space **without reading any other tenant or gateway audit records** (`TM-17`).
- **REC-005 (Zero Secrets, Zero `@pii`, Zero Cedar Rule Oracle):** Receipts MUST pass through the gateway redaction guard (`SEC-041`, `INV-15`):
  - No bearer tokens, vault secrets, or endpoint userinfo (`SEC-011`, `SEC-040`).
  - No plaintext arguments or response bodies (`SEC-110`, `SEC-111`).
  - **Non-PII `actorChain` (`INV-15`, `SEC-111`):** Externalized receipts MUST hash or pseudonymize human subject identifiers in `actorChain` (e.g., `"human:sha256:<64-hex>"` or opaque surrogate `"human:usr_<ulid>"`), never emitting plaintext email addresses, names, or purgeable PII.
  - **Strict `SEC-023` compliance:** `EvalDecision.determining_policies` (Cedar policy/rule IDs) MUST NEVER be included in client-facing receipts (only `policyVersionHex`, `policyVersionU64`, and `decision`). Determining policy IDs remain strictly inside `AuditLog` (`SEC-024`).
- **REC-006 (Opt-In Feature Negotiation & Delivery Surfaces):**
  - **GraphQL (`/graphql`) & MCP (`/mcp`):** Clients opt in via `extensions.gap.features: ["executionReceipt"]` (`spec/00-conventions.md` §9) or `"executionReceipt"` in `extensions.gap.requires` (returns `GAP_UNSUPPORTED_FEATURE` if receipts are disabled by server config). When produced, the VC JSON object is returned at `response.extensions.gap.receipt` (and echoed inside MCP `structuredContent.extensions.gap.receipt` per `CMP-004`).
  - **Durable Tasks (`ADR-016`):** For `gap.submitTask` / `runPipeline` (`DRAFT-M8-03`), each completed task or step MAY attach a `Task` `Artifact` with `mediaType: "application/vc+ld+json"` (`name: "execution-receipt.vc.json"`, `sha256: <hex>`) stored alongside task outputs (`RUN-086`).
  - **AG-UI (`ADR-027`):** `RUN_FINISHED` metadata or custom artifact payload references the receipt URI/digest without embedding secrets (`CMP-028`).
- **REC-007 (Non-Blocking Read Path & Audit Sequencing Mode — `INV-02`, `SEC-090`):**
  - `SEC-090` classifies mutations, approvals, admin, policy, ingestion-activation, and anchoring as `Privileged` (synchronous durable flush) and standard reads/discovery as `Standard` (batched `<= 100 ms`).
  - In `1.0`, `SqliteAuditLog` (`crates/gap-store/src/audit/sqlite.rs:93,312-356`) holds a single `std::sync::Mutex<SqliteAuditInner>` over both `conn` and `pending_standard` across `tx.commit()` `fsync` calls (`PRAGMA synchronous = FULL`). Consequently, `M8` MUST NOT run `sync_read_receipts = true` over a mutex shared with standard read traffic:
    1. **Privileged / Mutating executions:** Already flush synchronously to `AuditLog` (`SEC-090`), returning `(auditSeq, auditPrevHash, auditRecordHash)` before the finalized `GapExecutionReceipt` VC is signed and returned inline in `extensions.gap.receipt`.
    2. **Standard read executions opting into `executionReceipt` (`BATCHED_ASYNC` default vs isolated `sync_read_receipts`):**
       - **`BATCHED_ASYNC` (default):** Standard reads append to the bounded `<= 100 ms` batch (`SEC-090`) and immediately return a provisional **`PendingReceipt`** envelope in `extensions.gap.receipt` (`{ receiptStatus: "PENDING", receiptId, requestId, planHash, pendingAnchorUri, taskId? }`) rather than an incomplete `GapExecutionReceipt` VC lacking `auditSeq`/`auditRecordHash`. Once the `<= 100 ms` batch commits `(auditSeq, auditPrevHash, auditRecordHash)`, the finalized `GapExecutionReceipt` VC (satisfying all of `REC-003`) is signed and published as a `Task.artifacts` entry (`RUN-086`) or retrievable at `pendingAnchorUri`.
       - **Opt-in `receipt.sync_read_receipts = true`:** To prevent `SqliteAuditLog` `Mutex`/`fsync` stalls on non-receipt traffic (`INV-02`), audited read receipts MUST be isolated onto a dedicated bounded MPSC writer task / dedicated audit-writer connection pool (`ARC-010`) so non-receipt standard reads never block on `fsync` and no `Mutex` guard is ever held across `.await`.
    3. Signing (`ed25519-dalek`) is pure CPU (~tens of microseconds) over the already-assembled digests, holding zero locks across `.await`.
- **REC-008 (Tenant Isolation & Privacy Commitment — `INV-09`, `INV-19`):** Tenant audit chains are strictly separated (`AuditChain::Tenant(TenantScope)`). When `receipt.pseudonymous_chain_id = true` (default for external third-party receipts), `auditChainCommitment = blake3(tenant_salt || chain_storage_key)` identifies the chain in `credentialSubject`, and externalized `AuditAnchor` v2 checkpoints MUST sign `chain_commitment` with `chain_id` omitted/`null` rather than plaintext `"tenant:<id>"` — allowing third parties to verify `anchorSignatureB64` deterministically without learning `TenantId` or cross-tenant sequence rates (`TM-09`). When `pseudonymous_chain_id = false` (internal/same-tenant audit mode), `AuditAnchor` v2 carries both `chain_id` and `chain_commitment`.
- **REC-009 (Pipeline & Vector Composition):** When a receipt is emitted for a `DRAFT-M8-03` pipeline (`gap.pipeline` / `runPipeline` / `submitTask`) or a `DRAFT-M8-02` `gap-ngc-vector` call, `branches[]` enumerates every touched `(branchUid, operationId, specHash, pinnedDescHash, operationDescHash)` in deterministic plan order (`RUN-013`), and `taintSummary` records deterministic Rule-of-Two summary flags (`{ untrustedInput: bool, sensitiveAccess: bool, sideEffect: bool }`) without leaking raw retrieved chunks or `@pii`.
- **REC-010 (Offline Verification CLI):** Add `gap receipt verify <receipt.json> --pubkey <pem|jwk> [--anchor <anchor.json>] [--require-anchor]` in `gap-cli` (`L6`) backed by pure deterministic verification functions in `gap-sec` (`L1`), performing: (1) JSON schema & `@context`/`type` validation (including canonical base-10 string validation for `u64` fields and 64-char hex digest validation), (2) RFC 8785 JCS + strict W3C `eddsa-jcs-2022` Ed25519 signature check, (3) optional `AuditAnchor` v2 Ed25519 signature (`gap.audit.anchor.v2:`) + `chain_commitment` match + `O(log W)` BLAKE3 Merkle inclusion path verification against `epochMerkleRootHex`, and (4) optional `--expected-spec-hash` / `--expected-policy-version` assertion, with exit code `0` on valid and non-zero typed exit codes on tamper/mismatch.

### 3.2 Illustrative `GapExecutionReceipt` JSON-LD Payload (Informative)

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://gap.protocol/ns/receipt/v1",
    { "prov": "http://www.w3.org/ns/prov#" }
  ],
  "id": "urn:uuid:01934f1a-7c80-7a10-9c22-44118822aabb",
  "type": ["VerifiableCredential", "GapExecutionReceipt"],
  "issuer": "did:web:gateway.example.com",
  "validFrom": "2026-11-21T13:00:00Z",
  "credentialSubject": {
    "id": "urn:gap:exec:01934f1a-7c80-7a10-9c22-44118822aabb",
    "auditChainCommitment": "8f1c9a2b3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd",
    "requestId": "01934f1a-7c10-7000-8000-000000000001",
    "snapshotGeneration": "412",
    "branchSetHash": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "planHash": "c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234",
    "policyVersionU64": "11407336381152755713",
    "policyVersionHex": "9e4f000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819",
    "decision": "ALLOW",
    "actorChain": [
      "agent:planner-1",
      "human:sha256:4a7f9c12e0b38d51c6a2f4098e12b7d3a5c8f0e1b2d3c4a5f60718293a4b5c6d"
    ],
    "approvalProofRef": null,
    "branches": [
      {
        "branchUid": "01930000-0000-7000-8000-000000000009",
        "branchId": "kb-vectors",
        "trustTier": "T1",
        "specHash": "77aa11223344556677889900aabbccddeeff00112233445566778899aabbccdd",
        "pinnedDescHash": "88bb11223344556677889900aabbccddeeff00112233445566778899aabbccdd",
        "operationId": "kb-vectors.searchVectors",
        "operationDescHash": "99cc11223344556677889900aabbccddeeff00112233445566778899aabbccdd"
      }
    ],
    "argsHash": "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
    "resultHash": "3344556677889900aabbccddeeff00112233445566778899aabbccddeeff0011",
    "taintSummary": { "untrustedInput": true, "sensitiveAccess": false, "sideEffect": false },
    "auditSeq": "90421",
    "auditPrevHash": "556677889900aabbccddeeff00112233445566778899aabbccddeeff00112233",
    "auditRecordHash": "77889900aabbccddeeff00112233445566778899aabbccddeeff001122334455",
    "anchorProof": {
      "anchorFormat": "gap.audit.anchor.v2",
      "anchor": {
        "anchoredAt": "2026-11-21T13:10:00Z",
        "chainCommitment": "8f1c9a2b3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd",
        "chainId": null,
        "epochStartSeq": "90001",
        "epochMerkleRootHex": "12d22b457fc5610a708077f7fc1dd0ec344b006b617aae7c542ebac3f7b0bafa",
        "headSeq": "90500",
        "headHashHex": "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
        "keyId": "gw-ed25519-2026-11",
        "anchorSignatureB64": "..."
      },
      "inclusion": {
        "leafIndex": 420,
        "siblingHashes": [
          "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ]
      }
    }
  },
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-11-21T13:00:00Z",
    "verificationMethod": "did:web:gateway.example.com#gw-ed25519-2026-11",
    "proofPurpose": "assertionMethod",
    "proofValue": "z..."
  }
}
```

---

## 4. Alignment with GAP Invariants & ADRs

| Invariant / ADR | How `DRAFT-M8-01` Preserves Compliance |
|---|---|
| `INV-01` (Single pinned snapshot) | `snapshotGeneration` and `branchSetHash` in `credentialSubject` are read directly from the single `RequestContext.snapshot` (`ArcSwap::load_full`). |
| `INV-02` (No lock on request read path) | Signing is lock-free CPU work; non-receipt requests incur zero overhead; standard read receipts either batch asynchronously (`<= 100 ms` per `SEC-090`, returning `PendingReceipt`) or isolate synchronous writes onto a dedicated MPSC writer task / pool (`ARC-010`) without sharing `SqliteAuditLog`'s mutex or holding any `Mutex` across `.await`. |
| `INV-03` / `ARC-002` (Zero ML on hot path) | Receipt construction, JCS canonicalization, BLAKE3 hashing, and Ed25519 signing are 100% deterministic cryptography in `gap-sec` (`L1`) and `gap-exec` (`L3`), touching zero ML crates. |
| `INV-04` (Deterministic authz) | `policyVersionHex`, `policyVersionU64`, and `decision` reflect pure Cedar evaluation (`CompiledPolicySet`), never model output. |
| `INV-08` (`pinned_desc_hash` integrity) | Receipt explicitly commits `specHash`, `pinnedDescHash`, and `operationDescHash` from the pinned `Snapshot` (`SEC-082`, `NGC-011`). |
| `INV-09` / `INV-19` (`TenantScope` isolation) | Audit chains and `AuditAnchor` checkpoints remain strictly tenant-scoped (`AuditChain::Tenant(TenantScope)`); third-party sharing uses only self-contained inclusion proofs, never cross-tenant log reads. |
| `INV-11` / `ADR-015` (Mutation approval) | Mutating receipts bind `approvalProofRef` (`ApprovalProof` digest / `approvalId`, `NGC-032`, `RUN-071`) alongside `auditRecordHash`. |
| `INV-14` / `SEC-090` (Audit log) | Every receipt links directly to a sequenced `AuditRecord` (`auditSeq`, `auditPrevHash`, `auditRecordHash`). |
| `INV-15` / `SEC-111` (No secrets / PII) | Only cryptographic digests (`argsHash`, `resultHash`), non-secret IDs, and redacted metadata enter the VC; bearer tokens, vault secrets, and `@pii` payloads are strictly excluded. |
| `ARC-001` / `ADR-002` (Layering & licenses) | VC signing/verification and Merkle inclusion helpers reside in `gap-sec` (`L1`, `#![forbid(unsafe_code)]`), reusing workspace-pinned `ed25519-dalek`, `blake3`, `sha2`, and `serde_json` (`Apache-2.0`/`MIT`). |
| `ADR-019` (Thin tasks) | Receipts are passive cryptographic attestations attached to responses or `Task.artifacts`, adding no workflow engine or scripting runtime. |

---

## 5. Security & Threat Model Considerations

| Threat ID | Threat Vector | `DRAFT-M8-01` Mitigation |
|---|---|---|
| `TM-02` | **Rug pull** (post-approval description/behavior change) | Receipt cryptographically binds `specHash`, `pinnedDescHash`, and `operationDescHash` from the pinned `Snapshot`; third-party verifiers detect if an unexpected or drifted spec was executed (`INV-08`). |
| `TM-15` / `TM-16` | **Unapproved mutation / Approval replay** | Receipt includes `approvalProofRef` bound to `(operation, argsHash, idempotency_key)` and `policyVersionHex`, allowing auditors to prove four-eyes approval occurred (`RUN-071`, `NGC-032`). |
| `TM-17` | **Audit tampering / chain truncation** | `anchorProof` binds the receipt's `auditSeq` and `auditRecordHash` via a BLAKE3 Merkle inclusion proof to `epochMerkleRootHex` inside an externally exported Ed25519-signed `AuditAnchor` v2 (`SEC-091`, `SEC-092`), detecting silent deletion or rewriting even if gateway storage is compromised after anchoring. |
| `TM-18` | **Secret / `@pii` / rule-oracle leakage in receipts** | Strict hash-only `argsHash`/`resultHash` encoding, pseudonymized `actorChain`, `SEC-041` canary-secret filtering, and `SEC-023` prohibition on exporting Cedar `determining_policies` IDs inside client-facing receipts. |
| `TM-22` | **Stale policy execution** | Every receipt pins exact `policyVersionHex` (`CompiledPolicySet` BLAKE3) and canonical string `policyVersionU64`, proving which policy generation authorized the call. |
| `TM-09` | **Cross-tenant leakage** | Per-tenant audit chains (`INV-09`), salted `auditChainCommitment` signed by `AuditAnchor` v2 (omitting plaintext `chain_id` when externalized), and Merkle epoch accumulators isolated strictly per `AuditChain` so no sibling tenant's hashes appear in another tenant's inclusion sibling path. |

**Additional operational security rule:** Gateway signing keys (`key_id`) MUST support key rotation with overlapping public-key metadata (`/.well-known/jwks.json` or `gap receipt pubkey export`), MUST sign `GapExecutionReceipt` strictly via W3C `eddsa-jcs-2022` (whose JSON-LD `@context` + `type` structural binding prevents cross-protocol confusion), and MUST NEVER reuse the `AuditAnchor` domain separators (`"gap.audit.anchor.v1:"` / `"gap.audit.anchor.v2:"`) or `ApprovalProof` domain separator (`"gap-approval-v1"`).

---

## 6. Proposed M8 Verification & Gating Criteria

Per `ADR-021`, all quantitative numbers below are **Proposed M8 Targets / Gates** (none are asserted as measured 1.0 results until M8 implementation produces recorded `VER-030` benchmark artifacts):

1. **Cryptographic & Interop Conformance (`VER-010`):**
   - Deterministic `eddsa-jcs-2022` vector tests in `gap-sec` comparing generated receipts against a reference W3C VC v2.0 / `eddsa-jcs-2022` verifier.
   - `gap receipt verify` offline test suite covering valid receipts, tampered `credentialSubject` fields (e.g., flipped byte in `pinnedDescHash` or `policyVersionHex`), `u64 > i64::MAX` `policyVersionU64` JCS round-trips, forged signatures, truncated Merkle paths, `pseudonymous_chain_id = true` verification without `TenantId`, and mismatched `AuditAnchor` v2 checkpoints (`TM-17`).
2. **Privacy & Oracle Tests (`INV-15`, `SEC-023`, `SEC-111`):**
   - Canary-secret and `@pii` injection tests asserting zero plaintext secret or `@pii` bytes appear anywhere in `extensions.gap.receipt` or `Task.artifacts`.
   - Assertion that Cedar `determining_policies` IDs never appear in client-facing receipt JSON (`SEC-023`).
3. **Cross-Tenant & Non-Blocking Hot Path Gates (`INV-02`, `INV-09`, `VER-030`, `VER-032`):**
   - Property test asserting Merkle inclusion sibling hashes for tenant `A` never depend on or leak records from tenant `B` (`INV-09`).
   - **Proposed M8 Target:** Zero p99 latency regression on requests that do *not* request `executionReceipt`; for requests opting into `executionReceipt`, proposed M8 overhead gate to be fixed and measured via `criterion` + `VER-032` 10k rps mixed load harness (`ADR-021`, `VER-030`) prior to enabling by default.

---

## 7. Deferred / Non-Goals & Impact on 1.0 Baseline

- **Zero impact on GAP `1.0` normative baseline:** This document is a `Draft / Proposed for v1.1 (M8)` memo. It requires **zero** edits to `1.0` `spec/`, `docs/01-DECISIONS.md`, `work/work-packages.toml`, `proto/gap/ngc/v1/ngc.proto`, or `1.0` crates.
- **Explicit non-goals / deferred beyond `M8` initial scope:**
  - Zero-knowledge proofs (ZK-SNARKs) over hidden arguments or selective field disclosure (BBS+ / SD-JWT): deferred until post-`v1.1` demand is established.
  - External blockchain/ledger anchoring: `SEC-091` S3/syslog/file `AuditAnchor` sinks remain the anchoring mechanism; external timestamping authorities (RFC 3161) are optional pluggable `AuditAnchor` sinks, not core protocol requirements.
  - Mandatory receipt issuance on every read request: receipts remain strictly opt-in via `extensions.gap.features` or policy configuration (`REC-006`, `REC-007`).
