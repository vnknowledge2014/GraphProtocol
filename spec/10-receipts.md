# GAP Specification — 10 Portable Execution Receipts

Normative IDs `REC-*`. Rationale: `ADR-029` (memo: `docs/decisions/2026-11-21-m8-execution-receipts.md`). Related: `ADR-009`, `ADR-014`, `ADR-015`, `ADR-016`, `ADR-018`, `ADR-021`, `ADR-023`, `ADR-024`, `ADR-027`.

---

## 1. Context & Design Boundary

Every GAP execution request rests on deterministic internal guarantees: single immutable pinned `Arc<Snapshot>` (`INV-01`, `INV-08`, `SEC-082`, `NGC-011`), deterministic Cedar `CompiledPolicySet` versioning (`INV-04`, `SEC-020`, `TM-22`), Ed25519-signed `ApprovalProof` (`SEC-090`..`SEC-093`, `NGC-032`), and append-only per-tenant BLAKE3 hash chains (`AuditLog`, `SEC-090`).

**Portable Execution Receipts** expose an opt-in, privacy-preserving, offline-verifiable attestation envelope following the **W3C Verifiable Credentials Data Model v2.0** (`["VerifiableCredential", "GapExecutionReceipt"]`) and **Data Integrity `eddsa-jcs-2022`**, plus an additive `AuditAnchor` v2 checkpoint format (`gap.audit.anchor.v2`) committing an epoch Merkle root and keyed chain commitment so independent third-party verifiers holding only the gateway's Ed25519 public key can verify execution provenance without `AuditLog` read access.

---

## 2. Normative Requirements (`REC-001`..`REC-010`)

- **REC-001 (W3C VC v2.0 Envelope & Proof Suite).** An Execution Receipt MUST be serialized as a W3C Verifiable Credential v2.0 JSON-LD object with `@context` pinning `https://www.w3.org/ns/credentials/v2` and the immutable GAP receipt/PROV-O context (`https://gap.protocol/ns/receipt/v1`, `http://www.w3.org/ns/prov#`), `type: ["VerifiableCredential", "GapExecutionReceipt"]`, `id` (`urn:uuid:<UUIDv7>`), `issuer` (gateway DID/URI matching the `key_id` namespace of `SEC-091`), `validFrom` (RFC 3339 UTC timestamp), `credentialSubject`, and `proof` (`DataIntegrityProof` with `cryptosuite: "eddsa-jcs-2022"`, `proofPurpose: "assertionMethod"`, `verificationMethod` referencing `key_id`, `created`, and multibase/base64url `proofValue`).
- **REC-002 (Canonical Signing Input).** Signing and verification MUST conform strictly to the W3C Data Integrity `eddsa-jcs-2022` specification (`sha2`, `ed25519-dalek` / Ed25519), canonicalizing both `proofOptions` (`{type, cryptosuite, verificationMethod, proofPurpose, created}`) and `unsecuredDocument` (credential without `proof`) via RFC 8785 JCS (`spec/00-conventions.md` §7) and signing the exact 64-byte message `SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))`. No custom prefix (such as `"gap.receipt.vc.v1:"`) is prepended to the Ed25519 signing input, ensuring both `gap receipt verify` and unmodified third-party W3C VC v2.0 `eddsa-jcs-2022` verifiers validate the identical signature bytes.
- **REC-003 (Cryptographic Binding Tuple in `credentialSubject`).** Every finalized `GapExecutionReceipt` MUST bind the following immutable execution facts. All BLAKE3-256 digests in `credentialSubject` (and `anchorProof`) MUST be encoded uniformly as unprefixed 64-character lowercase hexadecimal (`^[0-9a-f]{64}$`). All `u64` fields (`snapshotGeneration`, `policyVersionU64`, `auditSeq`, `epochStartSeq`, `headSeq`) MUST be encoded as **canonical base-10 decimal strings** in JSON-LD so neither `gap_sec::authn::json::JsonValue` (which represents integers `> i64::MAX` as `f64`, rounding ~50% of BLAKE3 `policy_version_u64` values) nor ECMAScript/JS JCS verifiers (precision limit `2^53 - 1`) corrupt JCS signatures:
  1. **Request & Snapshot Identity (`INV-01`):** `requestId`, `snapshotGeneration` (base-10 string of `Snapshot.generation`), `branchSetHash` (64-char BLAKE3 hex of `Snapshot.branch_set_hash`), and `planHash` (`RUN-013`, 64-char BLAKE3 hex of the compiled `Plan` or `PipelinePlan`).
  2. **Per-Branch & Operation Pinning (`INV-08`, `SEC-082`, `NGC-011`):** `branches[]` ordered deterministically by `(branchId, operationId)` — each entry carrying `{ branchUid, branchId, trustTier, specHash, pinnedDescHash, operationId, operationDescHash }` (all hashes 64-char lowercase BLAKE3 hex). Multi-branch joins and `spec/12-pipeline.md` (`FLOW-*`) pipelines record one entry per touched `(branch, operation)` pair.
  3. **Deterministic Policy & Approval Binding (`INV-04`, `SEC-020`, `TM-22`):** `policyVersionHex` (primary canonical policy binding: full 64-char lowercase BLAKE3 digest from `CompiledPolicySet`), `policyVersionU64` (canonical base-10 string of `Snapshot.policy_version`), `decision` (`"ALLOW"` | `"PARTIAL_ALLOW"` | `"DENY"`), `actorChain` (`SEC-012` outermost-first opaque/pseudonymized non-PII principal IDs, never raw bearer tokens or raw email addresses), and optional `approvalProofRef` (`{ approvalId, decidedBy, decidedAt, approvalSignatureHash }` referencing `NGC-032` / `RUN-071` when an approval gate executed).
  4. **Payload Digests (`INV-15`, `SEC-110`):** `argsHash` (`canonical_args_hash` 64-char BLAKE3 hex over operation name + RFC 8785 JCS arguments) and `resultHash` (64-char BLAKE3 hex over RFC 8785 JCS `{ data, errors }` response). Raw arguments, raw response data, `@pii` values, and credentials MUST NOT appear.
  5. **Audit Chain & Anchor Membership (`SEC-090`, `SEC-091`, `TM-17`):** `auditChainCommitment` (64-char BLAKE3 hex `blake3(tenant_salt || chain_storage_key)` when `pseudonymous_chain_id = true` per `REC-008`, or explicit `chain_id` when internal/non-pseudonymous), `auditSeq` (canonical base-10 string), `auditPrevHash` (64-char hex), `auditRecordHash` (64-char hex), and optional `anchorProof` (`REC-004`).
- **REC-004 (Offline Anchor Inclusion Proof via `v1.1` `AuditAnchor` v2).** In `1.0`, `AuditAnchor` signs only 5 fields (`anchored_at`, `chain_id`, `head_hash_hex`, `head_seq`, `key_id`) under `"gap.audit.anchor.v1:"`, where `head_hash_hex` is the sequential linear hash-chain tip rather than a Merkle root. A Merkle inclusion path therefore CANNOT verify against `1.0` `anchor.head_hash_hex`. To enable verifiable offline `anchorProof`s without `AuditLog` access, `v1.1` defines an additive **`AuditAnchor` v2** checkpoint format (`anchorFormat: "gap.audit.anchor.v2"`):
  - **Signed `AuditAnchor` v2 payload:** Domain-separated `"gap.audit.anchor.v2:" + JCS(anchorPayload)` signing `{ anchored_at, chain_commitment, chain_id, epoch_merkle_root_hex, epoch_start_seq, head_hash_hex, head_seq, key_id }`, where:
    - `epoch_start_seq` (`prev_anchor_seq + 1`) and `head_seq` are canonical base-10 strings in JCS;
    - `epoch_merkle_root_hex` is the 64-char lowercase BLAKE3 Merkle tree root over leaf hashes `auditRecordHash_i` for `i in [epoch_start_seq ..= head_seq]`;
    - `chain_commitment` is the 64-char lowercase BLAKE3 hex `blake3(tenant_salt || chain_storage_key)` and `chain_id` is omitted/`null` when externalized under `receipt.pseudonymous_chain_id = true` (or populated when `pseudonymous_chain_id = false`).
  - **Structured `anchorProof` object:** Carries `anchorFormat: "gap.audit.anchor.v2"`, `anchor` (all signed `AuditAnchor` v2 fields + `anchorSignatureB64`), and `inclusion` (`{ leafIndex, siblingHashes[] }` of 64-char BLAKE3 hex nodes for `auditSeq` within `[epochStartSeq ..= headSeq]`).
  - **Verification property:** A third-party verifier checks (a) the VC `eddsa-jcs-2022` signature, (b) the `AuditAnchor` v2 Ed25519 signature (`gap.audit.anchor.v2:` + JCS) matching `auditChainCommitment`, and (c) the `O(log W)` BLAKE3 Merkle path from `auditRecordHash` at `leafIndex` to the signed `anchor.epochMerkleRootHex` (and `epochStartSeq <= auditSeq <= headSeq`), proving non-truncation and chain membership in `O(log W)` space without reading any other tenant or gateway audit records (`TM-17`).
- **REC-005 (Zero Secrets, Zero `@pii`, Zero Cedar Rule Oracle).** Receipts MUST pass through the gateway redaction guard (`SEC-041`, `INV-15`):
  - No bearer tokens, vault secrets, or endpoint userinfo (`SEC-011`, `SEC-040`).
  - No plaintext arguments or response bodies (`SEC-110`, `SEC-111`).
  - **Non-PII `actorChain` (`INV-15`, `SEC-111`):** Externalized receipts MUST hash or pseudonymize human subject identifiers in `actorChain` (e.g., `"human:sha256:<64-hex>"` or opaque surrogate `"human:usr_<ulid>"`), never emitting plaintext email addresses, names, or purgeable PII.
  - **Strict `SEC-023` compliance:** `EvalDecision.determining_policies` (Cedar policy/rule IDs) MUST NEVER be included in client-facing receipts (only `policyVersionHex`, `policyVersionU64`, and `decision`). Determining policy IDs remain strictly inside `AuditLog` (`SEC-024`).
- **REC-006 (Opt-In Feature Negotiation & Delivery Surfaces).**
  - **GraphQL (`/graphql`) & MCP (`/mcp`):** Clients opt in via `extensions.gap.features: ["executionReceipt"]` (`spec/00-conventions.md` §9) or `"executionReceipt"` in `extensions.gap.requires` (returns `GAP_UNSUPPORTED_FEATURE` if receipts are disabled by server config). When produced, the VC JSON object is returned at `response.extensions.gap.receipt` (and echoed inside MCP `structuredContent.extensions.gap.receipt` per `CMP-004`).
  - **Durable Tasks (`ADR-016`):** For `gap.submitTask` / `runPipeline` (`spec/12-pipeline.md`), each completed task or step MAY attach a `Task` `Artifact` with `mediaType: "application/vc+ld+json"` (`name: "execution-receipt.vc.json"`, `sha256: <hex>`) stored alongside task outputs (`RUN-086`).
  - **AG-UI (`ADR-027`):** `RUN_FINISHED` metadata or custom artifact payload references the receipt URI/digest without embedding secrets (`CMP-028`).
- **REC-007 (Non-Blocking Read Path & Audit Sequencing Mode — `INV-02`, `SEC-090`).**
  - `SEC-090` classifies mutations, approvals, admin, policy, ingestion-activation, and anchoring as `Privileged` (synchronous durable flush) and standard reads/discovery as `Standard` (batched `<= 100 ms`).
  - `M8` MUST NOT run `sync_read_receipts = true` over a mutex shared with standard read traffic (`SqliteAuditLog` holds `std::sync::Mutex` over `conn` and `pending_standard` across `tx.commit()` `fsync`):
    1. **Privileged / Mutating executions:** Flush synchronously to `AuditLog` (`SEC-090`), returning `(auditSeq, auditPrevHash, auditRecordHash)` before the finalized `GapExecutionReceipt` VC is signed and returned inline in `extensions.gap.receipt`.
    2. **Standard read executions opting into `executionReceipt` (`BATCHED_ASYNC` default vs isolated `sync_read_receipts`):**
       - **`BATCHED_ASYNC` (default):** Standard reads append to the bounded `<= 100 ms` batch (`SEC-090`) and immediately return a provisional `PendingReceipt` envelope in `extensions.gap.receipt` (`{ receiptStatus: "PENDING", receiptId, requestId, planHash, pendingAnchorUri, taskId? }`) rather than an incomplete `GapExecutionReceipt` VC lacking `auditSeq`/`auditRecordHash`. Once the `<= 100 ms` batch commits `(auditSeq, auditPrevHash, auditRecordHash)`, the finalized `GapExecutionReceipt` VC (satisfying all of `REC-003`) is signed and published as a `Task.artifacts` entry (`RUN-086`) or retrievable at `pendingAnchorUri`.
       - **Opt-in `audit.sync_read_receipts = true`:** To prevent `SqliteAuditLog` `Mutex`/`fsync` stalls on non-receipt traffic (`INV-02`), audited read receipts MUST be isolated onto a dedicated bounded MPSC writer task / dedicated audit-writer connection pool (`ARC-010`) so non-receipt standard reads never block on `fsync` and no `Mutex` guard is ever held across `.await`.
    3. Signing (Ed25519) is pure CPU over the already-assembled digests, holding zero locks across `.await`.
- **REC-008 (Tenant Isolation & Privacy Commitment — `INV-09`, `INV-19`).** Tenant audit chains are strictly separated (`AuditChain::Tenant(TenantScope)`). When `audit.pseudonymous_chain_id = true` (default for external third-party receipts), `auditChainCommitment = blake3(tenant_salt || chain_storage_key)` identifies the chain in `credentialSubject`, and externalized `AuditAnchor` v2 checkpoints MUST sign `chain_commitment` with `chain_id` omitted/`null` rather than plaintext `"tenant:<id>"` — allowing third parties to verify `anchorSignatureB64` deterministically without learning `TenantId` or cross-tenant sequence rates (`TM-09`). When `pseudonymous_chain_id = false` (internal/same-tenant audit mode), `AuditAnchor` v2 carries both `chain_id` and `chain_commitment`.
- **REC-009 (Pipeline & Vector Composition).** When a receipt is emitted for a `spec/12-pipeline.md` pipeline (`gap.pipeline` / `runPipeline` / `submitTask`) or a `spec/11-vector.md` `gap-ngc-vector` call, `branches[]` enumerates every touched `(branchUid, operationId, specHash, pinnedDescHash, operationDescHash)` in deterministic plan order (`RUN-013`), and `taintSummary` records deterministic Rule-of-Two summary flags (`{ untrustedInput: bool, sensitiveAccess: bool, sideEffect: bool }`) without leaking raw retrieved chunks or `@pii`.
- **REC-010 (Offline Verification CLI).** `gap receipt verify <receipt.json> --pubkey <pem|jwk> [--anchor <anchor.json>] [--require-anchor] [--expected-spec-hash <hex>] [--expected-policy-version <hex>]` and `gap receipt pubkey export` in `gap-cli` (`L6`), backed by pure deterministic verification functions in `gap-sec` (`L1`), perform: (1) JSON schema & `@context`/`type` validation (including canonical base-10 string validation for `u64` fields and 64-char hex digest validation), (2) RFC 8785 JCS + strict W3C `eddsa-jcs-2022` Ed25519 signature check, (3) optional `AuditAnchor` v2 Ed25519 signature (`gap.audit.anchor.v2:`) + `chain_commitment` match + `O(log W)` BLAKE3 Merkle inclusion path verification against `epochMerkleRootHex`, and (4) optional `--expected-spec-hash` / `--expected-policy-version` assertion, returning exit code `0` on valid and non-zero typed exit codes on tamper/mismatch.
- **REC-011 (Post-Quantum `ML-DSA-65` & Hybrid W3C VC v2.0 Proofs — `ADR-041`).** Execution Receipts MUST support FIPS 204 Data Integrity proof suite `mldsa65-jcs-2026` (signing the exact 64-byte `SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))` digest with `ML-DSA-65`) as well as W3C VC v2.0 multi-proof hybrid envelopes (`proof: [eddsa-jcs-2022, mldsa65-jcs-2026]`) so classical and post-quantum verifiers can validate both signatures independently offline via `gap receipt verify --pqc-pubkey <path> [--require-pqc]`.

---

## 3. Illustrative `GapExecutionReceipt` JSON-LD Payload (Informative)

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

## 4. Security & Operational Rules

| Threat Vector | Receipt Mitigation | Threat Model Ref |
|---|---|---|
| **Rug pull** (post-approval description/behavior change) | Receipt cryptographically binds `specHash`, `pinnedDescHash`, and `operationDescHash` from the pinned `Snapshot` (`INV-08`); third-party verifiers detect if an unexpected or drifted spec was executed. | `TM-02` |
| **Unapproved mutation / Approval replay** | Receipt includes `approvalProofRef` bound to `(operation, argsHash, idempotency_key)` and `policyVersionHex` (`RUN-071`, `NGC-032`). | `TM-15` / `TM-16` |
| **Audit tampering / chain truncation** | `anchorProof` binds `auditSeq` and `auditRecordHash` via a BLAKE3 Merkle inclusion proof to `epochMerkleRootHex` inside an Ed25519-signed `AuditAnchor` v2 (`SEC-091`, `SEC-092`). | `TM-17` |
| **Secret / `@pii` / rule-oracle leakage in receipts** | Hash-only `argsHash`/`resultHash` encoding, pseudonymized `actorChain`, `SEC-041` filtering, and `SEC-023` prohibition on exporting Cedar `determining_policies` IDs. | `TM-18` |
| **Stale policy execution** | Every receipt pins exact `policyVersionHex` (`CompiledPolicySet` BLAKE3) and canonical string `policyVersionU64`. | `TM-22` |
| **Cross-tenant leakage** | Per-tenant audit chains (`INV-09`), salted `auditChainCommitment` signed by `AuditAnchor` v2 (omitting plaintext `chain_id` when externalized), and strictly per-chain Merkle epoch accumulators. | `TM-09` |

**Operational key-rotation rule:** Gateway signing keys (`key_id`) MUST support key rotation with overlapping public-key metadata (`/.well-known/jwks.json` or `gap receipt pubkey export`), MUST sign `GapExecutionReceipt` strictly via W3C `eddsa-jcs-2022` (whose JSON-LD `@context` + `type` structural binding prevents cross-protocol confusion), and MUST NEVER reuse the `AuditAnchor` domain separators (`"gap.audit.anchor.v1:"` / `"gap.audit.anchor.v2:"`) or `ApprovalProof` domain separator (`"gap-approval-v1"`).

---

## 5. Verification & Non-Goals

Per `ADR-021`, performance numbers are Gates/Targets until benchmarked (`VER-030`):
1. **Cryptographic & Interop Conformance (`VER-010`):** Deterministic `eddsa-jcs-2022` vector tests in `gap-sec` and `gap receipt verify` tests covering tamper detection, `u64 > i64::MAX` `policyVersionU64` JCS round-trips, forged signatures, truncated Merkle paths, and `pseudonymous_chain_id = true` verification without `TenantId`.
2. **Privacy & Oracle Tests (`INV-15`, `SEC-023`, `SEC-111`):** Canary-secret and `@pii` injection tests plus assertions that `determining_policies` IDs never appear in client-facing receipt JSON.
3. **Cross-Tenant & Non-Blocking Hot Path Gates (`INV-02`, `INV-09`, `VER-030`, `VER-032`):** Property test confirming Merkle inclusion sibling hashes never depend on or leak another tenant's records; zero p99 latency regression when `executionReceipt` is not requested.

**Explicit non-goals:** Zero-knowledge proofs (ZK-SNARKs) / selective disclosure (BBS+ / SD-JWT), external blockchain/RFC 3161 core ledger requirements (`SEC-091` S3/syslog/file sinks remain primary), and mandatory receipts on unrequested read traffic (`REC-006`, `REC-007`).
