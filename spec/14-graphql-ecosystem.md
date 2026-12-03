# GAP Specification — 14 GraphQL Ecosystem v2, Federation v2, Prisma PSL & Subscriptions

Normative IDs `GQLX-*`. Rationale: ADR-037, ADR-033, ADR-035, SEC-011, RUN-051, INV-12.

## 1. Upstream GraphQL Authentication & Claims Minting
- **GQLX-001** Upstream GraphQL adapters MUST support `GraphqlAuthStrategy` modes `Static` (header/bearer secret from `Vault`), `HasuraClaims` (gateway-minted short-lived JWT `<= 60 s` signed via `EdDSA` or `HS256` using `gap-sec` cryptographic primitives and scoped `Vault` key material, embedding `https://hasura.io/jwt/claims` with `x-hasura-default-role` and `x-hasura-user-id` / `x-hasura-tenant-id`), and `TokenExchange` (`RFC 8693` OAuth 2.0 exchange over `gap-net`), and MUST NEVER forward an inbound caller's raw bearer token (`SEC-011`, `TM-07`).
- **GQLX-002** `GraphqlAuthStrategy` validation MUST reject invalid TTL configurations (`ttl_secs == 0` or `ttl_secs > 60`), empty required secret references, or non-loopback plain-HTTP token-exchange endpoints (`ADR-033`), and MUST register minted keys/tokens with the gateway `Redactor` (`SEC-041`).

## 2. Federation v2 Subgraph Discovery, `_in` Batching & Outbound SSE Subscriptions
- **GQLX-003** When full GraphQL introspection is unavailable or Apollo Federation v2 subgraph discovery is configured, `gap-ngc-graphql` MUST support probing `{ _service { sdl } }` over `gap-net`, parsing Federation v2 directives (`@key`, `@shareable`, `@external`, `@provides`, `@requires`, `@override`, `@inaccessible`, `@tag`), and populating join keys and `EntityBatchMapping` descriptors without dropping `@pii` or `@sideEffect` annotations.
- **GQLX-004** `BatchStrategy::HasuraInFilter` in `gap-ngc-graphql` MUST batch join-key lookups into `{ <arg>: { _in: [...] } }` filter variables bounded by configured batch size and stream results strictly through `SlotRows` and `ForeachRun::into_bounded_query_stream` (`NGC-020`, `NGC-027`, `ADR-035`, `INV-18`).
- **GQLX-005** Outbound `Connector::subscribe` in `gap-ngc-graphql` MUST connect via `gap_net::HttpClient::send_streaming` using `graphql-sse` (`Accept: text/event-stream`), enforce `ADR-033` egress policy and bounded SSE event/frame sizes, parse `next` / `complete` / `error` frames cleanly, and abort the underlying stream on subscriber drop (`INV-12`).

## 3. Federation v2 Ingest, Apollo Supergraph SDL & Prisma PSL Extraction
- **GQLX-006** `gap-ingest` GraphQL SDL extraction MUST parse Apollo Federation v2 directives (`@key`, `@shareable`, `@external`, `@provides`, `@requires`, `@override`, `@inaccessible`, `@tag`, `@link`), derive candidate joins from `@key(fields: ...)` declarations (`GQL-031`), and preserve fail-closed hiding for `@inaccessible` elements (`GQL-062`).
- **GQLX-007** `import_apollo_supergraph_sdl` in `gap-ingest` MUST parse Apollo Supergraph SDL (`@join__graph`, `@join__type`, `@join__field`), emit per-subgraph branch proposals plus cross-subgraph `CandidateJoin` proposals cleanly, and return typed errors for malformed supergraph SDL (`ING-010`, `ING-012`).
- **GQLX-008** `PrismaSchemaExtractor` in `gap-ingest` MUST parse Prisma Schema Language (`schema.prisma`: `datasource`, `enum`, `model`, `@id`, `@unique`, `@default`, `@relation`, `@@map`, `@@unique`) in safe Rust (`#![forbid(unsafe_code)]`) with zero new crates, emit `SqlConfig` table definitions and FK `CandidateJoin` proposals, and expose `gap ingest prisma --schema <path>` in `gap-cli`.

## 4. Hardened Branch `Subscription` Streaming
- **GQLX-009** Branch `OperationType::Subscription` execution MUST route subscribed root fields to `Connector::subscribe`, evaluate Cedar authorization (`Discover` and `Execute`) per incoming event before forwarding, mask `@pii`-annotated fields, and mark branch-originating events with `<gap:untrusted>` taint metadata (`SEC-050`, `TM-02`).
- **GQLX-010** Branch `Subscription` streaming MUST buffer events through a bounded channel of capacity `64` (`RUN-051`) and attach an `INV-12` drop-guard that immediately cancels the upstream connector subscription when the client stream closes, cancels, or hits authorization denial.
