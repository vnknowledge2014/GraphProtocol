"""English documentation pages 8..13 (Agent Hosts, HTTP/3 + S1, Zero-Trust, Interactive Lab, CLI/Ops, Reference)."""
from __future__ import annotations

from .diagrams import svg_facade_flow
from .nav import link_to_asset, link_to_page
from .render import callout, code_block, data_table, esc, metric_bar_chart


def _ctx(slug: str):
    u = lambda target: link_to_page(slug, target, "en")
    a = lambda asset: link_to_asset(slug, "en", asset)
    return u, a


def build_en_part2() -> dict[str, dict]:
    pages: dict[str, dict] = {}

    # 8. FACADES AND HOSTS
    u, _ = _ctx("facades-and-hosts")
    pages["facades-and-hosts"] = {
        "lead": (
            "One running GAP gateway simultaneously serves three open AI interoperability protocols—MCP 2026-07-28, Agent2Agent (A2A v1.0), and AG-UI v1.0 SSE—without asking existing host clients to rewrite their protocol stacks."
        ),
        "learn_bullets": [
            "How all 5 static MCP meta-tools map onto progressive GAP-QL discovery and guarded mutations.",
            "Expose an A2A Agent Card with durable SQLite task leases and cycle detection (`INV-20`).",
            "Stream structured AG-UI `v1.0` events and Cedar human-in-the-loop approval interrupts over SSE.",
        ],
        "sections": [
            {
                "id": "three-axis-flow",
                "h2": "Three-Axis Interoperability Stack",
                "subheadings": [],
                "html": svg_facade_flow("en")
                + """<p>Think of GAP's facades as compatibility translators in front of one core engine: vertical tool hosts speak MCP, peer agent networks speak A2A, and browser/copilots speak AG-UI—all sharing the exact same immutable snapshot and Cedar policy checks.</p>""",
            },
            {
                "id": "mcp-facade",
                "h2": "Vertical Tool Facade: MCP 2026-07-28 (`651` Tokens)",
                "subheadings": [],
                "html": data_table(
                    "Five static MCP meta-tools exposed by adapters/gap-mcp",
                    ["Tool Name", "Behavior", "Policy / Safety Effect"],
                    [
                        ["<code>gap_search</code>", "Hybrid BM25 + HNSW search across active branches (<code>L1</code>).", "Pre-filtered by Cedar visibility bitset (<code>INV-05</code>)."],
                        ["<code>gap_describe</code>", "Branch overview (<code>L0</code>) or exact SDL type hydration (<code>L2</code>).", "Serves only approved <code>desc_hash</code> text (<code>INV-08</code>)."],
                        ["<code>gap_query</code>", "Executes read-only batched <code>GAP-QL</code> queries.", "Enforces read-only annotation + PlanCache <code>TenantId</code> key."],
                        ["<code>gap_mutate</code>", "Executes state-changing mutations.", "Requires <code>@sideEffect</code> + Cedar two-person approval when irreversible."],
                        ["<code>gap_task</code>", "Submits, polls, or cancels long-running A2A tasks.", "Persists FSM transitions in SQLite before emission (<code>INV-13</code>)."],
                    ],
                )
                + """<p>Configure Claude Desktop, Cursor, Codex, or Antigravity via stdio (<code>gap serve --stdio</code>), call Streamable HTTP (<code>POST /mcp</code>) directly, or load the portable <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> skill at <code>skills/gap-protocol/</code>:</p>"""
                + code_block(
                    '{\n  "mcpServers": {\n    "gap-gateway": {\n      "command": "/usr/local/bin/gap",\n      "args": ["serve", "--config", "/etc/gap/gap.toml", "--stdio"]\n    }\n  }\n}',
                    "json",
                    "host-mcp-stdio",
                    "en",
                    title="mcp_servers.json — Stdio Client Config",
                )
                + code_block(
                    'curl -sS -X POST http://127.0.0.1:8080/mcp \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: application/json, text/event-stream" \\\n  -H "MCP-Protocol-Version: 2026-07-28" \\\n  -H "Mcp-Method: tools/call" \\\n  -H "Mcp-Name: gap_query" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"gap_query","arguments":{"query":"{ customer(id: 2) { id name } customer_notes(customer_id: 2) }"}}}\'',
                    "terminal",
                    "host-mcp-http",
                    "en",
                    title="Terminal — Live HTTP MCP 2026-07-28 Call",
                ),
            },
            {
                "id": "a2a-and-agui",
                "h2": "Horizontal A2A v1.0 & Frontend AG-UI v1.0",
                "subheadings": [],
                "html": """<ul>
  <li><strong>A2A v1.0 Task Binding (<code>adapters/gap-a2a</code>):</strong> Builds durable 8-state asynchronous task lifecycles backed by SQLite leases with monotonic hop counters that fail closed on delegation loops (<code>GAP_LOOP_DETECTED</code>, <code>INV-20</code>).</li>
  <li><strong>AG-UI v1.0 Event Streaming (<code>adapters/gap-agui</code>):</strong> Exposes <code>POST /ag-ui</code> SSE streaming typed events (<code>RUN_STARTED</code>, <code>STEP_STARTED</code>, <code>TOOL_CALL_*</code>, <code>STATE_SNAPSHOT</code>, <code>RUN_FINISHED</code>). When Cedar requires human confirmation on an <code>IRREVERSIBLE</code> mutation, AG-UI pauses via a native <code>RUN_FINISHED</code> interrupt and resumes cleanly after approval.</li>
</ul>"""
                + code_block(
                    'curl -sS -N -X POST http://127.0.0.1:8080/ag-ui \\\n  -H "Content-Type: application/json" \\\n  -H "Accept: text/event-stream" \\\n  -H "Authorization: Bearer gap_dev_skeleton_key_01" \\\n  -d \'{"threadId":"demo-1","runId":"r-1","messages":[],"forwardedProps":{"graphql":{"query":"{ customer(id: 1) { id name tier } customer_notes(customer_id: 1) }"}}}\'',
                    "terminal",
                    "host-agui-curl",
                    "en",
                    title="Terminal — Stream AG-UI v1.0 SSE",
                )
                + code_block(
                    'data: {"type":"RUN_STARTED","threadId":"demo-1","runId":"r-1","metadata":{"generation":1,"tenant":"default"}}\ndata: {"type":"TOOL_CALL_RESULT","toolCallName":"gap_query",...}\ndata: {"type":"STATE_SNAPSHOT","snapshot":{"generation":1,"lastData":{"customer":{"id":1,"name":"Ada Lovelace","tier":"vip"},...}}}\ndata: {"type":"RUN_FINISHED","outcome":{"type":"success"}}',
                    "text",
                    "host-agui-out",
                    "en",
                    title="Expected SSE Event Stream",
                ),
            },
        ],
        "markdown": """# MCP, A2A & AG-UI Facades

GAP simultaneously exposes:
1. **MCP `2026-07-28` (`gap-mcp`):** 5 static tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) at 651 tokens over HTTP or `--stdio`.
2. **A2A `v1.0` (`gap-a2a`):** 8-state AgentCard & durable SQLite task leases (`INV-13`), plus cycle prevention (`INV-20`).
3. **AG-UI `v1.0` (`gap-agui`):** `POST /ag-ui` SSE streams, compact `StateDelta`, human-in-the-loop interrupts, and escaped `<gap:untrusted>` envelopes.
""",
    }

    # 9. ROUTERS & HTTP/3
    u, _ = _ctx("routers-and-http3")
    pages["routers-and-http3"] = {
        "lead": (
            "GAP decouples optional System-1 neural decision models (`@receptron/laya`, TypeSafe `Jev`, Google `gemini-decision-1` — 0-output-token routing classifiers, NOT generative LLM chat gateways) from the deterministic runtime, and delivers dual-stack HTTP/2 + native HTTP/3 over QUIC with pure-Rust `X25519MLKEM768` post-quantum TLS 1.3 and `0-RTT` disabled."
        ),
        "learn_bullets": [
            "Why GAP ships in `BASELINE_FALLBACK` routing mode rather than uncalibrated neural weights (`G-S1`).",
            "Configure optional `[router]` decision providers with egress allowlists and secret redaction.",
            "Enable native HTTP/3 QUIC (`RFC 9114`) with fail-closed `prod` TLS verification.",
        ],
        "sections": [
            {
                "id": "baseline-vs-s1",
                "h2": "System-1 Decision Routing & Gate `G-S1`",
                "subheadings": [],
                "html": """<p>Small neural routers only help if they beat fast lexical+structural ranking cleanly. Evaluated via <code>routebench</code> on held-out and debiased splits (<code>docs/decisions/G-S1.md</code>):</p>"""
                + data_table(
                    "RouteBench Measured Accuracy and Latency (G-S1)",
                    ["Router Implementation", "Held-Out / Test Top-1", "Debiased Top-1", "p95 Latency", "Default Shipping Mode"],
                    [
                        ["<strong>Baseline (BM25 + Structural)</strong>", "<strong>97.22% / 95.24%</strong>", "Measured baseline", "<strong>0.887 ms</strong>", "<strong>Enabled (Default)</strong>"],
                        ["<code>laya-candle:f32</code> (zero-shot)", "Below G-S1 gate", "14.29%", "73.85 ms", "Opt-in via <code>[router]</code> (<code>INV-17</code>)"],
                    ],
                )
                + callout(
                    "important",
                    "INV-17 Fail-Open Safety & Why gap-s1 Has No Chat/Streaming LLM Adapters",
                    f"<p>If any configured external System-1 provider (<code>@receptron/laya</code>, TypeSafe <code>jev</code> <code>/v1/systemone</code>, or Google <code>gemini_decision_1</code>) or discovery embedding provider (<a href=\"{esc(u('install-and-rust-sdk'))}#universal-embeddings\"><code>[embeddings]</code></a>, <code>ADR-045</code>, <code>RTE-007</code>..<code>RTE-009</code>) times out, returns invalid output, or mismatches the pinned snapshot model, discovery degrades cleanly to deterministic BM25 / baseline routing with <code>GAP_DISCOVERY_DEGRADED</code> while authorization remains untouched. Per <code>spec/01-architecture.md</code> (&sect;1 Non-goals: <em>&ldquo;not an LLM gateway or agent loop&rdquo;</em>), <code>ADR-028</code>, and <code>ADR-042</code>, <code>gap-s1</code> intentionally omits OpenAI/Anthropic/Ollama generative chat/completion/streaming adapters and raw LLM API keys; agents run their reasoning loop externally, while optional schema enrichment (<a href=\"{esc(u('install-and-rust-sdk'))}#control-plane-llm-enricher\"><code>[ingest.enricher]</code></a>) stays strictly inside the ingestion control plane (<code>gap-ingest</code> / <code>gap-server</code> / <code>gap-cli</code>) and never touches execution.</p>",
                )
                + code_block(
                    '[router]\n# disabled | laya_candle | laya_ort | http_sidecar | receptron_laya | jev | gemini_decision_1\nprovider = "gemini_decision_1"\nendpoint = "https://generativelanguage.googleapis.com"\nmodel = "gemini-decision-1"\napi_key_secret = "env://GEMINI_API_KEY"\ntimeout_ms = 400',
                    "toml",
                    "rt-s1-toml",
                    "en",
                    title="gap.toml — Optional [router] Config",
                ),
            },
            {
                "id": "http3-dual-stack",
                "h2": "Dual-Stack HTTP/2 + HTTP/3 over QUIC (`OPS-005`, `ADR-026`)",
                "subheadings": [],
                "html": """<p>Configured cleanly in <code>gap.toml</code>, <code>gap-transport</code> serves HTTPS/TCP (<code>HTTP/1.1</code> + <code>HTTP/2</code> with <code>Alt-Svc: h3=":8443"; ma=86400</code>) and UDP QUIC (<code>quinn</code> + <code>h3</code>, TLS 1.3 ALPN <code>h3</code>) on the same runtime:</p>"""
                + code_block(
                    'profile = "prod"\n\n[server]\nlisten = "0.0.0.0:8443"\nhttp3_listen = "0.0.0.0:8443"\npqc_tls_mode = "hybrid_preferred" # or "strict_pqc_only"\ntls_cert_secret = "file:///etc/gap/cert.pem"\ntls_key_secret = "file:///etc/gap/key.pem"',
                    "toml",
                    "rt-h3-toml",
                    "en",
                    title="gap.toml — Dual-Stack HTTP/2 + HTTP/3 with PQC X25519MLKEM768",
                )
                + """<ul>
  <li><strong>Replay Immunity:</strong> <code>max_early_data_size = 0</code> disables QUIC TLS 1.3 <code>0-RTT</code> early data everywhere so replayed packets can never trigger mutations twice.</li>
  <li><strong>Fail-Closed <code>prod</code> Guard:</strong> Booting with <code>profile = "prod"</code> and <code>http3_listen</code> without explicit <code>tls_cert_secret</code> / <code>tls_key_secret</code> refuses to start; under <code>profile = "dev"</code>, omitting TLS secrets generates an ephemeral self-signed TLS 1.3 certificate automatically.</li>
  <li><strong>Measured Local Benchmark:</strong> <strong>5,013.1 req/s</strong> over multiplexed QUIC (<strong>1.626 ms</strong> p50 / <strong>2.364 ms</strong> p95 / <code>0</code> errors) alongside <strong>1,063.6 req/s</strong> TCP HTTP/1.1+2 (<code>11.544 ms</code> p95).</li>
</ul>"""
                + metric_bar_chart(
                    "transport-throughput",
                    "Dual-Stack Transport Throughput (HTTP/3 QUIC vs TCP HTTP/1.1+2)",
                    "Measured against the compiled release binary (bench/results/ga_local/report.json)",
                    [
                        ("<code>HTTP/3 QUIC (h3, 0-RTT off)</code>", 5013.1, "5,013.1 req/s (2.364 ms p95)", "ok"),
                        ("TCP HTTP/1.1 + HTTP/2", 1063.6, "1,063.6 req/s (11.544 ms p95)", "accent"),
                    ],
                    5013.1,
                    "en",
                )
                + data_table(
                    "Dual-stack local load test summary (bench/results/ga_local/report.json)",
                    ["Protocol Transport", "Sustained Throughput", "p50 / p95 Latency", "Errors / 0-RTT Policy"],
                    [
                        ["<strong>UDP HTTP/3 QUIC (<code>h3</code>)</strong>", "<strong>5,013.1 req/s</strong>", "1.626 ms / <strong>2.364 ms</strong>", "0 errors · 0-RTT disabled"],
                        ["<strong>TCP HTTP/1.1 + HTTP/2</strong>", "1,063.6 req/s", "Measured TCP / 11.544 ms", "0 errors · Alt-Svc h3 advertised"],
                    ],
                ),
            },
        ],
        "markdown": """# System-1 Routers & HTTP/3 QUIC

## System-1 vs Baseline (`G-S1`, `INV-17`)
- Baseline lexical+structural router achieves **97.22%** held-out / **95.24%** test top-1 at **0.887 ms** p95 and ships as default.
- Optional `[router]` providers (`laya_candle`, `laya_http`, `jev`, `gemini_decision_1`) fail open to baseline on timeout or error (`INV-17`).

## HTTP/3 QUIC (`OPS-005`, `ADR-026`)
- Dual-stack TCP HTTP/1.1+2 (`Alt-Svc`) + UDP QUIC `h3` via `quinn` + `h3`.
- **0-RTT explicitly disabled** (`max_early_data_size = 0`); `profile = "prod"` enforces explicit TLS secret references.
""",
    }

    # 10. ZERO-TRUST SECURITY
    u, _ = _ctx("zero-trust")
    pages["zero-trust"] = {
        "lead": (
            "GAP treats every external upstream tool description, response payload, and network destination as potentially hostile—enforcing Cedar default-deny policies, desc_hash rug-pull pinning, SSRF egress guards, OS sandboxing, and tamper-evident BLAKE3 audit logs."
        ),
        "learn_bullets": [
            "Classify backends into `T0`, `T1`, and `T2` trust tiers and inspect Cedar two-person mutation policies.",
            "Prevent MCP rug pulls with `DriftMonitor` and prompt smuggling with `<gap:untrusted>` envelopes.",
            "Stop DNS-rebinding / cloud-metadata SSRF (`169.254.169.254`) using `EgressGuard` and enforce DNS-pinned `[embeddings]` (`ING-039`) & `[ingest.enricher]` (`ING-037`) locality.",
        ],
        "sections": [
            {
                "id": "trust-tiers-cedar",
                "h2": "Trust Tiers & Cedar Access Rules (`INV-04`, `INV-11`)",
                "subheadings": [],
                "html": """<p>Every upstream branch sits in an explicit trust tier:</p>
<ul>
  <li><strong><code>T0</code> (Platform Signed):</strong> Verified Ed25519 <code>branch.manifest.json</code> signature rooted in configured organization public keys. Any signature failure immediately demotes the branch to <code>T2</code>.</li>
  <li><strong><code>T1</code> (Admin Approved):</strong> Reviewed upstream APIs pinned by canonical schema digest (<code>spec_hash</code>) and operation description hash (<code>desc_hash</code>).</li>
  <li><strong><code>T2</code> (Untrusted / External):</strong> Sandboxed via OS namespaces (<code>Bubblewrap</code> / <code>nsjail</code> on Linux, <code>Seatbelt</code> on macOS)—failing closed if no OS sandbox is present—and blocked from joining across trust domains (<code>INV-07</code>).</li>
</ul>
<p>Access decisions are pure functions evaluated in Cedar (<code>policies/default.cedar</code>) where <code>forbid</code> always beats <code>permit</code>:</p>"""
                + code_block(
                    '@id("forbid-mutate-irreversible-or-unknown-unapproved")\nforbid (\n    principal,\n    action == Action::"Mutate",\n    resource\n) when {\n    (resource.sideEffect == "IRREVERSIBLE" || resource.sideEffect == "UNKNOWN")\n        && !(context.approved && context.approverIsDifferent)\n};',
                    "cedar",
                    "sec-cedar",
                    "en",
                    title="policies/default.cedar — Two-Person Approval Rule",
                )
                + code_block(
                    "./target/dist/gap policy check --dir policies\n./target/dist/gap audit verify --nightly",
                    "terminal",
                    "sec-cli-verify",
                    "en",
                    title="Terminal — Verify Cedar Policies & BLAKE3 Chain",
                )
                + """<ul>
  <li><strong>Zero model involvement:</strong> No LLM confidence score can relax Cedar enforcement (<code>INV-04</code>), and spoofed MCP annotations like <code>readOnlyHint: true</code> are ignored.</li>
</ul>""",
            },
            {
                "id": "anti-rugpull-ssrf",
                "h2": "Anti-Rug-Pull Pinning, Untrusted Envelopes & SSRF Defense",
                "subheadings": [],
                "html": data_table(
                    "Protocol-level security mechanisms verified in tests/security/",
                    ["Threat Vector", "GAP Control", "Deterministic Failure / Isolation Behavior"],
                    [
                        ["<strong>MCP Tool Rug Pull</strong>", "<code>DriftMonitor</code> (<code>SEC-082</code>, <code>INV-08</code>)", "Recomputes JCS BLAKE3 <code>desc_hash</code>; mismatch freezes branch in <code>BranchStatus::Drift</code> while serving only pinned text."],
                        ["<strong>Indirect Prompt Injection</strong>", "<code>&lt;gap:untrusted&gt;</code> (<code>SEC-080</code>)", "Wraps T1/T2 payloads and HTML-escapes any fake closing tags inside upstream output."],
                        ["<strong>SSRF / DNS Rebinding &amp; SPIFFE</strong>", "<code>gap-net</code> + <code>gap_sec::egress</code> (<code>SEC-075</code>, <code>ADR-033</code>)", "Single declarative IANA + embedded-IPv4 guard, <code>tokio-rustls</code> (<code>ring</code>) + <code>x509-parser</code> in-handshake SPIFFE pin, <code>0/387</code> CI egress violations."],
                        ["<strong>Bearer / Secret Leaks</strong>", "Bounded <code>SEC-041</code> Redactor + <code>0600</code> Vault (<code>ADR-034</code>)", "Linear-time idempotent redactor wired into tracing logs, OTel traces, errors, metrics, Enricher inputs, and fixed-point <code>REC-005</code> receipts; strict <code>0600</code> secret reads."],
                        ["<strong>GraphQL Schema Harvesting (Caido MCP / Batch Probes)</strong>", "<code>GQL-063</code> / <code>GQL-064</code> / <code>SEC-114</code> (<code>ADR-043</code>)", "Strips <em>Did-you-mean</em> and template hints in <code>prod</code> by default, rejects top-level batch JSON arrays (<code>422</code>), and optionally locks <code>__schema</code>/<code>__type</code> to <code>admin:schema</code>."],
                        ["<strong>Embedding Cloud Leakage &amp; Vector-Space Mixing</strong>", "<code>ING-039</code> / <code>RTE-008</code> / <code>RTE-009</code> (<code>ADR-045</code>)", "Ships <code>allow_cloud_embeddings = false</code>, pins DNS via <code>EgressGuard</code> + PQC TLS 1.3, locks canonical <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code>, and degrades to BM25 on outage/mismatch (<code>INV-17</code>)."],
                        ["<strong>Harvest-Now-Decrypt Threats (PQC)</strong>", "<code>FIPS 203</code> / <code>204</code> + No RSA-2048 (<code>SEC-112</code>, <code>SEC-113</code>, <code>ADR-041</code>)", "Pure-Rust <code>X25519MLKEM768</code> (<code>0x11EC</code>) + 256-bit AEADs on TLS 1.3 &amp; HTTP/3 QUIC, <code>ML-DSA-65/87</code> + Hybrid <code>Ed25519+ML-DSA-65</code> JWKs/receipts/anchors, <code>RS256</code> disabled by default, <code>MIN_RSA_MODULUS_BITS = 4096</code>."],
                        ["<strong>Audit Tampering &amp; Offline Proof</strong>", "BLAKE3 Chain + Hybrid W3C VC v2.0 Receipts (<code>INV-14</code>, <code>ADR-029</code>, <code>REC-011</code>)", "Append-only BLAKE3 ledger + <code>eddsa-jcs-2022</code> / <code>mldsa65-jcs-2026</code> receipts &amp; <code>AuditAnchor</code> v2 Merkle proofs verified offline via <code>gap receipt verify --require-pqc</code>."],
                    ],
                ),
            },
            {
                "id": "m8-receipts-hardening",
                "h2": "Portable Execution Receipts & M8/M9 Hardening (`ADR-029`, `ADR-033`..`036`)",
                "subheadings": [],
                "html": """<p>Opt into portable W3C Verifiable Credentials v2.0 (<code>eddsa-jcs-2022</code>) execution receipts via <code>extensions.gap.features: ["executionReceipt"]</code>. Non-blocking <code>BATCHED_ASYNC</code> sequencing runs in <strong>0.035 ms</strong> p50 (<strong>26,674.5 ops/s</strong> at <code>N=200</code>, <code>bench/results/m8/m8_suites.json</code>), and third-party auditors verify receipts offline without <code>AuditLog</code> access:</p>"""
                + code_block(
                    "./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem\n./target/dist/gap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\n./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc --anchor anchor-v2.json\npython3 tools/check_egress.py",
                    "terminal",
                    "sec-m8-receipt-cli",
                    "en",
                    title="Terminal — Offline Hybrid PQC VC v2.0 Receipt Verification & Egress CI Gate",
                )
                + callout(
                    "important",
                    "Bounded M9 Hardening & M12 Security Gates: PASS (ADR-036, ADR-043)",
                    "<p>Independent Round 2 verification (<code>docs/gates/M9-hardening.md</code> &amp; <code>docs/gates/M8-hardening.md</code>) confirmed <strong>0 open CRITICAL</strong>, <strong>0 open HIGH</strong>, and <strong>0 open MEDIUM</strong> findings across all 12 protocols and data/SSE redaction paths (<code>M9-F-01</code>..<code>M9-F-12</code>), audited all <strong>20 parser/state-machine fuzz targets</strong> (<code>60</code> seed files), and M12 (<code>docs/audits/2026-12-06-m12-security-audit.md</code>) adds GraphQL anti-harvesting controls (<code>GQL-063</code>/<code>GQL-064</code>), SHA-pinned CI workflows (<code>SEC-114</code>), and Dependabot/offline vendor reconciliation.</p>",
                ),
            },
            {
                "id": "enricher-security-posture",
                "h2": "Control-Plane LLM Enricher Security (`ING-033`..`ING-038`, `ADR-042`)",
                "subheadings": [],
                "html": """<p>Optional LLM schema enrichment (<code>[ingest.enricher]</code>) runs strictly in the ingestion control plane (<code>gap-ingest</code>, <code>gap-server</code>, <code>gap-cli</code>) with zero coupling to <code>gap-s1</code>, <code>gap-route</code>, <code>gap-plan</code>, or <code>gap-exec</code> (<code>ARC-002</code>, <code>ING-038</code>):</p>
<ul>
  <li><strong>Privacy-by-Default (<code>ING-033</code>):</strong> <code>provider = "null"</code> and <code>allow_cloud_enrichment = false</code> ship by default. Prompts isolate untrusted branch data inside <code>&lt;untrusted_branch_data&gt;...&lt;/untrusted_branch_data&gt;</code>, omit raw defaults/examples/URIs/auth (<code>ING-032</code>), and mask internal hostnames/RFC1918 literals when <code>redact_before_cloud = true</code>.</li>
  <li><strong>DNS-Pinned Locality &amp; Strict <code>local_cidrs</code> (<code>ING-037</code>):</strong> <code>GapNetEnricherTransport</code> pins DNS once via <code>EgressGuard::check_and_pin</code> (<code>max_redirects = 0</code>, bounded body &amp; timeout) and checks <em>every</em> resolved IP before dialing. <code>GapConfig::validate()</code> restricts <code>local_cidrs</code> to loopback/RFC1918/RFC4193/RFC6598 and rejects overlaps with cloud metadata (<code>169.254.169.254/32</code>, <code>169.254.170.2/32</code>, <code>100.100.100.200/32</code>, <code>fd00:ec2::254/128</code>), link-local, unspecified, multicast, or public ranges.</li>
  <li><strong>Mandatory Cloud <code>https://</code> + PQC TLS 1.3 (<code>ING-037</code>, <code>SEC-112</code>):</strong> Cloud endpoints MUST use <code>https://</code> via <code>gap-net</code> TLS 1.3 (<code>pqc_tls_mode = "hybrid_preferred" | "hybrid_strict" | "classical_only"</code>); cleartext <code>http://</code> is allowed ONLY for <code>Local</code> endpoints with <code>allow_insecure_http = true</code>.</li>
  <li><strong><code>SecretRef</code> + Unconditional <code>Redactor</code> (<code>INV-15</code>, <code>SEC-041</code>, <code>SEC-042</code>):</strong> Secrets resolve via <code>RedactingVault</code>, register into shared <code>Arc&lt;Redactor&gt;</code>, and scrub unconditionally from all prompts (even if <code>redact_before_cloud = false</code>) and warnings; <code>extra_headers</code> forbids reserved auth/framing headers.</li>
  <li><strong>Degraded vs Fail-Closed Policy (<code>ING-035</code>, <code>ING-038</code>):</strong> Transient provider/schema errors retry up to <code>max_retries</code> and fall back to <code>NullEnricher</code> (<code>Degraded</code>, <code>auto_activate_allowed = false</code>), whereas <code>CloudEnrichmentDisabled</code> policy denials fail closed immediately (<code>gap ingest</code> exits with <code>EXIT_CONFIG_ERROR</code>).</li>
</ul>""",
            },
            {
                "id": "embeddings-security-posture",
                "h2": "Universal Embedding Provider Security (`RTE-007`..`RTE-009`, `ING-039`, `ADR-045`)",
                "subheadings": [],
                "html": """<p>Universal local &amp; cloud <code>[embeddings]</code> (<code>in_process</code>, <code>openai_compatible</code>, <code>ollama</code>, <code>gemini</code>, <code>cohere</code>) run strictly in the Control and Discovery planes while keeping <code>gap-ql</code>, <code>gap-plan</code>, <code>gap-exec</code>, <code>gap-balance</code>, <code>gap-transport</code>, <code>gap-snapshot</code>, and <code>gap-ngc-*</code> 100% ML-free (<code>ARC-002</code>, <code>VEC-006</code>):</p>
<ul>
  <li><strong>Privacy Lock &amp; DNS-Pinned Locality (<code>ING-039</code>, <code>SEC-075</code>):</strong> Defaults to <code>provider = "disabled"</code> and <code>allow_cloud_embeddings = false</code>. <code>GapNetEmbeddingTransport</code> resolves DNS once via <code>EgressGuard::check_and_pin</code> (<code>max_redirects = 0</code>), enforces loopback-only <code>localhost</code>, unconditionally blocks cloud metadata/link-local/multicast/embedded-IPv6 tunnels, and fails closed with <code>CloudEmbeddingsDisabled</code> if any pinned IP is <code>Cloud</code> while opt-in is disabled.</li>
  <li><strong>Mandatory Cloud <code>https://</code> + PQC TLS 1.3 (<code>ING-039</code>, <code>SEC-112</code>):</strong> Cloud endpoints MUST use <code>https://</code> (<code>CloudRequiresHttps</code> on cleartext <code>http://</code> even if <code>allow_insecure_http = true</code>) over <code>gap-net</code> TLS 1.3 (<code>X25519MLKEM768</code> via <code>pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"</code>).</li>
  <li><strong><code>SecretRef</code> Hygiene &amp; <code>RTE-020</code> Sanitization (<code>INV-15</code>, <code>SEC-041</code>):</strong> Keys resolve only from <code>SecretRef</code> (Gemini uses <code>x-goog-api-key</code> header, never URL query strings), register into shared <code>Arc&lt;Redactor&gt;</code>, and mask sensitive headers in <code>Debug</code>/errors; <code>profile = "prod"</code> fails closed if <code>api_key_secret</code> is missing for cloud providers. All passages and queries pass <code>RTE-020</code> <code>sanitize()</code> before encoding.</li>
  <li><strong>Model-Space Pinning, Matryoshka Bounds &amp; SafeTensors SHA-256 (<code>RTE-002</code>, <code>RTE-008</code>, <code>SEC-102</code>):</strong> Rejects non-finite <code>f32</code> values, enforces <code>truncate_dimensions &lt;= raw_dim</code> + L2 norm, pins canonical <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> per snapshot, and verifies in-process SafeTensors digests via <code>ModelManager</code>.</li>
  <li><strong>Fail-Closed Policy vs <code>INV-17</code> BM25 Fallback (<code>RTE-009</code>):</strong> Policy violations fail closed and report in <code>gap doctor</code> (<code>"embeddings.provider"</code>); transient outages, timeouts (<code>discovery_timeout_ms</code>), breaker trips, or snapshot model mismatches degrade cleanly to BM25-only search with <code>GAP_DISCOVERY_DEGRADED</code>.</li>
</ul>""",
            },
        ],
        "markdown": """# Zero-Trust Governance & Cedar

GAP enforces defense in depth across protocol attack vectors (`spec/07-security.md`, `spec/04-routing.md`, `spec/05-ingestion.md`):
- **Cedar Default-Deny (`INV-04`, `INV-11`):** `forbid` always wins; `IRREVERSIBLE` mutations require `approverIsDifferent == true`.
- **Anti-Rug-Pull (`SEC-082`, `INV-08`):** `DriftMonitor` freezes modified upstream tools in `BranchStatus::Drift`.
- **EgressGuard (`SEC-075`):** Resolves DNS once, pins socket to safe public IPs, and rejects cloud metadata (`169.254.169.254`) and redirects.
- **Control-Plane LLM Enricher (`ING-033`..`ING-038`, `ADR-042`):** `allow_cloud_enrichment = false` default, DNS-pinned IP locality, strict private `local_cidrs`, mandatory cloud `https://` + PQC TLS 1.3, unconditional `Redactor` secret scrubbing (`SEC-041`/`SEC-042`), `NullEnricher` `Degraded` fallback on transient failures vs fail-closed `CloudEnrichmentDisabled`.
- **Universal Embedding Providers (`RTE-007`..`RTE-009`, `ING-039`, `ADR-045`):** `allow_cloud_embeddings = false` privacy default, `GapNetEmbeddingTransport` DNS-pinned locality + mandatory cloud `https://` + PQC TLS 1.3, `SecretRef` + `Redactor` scrubbing, `RTE-020` sanitization, canonical `<model_id>@<effective_dim>` pinning, `SEC-102` SafeTensors SHA-256 verification, and `INV-17` BM25 fallback (`GAP_DISCOVERY_DEGRADED`).
- **Audit Ledger (`INV-14`):** Tamper-evident BLAKE3 chain exportable as W3C PROV-O JSON-LD.
- **Anti-Harvesting (`GQL-063`, `GQL-064`, `SEC-114`, `ADR-043`):** `prod` strips validation typo/template hints by default, rejects JSON array batching (`422`), optionally enforces `admin:schema` for `__schema`/`__type` while preserving `__typename`, and SHA-pins CI workflows.
""",
    }

    # 11. PLAYGROUND
    u, _ = _ctx("playground")
    pages["playground"] = {
        "lead": (
            "Explore measured `GAP-Bench` token crossover curves, run real GraphQL and MCP requests against your local `gap serve` instance, check off the 6-level hands-on curriculum, and verify your mastery with the 6-question quiz."
        ),
        "learn_bullets": [
            "Simulate Direct-MCP vs. GAP token counts across workloads and scales (`N=10..1,000`).",
            "Switch from simulation mode to a real local `gap serve` socket with `python3 web/serve.py`.",
            "Save your 18-step hands-on learning progress across sessions (shared across English & Vietnamese).",
        ],
        "sections": [
            {
                "id": "interactive-lab-suite",
                "h2": "Crossover Calculator & Live Protocol Playground",
                "subheadings": [],
                "html": """<div class="lab-grid">
  <div class="subcard">
    <h3>3A. Token Efficiency Calculator (Measured ADR-021 Data)</h3>
    <div class="control-row">
      <label for="calc-suite">Workload:</label>
      <select id="calc-suite">
        <option value="cross_branch_join">cross_branch_join (Federated multi-branch join)</option>
        <option value="api_lookup">api_lookup (Single flat API lookup)</option>
        <option value="code_graph">code_graph (Codebase AST navigation, 24 symbols)</option>
      </select>
    </div>
    <div class="control-row">
      <label for="calc-n">Catalog scale N:</label>
      <select id="calc-n">
        <option value="10">N = 10 tools (2 branches)</option>
        <option value="50">N = 50 tools (5 branches)</option>
        <option value="200">N = 200 tools (20 branches)</option>
        <option value="1000" selected>N = 1000 tools (100 branches)</option>
      </select>
      <label for="calc-cached"><input id="calc-cached" type="checkbox" checked /> Enable Prompt Cache (0.10x)</label>
    </div>
    <div id="calc-output"></div>
  </div>

  <div class="subcard">
    <h3>3B. GAP-QL &amp; MCP 2026-07-28 Playground</h3>
    <div class="control-row">
      <button id="btn-toggle-demo" type="button" class="btn btn-primary">Start Live Lab (gap serve)</button>
      <span id="demo-badge" class="pill">Simulation Mode</span>
    </div>
    <div class="control-row">
      <label for="play-scenario">Scenario:</label>
      <select id="play-scenario"></select>
    </div>
    <p id="play-note" class="section-lead"></p>
    <figure class="code-figure">
      <div class="code-toolbar">
        <div class="code-meta">
          <span class="code-lang">request</span>
          <span class="code-title"><code id="play-endpoint"></code></span>
        </div>
        <span class="copy">
          <button type="button" class="copy-button" command="--copy" commandfor="play-request" aria-label="Copy sample request payload">
            <span class="icon" aria-hidden="true"></span>
          </button>
          <span class="tip" role="status"></span>
        </span>
      </div>
      <pre role="region" aria-label="Sample request payload" tabindex="0"><code id="play-request" class="language-json"></code></pre>
    </figure>
    <div class="control-row">
      <button id="btn-run-play" type="button" class="btn btn-primary">Run scenario</button>
      <span id="play-meta" class="section-lead"></span>
    </div>
    <figure class="code-figure">
      <div class="code-toolbar">
        <div class="code-meta">
          <span class="code-lang">response</span>
          <span class="code-title">JSON / SSE Output</span>
        </div>
        <span class="copy">
          <button type="button" class="copy-button" command="--copy" commandfor="play-response" aria-label="Copy scenario response output">
            <span class="icon" aria-hidden="true"></span>
          </button>
          <span class="tip" role="status"></span>
        </span>
      </div>
      <pre role="region" aria-label="Response output" tabindex="0"><code id="play-response" class="language-json"></code></pre>
    </figure>
  </div>
</div>""",
            },
            {
                "id": "curriculum-checklist",
                "h2": "6-Level Curriculum (Novice to Master)",
                "subheadings": [],
                "html": """<p>Navigate left to right using arrow keys (<code>focusgroup</code>) or click any tab. Progress persists automatically in your browser.</p>
<div class="progress-box progress-inline">
  <div><strong>Checklist progress:</strong> <span id="progress-text">0 / 18</span> items</div>
  <div class="progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="18" aria-valuenow="0" aria-label="Checklist progress" id="progress-bar-wrap">
    <div id="progress-fill" class="progress-fill"></div>
  </div>
</div>
<div id="levels-tablist" class="tablist" focusgroup="tablist nomemory" aria-label="6 GAP learning levels"></div>
<div id="levels-tabpanels" class="tabpanels"></div>""",
            },
            {
                "id": "knowledge-quiz",
                "h2": "6-Question Architecture & Security Quiz",
                "subheadings": [],
                "html": """<div id="quiz-container"></div>
<div id="quiz-score" class="pill">Current score: 0 / 6</div>""",
            },
        ],
        "markdown": """# Interactive Lab & Calculator

Use this interactive page (`lab/playground.html`) in the browser to:
- Explore `GAP-Bench` Direct-MCP vs. GAP token crossover (`N=10..1,000`, uncached & cached)
- Trigger live local `gap serve` requests via `python3 web/serve.py --port 8787`
- Track your 18-step 6-level hands-on checklist
- Test understanding with the 6-question Quiz
""",
    }

    # 12. CLI & OPS
    u, _ = _ctx("cli-and-ops")
    pages["cli-and-ops"] = {
        "lead": (
            "Operate GAP in production using one self-contained binary exposing 16 deterministic subcommands (including offline `gap receipt verify`), standard exit codes (`OPS-044`), 9 Prometheus alert runbooks, and 38 strictly layered crates."
        ),
        "learn_bullets": [
            "Browse all 16 `gap` CLI subcommands (incl. `receipt`) and run live `--help` locally via `serve.py`.",
            "Inspect all 9 Prometheus alert runbooks with accessible Expand/Collapse All controls.",
            "Filter all 38 Rust crates (incl. `gap-net`, `gap-ngc-vector`, `gap-ngc-peer`, `gap-ngc-ndc`, `gap-ngc-olap`, `gap-ngc-surreal`) by dependency layer (`L0` through `L6` and `Dev`).",
        ],
        "sections": [
            {
                "id": "cli-and-runbooks",
                "h2": "16 CLI Subcommands & 9 Incident Runbooks",
                "subheadings": [],
                "html": """<p>Standard process exit codes (<code>OPS-044</code>): <code>0</code> success · <code>1</code> runtime error · <code>2</code> config/usage error · <code>3</code> policy/integrity failure · <code>4</code> not found.</p>
<div class="lab-grid">
  <div class="subcard">
    <h3>16 Subcommands of the <code>gap</code> Binary</h3>
    <div id="cli-list" class="accordion"></div>
  </div>
  <div class="subcard">
    <div class="accordion-header">
      <h3>9 Operational Runbooks (Prometheus Alerts)</h3>
      <button id="btn-toggle-all-runbooks" type="button" class="btn btn-sm" commandfor="runbooks-accordion" command="--toggle-all" aria-expanded="false">
        <span class="expand">Expand all</span>
        <span class="collapse">Collapse all</span>
      </button>
    </div>
    <section id="runbooks-accordion" class="accordion" aria-label="9 incident response runbooks"></section>
  </div>
</div>""",
            },
            {
                "id": "crate-layer-map",
                "h2": "38-Crate Rust Architecture Map (Layers L0-L6)",
                "subheadings": [],
                "html": """<p>Higher-layer crates only depend downward (enforced by <code>tools/check_layers.py</code> across 38 crates; outbound egress verified across 415 production files by <code>tools/check_egress.py</code>). Select a layer chip to filter modules:</p>
<div id="layer-chips" class="chip-group" role="group" aria-label="Filter crates by architectural layer"></div>
<div id="crates-grid" class="crates-grid"></div>""",
            },
        ],
        "markdown": """# CLI, Runbooks & 38 Crates

## Exit Codes (`OPS-044`)
- `0`: success
- `1`: runtime error
- `2`: config/usage error
- `3`: policy/integrity denial
- `4`: resource not found

Inspect all 16 `gap` subcommands (`serve`, `init`, `doctor`, `config`, `models`, `proposals`, `snapshot`, `policy`, `audit`, `receipt`, `calibrate`, `bench`, `ingest`, `tasks`, `purge`, `completions`), 9 runbooks, and 38 crates interactively in `reference/cli-and-ops.html`.
""",
    }

    # 13. INVARIANTS & GLOSSARY
    u, a = _ctx("invariants-and-glossary")
    pages["invariants-and-glossary"] = {
        "lead": (
            "Review all 20 testable architectural invariants (`INV-01..20`), GAP's ASD-STE100 controlled vocabulary, reproducibility scripts, and the full camera-ready academic paper."
        ),
        "learn_bullets": [
            "Audit all 20 architectural invariants mapped to workspace `spec:` tests.",
            "Follow ASD-STE100 controlled naming (`dist/check-ste100.py`) when writing docs or prompts.",
            "Download the camera-ready PDF, HTML paper, or copy the BibTeX citation.",
        ],
        "sections": [
            {
                "id": "invariants-matrix",
                "h2": "20 Architectural Invariants (`INV-01` – `INV-20`)",
                "subheadings": [],
                "html": """<div tabindex="0" role="region" aria-labelledby="cap-inv" class="table-wrapper">
  <table class="data-table inv-table">
    <caption id="cap-inv">20 normative invariants enforced automatically across the GAP workspace</caption>
    <thead>
      <tr>
        <th scope="col">ID</th>
        <th scope="col">Requirement</th>
        <th scope="col">Enforcing Plane / Crate</th>
        <th scope="col">Verification Status</th>
      </tr>
    </thead>
    <tbody id="inv-tbody"></tbody>
  </table>
</div>""",
            },
            {
                "id": "ste100-dictionary",
                "h2": "ASD-STE100 Controlled Terminology",
                "subheadings": [],
                "html": """<p>To prevent synonym drift in technical specs and LLM prompts, <code>dist/check-ste100.py</code> enforces a single approved term per concept and caps procedural sentences at 20 words:</p>
<div tabindex="0" role="region" aria-labelledby="cap-dict" class="table-wrapper">
  <table class="data-table dict-table">
    <caption id="cap-dict">Approved ASD-STE100 controlled terms in GAP</caption>
    <thead>
      <tr>
        <th scope="col">Approved Term</th>
        <th scope="col">GAP Definition</th>
        <th scope="col">Prohibited Synonyms</th>
      </tr>
    </thead>
    <tbody id="dict-tbody"></tbody>
  </table>
</div>""",
            },
            {
                "id": "paper-and-citation",
                "h2": "Academic Paper & Citation",
                "subheadings": [],
                "html": f"""<div class="hero-actions">
  <a class="btn btn-primary" href="{esc(a('paper/gap-paper.html'))}" target="_blank" rel="noopener noreferrer">Read Academic Paper (HTML)</a>
  <a class="btn" href="{esc(a('paper/gap-paper.pdf'))}" target="_blank" rel="noopener noreferrer">Download Paper PDF</a>
  <a class="btn" href="{esc(a('CITATION.cff'))}" target="_blank" rel="noopener noreferrer">CITATION.cff</a>
</div>"""
                + code_block(
                    '@article{nguyen2026gap,\n  author  = {Nguy{\\~e}n, Duy {\\DH}{\\\'u}c},\n  title   = {Graph Agent Protocol (GAP): Unifying Typed Discovery, Batched Federation, and Zero-Trust Governance for AI Agents},\n  year    = {2026},\n  note    = {Reference Release v1.2.6 (Milestone M15: Modular embed-minimal, Dynamic Mesh, Dual-Mode A2A Hook, Isomorphic TS/Python SDKs; M14 A2A & Query.gap.decide; M13 Embeddings; M12 Anti-Harvesting & Bend Fold; M10-M11 PQC X25519MLKEM768/ML-DSA & SurrealDB v4); Infinite Agent Labs; ORCID: 0009-0009-4741-5637},\n  url     = {https://github.com/vnknowledge2014/GraphProtocol}\n}',
                    "bibtex",
                    "ref-bibtex",
                    "en",
                ),
            },
        ],
        "markdown": """# 20 Invariants, ASD-STE100 & Academic Paper

- **20 Architectural Invariants (`INV-01..20`):** Enforced continuously via `tools/spec_trace.py --strict`, 20 fuzz targets, and `tools/check_egress.py`.
- **ASD-STE100 Controlled Vocabulary:** Checked automatically by `python3 dist/check-ste100.py`.
- **Author:** Duy Đức Nguyễn (Infinite Agent Labs, ORCID `0009-0009-4741-5637`).
- **Repository:** `https://github.com/vnknowledge2014/GraphProtocol`
""",
    }

    return pages
