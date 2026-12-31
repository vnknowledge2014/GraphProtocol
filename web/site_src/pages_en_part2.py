"""English documentation pages 8..13 (Agent Hosts, HTTP/3 + S1, Zero-Trust, Interactive Lab, CLI/Ops, Reference)."""
from __future__ import annotations

from .diagrams import svg_facade_flow
from .nav import link_to_asset, link_to_page
from .render import callout, code_block, data_table, esc, glossary_term, going_deeper, metric_bar_chart, steps_list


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
                )
                + """<p><strong>Outbound MCP Version Negotiation (<code>CMP-010</code>):</strong> When mounting external MCP servers (e.g., <code>omni-rust serve-mcp</code>, <code>serena</code>, <code>cocoindex-code</code>) over hash-pinned <code>stdio://</code> or HTTP, GAP probes stateless <code>2026-07-28</code> first and automatically falls back across published stateful revisions (<code>2025-11-25</code>, <code>2025-06-18</code>, <code>2025-03-26</code>, <code>2024-11-05</code>), echoing the negotiated revision in <code>MCP-Protocol-Version</code> and rejecting unrecognized revisions fail-closed. See <code>examples/omni-rust-mount/</code> and <code>examples/lsp-serena-mount/</code>.</p>""",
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
            "GAP separates small System-1 routing classifiers from the deterministic hot path, and serves dual-stack HTTP/2 and HTTP/3 QUIC with post-quantum TLS 1.3 and replay-safe 0-RTT disabled."
        ),
        "learn_bullets": [
            "Why GAP ships deterministic lexical + structural ranking by default (`G-S1`).",
            "How optional `[router]` classifiers fail open cleanly to BM25 (`INV-17`).",
            "How native HTTP/3 QUIC (`RFC 9114`) enforces fail-closed TLS secrets in `prod`.",
        ],
        "sections": [
            {
                "id": "baseline-vs-s1",
                "h2": "System-1 Routing vs Baseline Fallback (`G-S1`)",
                "subheadings": [],
                "html": f"""<p>Think of discovery as an elevator directory: a fast deterministic index handles almost every lookup reliably, so GAP only invokes a small non-generative {glossary_term('system-1', 'System-1', 'en', 'rt-s1')} classifier if it provably beats baseline accuracy without adding tail latency:</p>"""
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
                    "INV-17 Fail-Open Safety, TLS & Plane Separation",
                    f"<p>If any configured external System-1 provider (<code>@receptron/laya</code>, TypeSafe <code>jev</code> <code>/v1/systemone</code> incl. <code>Jev 1.16.0 LTSafe</code> <code>jev-1.16.0</code>, or Google <code>gemini_decisions</code> <code>gemini-decision-2</code> / legacy <code>gemini_decision_1</code>) or discovery embedding provider (<a href=\"{esc(u('production-config'))}#universal-embeddings\"><code>[embeddings]</code></a>, <code>ADR-045</code>) times out, lacks trusted <code>https://</code> CA roots (<code>router.tls_ca_secret</code> / <code>router.use_system_ca_bundle</code>), or mismatches the pinned snapshot model, discovery degrades cleanly to deterministic BM25 routing (<code>BASELINE_FALLBACK</code>) with <code>GAP_DISCOVERY_DEGRADED</code> while authorization stays untouched. Distinct <code>model_id()</code> prefixes invalidate <code>CalibrationTable</code> (<code>RTE-067</code>), and <code>gap doctor</code> warns in <code>prod</code> on rolling <code>jev-latest</code> or legacy <code>gemini_decision_1</code> (<code>RTE-051</code>).</p>",
                )
                + going_deeper(
                    "Spec details: [router] v2, NOUL criteria, native HTTPS TLS & why gap-s1 omits chat LLM adapters (ADR-028, ADR-042, ADR-054)",
                    f"""<p>Per <code>spec/01-architecture.md</code> (&sect;1 Non-goals), <code>ADR-028</code>, <code>ADR-042</code>, and <code>ADR-054</code>, <code>gap-s1</code> intentionally omits OpenAI/Anthropic/Ollama chat/streaming adapters and raw LLM keys. <code>gemini_decisions</code> (alias <code>gemini_decision_2</code>, default <code>gemini-decision-2</code>) handles full <code>[0.0, 1.0]</code> <code>noul</code> probabilities, spread-aware <code>score.confidence</code>, and <code>usage.total_input_tokens</code> (<code>total_output_tokens == 0</code>), while TypeSafe <code>jev</code> supports <code>jev-1.16.0</code> LTSafe, optional 2-key <code>{{"true","false"}}</code> <code>NOUL</code> criteria (<code>DecisionQuestion::NoulWithCriteria</code>), and object or string <code>score.legend</code>. Optional schema enrichment (<a href="{esc(u('production-config'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a>) stays inside the ingestion control plane.</p>"""
                    + code_block(
                        '[router]\n# disabled | laya_candle | laya_ort | http_sidecar | receptron_laya | jev | gemini_decision_1 | gemini_decisions (alias gemini_decision_2)\nprovider = "gemini_decisions"\nendpoint = "https://generativelanguage.googleapis.com"\nmodel = "gemini-decision-2"   # or provider = "jev", model = "jev-1.16.0" (LTSafe)\napi_key_secret = "env://GEMINI_API_KEY"\ntimeout_ms = 400\nuse_system_ca_bundle = true\npqc_tls_mode = "hybrid_preferred" # "hybrid_preferred" | "hybrid_strict" | "classical_only"\n# tls_ca_secret = "file:///etc/gap/secrets/router-ca.pem"',
                        "toml",
                        "rt-s1-toml",
                        "en",
                        title="gap.toml — Optional [router] v2 & Native gap-net HTTPS TLS Config",
                    ),
                ),
            },
            {
                "id": "http3-dual-stack",
                "h2": "0–3 Hot-Toggle Transports, Local IPC, Offline LAN & HTTP/3 (`OPS-050`, `ADR-026`, `ADR-048`, `ADR-049`)",
                "subheadings": [],
                "html": """<p>GAP <code>v1.3.0</code> introduces <code>TransportModeController</code> under <code>[transport_modes]</code> supporting <code>0</code>, <code>1</code>, <code>2</code>, or <code>3</code> concurrently active modes—<code>local_ipc</code> (<code>0700/0600</code> Unix domain sockets with <code>SO_PEERCRED</code>/<code>LOCAL_PEERCRED</code>, owner-only Windows named pipes, sandboxed idle-TTL <code>stdio://</code>, fixed-argv <code>ssh://</code>), <code>offline_lan</code> (<code>lan+pqc://</code> hybrid <code>ML-DSA-65 + Ed25519</code> over <code>X25519MLKEM768</code> with RFC 10073 SAS/QR TOFU pairing), and <code>http_server</code> (TCP <code>HTTP/1.1</code>+<code>HTTP/2</code> with <code>Alt-Svc: h3=":8443"; ma=86400</code> and UDP QUIC <code>h3</code>)—all executing identical GAP-QL and Cedar rules (<code>OPS-051</code>):</p>"""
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
  <li><strong>M16 Multi-Mode &amp; Hot-Toggle Telemetry (<code>bench/results/m16/m16_suites.json</code>):</strong> Persistent stdio reaches <strong>2,894.8 ops/s</strong> (<code>319.9 us</code> p50 / <code>539.9 us</code> p95), in-process executes at <strong>690.7 ops/s</strong> (<code>1,345.2 us</code> p50), hardened local UDS IPC runs at <strong>672.6 ops/s</strong> (<code>1,385.9 us</code> p50), loopback HTTP/1.1 keepalive hits <strong>588.2 ops/s</strong> (<code>1,614.2 us</code> p50), and a 3-cycle concurrent multi-door hot-toggle achieves <strong>2,516.2 ops/s</strong> across <code>300</code> requests with <strong>0 torn/failed requests</strong> (<code>1.871 ms</code> max drain).</li>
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
- Optional `[router]` providers (`laya_candle`, `laya_ort`, `http_sidecar`, `receptron_laya`, `jev` incl. `jev-1.16.0` LTSafe, `gemini_decisions` `gemini-decision-2`, `gemini_decision_1`) route `https://` natively via `gap-net` (`tls_ca_secret`, `use_system_ca_bundle`, `pqc_tls_mode`), invalidate `CalibrationTable` across model versions (`RTE-067`), and fail closed to `BaselineRouter` (`INV-17`).

## HTTP/3 QUIC (`OPS-005`, `ADR-026`)
- Dual-stack TCP HTTP/1.1+2 (`Alt-Svc`) + UDP QUIC `h3` via `quinn` + `h3`.
- **0-RTT explicitly disabled** (`max_early_data_size = 0`); `profile = "prod"` enforces explicit TLS secret references.
""",
    }

    # 10. ZERO-TRUST SECURITY
    u, _ = _ctx("zero-trust")
    pages["zero-trust"] = {
        "lead": (
            "GAP assumes external tool descriptions and remote URLs may be hostile — enforcing deterministic Cedar policies, anti-rug-pull hash pinning, SSRF guards, and post-quantum TLS."
        ),
        "learn_bullets": [
            "Classify backends into `T0`, `T1`, and `T2` trust tiers and enforce two-person approval for mutations.",
            "Stop tool rug pulls with hash pinning and isolate untrusted text with `<gap:untrusted>` envelopes.",
            "Prevent SSRF, token leaks, and schema harvesting with single-path network and redaction guards.",
        ],
        "sections": [
            {
                "id": "trust-tiers-cedar",
                "h2": "Trust Tiers & Deterministic Access Rules",
                "subheadings": [],
                "html": f"""<p>Every backend sits in an explicit {glossary_term('trust-tier', 'trust tier', 'en', 'zt-tt')}, protected by anti-{glossary_term('rug-pull', 'rug-pull', 'en', 'zt-rp')} pinning, {glossary_term('egress-guard', 'SSRF guards', 'en', 'zt-eg')}, and {glossary_term('pqc', 'post-quantum TLS', 'en', 'zt-pqc')}:</p>
<ul>
  <li><strong><code>T0</code> (Platform Signed):</strong> Verified Ed25519 organization signature in <code>branch.manifest.json</code>. Signature failure immediately demotes the branch to <code>T2</code>.</li>
  <li><strong><code>T1</code> (Admin Approved):</strong> Operator-reviewed backend pinned by schema digest (<code>spec_hash</code>) and tool description hash (<code>desc_hash</code>).</li>
  <li><strong><code>T2</code> (Untrusted / External):</strong> Isolated inside OS sandboxes (<code>Bubblewrap</code>/<code>nsjail</code> on Linux, <code>Seatbelt</code> on macOS) and blocked from joining across trust domains.</li>
</ul>
<p>Access decisions run as pure {glossary_term('cedar', 'Cedar', 'en', 'zt-cedar')} functions where <code>forbid</code> always beats <code>permit</code> — zero LLM judgment can bypass an irreversible mutation gate:</p>"""
                + code_block(
                    '@id("forbid-mutate-irreversible-or-unknown-unapproved")\nforbid (\n    principal,\n    action == Action::"Mutate",\n    resource\n) when {\n    (resource.sideEffect == "IRREVERSIBLE" || resource.sideEffect == "UNKNOWN")\n        && !(context.approved && context.approverIsDifferent)\n};',
                    "cedar",
                    "sec-cedar",
                    "en",
                    title="policies/default.cedar — Two-Person Approval Rule",
                )
                + going_deeper(
                    "CLI verification & invariant rules (INV-04, INV-07, INV-11)",
                    """<p>Spoofed MCP hints like <code>readOnlyHint: true</code> are ignored at admission (<code>INV-04</code>, <code>INV-11</code>). Verify policies and logs locally:</p>"""
                    + code_block(
                        "./target/dist/gap policy check --dir policies\n./target/dist/gap audit verify --nightly",
                        "terminal",
                        "sec-cli-verify",
                        "en",
                        title="Terminal — Verify Cedar Policies & BLAKE3 Chain",
                    ),
                ),
            },
            {
                "id": "anti-rugpull-ssrf",
                "h2": "Anti-Rug-Pull Pinning, Untrusted Envelopes & SSRF Defense",
                "subheadings": [],
                "html": """<p>Because MCP descriptions and external API responses cross trust boundaries, GAP locks approved tool text by hash and validates every resolved IP before opening an outbound socket:</p>"""
                + data_table(
                    "Protocol-level security mechanisms verified in tests/security/",
                    ["Threat Vector", "GAP Control", "Deterministic Failure / Isolation Behavior"],
                    [
                        ["<strong>MCP Tool Rug Pull</strong>", "<code>DriftMonitor</code> (<code>SEC-082</code>, <code>INV-08</code>)", "Recomputes JCS BLAKE3 <code>desc_hash</code>; mismatch freezes branch in <code>BranchStatus::Drift</code> while serving only pinned text."],
                        ["<strong>Indirect Prompt Injection</strong>", "<code>&lt;gap:untrusted&gt;</code> (<code>SEC-080</code>)", "Wraps T1/T2 payloads and HTML-escapes any fake closing tags inside upstream output."],
                        ["<strong>SSRF / DNS Rebinding &amp; Scoped LAN</strong>", "<code>gap-net</code> + <code>gap_sec::egress</code> (<code>SEC-075</code>, <code>FED-026</code>)", "Single declarative IANA guard + <code>tokio-rustls</code> SPIFFE pin (<code>0/464</code> CI violations); <code>offline_lan</code> permits private dials ONLY inside <code>lan_allow_cidrs</code> AND matching paired peers while keeping IMDS blocked."],
                        ["<strong>Local IPC &amp; Command Injection</strong>", "<code>EndpointUri</code> + Peercred + Fixed Argv (<code>OPS-052</code>, <code>FED-020</code>..<code>022</code>)", "Parses 9 schemes blocking metacharacters/<code>..</code>/<code>user:pass@</code>/leading <code>-</code>; <code>0700/0600</code> UDS + OS UID checks, owner-only npipe DACL, sandboxed idle-TTL stdio, fixed-argv SSH, server-stamped <code>TransportOrigin</code>."],
                        ["<strong>Offline PQC LAN Pairing &amp; Cache Safety</strong>", "RFC 10073 SAS/QR TOFU + <code>ResponseCache</code> (<code>FED-024</code>, <code>RUN-097</code>..<code>099</code>)", "Hybrid <code>ML-DSA-65 + Ed25519</code> SAS/QR pairing defaults new peers to <code>T2</code> (read-only, <code>&lt;gap:untrusted&gt;</code>); Moka <code>ResponseCache</code> keys on tenant/snapshot/policy/visibility/<code>transport_origin</code> and excludes errors/<code>T2</code>/taint."],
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
                "h2": "Portable Execution Receipts & Audit Verification",
                "subheadings": [],
                "html": """<p>Opt into portable W3C Verifiable Credentials v2.0 execution receipts per request so third-party auditors can verify decisions offline without gateway database access. Asynchronous <code>BATCHED_ASYNC</code> signing adds only <strong>0.035 ms</strong> p50 latency.</p>"""
                + going_deeper(
                    "Offline receipt CLI commands & M9/M12 hardening gates (ADR-029, ADR-036, ADR-043)",
                    code_block(
                        "./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem\n./target/dist/gap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\n./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc --anchor anchor-v2.json\npython3 tools/check_egress.py",
                        "terminal",
                        "sec-m8-receipt-cli",
                        "en",
                        title="Terminal — Offline Hybrid PQC VC v2.0 Receipt Verification & Egress CI Gate",
                    )
                    + callout(
                        "important",
                        "Bounded M9 Hardening & M12 Security Gates: PASS (ADR-036, ADR-043)",
                        "<p>Independent Round 2 verification (<code>docs/gates/M9-hardening.md</code> &amp; <code>docs/gates/M8-hardening.md</code>) confirmed <strong>0 open CRITICAL</strong>, <strong>0 open HIGH</strong>, and <strong>0 open MEDIUM</strong> findings across all protocol and redaction paths, plus <strong>20 fuzz targets</strong> (<code>60</code> seed files) and M12 GraphQL anti-harvesting controls.</p>",
                    ),
                ),
            },
            {
                "id": "enricher-security-posture",
                "h2": "Control-Plane LLM Enricher Security (`ADR-042`)",
                "subheadings": [],
                "html": """<p>Optional schema enrichment (<code>[ingest.enricher]</code>) runs strictly during offline/control-plane ingestion with privacy locked on by default (<code>allow_cloud_enrichment = false</code>) and secrets masked via <code>Redactor</code>.</p>"""
                + going_deeper(
                    "Spec posture: DNS-pinned locality, local_cidrs & fail-closed rules (ING-033..ING-038)",
                    """<ul>
  <li><strong>Privacy-by-Default (<code>ING-033</code>):</strong> <code>provider = "null"</code> and <code>allow_cloud_enrichment = false</code> ship by default. Prompts isolate untrusted branch data inside <code>&lt;untrusted_branch_data&gt;...&lt;/untrusted_branch_data&gt;</code>, omit raw defaults/URIs (<code>ING-032</code>), and mask internal hostnames/RFC1918 literals when <code>redact_before_cloud = true</code>.</li>
  <li><strong>DNS-Pinned Locality &amp; Strict <code>local_cidrs</code> (<code>ING-037</code>):</strong> <code>GapNetEnricherTransport</code> pins DNS once via <code>EgressGuard::check_and_pin</code> (<code>max_redirects = 0</code>) and rejects overlaps with cloud metadata (<code>169.254.169.254/32</code>, <code>169.254.170.2/32</code>, <code>100.100.100.200/32</code>, <code>fd00:ec2::254/128</code>), link-local, or public ranges.</li>
  <li><strong>Mandatory Cloud <code>https://</code> + PQC TLS 1.3 (<code>ING-037</code>, <code>SEC-112</code>):</strong> Cloud endpoints MUST use <code>https://</code> via <code>gap-net</code> TLS 1.3; cleartext <code>http://</code> is allowed ONLY for <code>Local</code> endpoints with <code>allow_insecure_http = true</code>.</li>
  <li><strong><code>SecretRef</code> + Unconditional <code>Redactor</code> (<code>INV-15</code>, <code>SEC-041</code>):</strong> Secrets resolve via <code>RedactingVault</code> and scrub unconditionally from prompts and logs; <code>CloudEnrichmentDisabled</code> fails closed immediately.</li>
</ul>""",
                ),
            },
            {
                "id": "embeddings-security-posture",
                "h2": "Universal Embedding Provider Security (`ADR-045`)",
                "subheadings": [],
                "html": """<p>Discovery and ingestion embeddings (<code>[embeddings]</code>) stay confined to the Control and Discovery planes — keeping hot-path execution 100% ML-free — and degrade gracefully to deterministic BM25 on timeouts or mismatches.</p>"""
                + going_deeper(
                    "Spec posture: EgressGuard DNS pinning, model-space lock & INV-17 fallback (RTE-007..009, ING-039)",
                    """<ul>
  <li><strong>Privacy Lock &amp; DNS-Pinned Locality (<code>ING-039</code>, <code>SEC-075</code>):</strong> Defaults to <code>provider = "disabled"</code> and <code>allow_cloud_embeddings = false</code>. <code>GapNetEmbeddingTransport</code> resolves DNS once via <code>EgressGuard::check_and_pin</code> and fails closed with <code>CloudEmbeddingsDisabled</code> if any resolved IP is external without opt-in.</li>
  <li><strong>Mandatory Cloud <code>https://</code> + PQC TLS 1.3:</strong> Cloud providers require <code>https://</code> over <code>gap-net</code> TLS 1.3 (<code>X25519MLKEM768</code>) and resolve keys only from <code>SecretRef</code> (Gemini uses <code>x-goog-api-key</code> header, never URL query strings).</li>
  <li><strong>Model-Space Pinning, Matryoshka Bounds &amp; SafeTensors SHA-256 (<code>RTE-002</code>, <code>RTE-008</code>, <code>SEC-102</code>):</strong> Rejects non-finite <code>f32</code> values, checks <code>truncate_dimensions &lt;= raw_dim</code> + L2 norm, pins <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code> per snapshot, and verifies in-process SafeTensors SHA-256 digests.</li>
  <li><strong>Fail-Closed Policy vs <code>INV-17</code> BM25 Fallback (<code>RTE-009</code>):</strong> Policy violations fail closed in <code>gap doctor</code>; transient outages or timeouts (<code>discovery_timeout_ms</code>) degrade cleanly to BM25 with <code>GAP_DISCOVERY_DEGRADED</code>.</li>
</ul>""",
                ),
            },
        ],
        "markdown": """# Zero-Trust Governance & Cedar

GAP enforces defense in depth across protocol attack vectors:
- **Cedar Default-Deny (`INV-04`, `INV-11`):** `forbid` always wins; `IRREVERSIBLE` mutations require `approverIsDifferent == true`.
- **Anti-Rug-Pull (`SEC-082`, `INV-08`):** `DriftMonitor` freezes modified upstream tools in `BranchStatus::Drift`.
- **EgressGuard (`SEC-075`):** Resolves DNS once, pins socket to safe public IPs, and rejects cloud metadata (`169.254.169.254`) and redirects.
- **Control-Plane LLM Enricher (`ING-033`..`ING-038`, `ADR-042`):** `allow_cloud_enrichment = false` default, DNS-pinned IP locality, mandatory cloud `https://` + PQC TLS 1.3.
- **Universal Embeddings (`RTE-007`..`RTE-009`, `ING-039`, `ADR-045`):** `allow_cloud_embeddings = false`, `GapNetEmbeddingTransport` DNS pinning, canonical `<model_id>@<effective_dim>`, and `INV-17` BM25 fallback.
- **Anti-Harvesting (`GQL-063`, `GQL-064`, `ADR-043`):** Strips validation hints in `prod`, rejects JSON array batching (`422`), and optionally guards `__schema`/`__type`.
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
            "Operate GAP in production using one self-contained binary exposing 22 deterministic subcommands (including `exec`, `ls`, `search`, `schema`, `decide`, `hub`, and offline `gap receipt verify`), standard exit codes (`OPS-044`), 9 Prometheus alert runbooks, and 43 strictly layered crates."
        ),
        "learn_bullets": [
            "Browse all 22 `gap` CLI subcommands (incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `receipt`) and run live `--help` locally via `serve.py`.",
            "Inspect all 9 Prometheus alert runbooks with accessible Expand/Collapse All controls.",
            "Filter all 43 Rust crates (43/43 forbid(unsafe_code), incl. `gap-ngc-browser`, `gap-ngc-computer`, `gap-ngc-lsp`, `gap-ngc-docs`, `gap-ngc-media`) by dependency layer (`L0` through `L6` and `Dev`).",
        ],
        "sections": [
            {
                "id": "cli-and-runbooks",
                "h2": "22 CLI Subcommands & 9 Incident Runbooks",
                "subheadings": [],
                "html": """<p>Standard process exit codes (<code>OPS-044</code>): <code>0</code> success · <code>1</code> runtime error · <code>2</code> config/usage error · <code>3</code> policy/integrity failure · <code>4</code> not found.</p>
<div class="lab-grid">
  <div class="subcard">
    <h3>22 Subcommands of the <code>gap</code> Binary</h3>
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
                "h2": "43-Crate Rust Architecture Map (Layers L0-L6)",
                "subheadings": [],
                "html": """<p>Higher-layer crates only depend downward (enforced by <code>tools/check_layers.py</code> across 43 crates; outbound egress verified by <code>tools/check_egress.py</code>). Select a layer chip to filter modules:</p>
<div id="layer-chips" class="chip-group" role="group" aria-label="Filter crates by architectural layer"></div>
<div id="crates-grid" class="crates-grid"></div>""",
            },
        ],
        "markdown": """# CLI, Runbooks & 43 Crates

## Exit Codes (`OPS-044`)
- `0`: success
- `1`: runtime error
- `2`: config/usage error
- `3`: policy/integrity denial
- `4`: resource not found

Inspect all 22 `gap` subcommands (`serve`, `init`, `doctor`, `config`, `models`, `proposals`, `snapshot`, `policy`, `audit`, `receipt`, `calibrate`, `bench`, `ingest`, `tasks`, `purge`, `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `completions`), 9 runbooks, and 43 crates interactively in `reference/cli-and-ops.html`.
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
                "id": "opt-rules-matrix",
                "h2": "M21 Adaptive Engine Rules (`OPT-001` – `OPT-016`, `spec/20-adaptive-engine.md`)",
                "subheadings": [],
                "html": """<p>Sixteen normative requirements govern GAP <code>v2.0.0</code> probabilistic filters, hardware-symbiotic dispatch, and zero-trust execution acceleration (<code>13</code> <code>MUST</code> / <code>3</code> <code>SHOULD</code>, <code>74</code> test markers, <code>0</code> uncovered <code>MUST</code>s):</p>"""
                + data_table(
                    "OPT-001..OPT-016 Adaptive Hardware-Symbiotic Engine Rules (spec/20-adaptive-engine.md)",
                    ["ID", "Obligation", "ADR / Invariant", "Summary & Key Verification"],
                    [
                        ["<code>OPT-001</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-04</code>, <code>INV-09</code>", "Negative-only zero-trust filter discipline: 0% FN, never emit <code>Allow</code>, tenant-scoped keys."],
                        ["<code>OPT-002</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-02</code>", "256-bit register-blocked <code>SplitBlockBloomFilter</code> with hard <code>4 MiB</code> wire cap."],
                        ["<code>OPT-003</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-02</code>", "Immutable 3-wise <code>BinaryFuse8Filter</code> with auto-fallback to SBBF on stall."],
                        ["<code>OPT-004</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-15</code>", "4-row CSPRNG-salted saturating <code>u32</code> <code>CountMinSketch</code> (no underestimate before saturation)."],
                        ["<code>OPT-005</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>OPS-020</code>", "10-bit <code>HyperLogLog</code> (<code>1024</code> byte registers) with linear-counting correction."],
                        ["<code>OPT-006</code>", "<code>MUST</code>", "<code>ADR-058</code> · <code>ARC-002</code>", "Startup <code>HardwareProfile::detect()</code> and deterministic zero-ML <code>AdaptiveSelector</code>."],
                        ["<code>OPT-007</code>", "<code>MUST</code>", "<code>ADR-058</code> · <code>RUN-100</code>", "Zero-alloc <code>SlotPoolRing&lt;T&gt;</code> (<code>4.8 M ops/s</code>, <code>100.00%</code> ptr stability) &amp; <code>[engine]</code> config."],
                        ["<code>OPT-008</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>SEC-042</code>", "Lock-free Aho-Corasick <code>Redactor</code> automaton (<code>8.19x</code>, <code>108.65 MiB/s</code>, exact parity)."],
                        ["<code>OPT-009</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>INV-04</code>", "Cedar eq-class bitset partial eval (<code>61.51x</code> 20-pol. / <code>13.25x</code> 3-pol., <code>0</code> mismatches)."],
                        ["<code>OPT-010</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>VEC-001</code>", "SQ8 (<code>28.13%</code>), Binary (<code>3.13%</code>), CSR-HNSW (<code>90.4 us</code>, <code>R@10 1.0000</code>), Block-Max WAND (<code>58.11x</code>)."],
                        ["<code>OPT-011</code>", "<code>MUST</code>", "<code>ADR-059</code> · <code>INV-01</code>", "Immutable snapshot-pinned <code>SnapshotSymbolTable</code> MPHF for wait-free O(1) lookup."],
                        ["<code>OPT-012</code>", "<code>MUST</code>", "<code>ADR-057</code> · <code>INV-18</code>", "Bloom semi-join (<code>-94.24%</code> wire, <code>0</code> FN) &amp; SQLite shield (<code>100.00%</code> bypass, <code>163.0 ns</code> p50)."],
                        ["<code>OPT-013</code>", "<code>SHOULD</code>", "<code>ADR-058</code> · <code>INV-18</code>", "<code>ColumnarSoaTable</code> typed columnar codec (<code>-70.49%</code> RAM, lossless roundtrip)."],
                        ["<code>OPT-014</code>", "<code>SHOULD</code>", "<code>ADR-058</code> · <code>RUN-101</code>", "Adaptive backoff &amp; <code>WaitStrategy</code> tuning via <code>AdaptiveSelector</code>."],
                        ["<code>OPT-015</code>", "<code>SHOULD</code>", "<code>ADR-002</code> · <code>ARC-003</code>", "<code>0</code> new external crates in <code>Cargo.lock</code> &amp; <code>40/40</code> <code>#![forbid(unsafe_code)]</code>."],
                        ["<code>OPT-016</code>", "<code>MUST</code>", "<code>ADR-021</code> · <code>OPS-044</code>", "<code>gap doctor</code> <code>engine.adaptive</code> (<code>check_adaptive_engine</code>) &amp; <code>gapbench --m21-out</code> gate."],
                    ],
                ),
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
                    '@article{nguyen2026gap,\n  author  = {Nguy{\\~e}n, Duy {\\DH}{\\\'u}c},\n  title   = {Graph Agent Protocol (GAP): Unifying Typed Discovery, Batched Federation, and Zero-Trust Governance for AI Agents},\n  year    = {2026},\n  note    = {Reference Release v2.2.0 (Milestone M23: 18 protocols, 43/43 forbid(unsafe_code) crates, 67 ADRs, 40 AST languages incl. 10 FP + wasmi WASM sandbox ADR-067, Live LibreOffice UNO .oxt ADR-065, AI Video Providers ComfyUI/Veo/Kling/OmniStudio ADR-066; M22 A2A Dual-Tier Profiles ADR-060, Tree-sitter 0.27.1 Vectorless AST ADR-061, gap-ngc-lsp ADR-062, gap-ngc-docs ADR-063, ArtifactRef + gap-ngc-media ADR-064; M21 Adaptive Engine; M20 Zero-Unsafe & Hardening; M19 Computer Use; M18 System-1 Decision v2; M17 LMAX & GAPB v1; M16 Multi-Mode Transports); Infinite Agent Labs; ORCID: 0009-0009-4741-5637},\n  url     = {https://github.com/vnknowledge2014/omni-graph-protocol}\n}',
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
- **Repository:** `https://github.com/vnknowledge2014/omni-graph-protocol`
""",
    }

    # 14. PRODUCTION CONFIG & EMBEDDINGS
    u, _ = _ctx("production-config")
    pages["production-config"] = {
        "lead": (
            "Production-ready recipes for 0-3 hot-toggle transports (`[transport_modes]`), offline `lan+pqc://` pairing, warm `SnapshotCache` & Cedar-scoped `ResponseCache`, cluster quotas, PQC TLS 1.3 + hybrid receipts, BSL-clean SurrealDB v4, `[ingest.enricher]`, and `[embeddings]`."
        ),
        "learn_bullets": [
            "Configure `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`), `[gateway.response_cache]`, and `[limits.cluster_quota]` (`ADR-048`..`050`).",
            "Pair offline PQC LAN peers via `gap hub pair` (RFC 10073 SAS / signed QR defaulting to `T2`) and run `gap {exec,ls,search,schema,decide}`.",
            "Enable PQC `X25519MLKEM768`, SurrealDB v4 `path_scoped_v4`, `[ingest.enricher]`, and 5 `[embeddings]` dialects (`INV-17`).",
        ],
        "sections": [
            {
                "id": "tutorials-pqc-surreal",
                "h2": "1. Step-by-Step Production Recipes (PQC Gateway, Rust SDK, SurrealDB v4)",
                "subheadings": [],
                "html": steps_list([
                    (
                        "Recipe 1 — PQC Gateway & Offline Hybrid W3C VC v2.0 Receipt Verification",
                        """<p>Enable <code>pqc_tls_mode = "hybrid_preferred"</code> (or <code>"strict_pqc_only"</code>) in <code>gap.toml</code>, export the <code>ML-DSA-65</code> JWK public key, and verify dual-signed receipts (<code>eddsa-jcs-2022</code> + <code>mldsa65-jcs-2026</code>) completely offline:</p>"""
                        + code_block(
                            "gap init my-pqc-gw && cd my-pqc-gw\ngap config check gap.toml\ngap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk\ngap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc",
                            "terminal",
                            "tut-pqc-cli",
                            "en",
                            title="Recipe 1 — PQC Gateway & Offline Receipt Verification",
                        ),
                    ),
                    (
                        "Recipe 2 — Pure-Rust X25519MLKEM768 Client in Rust SDK",
                        """<p>Build an egress-guarded HTTP client enforcing <code>X25519MLKEM768</code> key exchange and 256-bit AEADs via <code>gap_net</code> without <code>aws-lc-rs</code>:</p>"""
                        + code_block(
                            'use gap_net::{GapNetError, HttpClient, PqcTlsMode, TlsClientConfig};\nuse gap_sec::egress::EgressPolicy;\n\nfn build_strict_pqc_client(ca_pem: &[u8]) -> Result<HttpClient, GapNetError> {\n    let policy = EgressPolicy::default();\n    let tls = TlsClientConfig::from_pem(ca_pem, None, None)?\n        .with_pqc_mode(PqcTlsMode::StrictPqcOnly)?;\n    Ok(HttpClient::new(policy).with_tls(tls))\n}',
                            "rust",
                            "tut-pqc-rust",
                            "en",
                            title="src/lib.rs — Strict PQC Client via gap-net",
                        ),
                    ),
                    (
                        "Recipe 3 — BSL-Clean SurrealDB v4 (`path_scoped_v4`) Connector",
                        """<p>Mount SurrealDB <code>v4.0+</code> via <code>gap-ngc-surreal</code> using validated path-scoped SQL URLs (<code>/ns/{ns}/db/{db}/sql</code>), <code>read_only_strict = true</code>, and bounded replica staleness (<code>&lt;= 60_000 ms</code>):</p>"""
                        + code_block(
                            '[[branches]]\nid = "graph"\nprotocol = "surreal"\ntrust = "T1"\n\n[branches.surreal]\nendpoint = "https://surreal.internal:8000"\nnamespace = "prod"\ndatabase = "agent_graph"\nsql_endpoint_mode = "path_scoped_v4"\ncompatibility_version = "v4"\ntenant_field = "tenant_id"\nread_only = true\nread_only_strict = true\nread_only_max_staleness_ms = 5000\ntls_ca_secret = "file:///etc/gap/secrets/surreal-ca.pem"',
                            "toml",
                            "tut-surreal-v4",
                            "en",
                            title="gap.toml — SurrealDB v4 path_scoped_v4 Branch",
                        ),
                    ),
                ]),
            },
            {
                "id": "control-plane-llm-enricher",
                "h2": "2. Control-Plane LLM Schema Enricher (`[ingest.enricher]`, `ADR-042`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "Why gap-s1 and the Execution Hot Path Stay 100% Deterministic (ARC-002, ADR-042)",
                    "<p><code>gap-s1</code> runs only 0-output-token routing classifiers with deterministic <code>INV-17</code> fallback. All <code>LlmEnricher</code> codecs (<code>openai_compatible</code>, <code>anthropic</code>) and <code>GapNetEnricherTransport</code> live strictly in the ingestion control plane (<code>gap-ingest</code>, <code>gap-server</code>, <code>gap-cli</code>) and add zero new crates to <code>Cargo.lock</code>.</p>",
                )
                + data_table(
                    "[ingest.enricher] Configuration Reference (GAP_INGEST__ENRICHER__* env vars supported)",
                    ["Field", "Default", "Purpose & Validation Constraint"],
                    [
                        ["<code>provider</code>", "<code>\"null\"</code>", "<code>\"null\"</code> | <code>\"heuristic\"</code> | <code>\"openai_compatible\"</code> | <code>\"anthropic\"</code>."],
                        ["<code>endpoint</code> / <code>model</code>", "empty", "Required for LLM providers; valid <code>http(s)://</code> URL, no <code>user:pass@</code>."],
                        ["<code>api_key_secret</code>", "empty", "<code>SecretRef</code> (<code>env://...</code>, <code>file://...</code>); required for cloud <code>anthropic</code>."],
                        ["<code>auth_header</code> / <code>azure_api_version</code>", "<code>\"bearer\"</code> / empty", "<code>\"bearer\"</code> or <code>\"api_key\"</code> (Azure header) + <code>?api-version=...</code>."],
                        ["<code>anthropic_version</code>", "<code>\"2023-06-01\"</code>", "Sent as the <code>anthropic-version</code> header to <code>/v1/messages</code>."],
                        ["<code>allow_cloud_enrichment</code> / <code>redact_before_cloud</code>", "<code>false</code> / <code>true</code>", "Privacy-by-default (<code>ING-033</code>); vault secrets scrub unconditionally (<code>SEC-041</code>/<code>SEC-042</code>)."],
                        ["<code>allow_insecure_http</code> / <code>local_cidrs</code>", "<code>false</code> / <code>[]</code>", "Cleartext <code>http://</code> ONLY for DNS-pinned <code>Local</code> endpoints; only loopback/RFC1918/RFC4193/RFC6598 CIDRs."],
                        ["<code>use_response_format</code>", "<code>true</code>", "Requests structured JSON object output for <code>openai_compatible</code>."],
                        ["<code>pqc_tls_mode</code> / <code>tls_ca_secret</code>", "<code>\"hybrid_preferred\"</code> / empty", "<code>\"hybrid_preferred\"</code> | <code>\"hybrid_strict\"</code> | <code>\"classical_only\"</code> + optional CA PEM / mTLS <code>SecretRef</code>."],
                    ],
                )
                + steps_list([
                    (
                        "Local Ollama (Loopback HTTP, Zero External Egress)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://127.0.0.1:11434/v1"\nmodel = "qwen2.5-coder:7b"\nallow_cloud_enrichment = false\nallow_insecure_http = true\nuse_response_format = true',
                            "toml",
                            "enrich-ollama",
                            "en",
                            title="gap.toml — Local Ollama Enricher",
                        ),
                    ),
                    (
                        "Private LAN vLLM or llama.cpp (Strict local_cidrs)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "http://vllm.internal.lan:8000/v1"\nmodel = "Qwen/Qwen2.5-Coder-7B-Instruct"\nlocal_cidrs = ["10.20.0.0/16"]\nallow_cloud_enrichment = false\nallow_insecure_http = true\nredact_before_cloud = true\nuse_response_format = true',
                            "toml",
                            "enrich-lan-vllm",
                            "en",
                            title="gap.toml — Private LAN vLLM / llama.cpp Enricher",
                        ),
                    ),
                    (
                        "Cloud OpenAI / OpenRouter (https:// + PQC TLS 1.3)",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "gpt-4o-mini"\napi_key_secret = "env://OPENAI_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-openai",
                            "en",
                            title="gap.toml — Cloud OpenAI / OpenRouter Enricher",
                        ),
                    ),
                    (
                        "Cloud Anthropic Claude (/v1/messages + tool_choice Schema)",
                        code_block(
                            '[ingest.enricher]\nprovider = "anthropic"\nendpoint = "https://api.anthropic.com"\nmodel = "claude-sonnet-4-5"\napi_key_secret = "env://ANTHROPIC_API_KEY"\nanthropic_version = "2023-06-01"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "enrich-anthropic",
                            "en",
                            title="gap.toml — Cloud Anthropic Claude Enricher",
                        ),
                    ),
                    (
                        "Cloud Azure OpenAI / AWS Bedrock via LiteLLM",
                        code_block(
                            '[ingest.enricher]\nprovider = "openai_compatible"\nendpoint = "https://litellm.example.com/v1"\nmodel = "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0"\napi_key_secret = "env://LITELLM_API_KEY"\nauth_header = "bearer"\nallow_cloud_enrichment = true\nredact_before_cloud = true\nallow_insecure_http = false\nuse_response_format = false\npqc_tls_mode = "hybrid_preferred"\ntls_ca_secret = "file:///etc/gap/secrets/litellm-ca.pem"',
                            "toml",
                            "enrich-bedrock-litellm",
                            "en",
                            title="gap.toml — Cloud Proxy (LiteLLM / Azure)",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "enrich-verify-cli",
                            "en",
                            title="Terminal — Validate [ingest.enricher] & Run Ingest",
                        ),
                    ),
                ]),
            },
            {
                "id": "universal-embeddings",
                "h2": "3. Universal Local & Cloud Embeddings (`[embeddings]`, `ADR-045`)",
                "subheadings": [],
                "html": callout(
                    "important",
                    "3-Plane Isolation, Zero New Dependencies & INV-17 BM25 Fallback (ARC-002, RTE-007..009)",
                    "<p><code>[embeddings]</code> runs only in the Control Plane (computing batch vectors over <code>RTE-020</code> sanitized text into ML-free <code>gap-snapshot</code>) and Discovery Plane (<code>__search</code> via <code>CachedResilientEmbedder</code>). All hot-path execution crates retain <strong>0% ML</strong> and <strong>0 new external crates</strong> in <code>Cargo.lock</code>. Defaults to <code>allow_cloud_embeddings = false</code> and degrades cleanly to BM25 (<code>GAP_DISCOVERY_DEGRADED</code>) on timeouts or mismatches.</p>",
                )
                + data_table(
                    "5 Supported Embedding Dialects (26+ Presets + Custom Models)",
                    ["provider", "Wire / Runtime Contract", "Supported Model Families", "Asymmetry &amp; Matryoshka"],
                    [
                        ["<code>in_process</code>", "Pure-Rust SafeTensors (<code>F32</code>/<code>F16</code>/<code>BF16</code>) + <code>tokenizer.json</code> (SHA-256 <code>SEC-102</code>) + zero-file <code>bge-small-en-v1.5</code>", "<code>bge-*</code>, <code>bge-m3</code>, <code>multilingual-e5-*</code>, <code>all-MiniLM-L6-v2</code>, <code>snowflake-arctic-embed-*</code>", "<code>query_prefix</code>/<code>passage_prefix</code>, <code>mean</code>/<code>cls</code>/<code>last_token</code>, L2 + <code>truncate_dimensions</code>"],
                        ["<code>openai_compatible</code>", "<code>POST .../embeddings</code> (Bearer or Azure <code>api-key</code> + <code>?api-version=</code>), sorted by <code>data[].index</code>", "<strong>Local:</strong> Ollama <code>/v1</code>, vLLM, TEI, <code>llama.cpp</code> · <strong>Cloud:</strong> OpenAI <code>text-embedding-3-*</code>, Azure, Voyage, Jina v3, OpenRouter, LiteLLM", "Native <code>dimensions</code> + client-side Matryoshka slicing &amp; L2 normalization"],
                        ["<code>ollama</code>", "Native <code>POST .../api/embed</code> (<code>{\"model\",\"input\":[...],\"truncate\":true}</code>)", "<code>nomic-embed-text-v1.5</code>, <code>mxbai-embed-large-v1</code>, <code>bge-m3</code>, <code>qwen3-embedding</code>", "Native <code>dimensions</code>, auto-batching, preset prefixes"],
                        ["<code>gemini</code>", "Native <code>POST .../models/{model}:batchEmbedContents</code> (<code>x-goog-api-key</code> header, never in URL)", "<code>gemini-embedding-001</code>, <code>text-embedding-004</code>", "<code>RETRIEVAL_QUERY</code> vs <code>RETRIEVAL_DOCUMENT</code> &amp; <code>outputDimensionality</code>"],
                        ["<code>cohere</code>", "Native <code>POST .../v2/embed</code> (Bearer, <code>embedding_types = [\"float\"]</code>)", "<code>embed-english-v3.0</code>, <code>embed-multilingual-v3.0</code>, <code>embed-v4.0</code>", "<code>search_query</code> vs <code>search_document</code> &amp; <code>output_dimension</code>"],
                    ],
                )
                + data_table(
                    "[embeddings] Configuration Reference (GAP_EMBEDDINGS__* env vars supported)",
                    ["Field", "Default", "Purpose & Validation Constraint"],
                    [
                        ["<code>provider</code> / <code>model</code>", "<code>\"disabled\"</code> / <code>\"bge-small-en-v1.5\"</code>", "5 dialects + <code>disabled</code>; 26 built-in presets or any custom model identifier."],
                        ["<code>dimension</code> / <code>truncate_dimensions</code>", "auto / none", "<code>&gt; 0</code> (required for custom models); Matryoshka truncation <code>truncate_dimensions &lt;= dimension</code> + L2 norm (<code>RTE-008</code>)."],
                        ["<code>query_prefix</code> / <code>passage_prefix</code> / <code>pooling</code>", "auto / <code>\"model_default\"</code>", "Asymmetric retrieval prefixes; pooling: <code>model_default</code> | <code>mean</code> | <code>cls</code> | <code>last_token</code>."],
                        ["<code>endpoint</code> / <code>api_key_secret</code> / <code>auth_header</code>", "none / <code>\"bearer\"</code>", "<code>http(s)://</code> (no <code>user:pass@</code>); <code>SecretRef</code> required in <code>prod</code> for cloud; <code>bearer</code> | <code>api_key</code> | <code>x_goog_api_key</code>."],
                        ["<code>allow_cloud_embeddings</code> / <code>local_cidrs</code> / <code>allow_insecure_http</code>", "<code>false</code> / <code>[]</code> / <code>false</code>", "Privacy lock (<code>ING-039</code>); cleartext <code>http://</code> ONLY allowed for DNS-pinned <code>Local</code> endpoints."],
                        ["<code>pqc_tls_mode</code> / <code>ca_cert_path</code>", "inherited / none", "PQC TLS 1.3 mode on <code>gap-net</code> (<code>hybrid_preferred</code> | <code>strict_pqc_only</code>) + optional CA PEM."],
                        ["<code>timeout_ms</code> / <code>discovery_timeout_ms</code>", "<code>5000</code> / <code>150</code>", "<code>50..=120_000</code> ms (control plane) / <code>10..=10_000</code> ms (trips cleanly to BM25, <code>RTE-009</code>)."],
                        ["<code>batch_size</code> / <code>max_concurrency</code> / <code>cache_entries</code> / <code>cache_ttl_secs</code>", "<code>64</code> / <code>4</code> / <code>4096</code> / <code>600</code>", "Batch sizing (<code>1..=512</code>), concurrency cap, and LRU+TTL query vector cache."],
                        ["<code>weights_path</code> / <code>tokenizer_path</code>", "none", "Local SafeTensors + <code>tokenizer.json</code> paths for offline <code>in_process</code> encoding."],
                    ],
                )
                + steps_list([
                    (
                        "Local Native Ollama (/api/embed, Zero Cloud + 512-d Matryoshka)",
                        code_block(
                            '[embeddings]\nprovider = "ollama"\nendpoint = "http://127.0.0.1:11434/api/embed"\nmodel = "bge-m3"\ntruncate_dimensions = 512\nallow_cloud_embeddings = false\nallow_insecure_http = true',
                            "toml",
                            "embed-ollama",
                            "en",
                            title="gap.toml — Local Ollama Native Embeddings",
                        ),
                    ),
                    (
                        "Offline In-Process SafeTensors (Zero Network)",
                        code_block(
                            '[embeddings]\nprovider = "in_process"\nmodel = "multilingual-e5-small"\nweights_path = "models/multilingual-e5-small/model.safetensors"\ntokenizer_path = "models/multilingual-e5-small/tokenizer.json"',
                            "toml",
                            "embed-inprocess",
                            "en",
                            title="gap.toml — Pure-Rust Offline SafeTensors",
                        ),
                    ),
                    (
                        "Cloud Google Gemini Opt-In (:batchEmbedContents + x-goog-api-key + PQC TLS 1.3)",
                        code_block(
                            '[embeddings]\nprovider = "gemini"\nendpoint = "https://generativelanguage.googleapis.com/v1beta"\nmodel = "gemini-embedding-001"\ntruncate_dimensions = 768\napi_key_secret = "env://GEMINI_API_KEY"\nauth_header = "x_goog_api_key"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-gemini",
                            "en",
                            title="gap.toml — Cloud Gemini Embeddings (PQC TLS 1.3)",
                        ),
                    ),
                    (
                        "Cloud OpenAI / Azure / Cohere + Doctor Check",
                        code_block(
                            '# OpenAI / Azure (add auth_header = "api_key" & api_version = "2024-10-21") or Cohere (provider = "cohere")\n[embeddings]\nprovider = "openai_compatible"\nendpoint = "https://api.openai.com/v1"\nmodel = "text-embedding-3-small"\ntruncate_dimensions = 512\napi_key_secret = "env://OPENAI_API_KEY"\nallow_cloud_embeddings = true\npqc_tls_mode = "hybrid_preferred"',
                            "toml",
                            "embed-openai",
                            "en",
                            title="gap.toml — Cloud OpenAI / Cohere / Custom Model",
                        )
                        + code_block(
                            "gap config check gap.toml\ngap doctor --json --config gap.toml\ngap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json",
                            "terminal",
                            "embed-verify-cli",
                            "en",
                            title="Terminal — Check embeddings.provider & Ingest Stats",
                        ),
                    ),
                ]),
            },
            {
                "id": "multimode-and-scale",
                "h2": "4. Multi-Mode Transports, Offline PQC LAN & Cluster Scale (`ADR-048`..`ADR-050`)",
                "subheadings": [],
                "html": """<p>Run <code>0</code>, <code>1</code>, <code>2</code>, or <code>3</code> transport doors concurrently over one <code>AppState</code> and uniform GAP-QL/Cedar semantics (<code>OPS-050</code>, <code>OPS-051</code>), accelerate startups via BLAKE3-verified atomic <code>SnapshotCache</code> (<code>OPS-054</code>), and scale multi-replica reads with Cedar-scoped Moka <code>ResponseCache</code> and <code>cluster_replicas</code> quotas (<code>RUN-096</code>..<code>099</code>):</p>"""
                + code_block(
                    '[transport_modes.local_ipc]\nenabled = true\nunix_socket = "/run/user/1000/gap/hub.sock"\nstdio_idle_ttl_ms = 300000\n\n[transport_modes.offline_lan]\nenabled = true\nlisten = "192.168.10.5:9444"\npqc_tls_mode = "hybrid_preferred"\ndefault_peer_trust = "T2"\nlan_allow_cidrs = ["192.168.10.0/24"]\nrequire_sas_pairing = true\n\n[transport_modes.http_server]\nenabled = true\n\n[gateway.response_cache]\nenabled = true\nmax_entries = 10000\nttl_secs = 60\nmax_entry_bytes = 262144\n\n[limits.cluster_quota]\ncluster_replicas = 4',
                    "toml",
                    "prod-m16-toml",
                    "en",
                    title="gap.toml — Multi-Mode Transports, ResponseCache & Cluster Quota",
                )
                + """<p>Mount local child subgraphs declaratively inside a single Supergraph <code>gap-server</code> using <code>[branches.peer]</code> or <code>[[federation.peers]]</code> with <code>transport = "unix" | "stdio" | "ssh"</code> (alongside <code>"grpc"</code> and <code>"http"</code>) without child apps running their own HTTP/TCP servers. Newly mounted <code>stdio://</code> and <code>ssh://</code> peers default to <code>T2</code> quarantine (<code>FED-025</code>), enforce zero bearer passthrough (<code>FED-027</code>), require a 64-hex <code>sha256</code> pin for <code>stdio</code> (<code>SEC-062</code>), and accept optional <code>idle_ttl_ms</code> (<code>1_000..=86_400_000</code>) and <code>ssh_identity_file</code> / <code>ssh_known_hosts_file</code>:</p>"""
                + code_block(
                    '[[branches]]\nid = "notes_app"\nprotocol = "peer"\ntrust = "T2"\n\n[branches.peer]\ntransport = "unix"\nendpoint = "unix:///run/user/1000/notes-app/gap.sock"\n\n[[branches]]\nid = "inventory_cli"\nprotocol = "peer"\ntrust = "T2"\n\n[branches.peer]\ntransport = "stdio"\nendpoint = "stdio:///opt/gap-subgraphs/inventory-peer"\nargs = ["--serve-stdio"]\nsha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\nidle_ttl_ms = 300000\n\n[[federation.peers]]\nid = "edge_host"\ntransport = "ssh"\nendpoint = "ssh://gap@192.168.10.20:22/usr/local/bin/edge-gap-peer"\nssh_identity_file = "/etc/gap/keys/id_ed25519"\nssh_known_hosts_file = "/etc/gap/keys/known_hosts"\nidle_ttl_ms = 300000',
                    "toml",
                    "prod-local-peers-toml",
                    "en",
                    title="gap.toml — Declarative unix://, stdio:// & ssh:// Peer Subgraphs (FED-020..022)",
                )
                + code_block(
                    '# Start auto-hibernating hub with local IPC + offline PQC LAN\ngap hub start --config gap.toml --idle-timeout 300 --lan\n\n# Pair peer via RFC 10073 BLAKE3 SAS or QR URI (starts in T2 quarantine)\ngap hub pair --peer-id edge-1 --endpoint lan+pqc://192.168.10.12:9444 \\\n  --peer-public-key <b64url_1984B> --confirm 482-913 --nonce <64_hex>\ngap hub peers --json\ngap hub unpair edge-1',
                    "terminal",
                    "prod-m16-hub",
                    "en",
                    title="Terminal — Local Hub Lifecycle & Offline PQC LAN Pairing (FED-024)",
                ),
            },
        ],
        "markdown": """# Multi-Mode Transports, Cache, Embeddings, `[router]` & PQC (GAP v2.2.0)

- **`[router]` System-1 v2 & Native HTTPS TLS (`ADR-054`, `RTE-047`..`051`):** Supports `provider = "gemini_decisions"` (`gemini-decision-2`), `jev` (`jev-1.16.0` LTSafe), optional 2-key `{"true","false"}` `NOUL` criteria, object/string `score.legend`, `[router]` `tls_ca_secret` / `use_system_ca_bundle` / `pqc_tls_mode`, fail-closed `INV-17` fallback, `RTE-067` recalibration, and `gap doctor` checks.

- **Multi-Mode & Scale (`ADR-048`..`050`):** `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`), declarative `[branches.peer]` / `[[federation.peers]]` (`transport = "grpc" | "http" | "unix" | "stdio" | "ssh"`, 64-hex `sha256` pin for `stdio`, `FED-020`..`022`, `FED-025`, `FED-027`), 9 canonical `EndpointUri` schemes, `SnapshotCache` warm starts, `[gateway.response_cache]` (Moka, Cedar-scoped, auto-invalidated on branch mutation), `[limits.cluster_quota]` (`cluster_replicas`), and 4-trait distributed `gap-store` / `store-surreal` parity.
- **PQC & SurrealDB v4:** `pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"`, `gap receipt verify --require-pqc`, and SurrealDB v4 `path_scoped_v4` (`DATA-015`).
- **`[ingest.enricher]` (`ADR-042`):** Control-plane-only schema enrichment supporting local Ollama/vLLM and cloud OpenAI/Anthropic/Azure/Bedrock over `gap-net` PQC TLS 1.3.
- **`[embeddings]` (`ADR-045`):** 5 dialects (`in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`), privacy lock (`allow_cloud_embeddings = false`), Matryoshka truncation, and deterministic `INV-17` BM25 fallback.
""",
    }

    # 15. RELEASES & BENCHMARKS
    u, _ = _ctx("releases-and-benchmarks")
    pages["releases-and-benchmarks"] = {
        "lead": (
            "Chronological release notes across milestones M8 through M23 (v1.1 through v2.2.0) and verified local release benchmark tables from bench/results/."
        ),
        "learn_bullets": [
            "Trace every capability shipped from M8 (v1.1) to v2.2.0 (M23 Live UNO, AI Video & 40-Lang AST/WASM) with exact ADR, OPT, and invariant IDs.",
            "Inspect measured throughput, memory reductions, and p50/p95/p99 latencies across all M23, M22, M21 Adaptive Engine, M17 LMAX, M16, M9, and M8 suites.",
            "Review egress, redaction, zero-FN, 43/43 forbid(unsafe_code), and cost-cap gates enforced before release.",
        ],
        "sections": [
            {
                "id": "m8-m15-history",
                "h2": "1. Release Changelog: GAP v1.1 (M8) to v2.2.0 (M23)",
                "subheadings": [],
                "html": f"""<ul>
  <li><strong>GAP v2.2.0 (Milestone M23 · <code>2026-12-30</code> · <code>43/43</code> zero-<code>unsafe</code> · <code>18</code> protocols · <code>67</code> ADRs · <code>198/198</code> WPs · <code>40</code> AST languages):</strong> Added <strong>Live LibreOffice UNO <code>.oxt</code> extension &amp; bridge client</strong> (<code>ADR-065</code>, <code>DOC-013</code>..<code>016</code>), <strong>AI video/film provider connectors</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code> over <code>gap-net</code> L2, <code>ADR-066</code>, <code>MED-009</code>..<code>014</code>), and <strong><code>lang-extended</code> (17) + <code>lang-fp</code> (10 FP incl. pure-Rust Clojure) for 40 built-in languages (<code>code-all-grammars</code> default in <code>gap</code> CLI) + safe-Rust <code>wasmi</code> WASM grammar sandbox &amp; <code>examples/wasm-grammar-pack/</code></strong> (<code>ADR-067</code>, <code>KGR-013</code>..<code>016</code>). Measured <code>bench/results/m23/</code> (<code>3/3 PASS</code>): UNO <code>p50 = 0.202 ms / p95 = 0.681 ms</code> (<code>3/3</code> approval/replay, spotlighting ok), <strong>4/4</strong> media providers (<code>0</code> unauthorized, <strong>99.99%</strong> byte reduction <code>296 B</code> vs <code>5,592,536 B</code>), <strong>5/5</strong> M23 base grammars + cached <code>wasmi</code> <code>p50 = 0.031 ms</code> (<strong>5/5</strong> traps blocked).</li>
  <li><strong>GAP v2.1.1 (Milestone M22 · <code>2026-12-29</code> · <code>43/43</code> zero-<code>unsafe</code> · <code>18</code> protocols · <code>64</code> ADRs · <code>190/190</code> WPs):</strong> Added <strong>A2A Dual-Tier Profiles &amp; opt-in <code>T0/T1</code> Fleet Introspection</strong> (<code>ADR-060</code>, <code>PROF-001</code>..<code>008</code>), <strong>Tree-sitter <code>0.27.1</code> AST + <code>BLAKE3</code> delta + Vectorless <code>HierarchicalTreeIndex</code></strong> (<code>ADR-061</code>, <code>KGR-001</code>..<code>012</code>, <code>try_patch_same_topology</code>), <strong><code>gap-ngc-lsp</code></strong> lazy sandboxed LSP bridge with <code>gap-approval-v2</code> replay guard (<code>ADR-062</code>), <strong><code>gap-ngc-docs</code></strong> universal vectorless docs / Obsidian (filtered <code>.canvas</code>) / 2-tier pure-Rust PDF &amp; Office adapter (<code>ADR-063</code>), and <strong><code>ArtifactRef</code> + <code>gap-ngc-media</code></strong> resumable cost-capped timelines (<code>ADR-064</code>). Measured <code>bench/results/m22/</code> (<code>4/4 PASS</code>): <strong>91.27%</strong> AST token reduction (<code>p50 = 4.93 ms</code>, <code>p99 = 5.78 ms &lt; 15.0 ms</code>, <code>max_dirty = 0</code>), <strong>59/59</strong> adversarial rejected / <strong>4/4</strong> fleet denials (<code>p99 = 0.037 ms</code>), <strong>0</strong> Obsidian leaks (<code>full_index = 5.16 ms</code>, <code>p99 = 2.59 ms</code>), and <strong>99.92%</strong> media byte reduction (<code>p99 = 1.36 ms</code>, <strong>6/6</strong> cost/approval matrix exact).</li>
  <li><strong>GAP v2.0.1 (Security Patch · <code>M20 r7–r12</code> · <code>2026-12-22</code> · <code>40/40</code> zero-<code>unsafe</code> · <code>0</code> new crates):</strong> Landed six follow-up M20 security-hardening rounds on top of immutable <code>v2.0.0</code> (<code>9dde231</code>) across <code>gap-ql</code>, <code>gap-plan</code>, <code>gap-transport</code>, <code>gap-mcp</code>, <code>gap-agui</code>, <code>gap-a2a</code>, and <code>gap-server</code> (<code>m20_security_hardening</code> <strong>14/14</strong>): rejected undefined/cyclic fragment bombs and embedded <code>submitTask</code> GAP-QL bombs, closed <code>@skip</code>/<code>@include</code> polymorphic authz bypasses, hardened <code>submitTask</code> op/variable defaults and depth-4 explain/<code>foreach</code> persisted bounds, propagated <code>LimitsConfig</code> to MCP/AG-UI/A2A facades, and fixed amplification/shadowing/false-positive regressions.</li>
  <li><strong>GAP v2.0.0 (Milestone M21 · <code>2026-12-22</code> · <code>40/40</code> zero-<code>unsafe</code> · <code>0</code> new crates · <code>ADR-057</code>..<code>059</code>, <code>OPT-001</code>..<code>016</code>):</strong> Shipped the <strong>Adaptive Hardware-Symbiotic Engine</strong> (<code>spec/20-adaptive-engine.md</code>, <code>180/180</code> WPs done, <code>59</code> ADRs): negative-only zero-trust <code>SplitBlockBloomFilter</code>, <code>BinaryFuse8Filter</code> (auto-fallback), CSPRNG <code>CountMinSketch</code>, <code>HyperLogLog</code>, and dual-window <code>RotatingNegativeShield</code>; startup <code>HardwareProfile</code> &amp; deterministic zero-ML <code>AdaptiveSelector</code>; zero-alloc <code>SlotPoolRing</code> (<strong>4.8 M ops/s</strong>, <strong>100.00%</strong> pointer stability); lock-free Aho-Corasick <code>Redactor</code> (<strong>8.19x</strong>, <strong>108.65 MiB/s</strong>); Cedar eq-class bitsets (<strong>61.51x</strong> / <strong>54.9 ns/res</strong> on 20-policy bundle; <code>13.25x</code> / <code>53.3 ns/res</code> on 3-policy fixture); SQ8 (<strong>28.13%</strong> f32), mean-centered Binary (<strong>3.13%</strong> f32), CSR-HNSW (<strong>90.4 us</strong>, <strong>10,912.5 QPS</strong>, <code>R@10 1.0000</code>), Block-Max WAND BM25 (<strong>58.11x</strong>, <code>0</code> mismatches), and <code>SnapshotSymbolTable</code> MPHF; Bloom semi-join (<strong>-94.24%</strong> wire) &amp; <code>ColumnarSoaTable</code> (<strong>-70.49%</strong> RAM); SQLite <code>IdempotencyStore</code> shield (<strong>100.00%</strong> fresh DB bypass, <strong>163.0 ns</strong> p50, <code>0</code> FN); plus <code>[engine]</code> config and <code>gap doctor</code> <code>engine.adaptive</code> (<code>check_adaptive_engine</code>).</li>
  <li><strong>GAP v1.5.1 (Milestone M20 · <code>2026-12-20</code> · <code>40</code> crates · <code>ADR-002</code>, <code>ARC-003</code>):</strong> Full-workspace security, zero-day, and contract hardening: retired <code>UNS-001</code>..<code>UNS-005</code> in <code>gap-s1</code> for <strong>zero <code>unsafe</code> across 100% of production crates</strong>; added <code>gap-approval-v2</code> tenant/branch/TTL binding; fixed IMDS <code>EgressGuard</code> bypass, fail-closed mTLS, LAN peer no-quarantine DoS, macOS Seatbelt <code>(literal &quot;/&quot;)</code> rule, JWT claim/float <code>NumericDate</code>/Ed25519/PQC receipt anchor checks, <code>grpc::serve_uds</code>, <code>NgcPeerService</code> ctx scrubbing, and <code>stdio</code> cancel-safety; mitigated billion-laughs fragment bombs, <code>T2</code> <code>extend type</code> hijacks, <code>FED-005</code>, <code>__typename</code> spoofing, <code>max_response_bytes</code> (<code>RUN-060</code>), CSPRNG cursor keys, <code>gap-route</code> <code>first &gt;= 65</code> panic &amp; <code>NaN</code> fail-open, and per-tenant BM25/HNSW; shipped <code>gap-ngc-computer</code> multi-row SDL/wire + camelCase <code>AxNode</code> + screenshot <code>data</code> + Ed25519 <code>ApprovalProof</code>, <code>gap-ngc-browser</code> <code>Chunk::Complete</code> + full typed SDL + WebMCP <code>Permissions-Policy</code> + no <code>file://</code> secrets, and OLAP UTF-8 slice panic fix; hardened <code>gap-store</code> (SQLite <code>0o700</code>/<code>0o600</code>, atomic blobs, Surreal conflict/persistence), <code>gap-ingest</code>, <code>gap-transport</code>, <code>gap-server</code> (cross-tenant <code>snapshot.tenant_id</code>, gRPC <code>inbound_enabled=false</code>, TCP TLS/HTTP/3, <code>GatewayAdmission</code>, <code>Idempotency-Key</code>), and <code>gap-cli</code> (<code>doctor_full</code>, Windows CSPRNG).</li>
  <li><strong>GAP v1.5.0 (Milestone M19 · <code>ADR-055</code>, <code>ADR-056</code>, <code>CUA-001</code>..<code>CUA-016</code>):</strong> Shipped semantic-first Computer Use &amp; Browser UI Graph across <code>40</code> crates and <code>15</code> protocols: <code>gap-ngc-browser</code> (pinned CDP WS, AXTree, W3C WebMCP), <code>gap-ngc-computer</code> (sandboxed fixed-argv OS accessibility drivers), <code>typeSecret(SecretRef)</code>, destructive <code>ApprovalProof</code> + Rule-of-Two gates, <code>KillSwitch</code>, <code>ResponseCache</code> exclusion, <code>gap-route</code> <code>CUA-015</code> priority, and <code>gap doctor</code> <code>check_cua_branches</code>.</li>
  <li><strong>GAP v1.4.1 (Milestone M18 · <code>ADR-054</code>, <code>RTE-047</code>..<code>051</code>, <code>RTE-067</code>):</strong> Added Google <code>provider = "gemini_decisions"</code> (alias <code>"gemini_decision_2"</code> &rarr; <code>gemini-decision-2</code>, full <code>[0.0, 1.0]</code> <code>noul</code> probabilities, spread-aware <code>score.confidence</code>, and <code>usage.total_input_tokens</code> / <code>total_output_tokens == 0</code>) alongside <code>gemini_decision_1</code> compat; added TypeSafe <code>Jev 1.16.0 LTSafe</code> (<code>jev-1.16.0</code>) + optional 2-key <code>{{"true","false"}}</code> <code>NOUL</code> criteria (<code>DecisionQuestion::NoulWithCriteria</code>) and object/string <code>score.legend</code>; routed System-1 <code>https://</code> calls natively through <code>gap-net</code> TLS (<code>router.tls_ca_secret</code>, <code>router.use_system_ca_bundle</code>, <code>router.pqc_tls_mode</code>) with fail-closed <code>INV-17</code> fallback (<code>GAP_DISCOVERY_DEGRADED</code>), deterministic <code>RTE-067</code> <code>CalibrationTable</code> invalidation across model versions, and <code>gap doctor</code> <code>[router]</code> production deprecation warnings.</li>
  <li><strong>GAP v1.4.0 (Milestone M17 · <code>ADR-051</code>..<code>ADR-053</code>, <code>spec/18-lmax-high-throughput.md</code>):</strong> Delivered <strong>100% safe-Rust LMAX Disruptor rings</strong> (<code>SpscRing</code>, <code>MpscRing</code> Smart Batching, <code>SpmcBroadcastRing</code>, <code>SequenceCursor</code>, <code>WaitStrategy</code>), rebuilt <code>NonBlockingAuditSequencer</code> onto lock-free lanes coalescing SQLite WAL <code>fsync</code> commits (<strong>125.0x</strong> batching with intact BLAKE3 hash chains), added Cedar-isolated <code>OperationCache</code> + pre-parse <code>ResponseCache</code> fast-path (<strong>8.8 us</strong> p50 / <strong>102,921.4 ops/s</strong>), shipped auto-negotiated 10-byte <code>"GAPB"</code> v1 binary pipelined &amp; batched framing across <code>unix://</code>, <code>stdio://</code>, and <code>lan+pqc://</code> (<strong>47,147.3 ops/s</strong>, <strong>2.07x</strong> vs NDJSON, plus <code>gap exec --framing auto|json|binary</code>), added tenant-isolated <code>MicroBatchCoalescer</code> (<strong>93.75%</strong> call reduction) &amp; <code>DisruptorSubscriptionHub</code>, and added <code>ThreadPerCore</code> <code>SO_REUSEPORT</code> HTTP serving (<code>23,544.5 ops/s</code> 4 shards / <code>53,867.6 ops/s</code> single-listener, <code>0</code> failures).</li>
  <li><strong>GAP v1.3.0 (Milestone M16 · <code>ADR-048</code>..<code>ADR-050</code>, <code>spec/17-local-lan-and-scale.md</code>):</strong> Shipped <strong>0–3 hot-toggle <code>[transport_modes]</code></strong> (<code>TransportModeController</code>, uniform GAP-QL across all modes), validated 9-scheme <code>EndpointUri</code> parser + server-stamped <code>TransportOrigin</code> provenance, hardened local IPC (<code>0700/0600</code> UDS + <code>SO_PEERCRED</code>/<code>LOCAL_PEERCRED</code>, owner-only Windows named pipes, sandboxed idle-TTL <code>StdioPeerTransport</code>, fixed-argv <code>SshPeerTransport</code>, and modular <code>embed-ipc</code> feature), offline PQC LAN mesh (<code>lan+pqc://</code> hybrid <code>ML-DSA-65 + Ed25519</code> over <code>X25519MLKEM768</code>, RFC 10073 SAS/QR TOFU pairing defaulting to <code>T2</code>, and scoped LAN <code>EgressGuard</code>), BLAKE3-verified atomic <code>SnapshotCache</code>, opt-in Cedar-scoped Moka <code>ResponseCache</code> + <code>cluster_replicas</code> quota divisor + 4-trait CAS <code>DistributedStore</code> / <code>store-surreal</code> parity, and <code>gap {{exec, ls, search, schema, decide, hub}}</code> local CLI workflows (<code>22</code> total subcommands).</li>
  <li><strong>GAP v1.2.6 (Milestone M15 · <code>ADR-047</code>, <code>FED-014</code>, <code>CMP-029</code>):</strong> Added modular Cargo features (<code>embed-minimal</code>, <code>http3</code>, <code>s1</code>, 11 <code>adapter-*</code> features, synchronized <code>rusqlite 0.43.0</code> keeping <code>rustls 0.23.46</code>), upgraded <a href="{esc(u('install-and-rust-sdk'))}#embed-mesh-v2"><code>EmbeddedGateway</code> v2</a> with lock-free <code>ConnectorRegistryHandle</code> (<code>ArcSwap</code>), <code>InProcess</code> / <code>InProcessTaskTransport</code>, <code>routes_explicit()</code> / <code>into_routes_explicit()</code> SPA compatibility, dynamic <code>register_branch()</code> / <code>unregister_branch()</code> with rollback, direct <code>execute()</code> / <code>decide()</code>, and dual-mode <code>with_a2a_text_agent()</code> hook; removed all <code>node:*</code> / <code>process.*</code> imports from <code>sdks/typescript/src/</code> using pure-JS FIPS 180-4 SHA-256 + WebCrypto <code>SubtleCrypto</code>, synced Python SDK APIs, and closed all <code>5</code> remaining <code>LOW</code> items in <code>docs/known-issues.md</code>.</li>
  <li><strong>GAP v1.2.5 (Milestone M14 · <code>ADR-046</code>, <code>FED-002</code>, <code>FED-013</code>, <code>CMP-024</code>, <code>GQL-025</code>, <code>RTE-050</code>):</strong> Shipped production <strong>A2A v1.0</strong> as unified protocol #13 (<code>[branches.a2a]</code>, v0.2/v0.3 JSON-RPC alias normalization, <code>GapNetA2aTransport</code> with zero client bearer passthrough <code>INV-15</code>, <code>ServerA2aTaskBackend</code> &amp; <code>ConnectorDelegatedStepClient</code>, <code>OpKind::Task</code> compilation, and <code>POST /gap/ngc/v1/{{rpc}}</code>), added 0-output-token System-1 decision primitive <code>Query.gap.decide</code> (<code>CHOICE</code>/<code>SCORE</code>/<code>NOUL</code>), and released <code>gap_server::embed::EmbeddedGatewayBuilder</code> fail-closed <code>403</code> with Master&harr;Child E2E loopback tests.</li>
  <li><strong>GAP v1.2.4 (Milestone M13 · <code>ADR-045</code>, <code>RTE-007</code>..<code>RTE-009</code>, <code>ING-039</code>):</strong> Delivered <a href="{esc(u('production-config'))}#universal-embeddings"><code>[embeddings]</code></a> across <strong>5 standard dialects</strong> (<code>in_process</code> pure-Rust SafeTensors + <code>tokenizer.json</code>, <code>openai_compatible</code>, native <code>ollama</code> <code>/api/embed</code>, native <code>gemini</code> <code>:batchEmbedContents</code>, native <code>cohere</code> <code>/v2/embed</code>), 26+ presets + custom models, Matryoshka <code>truncate_dimensions</code>, snapshot-pinned <code>&lt;model_id&gt;@&lt;effective_dim&gt;</code>, privacy lock <code>allow_cloud_embeddings = false</code>, PQC TLS 1.3 via <code>gap-net</code>, <code>INV-17</code> BM25 fallback, and <strong>0 new external crates</strong> in <code>Cargo.lock</code>.</li>
  <li><strong>GAP v1.2.3 (Milestone M12 · <code>ADR-043</code>, <code>ADR-044</code>):</strong> Reconciled offline vendor/Dependabot crates (<code>rusqlite 0.41.1</code>, <code>tonic 0.14.9</code>, <code>prost 0.14.6</code>, <code>uuid 1.29.3</code>, <code>0</code> RUSTSEC), SHA-pinned CI workflows (<code>SEC-114</code>), added GraphQL anti-harvesting controls (<code>GQL-063</code>/<code>GQL-064</code>), implemented lock-free binary tree-fold reduction in <code>gap-exec</code> (<code>FLOW-013</code>, <code>INV-02</code>), and refreshed bilingual portal styling under <code>DESIGN.md</code>.</li>
  <li><strong>GAP v1.2.2 (Milestone M11 · <code>ADR-042</code>, <code>ING-036</code>..<code>ING-038</code>):</strong> Shipped control-plane schema enricher <a href="{esc(u('production-config'))}#control-plane-llm-enricher"><code>[ingest.enricher]</code></a> supporting <code>openai_compatible</code> and <code>anthropic</code> with DNS-pinned locality, mandatory cloud <code>https://</code> + PQC TLS 1.3, and unconditional <code>Redactor</code> scrubbing while keeping <code>gap-s1</code> and execution 100% deterministic.</li>
  <li><strong>GAP v1.2.1 (Milestone M10 · <code>ADR-040</code>, <code>ADR-041</code>):</strong> Upgraded crypto to pure-Rust post-quantum <code>X25519MLKEM768</code> + hybrid <code>ML-DSA-65/87</code> (banning RSA &lt; 4096-bit, zero <code>aws-lc-rs</code>), added BSL-clean SurrealDB v4 (<code>path_scoped_v4</code>), and released the <code>agentskills.io</code> skill bundle (<code>skills/gap-protocol/</code>).</li>
  <li><strong>GAP v1.2a (Milestone M9 · <code>ADR-033</code>..<code>040</code>) &amp; GAP v1.1 (Milestone M8 · <code>ADR-029</code>..<code>032</code>):</strong> Shipped single-path <code>gap-net</code> egress guard (<code>0</code> CI violations), shared <code>Arc&lt;Redactor&gt;</code>, W3C VC v2.0 execution receipts, Vector NGC, Static Dataflow Pipelines, Cross-Node Federation, Columnar <code>@format</code>, NDC v0.2, OLAP, SurrealDB 3.x, Live SSE subscriptions, and passed Round 2 Security Hardening with <strong>0 CRITICAL/HIGH/MEDIUM</strong> findings across <strong>20 fuzz targets</strong>.</li>
</ul>""",
            },
            {
                "id": "m23-benchmarks",
                "h2": "2. GAP v2.2.0 (M23) Release Benchmarks (`bench/results/m23/`)",
                "subheadings": [],
                "html": """<p>Measured directly against the compiled release binary (<code>bench/results/m23/*.json</code>, <code>Darwin 25.6.0 x86_64</code>, <code>Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz</code>, <code>16</code> cores, <code>rustc 1.98.1</code>, base commit <code>ef50c87</code>, <code>schema_version: &quot;gapbench-m23/v1&quot;</code>, <code>all_m23_gates_pass: true</code>):</p>"""
                + data_table(
                    "GAP v2.2.0 (M23) Three-Suite Release Benchmarks (bench/results/m23/)",
                    ["M23 Gate", "Spec & ADR", "Measured p50 / p95 Latency", "Reduction / Pass Rate", "Safety / Verdict"],
                    [
                        ["<strong><code>G-M23-1</code> Live LibreOffice UNO Bridge</strong> (<code>.oxt</code> + loopback/UDS)", "<code>DOC-013..016</code> · <code>ADR-065</code>", "<code>0.202 ms / 0.681 ms</code> (<code>20</code> samples)", "<strong>3/3</strong> approval/replay matrix", "<code>spotlighting_ok = true</code> · <strong>PASS</strong>"],
                        ["<strong><code>G-M23-2</code> AI Video/Film Providers</strong> (<code>ComfyUI</code>, <code>Veo</code>, <code>Kling</code>, <code>OmniStudio</code>)", "<code>MED-009..014</code> · <code>ADR-066</code>", "<code>20.855 ms / 23.485 ms</code> (<code>4</code> samples)", "<strong>4/4</strong> succeeded · <strong>99.99%</strong> bytes (<code>5,592,536 &rarr; 296 B</code>)", "<code>0</code> unauthorized dispatches · <strong>PASS</strong>"],
                        ["<strong><code>G-M23-3</code> Expanded AST (<code>5</code> langs) &amp; <code>wasmi</code> Sandbox</strong>", "<code>KGR-013..016</code> · <code>ADR-067</code>", "<code>wasmi</code>: <code>0.031 ms / 0.434 ms</code> (<code>15</code> samples)", "<strong>5/5</strong> grammars (<code>swift</code>, <code>kotlin</code>, <code>sql</code>, <code>protobuf</code>, <code>graphql</code>)", "<strong>5/5</strong> traps blocked · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m22-benchmarks",
                "h2": "3. GAP v2.1.1 (M22) Release Benchmarks (`bench/results/m22/`)",
                "subheadings": [],
                "html": """<p>Measured directly against the compiled release binary (<code>bench/results/m22/*.json</code>, <code>Darwin 25.6.0 x86_64</code>, <code>Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz</code>, <code>16</code> cores, <code>rustc 1.100.1</code>, base commit <code>5709eee</code> / <code>c120911</code>, <code>schema_version: &quot;gapbench-m22/v1&quot;</code>, <code>all_m22_gates_pass: true</code>):</p>"""
                + data_table(
                    "GAP v2.1.1 (M22) Four-Suite Release Benchmarks (bench/results/m22/)",
                    ["M22 Gate", "Spec & ADR", "Measured p50 / p99 Latency", "Reduction / Pass Rate", "Safety / Verdict"],
                    [
                        ["<strong><code>G-M22-1</code> Code Vectorless AST &amp; Delta</strong> (<code>48</code> polyglot files)", "<code>KGR-001..007</code> · <code>ADR-061</code>", "<code>4.932 ms / 5.782 ms</code> (<code>21</code> samples)", "<strong>91.27%</strong> tokens (<code>57,718 &rarr; 5,037</code>)", "<code>max_dirty = 0</code> (&lt; 15 ms) · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-2</code> A2A Profiles &amp; Fleet Introspection</strong>", "<code>PROF-001..008</code> · <code>ADR-060</code>", "<code>0.015 ms / 0.037 ms</code> (<code>100</code> samples)", "<strong>59/59</strong> adv. rejected · <strong>4/4 (100.0%)</strong> denied", "<code>0</code> T2/tenant/secret leaks · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-3</code> Docs &amp; Obsidian Privacy</strong> (<code>20</code> pub / <code>5</code> priv)", "<code>DOC-001..012</code> · <code>ADR-063</code>", "<code>2.076 ms / 2.588 ms</code> (full <code>5.164 ms</code>)", "<code>21</code> visible docs", "<strong>0</strong> outline/search/backlink/task/canvas leaks · <strong>PASS</strong>"],
                        ["<strong><code>G-M22-4</code> Media <code>ArtifactRef</code> &amp; Cost-Cap</strong> (<code>262,144 B</code>)", "<code>MED-001..008</code> · <code>ADR-064</code>", "<code>1.218 ms / 1.357 ms</code> (<code>20</code> samples)", "<strong>99.92%</strong> bytes (<code>349,592 &rarr; 284 B</code>)", "<strong>6/6 (100.0%)</strong> matrix exact · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m21-benchmarks",
                "h2": "4. GAP v2.0.0 (M21) Adaptive Engine Release Benchmarks (`bench/results/m21/`)",
                "subheadings": [],
                "html": """<p>Measured directly against the compiled release binary (<code>bench/results/m21/m21-results.json</code>, commit <code>b38feda</code>, <code>macos x86_64</code>, SIMD <code>Avx2</code> / <code>16</code> cores / <code>64 B</code> cache line, seed <code>5134473342663852033</code>, <code>all_m21_gates_pass: true</code>):</p>"""
                + data_table(
                    "GAP v2.0.0 (M21) Six-Suite Adaptive Engine Release Benchmarks (bench/results/m21/m21-results.json)",
                    ["M21 Suite & Workload", "Spec & ADR", "Measured p50 / p99 Latency", "Throughput / Reduction / Speedup", "Safety / Gate"],
                    [
                        ["<strong>Suite 1: <code>redactor_aho_corasick</code></strong> (<code>1,000</code> secrets, <code>16,384 B</code>)", "<code>OPT-008</code> · <code>ADR-059</code>", "Automaton: <strong>181.7 / 192.3 us</strong> (vs 1234.3 / 1273.7 us)", "<strong>8.19x</strong> speedup · <strong>108.65 MiB/s</strong> (vs 13.26 MiB/s)", "Exact parity · <strong>PASS</strong>"],
                        ["<strong>Suite 2: <code>vector_quantized_and_csr_hnsw</code></strong> (<code>25k x 128d</code>, top-10)", "<code>OPT-010</code> · <code>ADR-059</code>", "<code>hnsw_csr</code>: <strong>90.4 / 129.9 us</strong> · <code>sq8</code>: 1137.3 / 1286.3 us · <code>bin</code>: 1251.8 / 27736.0 us", "<code>hnsw_csr</code>: <strong>10,912.5 QPS</strong> · <code>sq8</code>: <strong>28.13%</strong> f32 (868.7 QPS) · <code>bin</code>: <strong>3.13%</strong> f32 (553.7 QPS)", "<code>R@10 1.0000</code> all · <strong>PASS</strong>"],
                        ["<strong>Suite 3: <code>bm25_block_max_wand</code></strong> (<code>50,000</code> docs, <code>4,674</code> blocks)", "<code>OPT-010</code> · <code>ADR-059</code>", "BMW: <strong>224.7 / 569.5 us</strong> (vs 12951.5 / 21872.8 us)", "<strong>58.11x</strong> speedup", "<code>0</code> mismatches · <strong>PASS</strong>"],
                        ["<strong>Suite 4: <code>cedar_equivalence_bitset</code></strong> (<code>20</code> pol., <code>50k</code> res, <code>32</code> classes)", "<code>OPT-009</code> · <code>ADR-059</code>", "<strong>2744.2 us/round</strong> (vs 168789.9 us/round)", "<strong>61.51x</strong> speedup · <strong>54.9 ns/res</strong> (<strong>18.22M evals/s</strong>)", "<code>0</code> mismatches · <strong>PASS</strong>"],
                        ["<strong>Suite 5: <code>bloom_semi_join_and_soa</code></strong> (<code>20,000</code> rows, <code>5%</code> sel.)", "<code>OPT-012..013</code> · <code>ADR-057</code>", "Bloom filter: <code>1,595,775.0 rows/s</code>", "Bloom: <strong>-94.24%</strong> wire (27,646 B SBBF / 24,576 B Fuse8) · SoA: <strong>-70.49%</strong> RAM (758,632 B)", "<code>0</code> FN, FPR <code>0.0080</code>, lossless · <strong>PASS</strong>"],
                        ["<strong>Suite 6: <code>idempotency_shield_and_slot_pool</code></strong>", "<code>OPT-007</code>, <code>OPT-012</code> · <code>ADR-058</code>", "Shield: <strong>163.0 / 293.0 ns</strong> (vs 10812.0 ns SQLite) · Pool: <strong>153.0 / 188.0 ns</strong>", "<strong>100.00%</strong> fresh DB bypass (<code>10k/10k</code>) · Pool: <strong>4.79M ops/s</strong> (<code>4.8 M</code>)", "<code>0</code> FN, <strong>100.00%</strong> ptr stability · <strong>PASS</strong>"],
                    ],
                )
                + """<p class="diagram-caption"><em>Suite 4 Note (ADR-021):</em> On the minimal 3-policy fixture measured earlier at commit <code>b38feda</code>, <code>evaluate_decisions_by_class</code> measured <strong>13.25x</strong> (<code>2666.2 us</code> vs <code>35319.7 us</code> per round, <strong>53.3 ns/res</strong>, <code>0</code> mismatches). The 20-policy bundle above reflects realistic multi-branch policy evaluation cost while staying sub-100 ns/res.</p>""",
            },
            {
                "id": "m17-benchmarks",
                "h2": "5. GAP v1.4.0 (M17) LMAX & Binary IPC Benchmarks (`bench/results/m17/`)",
                "subheadings": [],
                "html": """<p>Measured directly against the compiled release binary (<code>bench/results/m17/m17_suites.json</code>, <code>macos/x86_64</code>, seed <code>0x4741504D31370001</code>, <code>all_m17_gates_pass: true</code>):</p>"""
                + data_table(
                    "GAP v1.4.0 (M17) Six-Suite LMAX & Binary IPC Benchmarks (bench/results/m17/m17_suites.json)",
                    ["M17 Suite & Workload", "Spec & ADR", "Measured p50 / p95 Latency", "Throughput / Speedup", "Safety / Gate"],
                    [
                        ["<strong>Suite 1: LMAX Ring Buffers</strong> (<code>1P-1C / 4P-1C / 1P-4C</code>)", "<code>RUN-100..102</code> · <code>ADR-051</code>", "SPMC: <strong>354 / 487 ns</strong> · SPSC: <strong>306 / 428 ns</strong> · MPSC Adapt/Spin: 1,174 / 1,211 ns p50", "SPMC: <strong>7,610,179.0 ops/s</strong> (<strong>2.67x</strong> vs Mutex) · SPSC: <strong>2,600,810.4 ops/s</strong>", "Lossless Checksum · <strong>PASS</strong>"],
                        ["<strong>Suite 2: Diamond Audit WAL Sequencer</strong> (<code>4P</code> Async)", "<code>RUN-103</code> · <code>INV-14</code>", "Caller enqueue: <strong>3.80 / 6.39 us</strong> (23.50 us p99) · Priv sync: 548.0 / 675.6 us", "Enqueue: <strong>748,157.2 ops/s</strong> · WAL commit: <strong>98,593.5 ops/s</strong> (<strong>125.0x</strong> <code>fsync</code> batching)", "Intact 4,004 BLAKE3 Chain · <strong>PASS</strong>"],
                        ["<strong>Suite 3: Fast-Path Pipeline</strong> (<code>400q</code>)", "<code>RUN-106..108</code> · <code>ADR-052</code>", "OpCache: 239.4 / 368.7 us (vs 324.0 us) · Pre-parse RespCache: <strong>8.8 / 9.0 us</strong>", "OpCache: <strong>3,883.9 ops/s</strong> (<strong>1.33x</strong>) · Pre-parse RespCache: <strong>102,921.4 ops/s</strong> (<strong>35.15x</strong> vs uncached; <strong>58.5x</strong> vs M16)", "Fail-Closed Tenant Iso · <strong>PASS</strong>"],
                        ["<strong>Suite 4: <code>GAPB</code> v1 Binary IPC vs NDJSON</strong>", "<code>OPS-057..058</code> · <code>FED-029</code>", "<code>GAPB</code> Pipe x16: <strong>20.1 / 23.7 us</strong> · Batch x16: 21.3 / 29.4 us · NDJSON seq: 41.2 / 47.6 us", "<code>GAPB</code> Pipe x16: <strong>47,147.3 ops/s</strong> (<strong>2.07x</strong> vs NDJSON; <strong>70.1x</strong> vs M16 UDS) · Batch x16: <strong>43,345.8 ops/s</strong>", "Valid Data &amp; Bounds · <strong>PASS</strong>"],
                        ["<strong>Suite 5: MicroBatch &amp; SPMC Sub Hub</strong>", "<code>RUN-104..105</code> · <code>INV-18</code>", "SPMC publish: <strong>1.0 / 1.2 us</strong> · Coalesced wave: 2,554.9 us", "<strong>128 &rarr; 8</strong> upstream calls (<strong>93.75%</strong> collapse) · SPMC <strong>123,744.1 ops/s</strong>", "Tenant Iso &amp; <code>GAP_OVERLOADED</code> · <strong>PASS</strong>"],
                        ["<strong>Suite 6: HTTP/1.1 Keep-Alive Topologies</strong> (<code>8</code> clients)", "<code>OPS-059..060</code> · <code>RUN-090</code>", "Single listener: <strong>124.4 / 188.8 us</strong> · <code>SO_REUSEPORT</code> 4 shards: 319.9 / 387.9 us", "Single: <strong>53,867.6 ops/s</strong> (0.06 ms drain) · 4-shard ThreadPerCore: <strong>23,544.5 ops/s</strong> (<strong>40.0x</strong> vs M16 HTTP; 0.29 ms drain)", "<strong>1,200 / 1,200</strong> OK (<strong>0 failed</strong>) · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m16-benchmarks",
                "h2": "6. GAP v1.3.0 (M16) Release Benchmarks (`bench/results/m16/`)",
                "subheadings": [],
                "html": """<p>Measured directly against the compiled release binary (<code>bench/results/m16/m16_suites.json</code>, deterministic seed <code>0x4741504D31360001</code>, <code>all_m16_gates_pass: true</code>; dual-stack HTTP/3 QUIC continues verified via <code>crates/gap-transport/tests/http3.rs</code> and <code>crates/gap-server/tests/http3_dual_stack.rs</code>):</p>"""
                + data_table(
                    "GAP v1.3.0 (M16) Five-Suite Release Benchmarks (bench/results/m16/m16_suites.json)",
                    ["M16 Suite & Workload", "Spec & ADR", "p50 / p95 Latency", "Throughput / Speedup", "Safety / Gate"],
                    [
                        ["<strong>Suite 1: Multi-Mode Transports (500 ops)</strong>", "<code>OPS-050..051</code> · <code>FED-020..021</code>", "Stdio: <strong>319.9 / 539.9 us</strong> · UDS: 1,385.9 / 2,325.8 us · In-Proc: 1,345.2 / 2,334.9 us · HTTP/1.1: 1,614.2 / 2,647.4 us", "<strong>2,894.8</strong> (0.24x) · <strong>672.6</strong> · <strong>690.7</strong> · <strong>588.2 ops/s</strong>", "Uniform GAP-QL · <strong>PASS</strong>"],
                        ["<strong>Suite 2: <code>SnapshotCache</code> Warm Startup</strong>", "<code>OPS-054</code> · <code>ADR-050</code>", "16 ops: <strong>1,373.3 / 2,249.6 us</strong> (vs 4,790.9 / 6,126.8 live) · 64 ops: 4,864.5 / 6,723.9 us", "<strong>3.5x</strong> (16 ops, 14,231 B) · <strong>1.5x</strong> (64 ops, 53,442 B)", "BLAKE3 Fail-Closed · <strong>PASS</strong>"],
                        ["<strong>Suite 3: <code>ResponseCache</code> Offload (1,000q)</strong>", "<code>RUN-097..099</code> · <code>OPS-056</code>", "Cached <strong>468.9 / 977.4 us</strong> vs Uncached 1,445.4 / 2,302.0 us", "<strong>2.68x</strong> (<strong>1,758.0</strong> vs 655.2 ops/s) · <strong>2.36x</strong> p95 · <strong>99.2%</strong> DB offload", "Origin Iso &amp; Invalidation · <strong>PASS</strong>"],
                        ["<strong>Suite 4: <code>DistributedStore</code> 4-Trait CAS (4 / 8 replicas)</strong>", "<code>RUN-092..095</code> · <code>ADR-050</code>", "p50: Idemp <strong>17.8</strong> / 74.0 us · Lease 21.3 / 109.6 us · Audit 14.5 / 14.5 us · Ctx 2,301.0 / 8,991.4 us", "Idemp: <strong>90,534.2</strong> / <strong>77,838.9</strong> · Lease: <strong>79,549.3</strong> / <strong>58,058.0</strong> · Audit: <strong>49,478.7</strong> / <strong>55,825.1 ops/s</strong>", "Dedup &amp; Audit Hash Chain · <strong>PASS</strong>"],
                        ["<strong>Suite 5: 3-Cycle Multi-Door Hot-Toggle Drain</strong>", "<code>OPS-050</code> · <code>RUN-090</code>", "2,091.0 / 3,432.7 us (4,054.8 us p99) across 126 In-Proc / 100 UDS / 74 HTTP", "<strong>2,516.2 ops/s</strong> · Max drain <strong>1.871 ms</strong>", "<strong>300 / 300</strong> OK (<strong>0 torn</strong>) · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "m8-m9-benchmarks",
                "h2": "7. M8 & M9 Release Benchmarks (`bench/results/m8/` & `m9/`)",
                "subheadings": [],
                "html": data_table(
                    "GAP v1.1 (M8) & v1.2a (M9) Release Benchmarks (bench/results/m8/ & m9/)",
                    ["Capability Suite", "Spec & ADR", "p50 Latency (N=200 unless noted)", "Throughput", "Batching / Gate"],
                    [
                        ["<strong>Execution Receipts (VC v2.0 + Merkle v2)</strong>", "<code>REC-001..010</code> · <code>ADR-029</code>", "2.537 ms (sync) · <strong>0.035 ms</strong> (<code>BATCHED_ASYNC</code>)", "390.2 ops/s · <strong>26,674.5 ops/s</strong>", "1 vs 200 flushes · <strong>PASS</strong>"],
                        ["<strong>Vector NGC (Qdrant / pgvector / Chroma)</strong>", "<code>VEC-001..012</code> · <code>ADR-030</code>", "18.249 ms (Cedar pre-filter before ANN)", "<strong>11,043.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Static Dataflow Pipelines (DAG)</strong>", "<code>FLOW-001..012</code> · <code>ADR-031</code>", "<strong>2.540 ms</strong> (<code>FOREACH_ITEM</code> + Rule-of-Two)", "<strong>73,744.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>Cross-Node Supergraph Federation</strong>", "<code>FED-001..012</code> · <code>ADR-032</code>", "9.889 ms (SPIFFE mTLS + <code>Sketch</code> + <code>INV-20</code>)", "<strong>19,574.6 ops/s</strong>", "8 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Columnar Analytics (<code>@format</code>)</strong>", "<code>GQL-073</code> · <code>DATA-005</code> · <code>ADR-037</code>", "0.277 ms (N=200) · 1.398 ms (N=1000)", "<strong>431.5k–450.0k ops/s</strong>", "<strong>51.5%–52.2%</strong> byte savings · <strong>PASS</strong>"],
                        ["<strong>M9 Hasura / NDC / OLAP / Surreal <code>foreach</code></strong>", "<code>ADR-037..040</code> · <code>INV-18</code>", "0.758 / 1.085 / 97.828 / 1.095 ms", "<strong>261.2k / 183.0k / 2.1k / 161.0k ops/s</strong>", "1–4 vs 200 calls (1 RT) · <strong>PASS</strong>"],
                        ["<strong>M9 Live GraphQL SSE Subscriptions</strong>", "<code>GQLX-009</code> · <code>SEC-050</code> · <code>INV-12</code>", "0.247 ms (N=10) · <strong>2.626 ms</strong> (N=200)", "<strong>72,373.6 ops/s</strong>", "Cedar + @pii per event · <strong>PASS</strong>"],
                    ],
                ),
            },
            {
                "id": "measured-benchmarks",
                "h2": "8. Token Crossover, Transport & Recovery Telemetry (`ADR-021`)",
                "subheadings": [],
                "html": """<p>Measured directly against compiled release binaries (<code>bench/results/gapbench/baseline.json</code>, <code>bench/results/ga_local/report.json</code>, <code>bench/results/m16/m16_suites.json</code>, and <code>bench/results/m17/m17_suites.json</code>):</p>
<div class="kpi-grid">
  <div class="kpi"><div class="val">651 tokens</div><div class="lbl">Constant MCP schema cost from N=10 to 1,000 tools (vs Direct-MCP: 203,421)</div></div>
  <div class="kpi"><div class="val">8.8 us / 102.9k/s</div><div class="lbl">M17 Pre-parse ResponseCache p50 &amp; ops/s (35.15x vs uncached, 58.5x vs M16)</div></div>
  <div class="kpi"><div class="val">7.61M / 748k/s</div><div class="lbl">Safe-Rust SPMC ring fan-out &amp; Diamond SQLite WAL audit enqueue (125x fsync batch)</div></div>
  <div class="kpi"><div class="val">47.1k / 53.9k/s</div><div class="lbl">GAPB v1 pipelined UDS IPC (20.1 us p50) &amp; Keep-Alive HTTP throughput (4-shard 23.5k/s)</div></div>
  <div class="kpi"><div class="val">93.75% / 99.0%</div><div class="lbl">MicroBatch read collapse (128&rarr;8) &amp; cross-branch @join savings (208.7x code graph)</div></div>
  <div class="kpi"><div class="val">28.86 ms</div><div class="lbl">/readyz recovery after SIGKILL (kill -9) · 9.32 MiB idle RSS · 0 egress leaks</div></div>
</div>""",
            },
        ],
        "markdown": """# Releases (M8-M23) & Measured Benchmarks

- **v2.2.0 (M23):** `18` protocols, `43/43` `#![forbid(unsafe_code)]`, `67` ADRs, `198/198` WPs, `40` built-in AST languages (`lang-core` 9, `lang-extended` 17, `lang-fp` 10 FP, 4 structured; `code-all-grammars` default in `gap` CLI; `examples/wasm-grammar-pack/`, `ADR-065`..`067`). Measured `bench/results/m23/` (`all_m23_gates_pass = true`): `G-M23-1` live UNO `p50 = 0.202 ms / p95 = 0.681 ms` (`3/3` approval/replay), `G-M23-2` **4/4** providers (`0` unauthorized, **99.99%** byte reduction `296 B` vs `5,592,536 B`), `G-M23-3` **5/5** base grammars + cached `wasmi` `p50 = 0.031 ms` (**5/5** traps blocked).

- **v2.1.1 (M22):** `18` protocols (`16` NGC + MCP + A2A), `43/43` `#![forbid(unsafe_code)]`, `64` ADRs, `190/190` WPs (`spec/21`..`23`, `ADR-060`..`064`). Measured `bench/results/m22/` (`all_m22_gates_pass = true`): `G-M22-1` **91.27%** token reduction (`p50 = 4.93 ms`, `p99 = 5.78 ms < 15.0 ms`, `max_dirty = 0`), `G-M22-2` **59/59** adversarial / **4/4 (100.0%)** fleet denials (`0` leaks, `p99 = 0.037 ms`), `G-M22-3` **0** Obsidian/canvas leaks (`full_index = 5.16 ms`, `p50 = 2.08 ms`, `p99 = 2.59 ms`), `G-M22-4` **99.92%** byte reduction (`349,592 -> 284 B`, `p99 = 1.36 ms`, **6/6** cost/approval matrix exact).

- **v2.0.1 (M20 r7–r12 Security Patch):** Six follow-up security-hardening rounds on top of immutable `v2.0.0` (`9dde231`) across `gap-ql`, `gap-plan`, `gap-transport`, `gap-mcp`, `gap-agui`, `gap-a2a`, and `gap-server` (`m20_security_hardening` `14/14`, `0` new crates, `40/40` `#![forbid(unsafe_code)]`): undefined/cyclic fragment bombs, embedded `submitTask` GAP-QL bombs, `@skip`/`@include` polymorphic authz bypasses, `LimitsConfig` propagation to MCP/AG-UI/A2A facades, depth-4 explain-variable & `foreach` persisted bounds, and amplification/shadowing/false-positive fixes.

- **v2.0.0 (M21):** Adaptive Hardware-Symbiotic Engine (`spec/20-adaptive-engine.md`, `ADR-057`..`059`, `OPT-001`..`016`, `40/40` `#![forbid(unsafe_code)]`, `0` new crates, `180/180` WPs): Aho-Corasick `Redactor` (**8.19x**, **108.65 MiB/s**), `sq8_int8` (**28.13%** f32) / `binary_1bit` (**3.13%** f32) / CSR-HNSW (**90.4 us**, **10,912.5 QPS**, `R@10 1.0000`), Block-Max WAND BM25 (**58.11x**, `0` mismatches), Cedar eq-class bitsets (**61.51x** / **54.9 ns/res** on 20-policy bundle; `13.25x` / `53.3 ns/res` on 3-policy fixture), Bloom semi-join (**-94.24%** wire, `0` FN) & `ColumnarSoaTable` (**-70.49%** RAM), SQLite `IdempotencyStore` shield (**100.00%** fresh DB bypass, **163.0 ns** p50), `SlotPoolRing` (**4.8 M ops/s**, **100.00%** pointer stability), `[engine]` config, and `gap doctor` `engine.adaptive`.

- **v1.5.1 (M20):** Full-workspace security, zero-day, and contract hardening across `40` crates: zero `unsafe` in 100% of production crates (`UNS-001`..`UNS-005` retired in `gap-s1`), `gap-approval-v2`, IMDS/mTLS/Seatbelt `(literal "/")`/JWT/PQC fixes, billion-laughs/`extend type`/`FED-005`/`__typename`/`RUN-060` enforcement, `gap-route` panic/`NaN` & per-tenant index fixes, `gap-ngc-computer` multi-row SDL/wire & `gap-ngc-browser` `Chunk::Complete`/WebMCP `Permissions-Policy`, SQLite `0o700`/`0o600` atomic blobs, and cross-tenant/gRPC/`GatewayAdmission`/`Idempotency-Key` hardening.
- **v1.5.0 (M19):** Semantic-first Computer Use & Browser UI Graph (`ADR-055`, `ADR-056`, `CUA-001`..`CUA-016`): `gap-ngc-browser`, `gap-ngc-computer`, W3C WebMCP, `typeSecret(SecretRef)`, `KillSwitch`, `ResponseCache` exclusion, and `check_cua_branches`.
- **v1.4.1 (M18):** System-1 Decision v2 (`ADR-054`, `RTE-047`..`051`, `RTE-067`): `gemini_decisions` (`gemini-decision-2`, full `[0, 1]` `noul`, spread-aware `score.confidence`, `usage.total_input_tokens`), TypeSafe `Jev 1.16.0 LTSafe` (`jev-1.16.0`), optional 2-key `{"true","false"}` `NOUL` criteria (`NoulWithCriteria`), object/string `score.legend`, native `gap-net` `https://` TLS (`tls_ca_secret`, `use_system_ca_bundle`, `pqc_tls_mode`), fail-closed `INV-17` fallback, `CalibrationTable` invalidation, and `gap doctor` `[router]` checks.

- **v1.4.0 (M17):** 100%-safe-Rust LMAX Disruptor rings (`SpmcBroadcastRing` **7,610,179.0 ops/s**, `SpscRing` **2,600,810.4 ops/s**), `NonBlockingAuditSequencer` (**748,157.2 ops/s** enqueue / **98,593.5 ops/s** WAL commit, **125.0x** `fsync` batching), Cedar-isolated `OperationCache` + pre-parse `ResponseCache` (**8.8 us** p50 / **102,921.4 ops/s**, **35.15x** vs uncached), auto-negotiated `"GAPB"` v1 binary pipelining (**47,147.3 ops/s**, **2.07x** vs NDJSON), `MicroBatchCoalescer` (**93.75%** batch collapse), and `ThreadPerCore` `SO_REUSEPORT` (`23,544.5 ops/s` 4 shards / `53,867.6 ops/s` single-listener, **0** failed).
- **v1.3.0 (M16):** 0-3 hot-toggle `[transport_modes]`, `embed-ipc`, `lan+pqc://` SAS/QR TOFU pairing, `SnapshotCache` (**3.5x** startup at 16 ops), Cedar-scoped `ResponseCache` (**99.2%** DB offload, **2.68x** throughput), `DistributedStore` 4-trait CAS parity (**90,534.2 ops/s** 4-replica dedup), `gap {exec, ls, search, schema, decide, hub}` (`22` subcommands), and **2,516.2 ops/s** 3-cycle hot-toggle drain (**0/300** torn).
- **v1.2.6 (M15):** `embed-minimal`, `EmbeddedGateway` v2 dynamic mesh, `with_a2a_text_agent()`, clean WebCrypto TS/Python SDKs.
- **v1.2.5 (M14):** Production A2A v1.0 (`[branches.a2a]`), 0-output-token `Query.gap.decide`, fail-closed `EmbeddedGatewayBuilder`.
- **v1.2.4 (M13):** 5-dialect `[embeddings]` (`in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`) + `INV-17` BM25 fallback.
- **v1.2.3 (M12):** Anti-harvesting (`GQL-063`/`GQL-064`), binary tree-fold (`FLOW-013`), `DESIGN.md` refresh.
- **v1.2.2 (M11):** Control-plane `[ingest.enricher]` (`ADR-042`).
- **v1.2.1 (M10):** Pure-Rust PQC `X25519MLKEM768` + `ML-DSA-65/87`, SurrealDB v4 `path_scoped_v4`, Agent Skill.
- **v1.1 / v1.2a (M8/M9):** Receipts (`26,674.5 ops/s`), Vector (`11,043.6 ops/s`), Static Pipelines (`73,744.6 ops/s`), Federation (`19,574.6 ops/s`), Columnar (`450.0k ops/s`), Live SSE (`72,373.6 ops/s`).
""",
    }

    return pages
