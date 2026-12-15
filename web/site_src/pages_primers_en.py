"""English Visual Primers page (5 interactive animations for non-specialists and builders)."""
from __future__ import annotations

from .nav import link_to_page
from .primers_shared import render_primer_widget
from .render import esc, glossary_term


def build_primers_en() -> dict[str, dict]:
    u = lambda target: link_to_page("primers", target, "en")
    pages: dict[str, dict] = {}

    pages["primers"] = {
        "lead": (
            "Understand GAP without walls of specifications: step through five interactive animations showing why 1,000 tools stay at 651 tokens, how N+1 loops vanish, how safety gates stop attacks, and why zero-ML keeps hot execution fast."
        ),
        "learn_bullets": [
            "Click any node inside the diagrams or press Play to watch requests travel step by step.",
            "Toggle scales (N = 10 to N = 1,000) and failure scenarios (Rug Pull, SSRF, INV-17 timeout).",
            "Jump into the interactive Tour of GAP afterward to write and execute live ShopOps queries.",
        ],
        "sections": [
            {
                "id": "primer-discovery",
                "h2": "1. Progressive Discovery: Why 1,000 Tools Take Only 651 Tokens",
                "subheadings": [],
                "html": render_primer_widget(
                    "discovery",
                    "en",
                    {
                        "intro_html": (
                            f"Think of {glossary_term('progressive-discovery', 'progressive discovery', 'en', 'pr-pd')} like searching a library catalog instead of reading every book cover-to-cover before asking a question."
                        ),
                        "scenarios_aria": "Catalog size N selector",
                        "scenarios": [
                            ("n1000", "N = 1,000 tools"),
                            ("n200", "N = 200 tools"),
                            ("n10", "N = 10 tools"),
                        ],
                        "step_labels": ["5 Static Tools", "L0 Overview", "L1 Search", "L2 Type + Query"],
                        "step_badge_default": "Step 1 / 4",
                        "badge_default": "Direct-MCP: 203,421 tok | GAP: 651 tok (-99.7%)",
                        "init_title": "tools/list sends only 5 lightweight meta-tools (651 tokens)",
                        "init_desc": "Whether ShopOps connects 10 backends or 1,000 microservices, the initial MCP catalog never grows.",
                        "init_req": '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                        "init_resp": '{"tools":["gap_search","gap_describe","gap_query","gap_mutate","gap_task"],"totalTokens":651}',
                        "svg": {
                            "title": "Progressive Disclosure 651 Tokens Interactive Diagram",
                            "desc": "Interactive diagram comparing Direct-MCP linear tool growth against GAP fixed 5-tool progressive loading.",
                            "meter_default": "Direct: 203,421 tok  vs  GAP: 651 tok",
                            "nodes": {
                                "agent": ("AI Assistant", "Cold prompt window"),
                                "tools_list": ("5 Fixed MCP Tools", "651 tokens always"),
                                "search_idx": ("gap_search (L1)", "Cedar filter + BM25"),
                                "schema_types": ("gap_describe (L2)", "1 requested type only"),
                                "gateway_exec": ("ShopOps Execute", "Single typed query"),
                            },
                            "edges": {
                                "e0": "tools/list",
                                "e1": "L1 query",
                                "e2": "selected ids",
                                "e3": "L3 execute",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-batching",
                "h2": "2. Killing N+1 Loops with DataLoader `@join` Batching",
                "subheadings": [],
                "html": render_primer_widget(
                    "batching",
                    "en",
                    {
                        "intro_html": (
                            f"Instead of an AI agent making 50 separate round-trips per customer row, GAP's {glossary_term('dataloader', 'DataLoader', 'en', 'pr-dl')} collects every foreign key in flight and fires one batched lookup."
                        ),
                        "scenarios_aria": "Execution strategy comparison",
                        "scenarios": [
                            ("with_gap", "With GAP (@join Batch)"),
                            ("without_gap", "Without GAP (N+1 Loop)"),
                        ],
                        "step_labels": ["Fetch Parents", "Collect Keys", "1 Batched Call", "Stitched JSON"],
                        "step_badge_default": "Step 1 / 4",
                        "badge_default": "GAP: 2 turns | 8,548 tok (N=1,000)",
                        "init_title": "Step 1: Fetch 50 customer records in a single call",
                        "init_desc": "The planner resolves the left-hand side of the @join first without returning incomplete partial turns to the model.",
                        "init_req": 'query { shop_customers(limit: 50) { id name orders { total } notes } }',
                        "init_resp": '{"plan":"parent(shop_customers) -> collect(id) -> join(orders, notes)","status":"planning"}',
                        "svg": {
                            "title": "DataLoader N+1 Batching Interactive Diagram",
                            "desc": "Interactive diagram contrasting N+1 sequential agent round-trips against GAP batched key collection.",
                            "nodes": {
                                "agent": ("ShopOps Agent", "Asks 1 joined query"),
                                "planner": ("GAP Planner", "Splits parent vs @join"),
                                "dataloader": ("Key Collector", "Dedups [101..150]"),
                                "shop_api": ("REST /orders", "?ids=101,102,..."),
                                "notes_db": ("SQL / MCP Notes", "WHERE id IN (...)"),
                                "response": ("1:1 JSON Tree", "Zero extra turns"),
                            },
                            "edges": {
                                "b0": "single query",
                                "b1": "50 unique ids",
                                "b2": "1 batched GET",
                                "b3": "1 batched SQL",
                                "b5": "merged output",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-checkpoints",
                "h2": "3. Four Deterministic Safety Checkpoints",
                "subheadings": [],
                "html": render_primer_widget(
                    "checkpoints",
                    "en",
                    {
                        "intro_html": (
                            f"Every external tool output and outbound HTTP call passes through deterministic locks — from {glossary_term('rug-pull', 'rug-pull hash pinning', 'en', 'pr-rp')} to {glossary_term('cedar', 'Cedar policy evaluation', 'en', 'pr-cedar')} and {glossary_term('egress-guard', 'SSRF blocking', 'en', 'pr-eg')}."
                        ),
                        "scenarios_aria": "Security attack scenario",
                        "scenarios": [
                            ("normal", "Normal Read"),
                            ("rug_pull", "MCP Rug Pull"),
                            ("cedar_deny", "Unapproved Refund"),
                            ("ssrf", "SSRF 169.254.169.254"),
                        ],
                        "step_labels": ["DriftMonitor", "Untrusted Wrap", "Cedar Policy", "EgressGuard"],
                        "step_badge_default": "Step 1 / 4",
                        "badge_default": "Status: ALL 4 GATES PASS",
                        "init_title": "Gate 1 — DriftMonitor verifies approved tool hash",
                        "init_desc": "Before loading any T1/T2 tool, GAP recomputes its canonical BLAKE3 desc_hash and rejects silently edited descriptions.",
                        "init_req": '{"branch":"notes","expected_desc_hash":"blake3:9a4f...c12"}',
                        "init_resp": '{"gate":"DriftMonitor","status":"MATCH","branchStatus":"ACTIVE"}',
                        "svg": {
                            "title": "Four Deterministic Security Checkpoints Interactive Diagram",
                            "desc": "Interactive pipeline showing DriftMonitor, untrusted quarantine tags, Cedar default-deny, and SSRF EgressGuard.",
                            "status_default": "Scenario: Normal Read -> Waiting at Gate 1 (Click Next or switch attack)",
                            "nodes": {
                                "drift": ("1. DriftMonitor", "Checks BLAKE3 hash"),
                                "untrusted": ("2. Quarantine Tag", "Escapes <gap:untrusted>"),
                                "cedar": ("3. Cedar Engine", "forbid > permit (<0.1ms)"),
                                "egress": ("4. EgressGuard", "DNS pin + no metadata IP"),
                            },
                            "edges": {
                                "c0": "hash ok",
                                "c1": "escaped",
                                "c2": "permit",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-zero-ml",
                "h2": "4. Two Brains, Zero Hot-Path ML (`INV-17` Degradation)",
                "subheadings": [],
                "html": render_primer_widget(
                    "zero-ml",
                    "en",
                    {
                        "intro_html": (
                            f"Optional neural helpers ({glossary_term('system-1', 'System-1', 'en', 'pr-s1')} / embeddings) help discover capabilities, but are structurally separated from the {glossary_term('zero-ml', 'zero-ML execution path', 'en', 'pr-zml')}."
                        ),
                        "scenarios_aria": "Router health mode",
                        "scenarios": [
                            ("degraded", "Provider Timeout (INV-17)"),
                            ("healthy", "System-1 + Vector Active"),
                        ],
                        "step_labels": ["Build Snapshot", "Opt-In S1 / Embed", "INV-17 Fallback", "0-ML Hot Path"],
                        "step_badge_default": "Step 1 / 4",
                        "badge_default": "Hot Path: 0% ML | Discovery: BM25 Backup",
                        "init_title": "Control Plane compiles an immutable zero-ML Snapshot",
                        "init_desc": "Embeddings (when enabled) are pre-computed offline on Plane 3 and published into a lock-free ArcSwap snapshot.",
                        "init_req": '{"plane":"Control","action":"compile_snapshot","ml_in_snapshot":false}',
                        "init_resp": '{"snapshot_generation":42,"arc_swap_ns":15,"ml_crates":0}',
                        "svg": {
                            "title": "Zero-ML Execution Path and INV-17 BM25 Fallback Diagram",
                            "desc": "Shows Control Plane snapshot creation, optional System-1 discovery fallback to BM25, and zero-ML execution.",
                            "nodes": {
                                "control": ("Control Plane", "Offline schema + index"),
                                "discovery": ("Opt-in [embeddings]", "150ms discovery budget"),
                                "bm25": ("BM25 Index", "GAP_DISCOVERY_DEGRADED"),
                                "snapshot": ("Pinned Snapshot", "ArcSwap (~15ns pin)"),
                                "hotpath": ("Execution Engine (Plane 1)", "Cedar + BatchJoin + Response · 0% ML"),
                            },
                            "edges": {
                                "z0": "optional call",
                                "z1": "timeout -> fallback",
                                "z2": "publish gen=N",
                                "z3": "zero lock",
                            },
                        },
                    },
                ),
            },
            {
                "id": "primer-mesh",
                "h2": "5. Embedded Mesh, Local IPC (`embed-ipc`) & Dual-Mode A2A (`v1.4.0`)",
                "subheadings": [],
                "html": render_primer_widget(
                    "mesh",
                    "en",
                    {
                        "intro_html": (
                            f"Your Rust application can embed GAP inside the same process ({glossary_term('in-process', 'zero subprocess spawn', 'en', 'pr-inp')}), delegate natural prompts to {glossary_term('a2a', 'A2A agents', 'en', 'pr-a2a')}, and swap connectors live without locks."
                        ),
                        "scenarios_aria": "Embedded execution mode",
                        "scenarios": [
                            ("inprocess", "InProcess GapQL Call"),
                            ("a2a_dual", "A2A { text } vs { gapql }"),
                            ("hot_swap", "ArcSwap Branch Swap"),
                        ],
                        "step_labels": ["Boot embed-minimal", "InProcess Call", "A2A Hook Route", "Atomic Swap"],
                        "step_badge_default": "Step 1 / 4",
                        "badge_default": "Subprocess Spawns: 0 | Lock-Free ArcSwap",
                        "init_title": "Step 1: Mount GAP cleanly beside your existing HTTP router",
                        "init_desc": "Using features = [\"embed-minimal\"] + routes_explicit(), GAP attaches /graphql, /mcp, and /a2a without hijacking your host SPA fallback.",
                        "init_req": 'let app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                        "init_resp": '{"mounted":["/graphql","/mcp","/a2a","/readyz"],"fallback_preserved":true}',
                        "svg": {
                            "title": "Embedded Mesh v2 and Dual-Mode A2A Hook Diagram",
                            "desc": "Interactive diagram of embed-minimal Rust integration, InProcess calls, dual-mode A2A hook, and ArcSwap live branch swap.",
                            "nodes": {
                                "host_app": ("Your Host Rust App", "Keeps SPA .fallback()"),
                                "embed_gw": ("EmbeddedGateway", "Direct gw.execute()"),
                                "task_engine": ("A2A TaskEngine", "with_a2a_text_agent"),
                                "arcswap_reg": ("ConnectorRegistry", "Lock-free ArcSwap"),
                                "branches": ("Mounted Branches", "catalog, notes, a2a"),
                            },
                            "edges": {
                                "m0": "direct call",
                                "m1": "{ text } / { gapql }",
                                "m2": "read gen",
                                "m3": "INV-20 trace",
                                "m4": "dispatch",
                            },
                        },
                    },
                )
                + f"""<div class="callout callout-tip"><div class="callout-title">Ready to write queries yourself?</div><p>Continue directly to the <a href="{esc(u('tour'))}">Interactive Tour of GAP (8 ShopOps Steps)</a> or dive into <a href="{esc(u('academy-hub'))}">GAP Academy</a>.</p></div>""",
            },
        ],
        "markdown": """# Interactive Visual Primers

5 browser-based interactive animations covering GAP core concepts:
1. Progressive Discovery (`651 tokens` vs `203,421 tokens`)
2. DataLoader `@join` Batching (eliminating N+1 loops)
3. Four Deterministic Safety Checkpoints (`DriftMonitor`, `<gap:untrusted>`, Cedar, `EgressGuard`)
4. Two Brains, Zero Hot-Path ML (`INV-17` BM25 fallback)
5. Embedded Mesh v2 & Dual-Mode A2A (`embed-minimal`, `ArcSwap`, `with_a2a_text_agent`)
""",
    }
    return pages
