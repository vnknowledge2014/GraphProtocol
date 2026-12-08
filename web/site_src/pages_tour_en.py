"""English Interactive Tour of GAP page (8 guided ShopOps micro-lessons)."""
from __future__ import annotations

from .nav import link_to_page
from .render import esc, glossary_term
from .tour_shared import render_tour_workspace


def build_tour_en() -> dict[str, dict]:
    u = lambda target: link_to_page("tour", target, "en")
    pages: dict[str, dict] = {}

    tour_copy = {
        "progress_label": "ShopOps Interactive Tour Progress:",
        "steps_nav_aria": "8 Tour lessons",
        "step_prefix": "Step",
        "task_label": "Try this task:",
        "hint_title": "Step Hint",
        "prev_step": "Previous Lesson",
        "next_step": "Next Lesson",
        "editor_label": "Query / Request Editor",
        "vars_label": "Query Variables / Options (JSON)",
        "run_btn": "Run in Sandbox",
        "check_btn": "Check Step",
        "hint_btn": "Show Hint",
        "reset_btn": "Reset",
        "output_tabs_aria": "Gateway output inspector",
        "tab_json": "Response JSON",
        "tab_trace": "Packet Trace",
        "tab_check": "Check Result",
        "check_idle": "Edit the snippet above and click Run or Check Step to validate your answer.",
        "steps": [
            {
                "title": "1:1 GraphQL Query",
                "heading": "1. Hello Supergraph (1:1 Typed Query)",
                "goal": "Select only the exact customer fields your agent needs — GAP returns JSON matching your query shape 1:1.",
                "task": "Add `tier` inside `shop_customer(id: 1) { ... }` and press Run, then click Check Step.",
                "hint": "Edit line 2 to `shop_customer(id: 1) { id name tier }` so the response includes Alice's customer tier.",
                "code": "query {\n  shop_customer(id: 1) {\n    id\n    name\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customer": {\n      "id": 1,\n      "name": "Alice Nguyen"\n    }\n  }\n}',
                "init_trace": '{\n  "snapshotGeneration": 1,\n  "arcSwapPinNs": 15,\n  "cedarDecision": "PERMIT (Read, <0.1ms)",\n  "connectorCalls": [{ "branch": "shop", "protocol": "REST", "call": "GET /customers/1" }],\n  "mlInvokedOnHotPath": 0\n}',
            },
            {
                "title": "Two Backends, One Request",
                "heading": "2. Cross-Branch Query (`shop` REST + `notes` MCP)",
                "goal": "Combine an OpenAPI Object type with an MCP `JSON` scalar leaf in one gateway call.",
                "task": "Add `customer_notes(customer_id: 1)` on its own line inside `query { ... }` (without `{ ... }` braces — it is a JSON scalar!).",
                "hint": "Keep `customer_notes(customer_id: 1)` brace-free right below `shop_customer(id: 1) { id name tier }`.",
                "code": "query {\n  shop_customer(id: 1) {\n    id\n    name\n    tier\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customer": {\n      "id": 1,\n      "name": "Alice Nguyen",\n      "tier": "VIP"\n    }\n  }\n}',
                "init_trace": '{\n  "snapshotGeneration": 1,\n  "branchesTouched": ["shop (OpenAPI)"],\n  "hint": "Add customer_notes(customer_id: 1) to fetch both REST and MCP concurrently"\n}',
            },
            {
                "title": "Variables & PlanCache",
                "heading": "3. Parameterized Variables & Hot PlanCache (`INV-09`)",
                "goal": "Separate user input from query syntax using `$cid: Int!` so GAP hits the compiled `PlanCache` across requests.",
                "task": "Change the Variables JSON from `{ \"cid\": 1 }` to `{ \"cid\": 2 }` and click Run & Check Step.",
                "hint": "In the Variables JSON box below the editor, set `{\"cid\": 2}` so Bob's record returns without altering the query string.",
                "code": "query GetCustomer($cid: Int!) {\n  shop_customer(id: $cid) {\n    id\n    name\n    tier\n  }\n  customer_notes(customer_id: $cid)\n}",
                "vars": "{\n  \"cid\": 1\n}",
                "init_json": '{\n  "data": {\n    "shop_customer": { "id": 1, "name": "Alice Nguyen", "tier": "VIP" },\n    "customer_notes": { "vipPriority": true, "lastTicket": "fast-ship" }\n  }\n}',
                "init_trace": '{\n  "planCacheKey": "(tenant=default, gen=1, hash=0x4a9c)",\n  "planCacheHit": true,\n  "cedarDecision": "PERMIT"\n}',
            },
            {
                "title": "DataLoader @join Batching",
                "heading": "4. Eliminate Agent N+1 Loops (`@join` + `INV-18`)",
                "goal": "Fetch multiple customers together with their nested `orders { id total }` in one gateway turn and bounded batched backend calls.",
                "task": "Include nested `orders { id total }` inside `shop_customers(limit: 3)` and click Run to watch 1 batched backend call replace 3 sequential loops.",
                "hint": "Inside `shop_customers(limit: 3) { ... }`, add `orders { id total }`.",
                "code": "query ShopOpsCustomers {\n  shop_customers(limit: 3) {\n    id\n    name\n  }\n}",
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "shop_customers": [\n      { "id": 1, "name": "Alice Nguyen" },\n      { "id": 2, "name": "Bob Tran" },\n      { "id": 3, "name": "Clara Do" }\n    ]\n  }\n}',
                "init_trace": '{\n  "batchJoinActive": false,\n  "upstreamRequests": 1,\n  "note": "Select orders { id total } to watch @join batching coalesce keys [1,2,3]"\n}',
            },
            {
                "title": "651-Token Discovery",
                "heading": "5. Progressive MCP Discovery (`L0 -> L1 -> L2`)",
                "goal": "Explore hundreds of enterprise tools using `gap_search` instead of bloating prompts with 203,421 JSON tokens.",
                "task": "Change `\"name\": \"gap_describe\"` to `\"name\": \"gap_search\"` with `\"query\": \"refund\"` inside arguments and click Run.",
                "hint": "Set `\"name\": \"gap_search\"` and `\"arguments\": { \"query\": \"refund\", \"limit\": 3 }`.",
                "code": '{\n  "jsonrpc": "2.0",\n  "id": 5,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "overview": true }\n  }\n}',
                "vars": "{}",
                "init_json": '{\n  "toolsCatalogTokens": 651,\n  "overview": {\n    "branches": [\n      { "id": "shop", "protocol": "REST", "ops": 4 },\n      { "id": "notes", "protocol": "MCP", "ops": 1 }\n    ]\n  }\n}',
                "init_trace": '{\n  "mcpSurface": "5 static tools (651 tokens fixed)",\n  "discoveryLevel": "L0 overview"\n}',
            },
            {
                "title": "Safe dry_run Refund",
                "heading": "6. Guarded Mutations (`dry_run` & Two-Person Cedar)",
                "goal": "Preview `IRREVERSIBLE` mutations safely with `dry_run: true`, then observe deterministic Cedar two-person denial when unapproved.",
                "task": "Set `\"dry_run\": true` in Variables JSON and Run, then verify why live refunds require `approverIsDifferent: true`.",
                "hint": "Ensure Variables JSON has `{\"dry_run\": true, \"approverIsDifferent\": false}` or test with `\"dry_run\": true` first.",
                "code": "mutation IssueRefund {\n  shop_issue_refund(order_id: 101, amountCents: 4500) {\n    ok\n    refundId\n    sideEffect\n  }\n}",
                "vars": "{\n  \"dry_run\": false,\n  \"approverIsDifferent\": false\n}",
                "init_json": '{\n  "errors": [\n    {\n      "message": "403 GAP_FORBIDDEN: IRREVERSIBLE mutation requires dry_run: true or distinct approver",\n      "extensions": { "code": "CEDAR_FORBID", "policy": "forbid-mutate-irreversible-or-unknown-unapproved" }\n    }\n  ]\n}',
                "init_trace": '{\n  "cedarEvalMs": 0.06,\n  "decision": "DENY (forbid > permit)",\n  "sideEffect": "IRREVERSIBLE",\n  "mlInvolved": false\n}',
            },
            {
                "title": "Zero-Token decide",
                "heading": "7. Zero-Output-Token Decision (`Query.gap.decide`)",
                "goal": "Route rapid classification checks via `Query.gap.decide` in `CHOICE` mode with `outputTokens == 0` (`GQL-025`, `RTE-050`).",
                "task": "Pass `\"refund\"` inside the `options` list (e.g. `[\"refund\", \"shipping\", \"billing\"]`) and click Run.",
                "hint": "Set `options: [\"refund\", \"shipping\", \"billing\"]` in `Query.gap.decide(...)`.",
                "code": 'query {\n  gap {\n    decide(task: "Customer requests damaged item payback", options: ["shipping", "billing"]) {\n      choice\n      confidence\n      degraded\n      outputTokens\n    }\n  }\n}',
                "vars": "{}",
                "init_json": '{\n  "data": {\n    "gap": {\n      "decide": {\n        "choice": "billing",\n        "confidence": 0.71,\n        "degraded": false,\n        "outputTokens": 0\n      }\n    }\n  }\n}',
                "init_trace": '{\n  "primitive": "Query.gap.decide (GQL-025 / RTE-050)",\n  "mode": "CHOICE",\n  "generativeOutputTokens": 0\n}',
            },
            {
                "title": "Embedded Mesh v2",
                "heading": "8. In-Process Rust Embed & Atomic Branch Swap (`v1.2.6`)",
                "goal": "Use `EmbeddedGatewayBuilder` with `embed-minimal`, register a new branch without locking queries (`ArcSwap`), and call `gw.execute()` directly in memory.",
                "task": "Include `register_branch(` in your snippet alongside `into_routes_explicit()` and click Run & Check Step.",
                "hint": "Ensure the snippet calls `gw.register_branch(\"loyalty\", ...)` before `gw.into_routes_explicit()`.",
                "code": 'let gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("shop", TrustTier::T1, shop_conn)?\n    .with_a2a_text_agent(shopops_helper)\n    .build().await?;\n// Add live branch swap below before building router:\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
                "vars": "{}",
                "init_json": '{\n  "embedded": true,\n  "feature": "embed-minimal",\n  "activeBranches": ["shop"],\n  "hostSpaFallback": "preserved"\n}',
                "init_trace": '{\n  "transport": "InProcess (0 subprocess spawns)",\n  "arcSwapGeneration": 1,\n  "a2aHook": "with_a2a_text_agent (INV-20 trace active)"\n}',
            },
        ],
    }

    pages["tour"] = {
        "lead": (
            "Write and run GAP queries directly in your browser. Follow 8 quick interactive steps across the ShopOps AI Assistant scenario — from your first 1:1 query to batched @join lookups, dry_run safety checks, and zero-token System-1 routing."
        ),
        "learn_bullets": [
            "Edit live GraphQL, MCP JSON-RPC, and Embedded Mesh v2 snippets and inspect simulated Gateway JSON + Packet Traces.",
            "Test variables, DataLoader @join coalescing, Cedar two-person rules, and Query.gap.decide in seconds.",
            "Earn 8 / 8 completion saved locally before moving on to the 16-lesson CLI labs in GAP Academy.",
        ],
        "sections": [
            {
                "id": "interactive-sandbox",
                "h2": "Interactive ShopOps Sandbox (100% Client-Side)",
                "subheadings": [],
                "html": f"""<p>Use the lesson list on the left to pick a step, edit the request in the sandbox ({glossary_term('supergraph', 'ShopOps supergraph', 'en', 'tour-sg')}, {glossary_term('cedar', 'Cedar', 'en', 'tour-cedar')}, {glossary_term('dataloader', 'DataLoader', 'en', 'tour-dl')}), and inspect both the 1:1 <strong>Response JSON</strong> and the internal <strong>Packet Trace</strong>. Want visual animations first? Open the <a href="{esc(u('primers'))}">5 Visual Primers</a>.</p>"""
                + render_tour_workspace("en", tour_copy)
                + f"""<div class="callout callout-tip" style="margin-top:1.25rem;"><div class="callout-title">Finished all 8 Tour steps?</div><p>Run the real Rust CLI and build the full ShopOps gateway in <a href="{esc(u('academy-hub'))}">GAP Academy (16 Lessons)</a> or <a href="{esc(u('quickstart'))}">10-Minute Quickstart</a>.</p></div>""",
            },
        ],
        "markdown": """# Interactive Tour of GAP (8 Steps)

Browser-based interactive playground covering:
1. 1:1 Typed Query (`shop_customer`)
2. Cross-branch REST + MCP (`customer_notes`)
3. Parameterized Variables + `PlanCache`
4. `@join` + `INV-18` DataLoader Batching
5. Progressive MCP Discovery (`gap_search` / `651` tokens)
6. Guarded Mutations (`dry_run` + Two-Person Cedar)
7. Zero-Token Decision (`Query.gap.decide`)
8. Embedded Mesh v2 (`embed-minimal`, `register_branch`, `into_routes_explicit`)
""",
    }
    return pages
