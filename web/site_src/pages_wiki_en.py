"""English Deep-Wiki pages: Knowledge Hub (Concepts & 67 ADRs) + Error Codes & Crates Matrix."""
from __future__ import annotations

from .nav import link_to_page
from .render import callout, esc
from .wiki_shared import (
    render_adr_ledger_table,
    render_error_catalog,
    render_protocol_and_crate_matrices,
    render_wiki_concept_explorer,
    render_wiki_graph_svg,
)


def build_wiki_en() -> dict[str, dict]:
    u_hub = lambda target: link_to_page("wiki-hub", target, "en")
    u_err = lambda target: link_to_page("wiki-errors-and-crates", target, "en")

    prot_html, crate_html = render_protocol_and_crate_matrices("en")

    wiki_hub = {
        "lead": (
            "Interactive encyclopedia of Graph Agent Protocol: explore the 6 architecture domains visually, search A-Z concepts with direct backlinks (incl. OPT-001..016 adaptive-engine components and M22–M23 ADR-060..067), and audit all 67 Architecture Decision Records (ADR-001 through ADR-067)."
        ),
        "learn_bullets": [
            "Click any hub inside the interactive Knowledge Graph SVG to filter concepts and architecture decisions together.",
            "Browse A-Z canonical GAP concepts linked directly to their deep-dive guides and runnable labs.",
            "Search all 67 Architecture Decision Records parsed directly from docs/01-DECISIONS.md at build time.",
        ],
        "sections": [
            {
                "id": "knowledge-graph",
                "h2": "1. Interactive Architecture Knowledge Graph",
                "subheadings": [],
                "html": """<p>Select any domain box below (or use keyboard Tab + Enter) to cross-filter the concept cards and the 67-ADR ledger to that architectural pillar:</p>"""
                + render_wiki_graph_svg("en"),
            },
            {
                "id": "concepts-az",
                "h2": "2. A-Z Concept Explorer & Backlinks",
                "subheadings": [],
                "html": f"""<p>Every concept summarizes the normative rule from <code>spec/</code> and links directly to the canonical tutorial or reference section. Need error codes or workspace crates? Open <a href="{esc(u_hub('wiki-errors-and-crates'))}">Wiki: 49 Error Codes &amp; 43 Crates</a>.</p>"""
                + render_wiki_concept_explorer("en"),
            },
            {
                "id": "adr-ledger",
                "h2": "3. Complete Ledger: All 67 ADRs (ADR-001..ADR-067)",
                "subheadings": [],
                "html": """<p>Parsed live from <code>docs/01-DECISIONS.md</code> during static site generation—zero manual summaries that can drift from repository truth:</p>"""
                + render_adr_ledger_table("en")
                + callout(
                    "note",
                    "Encyclopedic Companion Pages",
                    f"<p>Looking for wire failure semantics or the Rust module dependency graph? Continue to <a href=\"{esc(u_hub('wiki-errors-and-crates'))}\">49 Error Codes &amp; 43 Crates</a> or grab the coding guide on the <a href=\"{esc(u_hub('agent-skill'))}\">AI Agent Skill Hub</a>.</p>",
                ),
            },
        ],
        "markdown": """# GAP Wiki — Concepts & All 67 ADRs

Interactive bilingual encyclopedia generated from `docs/01-DECISIONS.md`, `spec/00..23`, and `tools/layers.toml`:

- **Section 1:** Interactive Knowledge Graph (`#wiki-graph-svg`).
- **Section 2:** Filterable A-Z Concept Cards with backlinks across docs pages (incl. `OPT-001..016` and `ADR-060..067`).
- **Section 3:** Complete 67-row ADR Ledger (`ADR-001`..`ADR-067`).
- **Companion Page:** `wiki/errors-and-crates.html` (49 `GAP_*` error codes, 18 protocols, 43 Rust crates).
""",
    }

    wiki_errors = {
        "lead": (
            "Searchable reference parsed directly from Rust source: inspect all 49 canonical GAP_* wire error codes, their 12 ErrorClasses, all 18 unified backend protocols, and the 43-crate layered workspace graph."
        ),
        "learn_bullets": [
            "Filter all 49 GAP_* wire error codes by ErrorClass, HTTP request status, retryability, or keyword.",
            "Compare all 18 supported BranchProtocol backends spanning 16 NGC adapters, MCP, and A2A v1.0.",
            "Audit all 43 workspace Rust crates (43/43 forbid(unsafe_code)) across L0..L6/Dev with ARC-002 no_ml enforcement tags from tools/layers.toml.",
        ],
        "sections": [
            {
                "id": "error-codes",
                "h2": "1. All 49 Canonical Wire Error Codes (`ErrorCode`)",
                "subheadings": [],
                "html": f"""<p>Parsed live from <code>crates/gap-core/src/error.rs</code> (<code>ADR-023</code>). Note that GraphQL operation-level errors serialize inside <code>errors[].extensions.code</code> on HTTP 200, while request-level transport failures return their mapped HTTP status code:</p>"""
                + render_error_catalog("en"),
            },
            {
                "id": "protocol-matrix",
                "h2": "2. 18 Unified Protocols across 16 NGC Adapters + MCP & A2A",
                "subheadings": [],
                "html": f"""<p>Sixteen standalone Native Graph Connector crates (<code>adapters/gap-ngc-*</code>, including <code>lsp</code>, <code>docs</code>, and <code>media</code> in <code>v2.2.0</code>) plus <code>gap-mcp</code> and <code>gap-a2a</code> deliver all 18 runtime <code>BranchProtocol</code> variants declared in <code>gap-core</code>. See <a href="{esc(u_err('connectors-overview'))}">Connectors Overview</a> for configuration walkthroughs.</p>"""
                + prot_html,
            },
            {
                "id": "crate-matrix",
                "h2": "3. 43 Layered Workspace Crates (`ARC-001` & `ARC-002`)",
                "subheadings": [],
                "html": f"""<p>Enforced on every PR by <code>python3 tools/check_layers.py</code> reading <code>tools/layers.toml</code>: crates may depend strictly on lower layers, and <code>no_ml</code> execution-plane crates never link ML or discovery weights transitively. Back to <a href="{esc(u_err('wiki-hub'))}">GAP Wiki Concepts &amp; 67 ADRs</a>.</p>"""
                + crate_html,
            },
        ],
        "markdown": """# Wiki — 49 Error Codes, 18 Protocols & 43 Crates

1. **49 Canonical `GAP_*` Error Codes:** Parsed live from `crates/gap-core/src/error.rs` across all 12 `ErrorClass` families.
2. **18 Unified Protocols:** 16 `gap-ngc-*` adapters plus `gap-mcp` and `gap-a2a`.
3. **43 Workspace Crates (`tools/layers.toml`):** Strict `L0..L6` layering + `ARC-002` `0-ML` execution isolation.
""",
    }

    return {
        "wiki-hub": wiki_hub,
        "wiki-errors-and-crates": wiki_errors,
    }
