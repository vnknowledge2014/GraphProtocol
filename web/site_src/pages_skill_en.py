"""English AI Agent Skill download and integration hub."""
from __future__ import annotations

from .nav import link_to_page
from .render import callout, code_block, esc, steps_list
from .skill_shared import render_skill_download_hub, render_skill_md_viewer


def build_skill_en() -> dict[str, dict]:
    u = lambda target: link_to_page("agent-skill", target, "en")

    page = {
        "lead": (
            "Give any AI coding assistant instant mastery of GAP v2.0.1—including the M20 r7–r12 security hardening patch and M21 Adaptive Hardware-Symbiotic Engine ([engine] AdaptiveEngineConfig, check_adaptive_engine, OPT-001..016, zero-trust probabilistic filters, Aho-Corasick Redactor, Cedar eq-class bitsets, SQ8/Binary/CSR-HNSW, Block-Max WAND, Bloom semi-join, SoA, SQLite idempotency shield, SlotPoolRing), 40/40 forbid(unsafe_code) & 0 new crates, Computer Use & Browser UI Graph, System-1 Decision v2, LMAX Disruptor rings, GAPB v1 binary IPC/LAN, 0-3 hot-toggle transports, 15 protocols, Cedar rules, and Query.gap.decide—in one validated agentskills.io bundle."
        ),
        "learn_bullets": [
            "Download the self-contained gap-protocol.zip archive or individual SKILL.md, references, starter assets, and validator script.",
            "Install the skill across Antigravity IDE, Claude Code, Cursor, OpenCode, Codex CLI, or Pi with a single copy or curl command.",
            "Give your agent a copy-pasteable starter prompt and preview the complete live SKILL.md file before downloading.",
        ],
        "sections": [
            {
                "id": "download-bundle",
                "h2": "1. Download the Validated AI Agent Skill (.zip & Raw Files)",
                "subheadings": [],
                "html": f"""<p>Rather than pasting ad-hoc docs into every chat, install the maintained <code>skills/gap-protocol/</code> folder published alongside this repository. It obeys the open <a href="https://agentskills.io" target="_blank" rel="noopener noreferrer"><code>agentskills.io</code></a> convention so coding agents load the short <code>SKILL.md</code> index upfront (~98 lines) and only hydrate reference sheets when editing config or Rust code. Pair it with the <a href="{esc(u('wiki-hub'))}">GAP Interactive Wiki</a> for architecture lookup.</p>"""
                + render_skill_download_hub("agent-skill", "en"),
            },
            {
                "id": "host-install",
                "h2": "2. One-Line Install per AI Coding Host",
                "subheadings": [],
                "html": """<p>Download and unpack directly from GitHub Pages into your agent's project-level or global skills folder, or copy from a local clone and run the bundled zero-dependency validator:</p>"""
                + steps_list(
                    [
                        (
                            "Install via curl & unzip (No Local Repo Needed)",
                            code_block(
                                "# Project-scoped Antigravity / generic agentskills host:\nmkdir -p .agent/skills && curl -fsSL https://vnknowledge2014.github.io/GraphProtocol/skills/gap-protocol.zip -o /tmp/gap-skill.zip\nunzip -o /tmp/gap-skill.zip -d .agent/skills && rm /tmp/gap-skill.zip\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py",
                                "terminal",
                                "skill-curl-install",
                                "en",
                                title="Install gap-protocol.zip from GitHub Pages",
                            ),
                        ),
                        (
                            "Drop into Your Specific AI Host Path",
                            code_block(
                                "# Antigravity IDE (global):   ~/.gemini/config/skills/gap-protocol\n# Antigravity (project):      .agent/skills/gap-protocol\n# Claude Code:                .claude/skills/gap-protocol\n# Cursor:                     .cursor/skills/gap-protocol\n# OpenCode / Codex CLI / Pi:  .agents/skills/gap-protocol\n\n# Example: copy directly from a cloned GraphProtocol repo\ncp -R /path/to/GraphProtocol/skills/gap-protocol .agent/skills/gap-protocol\npython3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py",
                                "terminal",
                                "skill-host-paths",
                                "en",
                                title="Standard Drop-In Paths for Popular Coding Agents",
                            ),
                        ),
                        (
                            "Runtime Gateway Integration vs Coding Skill",
                            f"<p>Once your coding agent helps build or wire your gateway, connect the <em>live</em> runtime host over <a href=\"{esc(u('facades-and-hosts'))}\">MCP, A2A v1.0 &amp; AG-UI facades</a> so runtime agents call tools at 651 tokens without shipping large prompt instructions.</p>",
                        ),
                    ]
                ),
            },
            {
                "id": "starter-prompt",
                "h2": "3. Starter Prompt to Activate Your Agent Immediately",
                "subheadings": [],
                "html": """<p>After installing the skill (or pasting <code>SKILL.md</code> into custom instructions), start with a focused prompt like this:</p>"""
                + code_block(
                    "Read the gap-protocol skill and inspect our repository.\nHelp me configure a production-hardened GAP v2.0.1 gateway using assets/gap.starter.toml and assets/policy.starter.cedar (including [engine] AdaptiveEngineConfig, [router] System-1 v2/TLS, [server.runtime], [gateway.fast_path], [transport_modes], SnapshotCache, optional [gateway.response_cache], or embed-minimal/embed-ipc in Rust), run gap config check && gap doctor (verifying engine.adaptive / check_adaptive_engine), and verify gap hub / gap exec --framing auto / Query.gap.decide without leaking secrets or disabling Cedar default-deny.",
                    "text",
                    "skill-starter-prompt",
                    "en",
                    title="Copyable Starter Prompt for Coding Agents",
                )
                + callout(
                    "tip",
                    "Keep Runtime Context Small",
                    "<p>The coding skill is for <strong>developers &amp; coding assistants</strong> writing <code>gap.toml</code>, Cedar policies, or Rust <code>EmbeddedGatewayBuilder</code> integrations. At runtime, GAP exposes 5 tiny MCP discovery tools (<code>651</code> tokens total) so the running agent discovers branches progressively.</p>",
                ),
            },
            {
                "id": "skill-md-source",
                "h2": "4. Live SKILL.md Preview",
                "subheadings": [],
                "html": """<p>Embedded verbatim from <code>skills/gap-protocol/SKILL.md</code> at build time so it always stays in sync with repository CI checks:</p>"""
                + render_skill_md_viewer("en"),
            },
        ],
        "markdown": """# AI Agent Skill (`gap-protocol`)

Download the validated `agentskills.io` bundle for AI coding assistants:

- **Direct ZIP:** `skills/gap-protocol.zip`
- **Core Entrypoint:** `skills/gap-protocol/SKILL.md`
- **Assets & References:** `gap.starter.toml`, `policy.starter.cedar`, `Cargo.snippet.toml`, 4 reference guides, and `scripts/validate-gap-skill.py`.
- **Host Paths:** Antigravity (`.agent/skills/gap-protocol` or `~/.gemini/config/skills/gap-protocol`), Claude Code (`.claude/skills/gap-protocol`), Cursor (`.cursor/skills/gap-protocol`), OpenCode/Codex/Pi (`.agents/skills/gap-protocol`).
""",
    }
    return {"agent-skill": page}
