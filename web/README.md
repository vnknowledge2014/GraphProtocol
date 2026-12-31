# Graph Agent Protocol Multi-Page Documentation & Interactive Portal (English · [Tiếng Việt](README.vi.md))

Topic-focused **56-page bilingual documentation, Visual Primers, Interactive Tour, Deep-Wiki, AI Agent Skill & GAP Academy portal** (28 English pages + 28 Vietnamese mirror pages under [`vi/`](vi/index.html)):

- **8 topic groups / 28 pages per language:** Start Here (Overview, [5 Visual Primers](getting-started/visual-primers.html), [Interactive Tour of GAP](getting-started/tour-of-gap.html), Quickstart, Install & Embed SDK, Multi-Mode / Cache / Embeddings / PQC), **Learn Basics** ([GraphQL & GAP Basics](learn/graphql-and-gap-basics.html), Arguments/Mutations/Joins), **GAP Academy** ([Academy Hub](academy/index.html) + 4 ShopOps courses / 16 lessons), **Core Concepts**, **Data Connectors** (`11` NGC adapters / `13` unified protocols), **AI Agents & Skill Hub** (MCP/A2A/AG-UI, HTTP/3 + System-1 v2, and [AI Agent Skill Download](agents/agent-skill.html) bundling [`gap-protocol.zip`](skills/gap-protocol.zip)), **Zero-Trust Security**, **Interactive Lab**, **Wiki & Knowledge Base** ([Deep-Wiki Concept Graph & 54 ADRs](wiki/index.html), [49 `GAP_*` Errors & 38 Crates](wiki/errors-and-crates.html)), and **Reference** (22 CLI Commands incl. `exec`/`ls`/`search`/`schema`/`decide`/`hub`/`receipt`, Releases M8–M18 / `v1.4.1`, 20 Invariants).
- **Clean static output + agent index:** Built from [`web/site_src/`](site_src/nav.py) via `python3 web/build_site.py` (checked with `python3 web/build_site.py --check` including SVG text bounding-box checks), generating [`llms.txt`](llms.txt), `robots.txt`, `sitemap.xml`, `skills/gap-protocol.zip`, cross-page search (`search-index.en.js` / `search-index.vi.js`), copyable Markdown & code blocks, responsive 3-column shell with right-hand scrollspy, and [`vi.html`](vi.html) redirecting to [`vi/index.html`](vi/index.html).

Live portals on GitHub Pages:
- **English:** [https://vnknowledge2014.github.io/omni-graph-protocol/](https://vnknowledge2014.github.io/omni-graph-protocol/) (`web/index.html` + 27 subpages)
- **Tiếng Việt:** [https://vnknowledge2014.github.io/omni-graph-protocol/vi/](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) (also [`/vi.html`](https://vnknowledge2014.github.io/omni-graph-protocol/vi.html))
- **AI Agent Skill Bundle:** [`https://vnknowledge2014.github.io/omni-graph-protocol/skills/gap-protocol.zip`](https://vnknowledge2014.github.io/omni-graph-protocol/skills/gap-protocol.zip)

## 1. Rebuild & Validate Static Site

```bash
python3 web/build_site.py
python3 web/build_site.py --check
```

## 2. Run the Live Interactive Lab (`gap serve` + Real MCP/GraphQL Requests)

From the repository root:

```bash
python3 web/serve.py --port 8787
```

Then open `http://127.0.0.1:8787/` (English) or `http://127.0.0.1:8787/vi/` (Vietnamese), or browse directly to `/lab/playground.html` (`/vi/lab/playground.html`) and click **Start Live Lab (`gap serve`)** to spawn the local Walking Skeleton gateway and send live GraphQL/MCP `2026-07-28` requests or inspect `--help` from `./target/dist/gap`.
