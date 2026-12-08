"""Shared SVG & stage builder for the 5 Interactive Visual Primers (EN & VI)."""
from __future__ import annotations

from .render import code_block, esc


def _svg_defs(prefix: str) -> str:
    return (
        "<defs>"
        f'<marker id="{esc(prefix)}-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--accent)"/></marker>'
        f'<marker id="{esc(prefix)}-arr-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--ok)"/></marker>'
        f'<marker id="{esc(prefix)}-arr-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="var(--warn)"/></marker>'
        "</defs>"
    )


def _node_svg(
    primer_id: str,
    node_id: str,
    x: int,
    y: int,
    w: int,
    h: int,
    title: str,
    subtitle: str,
    tag: str = "",
    tone: str = "neutral",
) -> str:
    cx = x + w // 2
    stroke = {
        "neutral": "var(--border)",
        "accent": "var(--accent)",
        "ok": "var(--ok)",
        "warn": "var(--warn)",
    }.get(tone, "var(--border)")
    fill = {
        "neutral": "var(--surface)",
        "accent": "var(--surface-alt)",
        "ok": "var(--surface-alt)",
        "warn": "var(--surface-alt)",
    }.get(tone, "var(--surface)")
    tag_svg = (
        f'<text x="{cx}" y="{y + 20}" text-anchor="middle" fill="{stroke if tone != "neutral" else "var(--muted)"}" '
        f'font-size="10" font-weight="700">{esc(tag)}</text>'
        if tag
        else ""
    )
    title_y = y + (44 if tag else 36)
    sub_y = y + (64 if tag else 56)
    return (
        f'<g class="primer-node" data-primer="{esc(primer_id)}" data-node="{esc(node_id)}" '
        f'role="button" tabindex="0" aria-label="{esc(title)}: {esc(subtitle)}">'
        f'<rect class="primer-node-box" x="{x}" y="{y}" width="{w}" height="{h}" rx="8" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
        f"{tag_svg}"
        f'<text x="{cx}" y="{title_y}" text-anchor="middle" fill="var(--text)" '
        f'font-size="12" font-weight="700">{esc(title)}</text>'
        f'<text x="{cx}" y="{sub_y}" text-anchor="middle" fill="var(--muted)" '
        f'font-size="10.5">{esc(subtitle)}</text>'
        "</g>"
    )


def _edge_svg(
    edge_id: str,
    path_d: str,
    marker_id: str,
    label: str = "",
    lx: int = 0,
    ly: int = 0,
    dashed: bool = False,
) -> str:
    dash_attr = ' stroke-dasharray="5 4"' if dashed else ""
    label_svg = ""
    if label:
        mask_w = max(84, int(len(label) * 10 * 0.68) + 16)
        mx = lx - mask_w // 2
        my = ly - 13
        label_svg = (
            f'<rect x="{mx}" y="{my}" width="{mask_w}" height="18" rx="4" fill="var(--bg)" '
            f'stroke="var(--border)" stroke-width="0.75"/>'
            f'<text x="{lx}" y="{ly}" text-anchor="middle" fill="var(--muted)" '
            f'font-size="10" font-weight="600">{esc(label)}</text>'
        )
    return (
        f'<g class="primer-edge" data-edge="{esc(edge_id)}">'
        f'<path d="{esc(path_d)}" fill="none" stroke="var(--accent)" stroke-width="1.8"'
        f'{dash_attr} marker-end="url(#{esc(marker_id)})"/>'
        f"{label_svg}</g>"
    )


def build_primer_svg(primer_id: str, lang: str, svg_copy: dict) -> str:
    """Build deterministic orthogonal SVG canvas on a 4px grid for a primer."""
    prefix = f"pr-{primer_id}"
    n = svg_copy["nodes"]
    e = svg_copy["edges"]

    if primer_id == "discovery":
        edges = "".join([
            _edge_svg("e0", "M 192 72 L 248 72", f"{prefix}-arr", e["e0"], 220, 22),
            _edge_svg("e1", "M 108 124 L 108 188 L 248 188", f"{prefix}-arr", e["e1"], 172, 174),
            _edge_svg("e2", "M 436 188 L 488 188", f"{prefix}-arr", e["e2"], 464, 132),
            _edge_svg("e3", "M 676 188 L 776 188 L 776 176", f"{prefix}-arr-ok", e["e3"], 776, 214),
            _edge_svg("e4", "M 700 112 L 444 72", f"{prefix}-arr-ok", "", 0, 0, dashed=True),
        ])
        nodes = "".join([
            _node_svg(primer_id, "agent", 24, 32, 168, 88, n["agent"][0], n["agent"][1], "LLM CLIENT", "accent"),
            _node_svg(primer_id, "tools_list", 252, 32, 184, 88, n["tools_list"][0], n["tools_list"][1], "STATIC 651 TOK", "ok"),
            _node_svg(primer_id, "search_idx", 252, 144, 184, 88, n["search_idx"][0], n["search_idx"][1], "L1 + INV-05", "neutral"),
            _node_svg(primer_id, "schema_types", 492, 144, 184, 88, n["schema_types"][0], n["schema_types"][1], "L2 TYPE SLICE", "neutral"),
            _node_svg(primer_id, "gateway_exec", 700, 84, 156, 88, n["gateway_exec"][0], n["gateway_exec"][1], "L3 EXEC", "ok"),
        ])
        meter = (
            f'<g data-role="meter">'
            f'<rect x="24" y="248" width="832" height="36" rx="6" fill="var(--surface)" stroke="var(--border)"/>'
            f'<rect data-role="meter-direct" x="28" y="252" width="520" height="10" rx="3" fill="var(--warn)"/>'
            f'<rect data-role="meter-gap" x="28" y="268" width="16" height="10" rx="3" fill="var(--ok)"/>'
            f'<text data-role="meter-caption" x="844" y="270" text-anchor="end" fill="var(--text)" font-size="11" font-weight="600">{esc(svg_copy["meter_default"])}</text>'
            f"</g>"
        )
        return (
            f'<svg id="primer-{esc(primer_id)}-svg" class="primer-svg" role="img" '
            f'aria-labelledby="primer-{esc(primer_id)}-t primer-{esc(primer_id)}-d" '
            f'viewBox="0 0 880 300" width="880" height="300" xmlns="http://www.w3.org/2000/svg">'
            f'<title id="primer-{esc(primer_id)}-t">{esc(svg_copy["title"])}</title>'
            f'<desc id="primer-{esc(primer_id)}-d">{esc(svg_copy["desc"])}</desc>'
            f'{_svg_defs(prefix)}{edges}{nodes}{meter}</svg>'
        )

    if primer_id == "batching":
        edges = "".join([
            _edge_svg("b0", "M 192 128 L 244 76", f"{prefix}-arr", e["b0"], 188, 60),
            _edge_svg("b1", "M 346 120 L 346 144", f"{prefix}-arr", e["b1"], 346, 136),
            _edge_svg("b2", "M 448 76 L 504 76", f"{prefix}-arr-ok", e["b2"], 476, 22),
            _edge_svg("b3", "M 448 188 L 504 188", f"{prefix}-arr-ok", e["b3"], 476, 248),
            _edge_svg("b4", "M 672 76 L 712 128", f"{prefix}-arr-ok", "", 0, 0),
            _edge_svg("b5", "M 672 188 L 712 140", f"{prefix}-arr-ok", e["b5"], 764, 214),
        ])
        nodes = "".join([
            _node_svg(primer_id, "agent", 24, 88, 168, 92, n["agent"][0], n["agent"][1], "STEP 1: 50 ROWS", "accent"),
            _node_svg(primer_id, "planner", 248, 32, 196, 88, n["planner"][0], n["planner"][1], "@join PLANNER", "neutral"),
            _node_svg(primer_id, "dataloader", 248, 144, 196, 88, n["dataloader"][0], n["dataloader"][1], "INV-18 DEDUP", "ok"),
            _node_svg(primer_id, "shop_api", 508, 32, 164, 88, n["shop_api"][0], n["shop_api"][1], "OPENAPI REST", "neutral"),
            _node_svg(primer_id, "notes_db", 508, 144, 164, 88, n["notes_db"][0], n["notes_db"][1], "SQL / MCP", "neutral"),
            _node_svg(primer_id, "response", 704, 88, 152, 92, n["response"][0], n["response"][1], "STITCHED JSON", "ok"),
        ])
        return (
            f'<svg id="primer-{esc(primer_id)}-svg" class="primer-svg" role="img" '
            f'aria-labelledby="primer-{esc(primer_id)}-t primer-{esc(primer_id)}-d" '
            f'viewBox="0 0 880 264" width="880" height="264" xmlns="http://www.w3.org/2000/svg">'
            f'<title id="primer-{esc(primer_id)}-t">{esc(svg_copy["title"])}</title>'
            f'<desc id="primer-{esc(primer_id)}-d">{esc(svg_copy["desc"])}</desc>'
            f'{_svg_defs(prefix)}{edges}{nodes}</svg>'
        )

    if primer_id == "checkpoints":
        edges = "".join([
            _edge_svg("c0", "M 208 132 L 236 132", f"{prefix}-arr", e["c0"], 224, 62),
            _edge_svg("c1", "M 424 132 L 452 132", f"{prefix}-arr", e["c1"], 440, 62),
            _edge_svg("c2", "M 640 132 L 668 132", f"{prefix}-arr", e["c2"], 656, 62),
        ])
        nodes = "".join([
            _node_svg(primer_id, "drift", 24, 84, 184, 96, n["drift"][0], n["drift"][1], "GATE 1 · BLAKE3", "accent"),
            _node_svg(primer_id, "untrusted", 240, 84, 184, 96, n["untrusted"][0], n["untrusted"][1], "GATE 2 · SEC-080", "neutral"),
            _node_svg(primer_id, "cedar", 456, 84, 184, 96, n["cedar"][0], n["cedar"][1], "GATE 3 · INV-04", "neutral"),
            _node_svg(primer_id, "egress", 672, 84, 184, 96, n["egress"][0], n["egress"][1], "GATE 4 · SEC-075", "ok"),
        ])
        verdict = (
            f'<rect x="24" y="208" width="832" height="36" rx="6" fill="var(--surface)" stroke="var(--border)"/>'
            f'<text data-role="checkpoint-status" x="440" y="230" text-anchor="middle" fill="var(--text)" '
            f'font-size="11.5" font-weight="700">{esc(svg_copy["status_default"])}</text>'
        )
        return (
            f'<svg id="primer-{esc(primer_id)}-svg" class="primer-svg" role="img" '
            f'aria-labelledby="primer-{esc(primer_id)}-t primer-{esc(primer_id)}-d" '
            f'viewBox="0 0 880 264" width="880" height="264" xmlns="http://www.w3.org/2000/svg">'
            f'<title id="primer-{esc(primer_id)}-t">{esc(svg_copy["title"])}</title>'
            f'<desc id="primer-{esc(primer_id)}-d">{esc(svg_copy["desc"])}</desc>'
            f'{_svg_defs(prefix)}{edges}{nodes}{verdict}</svg>'
        )

    if primer_id == "zero-ml":
        edges = "".join([
            _edge_svg("z0", "M 212 72 L 244 72", f"{prefix}-arr", e["z0"], 230, 18),
            _edge_svg("z1", "M 444 72 L 476 72", f"{prefix}-arr-warn", e["z1"], 572, 18, dashed=True),
            _edge_svg("z2", "M 118 116 L 118 148", f"{prefix}-arr-ok", e["z2"], 196, 136),
            _edge_svg("z3", "M 284 200 L 340 200", f"{prefix}-arr-ok", e["z3"], 312, 136),
        ])
        nodes = "".join([
            _node_svg(primer_id, "control", 24, 28, 188, 88, n["control"][0], n["control"][1], "CONTROL PLANE", "accent"),
            _node_svg(primer_id, "discovery", 248, 28, 196, 88, n["discovery"][0], n["discovery"][1], "OPT-IN S1 / EMBED", "neutral"),
            _node_svg(primer_id, "bm25", 480, 28, 188, 88, n["bm25"][0], n["bm25"][1], "INV-17 FALLBACK", "warn"),
            _node_svg(primer_id, "snapshot", 24, 152, 256, 92, n["snapshot"][0], n["snapshot"][1], "ARC-002 · 0% ML", "ok"),
            _node_svg(primer_id, "hotpath", 344, 152, 512, 92, n["hotpath"][0], n["hotpath"][1], "PLANE 1 HOT PATH", "ok"),
        ])
        return (
            f'<svg id="primer-{esc(primer_id)}-svg" class="primer-svg" role="img" '
            f'aria-labelledby="primer-{esc(primer_id)}-t primer-{esc(primer_id)}-d" '
            f'viewBox="0 0 880 268" width="880" height="268" xmlns="http://www.w3.org/2000/svg">'
            f'<title id="primer-{esc(primer_id)}-t">{esc(svg_copy["title"])}</title>'
            f'<desc id="primer-{esc(primer_id)}-d">{esc(svg_copy["desc"])}</desc>'
            f'{_svg_defs(prefix)}{edges}{nodes}</svg>'
        )

    # primer_id == "mesh"
    edges = "".join([
        _edge_svg("m0", "M 212 104 L 244 76", f"{prefix}-arr-ok", e["m0"], 156, 58),
        _edge_svg("m1", "M 212 152 L 244 188", f"{prefix}-arr", e["m1"], 156, 214),
        _edge_svg("m2", "M 448 76 L 488 112", f"{prefix}-arr-ok", e["m2"], 540, 58),
        _edge_svg("m3", "M 448 188 L 488 152", f"{prefix}-arr", e["m3"], 540, 214),
        _edge_svg("m4", "M 672 132 L 704 132", f"{prefix}-arr-ok", e["m4"], 748, 58),
    ])
    nodes = "".join([
        _node_svg(primer_id, "host_app", 24, 84, 188, 96, n["host_app"][0], n["host_app"][1], "embed-minimal", "accent"),
        _node_svg(primer_id, "embed_gw", 248, 28, 196, 88, n["embed_gw"][0], n["embed_gw"][1], "InProcess · 0 SPAWN", "ok"),
        _node_svg(primer_id, "task_engine", 248, 148, 196, 88, n["task_engine"][0], n["task_engine"][1], "DUAL A2A HOOK", "neutral"),
        _node_svg(primer_id, "arcswap_reg", 492, 84, 180, 96, n["arcswap_reg"][0], n["arcswap_reg"][1], "ArcSwap SWAP", "ok"),
        _node_svg(primer_id, "branches", 708, 84, 148, 96, n["branches"][0], n["branches"][1], "LIVE BRANCHES", "neutral"),
    ])
    return (
        f'<svg id="primer-{esc(primer_id)}-svg" class="primer-svg" role="img" '
        f'aria-labelledby="primer-{esc(primer_id)}-t primer-{esc(primer_id)}-d" '
        f'viewBox="0 0 880 264" width="880" height="264" xmlns="http://www.w3.org/2000/svg">'
        f'<title id="primer-{esc(primer_id)}-t">{esc(svg_copy["title"])}</title>'
        f'<desc id="primer-{esc(primer_id)}-d">{esc(svg_copy["desc"])}</desc>'
        f'{_svg_defs(prefix)}{edges}{nodes}</svg>'
    )


def render_primer_widget(primer_id: str, lang: str, spec: dict) -> str:
    """Render an interactive visual primer stage matching byte-sized-algorithms ergonomics."""
    is_vi = lang == "vi"
    lbl_prev = "Bước trước" if is_vi else "Prev"
    lbl_next = "Bước tiếp" if is_vi else "Next"
    lbl_play = "Tự động chạy" if is_vi else "Play"
    lbl_pause = "Tạm dừng" if is_vi else "Pause"
    lbl_reset = "Đặt lại" if is_vi else "Reset"
    lbl_req = "Yêu cầu / Quy tắc" if is_vi else "Wire Request / Rule"
    lbl_resp = "Kết quả / Trạng thái Gateway" if is_vi else "Response / Gateway State"

    scenarios_html = ""
    if spec.get("scenarios"):
        chips = "".join(
            f'<button type="button" class="chip" data-action="scenario" data-scenario="{esc(sc_id)}" '
            f'aria-pressed="{"true" if idx == 0 else "false"}">{esc(sc_lbl)}</button>'
            for idx, (sc_id, sc_lbl) in enumerate(spec["scenarios"])
        )
        scenarios_html = (
            f'<div class="chip-group primer-scenarios" role="group" '
            f'aria-label="{esc(spec.get("scenarios_aria", "Scenarios"))}">{chips}</div>'
        )

    step_pills = "".join(
        f'<button type="button" class="primer-step-btn{" is-active" if idx == 0 else ""}" '
        f'data-action="step" data-step="{idx}" aria-pressed="{"true" if idx == 0 else "false"}">'
        f'<span>{idx + 1}. {esc(lbl)}</span></button>'
        for idx, lbl in enumerate(spec["step_labels"])
    )

    svg_html = build_primer_svg(primer_id, lang, spec["svg"])

    return f"""<p class="primer-intro">{spec['intro_html']}</p>
<div class="primer-stage" id="primer-{esc(primer_id)}-stage" data-primer-stage="{esc(primer_id)}">
  <div class="primer-topbar">
    <div class="primer-badges">
      <span class="pill primer-step-pill" id="primer-{esc(primer_id)}-step-lbl">{esc(spec['step_badge_default'])}</span>
      <span class="pill primer-metric-pill" id="primer-{esc(primer_id)}-badge">{esc(spec['badge_default'])}</span>
    </div>
    {scenarios_html}
  </div>

  <div class="primer-controls">
    <div class="primer-timeline" role="group" aria-label="{esc('Các bước mô phỏng' if is_vi else 'Simulation steps')}">
      {step_pills}
    </div>
    <div class="primer-playback">
      <button type="button" id="primer-{esc(primer_id)}-prev" class="btn btn-sm" data-action="prev" disabled>{esc(lbl_prev)}</button>
      <button type="button" id="primer-{esc(primer_id)}-play" class="btn btn-sm btn-primary" data-action="play" data-play="{esc(lbl_play)}" data-pause="{esc(lbl_pause)}">{esc(lbl_play)}</button>
      <button type="button" id="primer-{esc(primer_id)}-next" class="btn btn-sm" data-action="next">{esc(lbl_next)}</button>
      <button type="button" id="primer-{esc(primer_id)}-reset" class="btn btn-sm" data-action="reset">{esc(lbl_reset)}</button>
    </div>
  </div>

  <div class="diagram-scroll primer-canvas-wrap">
    {svg_html}
  </div>

  <div class="primer-inspector" aria-live="polite">
    <div class="primer-inspector-head">
      <h3 id="primer-{esc(primer_id)}-inspector-title">{esc(spec['init_title'])}</h3>
      <p id="primer-{esc(primer_id)}-inspector-desc">{esc(spec['init_desc'])}</p>
    </div>
    <div class="primer-wire-grid">
      {code_block(spec['init_req'], "json", f"primer-{primer_id}-req", lang, title=lbl_req)}
      {code_block(spec['init_resp'], "json", f"primer-{primer_id}-resp", lang, title=lbl_resp)}
    </div>
  </div>
</div>"""
