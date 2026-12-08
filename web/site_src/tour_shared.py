"""Shared split-pane UI builder for the Interactive Tour of GAP (EN & VI)."""
from __future__ import annotations

from .render import esc, inline_code


def render_tour_workspace(lang: str, copy: dict) -> str:
    """Render the interactive Tour of GAP split-pane sandbox with WAI-ARIA tabs."""
    step_buttons = "".join(
        f'<button type="button" class="tour-step-item{" is-active" if idx == 0 else ""}" '
        f'data-tour-step="{idx}" aria-current="{"step" if idx == 0 else "false"}">'
        f'<span class="tour-step-num">{idx + 1}</span>'
        f'<span class="tour-step-label">{esc(step["title"])}</span>'
        f'<span class="tour-step-status" data-step-badge="{idx}" aria-hidden="true"></span>'
        f"</button>"
        for idx, step in enumerate(copy["steps"])
    )
    init_step = copy["steps"][0]
    return f"""<div class="tour-progress-bar">
  <div class="tour-progress-meta">
    <strong>{esc(copy["progress_label"])}</strong>
    <span id="tour-progress-count">0 / {len(copy["steps"])}</span>
  </div>
  <div class="progress-track" aria-hidden="true">
    <div id="tour-progress-fill" class="progress-fill"></div>
  </div>
</div>

<div id="tour-workspace" class="tour-workspace" data-lang="{esc(lang)}">
  <aside class="tour-lesson-pane" aria-label="{esc(copy["steps_nav_aria"])}">
    <nav id="tour-step-list" class="tour-step-list">
      {step_buttons}
    </nav>
    <div class="tour-lesson-copy">
      <span class="pill" id="tour-step-pill">{esc(copy["step_prefix"])} 1 / {len(copy["steps"])}</span>
      <h3 id="tour-step-title">{inline_code(init_step["heading"])}</h3>
      <p id="tour-step-goal">{inline_code(init_step["goal"])}</p>
      <div class="tour-task-box">
        <strong>{esc(copy["task_label"])}</strong>
        <p id="tour-step-task">{inline_code(init_step["task"])}</p>
      </div>
      <div id="tour-hint-box" class="callout callout-note" hidden>
        <div class="callout-title">{esc(copy["hint_title"])}</div>
        <p id="tour-hint-text">{inline_code(init_step["hint"])}</p>
      </div>
      <div class="tour-lesson-nav">
        <button type="button" id="tour-prev-step" class="btn btn-sm" disabled>{esc(copy["prev_step"])}</button>
        <button type="button" id="tour-next-step" class="btn btn-sm btn-primary">{esc(copy["next_step"])}</button>
      </div>
    </div>
  </aside>

  <div class="tour-sandbox-pane">
    <div class="tour-editor-card">
      <div class="tour-toolbar">
        <label for="tour-editor"><strong>{esc(copy["editor_label"])}</strong> <span class="tour-shortcut">Ctrl/Cmd + Enter</span></label>
        <div class="tour-actions">
          <button type="button" id="tour-run-btn" class="btn btn-sm btn-primary">{esc(copy["run_btn"])}</button>
          <button type="button" id="tour-check-btn" class="btn btn-sm">{esc(copy["check_btn"])}</button>
          <button type="button" id="tour-hint-btn" class="btn btn-sm">{esc(copy["hint_btn"])}</button>
          <button type="button" id="tour-reset-btn" class="btn btn-sm">{esc(copy["reset_btn"])}</button>
        </div>
      </div>
      <textarea id="tour-editor" class="tour-textarea" spellcheck="false" rows="8">{esc(init_step["code"])}</textarea>
      <div id="tour-vars-wrap" class="tour-vars-wrap">
        <label for="tour-vars-editor"><strong>{esc(copy["vars_label"])}</strong></label>
        <textarea id="tour-vars-editor" class="tour-vars-textarea" spellcheck="false" rows="3">{esc(init_step["vars"])}</textarea>
      </div>
    </div>

    <div class="tour-output-card">
      <div class="tablist tour-output-tabs" role="tablist" aria-label="{esc(copy["output_tabs_aria"])}">
        <button type="button" role="tab" id="tour-tab-json" data-tour-tab="json" aria-selected="true" aria-controls="tour-panel-json">{esc(copy["tab_json"])}</button>
        <button type="button" role="tab" id="tour-tab-trace" data-tour-tab="trace" aria-selected="false" aria-controls="tour-panel-trace" tabindex="-1">{esc(copy["tab_trace"])}</button>
        <button type="button" role="tab" id="tour-tab-check" data-tour-tab="check" aria-selected="false" aria-controls="tour-panel-check" tabindex="-1">{esc(copy["tab_check"])}</button>
      </div>
      <div id="tour-panel-json" class="tour-tabpanel" role="tabpanel" aria-labelledby="tour-tab-json">
        <pre role="region" aria-label="{esc(copy["tab_json"])}" tabindex="0"><code id="tour-output-json" class="language-json">{esc(init_step["init_json"])}</code></pre>
      </div>
      <div id="tour-panel-trace" class="tour-tabpanel" role="tabpanel" aria-labelledby="tour-tab-trace" hidden>
        <pre role="region" aria-label="{esc(copy["tab_trace"])}" tabindex="0"><code id="tour-output-trace" class="language-json">{esc(init_step["init_trace"])}</code></pre>
      </div>
      <div id="tour-panel-check" class="tour-tabpanel" role="tabpanel" aria-labelledby="tour-tab-check" hidden>
        <div id="tour-check-result" class="tour-check-banner" aria-live="polite">{esc(copy["check_idle"])}</div>
      </div>
    </div>
  </div>
</div>"""
