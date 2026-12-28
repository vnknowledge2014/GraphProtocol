//! Markdown and Obsidian Second Brain parser, `.canvas` JSON parser, privacy filter,
//! unified diff generator, and atomic vault mutation helpers (`DOC-002`, `DOC-003`, `DOC-008`,
//! `DOC-009`, `DOC-010`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use gap_core::error::NgcErrorCode;
use gap_core::error::NgcErrorInfo;
use gap_ngc_sdk::connector::NgcResult;
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::indexer::TextSpanData;

use crate::security::{
    atomic_write_sibling, blake3_hex, error_with_gap_code, forbidden, is_hard_excluded_path,
    is_tag_denied, matches_any_glob, normalize_tag, read_file_bounded, resolve_existing_confined,
    resolve_write_target_confined,
};

/// Parsed YAML frontmatter metadata from a Markdown/Obsidian note (`DOC-003`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Frontmatter {
    /// Normalized tags (leading `#` stripped).
    pub tags: Vec<String>,
    /// Note aliases declared under `aliases:`.
    pub aliases: Vec<String>,
    /// Optional lifecycle status field.
    pub status: Option<String>,
    /// Optional `scope` value (e.g. `"private"`, `"public"`).
    pub scope: Option<String>,
    /// Optional `visibility` value (e.g. `"private"`, `"internal"`).
    pub visibility: Option<String>,
    /// Explicit boolean `private: true` flag.
    pub private_flag: bool,
    /// All parsed key/value properties preserved deterministically.
    pub properties: BTreeMap<String, JsonValue>,
}

impl Frontmatter {
    /// Returns `true` if frontmatter marks this note private (`DOC-008`, `ING-065`).
    #[must_use]
    pub fn is_private(&self) -> bool {
        self.private_flag
            || self
                .scope
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("private"))
            || self
                .visibility
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("private"))
    }
}

/// Extracted heading and body section from a Markdown note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteSection {
    /// Heading depth (`1..=6`).
    pub level: u8,
    /// Heading display title.
    pub title: String,
    /// Normalized anchor slug.
    pub anchor: String,
    /// Raw section body text beneath this heading.
    pub text: String,
    /// Optional trailing block identifier (`^block-id`).
    pub block_ids: Vec<String>,
    /// Source span (1-based lines, 0-based byte offsets).
    pub span: TextSpanData,
}

/// Wikilink (`[[note#heading|alias]]`) or embed (`![[target#heading|alias]]`) reference (`DOC-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiLink {
    /// Target note path or title (empty for same-note `#heading` links).
    pub target: String,
    /// Optional `#heading` or `#^block-id` subpath.
    pub subpath: Option<String>,
    /// Optional `|alias` display text.
    pub alias: Option<String>,
    /// `true` for `![[embed]]` syntax; `false` for `[[link]]`.
    pub is_embed: bool,
    /// 1-based line number where the link occurs.
    pub line: usize,
}

/// Markdown task checkbox (`- [ ]` / `- [x]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultTask {
    /// Relative note path containing the task.
    pub path: String,
    /// 1-based line number of the task line.
    pub line: usize,
    /// Whether the checkbox is checked (`[x]` / `[X]`).
    pub checked: bool,
    /// Task label text (without leading checkbox marker).
    pub text: String,
    /// Normalized inline tags occurring on the task line.
    pub tags: Vec<String>,
    /// Optional trailing `^block-id` on the task line.
    pub block_id: Option<String>,
}

/// Obsidian callout block (`> [!note] Optional title`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalloutBlock {
    /// Lower-cased callout kind (e.g. `"note"`, `"warning"`, `"tip"`).
    pub kind: String,
    /// Optional title line following `[!kind]`.
    pub title: String,
    /// Body text inside the callout blockquote.
    pub body: String,
    /// 1-based start line.
    pub line: usize,
}

/// Fully parsed Obsidian/Markdown note (`DOC-003`).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedNote {
    /// Relative path inside `root_dir`.
    pub rel_path: String,
    /// Note display title (frontmatter `title`, first H1, or filename stem).
    pub title: String,
    /// Parsed YAML frontmatter.
    pub frontmatter: Frontmatter,
    /// Union of normalized frontmatter tags and inline `#nested/tags`.
    pub tags: BTreeSet<String>,
    /// Extracted heading sections.
    pub sections: Vec<NoteSection>,
    /// Extracted wikilinks and embeds.
    pub links: Vec<WikiLink>,
    /// Extracted task checkboxes.
    pub tasks: Vec<VaultTask>,
    /// Extracted callout blocks.
    pub callouts: Vec<CalloutBlock>,
    /// Extracted `^block-id` anchors mapped to 1-based line numbers.
    pub block_ids: BTreeMap<String, usize>,
    /// Body text (excluding YAML frontmatter fence).
    pub body: String,
}

/// Node in an Obsidian `.canvas` JSON file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasNode {
    /// Node identifier.
    pub id: String,
    /// Node type (`"text"`, `"file"`, `"link"`, `"group"`).
    #[serde(rename = "type")]
    pub node_type: String,
    /// Horizontal position.
    #[serde(default)]
    pub x: f64,
    /// Vertical position.
    #[serde(default)]
    pub y: f64,
    /// Node width.
    #[serde(default)]
    pub width: f64,
    /// Node height.
    #[serde(default)]
    pub height: f64,
    /// Optional inline text content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Optional referenced vault file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Optional subpath inside referenced file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Optional external URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional group label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Directed edge in an Obsidian `.canvas` JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasEdge {
    /// Edge identifier.
    pub id: String,
    /// Source node ID.
    pub from_node: String,
    /// Optional source side (`top`, `right`, `bottom`, `left`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_side: Option<String>,
    /// Target node ID.
    pub to_node: String,
    /// Optional target side (`top`, `right`, `bottom`, `left`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_side: Option<String>,
    /// Optional edge label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Parsed Obsidian `.canvas` graph (`DOC-003`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CanvasGraph {
    /// Relative `.canvas` file path inside `root_dir`.
    #[serde(default)]
    pub path: String,
    /// Canvas nodes.
    #[serde(default)]
    pub nodes: Vec<CanvasNode>,
    /// Canvas edges.
    #[serde(default)]
    pub edges: Vec<CanvasEdge>,
}

/// Outcome returned by safe vault mutations (`dry_run` preview or atomic commit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMutationResult {
    /// Relative path inside `root_dir`.
    pub path: String,
    /// `true` when content changed (or would change under `dry_run`).
    pub changed: bool,
    /// `true` when no disk modification was performed.
    pub dry_run: bool,
    /// Unified diff preview between prior content and proposed content.
    pub diff: String,
    /// Previous `BLAKE3` digest (`None` for newly created notes).
    pub previous_blake3: Option<String>,
    /// New `BLAKE3` digest.
    pub new_blake3: String,
}

/// Parses optional leading YAML frontmatter fenced by `---`, returning `(frontmatter, body_slice, body_start_line)`.
#[must_use]
pub fn parse_frontmatter(raw: &str) -> (Frontmatter, &str, usize) {
    let mut fm = Frontmatter::default();
    let trimmed_start = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let after_open = if let Some(r) = trimmed_start.strip_prefix("---\r\n") {
        r
    } else if let Some(r) = trimmed_start.strip_prefix("---\n") {
        r
    } else {
        return (fm, raw, 1);
    };

    // Find closing `---` on its own line.
    let mut pos = 0usize;
    let mut fm_end: Option<(usize, usize)> = None;
    let mut line_count = 1usize; // opening `---`
    for segment in after_open.split_inclusive('\n') {
        line_count += 1;
        let line = segment.trim_end_matches(['\r', '\n']);
        if line == "---" || line == "..." {
            fm_end = Some((pos, pos + segment.len()));
            break;
        }
        pos += segment.len();
    }
    let Some((yaml_end, body_offset)) = fm_end else {
        // Unclosed fence: treat entire document as body.
        return (fm, raw, 1);
    };
    let yaml_block = &after_open[..yaml_end];
    let body = &after_open[body_offset..];

    let mut current_list_key: Option<String> = None;
    for raw_line in yaml_block.lines() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ")
            && let Some(ref key) = current_list_key
        {
            let val = strip_yaml_quotes(item.trim());
            push_frontmatter_list_item(&mut fm, key, &val);
            continue;
        }
        current_list_key = None;
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val_raw = v.trim();
        if val_raw.is_empty() {
            current_list_key = Some(key);
            continue;
        }
        if val_raw.starts_with('[') && val_raw.ends_with(']') {
            let inner = &val_raw[1..val_raw.len() - 1];
            let items: Vec<String> = inner
                .split(',')
                .map(|s| strip_yaml_quotes(s.trim()))
                .filter(|s| !s.is_empty())
                .collect();
            for item in &items {
                push_frontmatter_list_item(&mut fm, &key, item);
            }
            if !items.is_empty() {
                fm.properties.insert(
                    key,
                    JsonValue::Array(items.into_iter().map(JsonValue::String).collect()),
                );
            }
            continue;
        }
        let val = strip_yaml_quotes(val_raw);
        match key.as_str() {
            "tags" | "tag" => {
                for part in val.split([',', ' ']).filter(|s| !s.is_empty()) {
                    push_frontmatter_list_item(&mut fm, "tags", part);
                }
            }
            "aliases" | "alias" => {
                push_frontmatter_list_item(&mut fm, "aliases", &val);
            }
            "status" => {
                fm.status = Some(val.clone());
                fm.properties.insert(key, JsonValue::String(val));
            }
            "scope" => {
                fm.scope = Some(val.clone());
                fm.properties.insert(key, JsonValue::String(val));
            }
            "visibility" => {
                fm.visibility = Some(val.clone());
                fm.properties.insert(key, JsonValue::String(val));
            }
            "private" => {
                let b = val.eq_ignore_ascii_case("true");
                fm.private_flag = b;
                fm.properties.insert(key, JsonValue::Bool(b));
            }
            _ => {
                if val.eq_ignore_ascii_case("true") {
                    fm.properties.insert(key, JsonValue::Bool(true));
                } else if val.eq_ignore_ascii_case("false") {
                    fm.properties.insert(key, JsonValue::Bool(false));
                } else if let Ok(n) = val.parse::<i64>() {
                    fm.properties.insert(key, JsonValue::from(n));
                } else {
                    fm.properties.insert(key, JsonValue::String(val));
                }
            }
        }
    }

    (fm, body, line_count + 1)
}

fn push_frontmatter_list_item(fm: &mut Frontmatter, key: &str, value: &str) {
    match key {
        "tags" | "tag" => {
            let norm = normalize_tag(value);
            if !norm.is_empty() && !fm.tags.contains(&norm) {
                fm.tags.push(norm.clone());
            }
            let entry = fm
                .properties
                .entry("tags".to_owned())
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            if let JsonValue::Array(arr) = entry
                && !norm.is_empty()
            {
                let v = JsonValue::String(norm);
                if !arr.contains(&v) {
                    arr.push(v);
                }
            }
        }
        "aliases" | "alias" => {
            if !value.is_empty() && !fm.aliases.contains(&value.to_owned()) {
                fm.aliases.push(value.to_owned());
            }
            let entry = fm
                .properties
                .entry("aliases".to_owned())
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            if let JsonValue::Array(arr) = entry
                && !value.is_empty()
            {
                arr.push(JsonValue::String(value.to_owned()));
            }
        }
        other => {
            let entry = fm
                .properties
                .entry(other.to_owned())
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            if let JsonValue::Array(arr) = entry {
                arr.push(JsonValue::String(value.to_owned()));
            }
        }
    }
}

fn strip_yaml_quotes(s: &str) -> String {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

/// Returns `true` when a note matches `denied_globs`, `denied_tags` (including nested child tags),
/// or carries private scope/visibility in frontmatter (`DOC-008`, `ING-065`).
#[must_use]
pub fn is_note_private(
    rel_path: &str,
    frontmatter: &Frontmatter,
    tags: &BTreeSet<String>,
    denied_globs: &[String],
    denied_tags: &[String],
) -> bool {
    if is_hard_excluded_path(rel_path) || matches_any_glob(denied_globs, rel_path) {
        return true;
    }
    if frontmatter.is_private() {
        return true;
    }
    if frontmatter
        .tags
        .iter()
        .any(|t| is_tag_denied(denied_tags, t))
    {
        return true;
    }
    tags.iter().any(|t| is_tag_denied(denied_tags, t))
}

/// Parses a Markdown / Obsidian note using `pulldown-cmark` (`default-features = false`) plus
/// Obsidian wikilink, embed, nested tag, block-id, callout, and task extraction (`DOC-003`).
#[must_use]
pub fn parse_markdown_note(rel_path: &str, raw: &str) -> ParsedNote {
    let (frontmatter, body, body_start_line) = parse_frontmatter(raw);
    let mut tags: BTreeSet<String> = frontmatter.tags.iter().cloned().collect();
    let mut links = Vec::new();
    let mut tasks = Vec::new();
    let mut callouts = Vec::new();
    let mut block_ids = BTreeMap::new();

    // 1. Parse headings via pulldown-cmark with byte spans.
    let opts = Options::ENABLE_TASKLISTS
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TABLES
        | Options::ENABLE_HEADING_ATTRIBUTES;
    let parser = Parser::new_ext(body, opts).into_offset_iter();

    let mut heading_spans: Vec<(u8, String, usize, usize)> = Vec::new();
    let mut cur_heading: Option<(u8, usize, String)> = None;
    for (event, range) in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                cur_heading = Some((heading_level_num(level), range.start, String::new()));
            }
            Event::Text(t) | Event::Code(t) => {
                if let Some((_, _, ref mut buf)) = cur_heading {
                    buf.push_str(&t);
                }
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((lvl, start, buf)) = cur_heading.take() {
                    heading_spans.push((lvl, buf.trim().to_owned(), start, range.end));
                }
            }
            _ => {}
        }
    }

    // Build sections from heading offsets.
    let mut sections = Vec::new();
    if heading_spans.is_empty() {
        let end_line = body_start_line + body.lines().count().saturating_sub(1);
        sections.push(NoteSection {
            level: 1,
            title: note_title_fallback(rel_path, &frontmatter),
            anchor: slugify(&note_title_fallback(rel_path, &frontmatter)),
            text: body.trim().to_owned(),
            block_ids: Vec::new(),
            span: TextSpanData::new(
                body_start_line,
                end_line.max(body_start_line),
                0,
                body.len(),
            ),
        });
    } else {
        if heading_spans[0].2 > 0 {
            let preamble = body[..heading_spans[0].2].trim();
            if !preamble.is_empty() {
                let start_l = body_start_line;
                let end_l = body_start_line + count_lf(&body[..heading_spans[0].2]);
                sections.push(NoteSection {
                    level: 1,
                    title: note_title_fallback(rel_path, &frontmatter),
                    anchor: "preamble".to_owned(),
                    text: preamble.to_owned(),
                    block_ids: Vec::new(),
                    span: TextSpanData::new(start_l, end_l.max(start_l), 0, heading_spans[0].2),
                });
            }
        }
        for (idx, (lvl, title, h_start, h_end)) in heading_spans.iter().enumerate() {
            let next_start = heading_spans
                .get(idx + 1)
                .map_or(body.len(), |(_, _, s, _)| *s);
            let slice = body.get(*h_end..next_start).unwrap_or("").trim();
            let start_line = body_start_line + count_lf(&body[..*h_start]);
            let end_line = body_start_line + count_lf(&body[..next_start]);
            let sec_block_ids = extract_section_block_ids(slice);
            sections.push(NoteSection {
                level: *lvl,
                title: title.clone(),
                anchor: slugify(title),
                text: slice.to_owned(),
                block_ids: sec_block_ids,
                span: TextSpanData::new(start_line, end_line.max(start_line), *h_start, next_start),
            });
        }
    }

    // 2. Line-by-line Obsidian syntax scan (skipping fenced code blocks).
    let mut in_fence: Option<char> = None;
    let mut active_callout: Option<CalloutBlock> = None;
    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = body_start_line + idx;
        let trimmed = raw_line.trim_start();
        if let Some(ch) = toggle_fence(trimmed, in_fence) {
            in_fence = ch;
            continue;
        }
        if in_fence.is_some() {
            continue;
        }

        // Callouts: `> [!note] Optional title`
        if let Some(bq) = trimmed.strip_prefix('>') {
            let inner = bq.strip_prefix(' ').unwrap_or(bq);
            if let Some(rest) = inner.strip_prefix("[!")
                && let Some(close) = rest.find(']')
            {
                if let Some(done) = active_callout.take() {
                    callouts.push(done);
                }
                let kind = rest[..close]
                    .trim_end_matches(['+', '-'])
                    .trim()
                    .to_ascii_lowercase();
                let title = rest[close + 1..].trim().to_owned();
                active_callout = Some(CalloutBlock {
                    kind,
                    title,
                    body: String::new(),
                    line: line_no,
                });
            } else if let Some(ref mut c) = active_callout {
                if !c.body.is_empty() {
                    c.body.push('\n');
                }
                c.body.push_str(inner);
            }
        } else if let Some(done) = active_callout.take() {
            callouts.push(done);
        }

        // Skip inline code spans when scanning wikilinks and tags.
        let uncoded = strip_inline_code_spans(raw_line);
        let line_links = extract_wikilinks(&uncoded, line_no);
        links.extend(line_links);

        let line_tags = extract_inline_tags(&uncoded);
        for t in &line_tags {
            tags.insert(t.clone());
        }

        let line_block_id = extract_trailing_block_id(raw_line);
        if let Some(ref bid) = line_block_id {
            block_ids.entry(bid.clone()).or_insert(line_no);
        }

        if let Some((checked, text)) = parse_task_line(trimmed) {
            tasks.push(VaultTask {
                path: rel_path.to_owned(),
                line: line_no,
                checked,
                text,
                tags: line_tags,
                block_id: line_block_id,
            });
        }
    }
    if let Some(done) = active_callout.take() {
        callouts.push(done);
    }

    let title = frontmatter
        .properties
        .get("title")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| heading_spans.first().map(|(_, t, _, _)| t.clone()))
        .unwrap_or_else(|| note_title_fallback(rel_path, &frontmatter));

    ParsedNote {
        rel_path: rel_path.to_owned(),
        title,
        frontmatter,
        tags,
        sections,
        links,
        tasks,
        callouts,
        block_ids,
        body: body.to_owned(),
    }
}

/// Parses an Obsidian `.canvas` JSON document (`DOC-003`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if JSON is malformed.
pub fn parse_canvas_json(rel_path: &str, raw: &str) -> NgcResult<CanvasGraph> {
    let mut graph: CanvasGraph = serde_json::from_str(raw).map_err(|err| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("invalid .canvas JSON: {err}"),
        )
    })?;
    graph.path = rel_path.to_owned();
    Ok(graph)
}

/// Generates a deterministic pure-Rust unified diff preview between `old` and `new` text.
#[must_use]
pub fn unified_diff(rel_path: &str, old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    let old_lines: Vec<&str> = if old.is_empty() {
        Vec::new()
    } else {
        old.lines().collect()
    };
    let new_lines: Vec<&str> = if new.is_empty() {
        Vec::new()
    } else {
        new.lines().collect()
    };
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }
    let ctx_start = prefix.saturating_sub(2);
    let ctx_old_end = (old_end + 2).min(old_lines.len());
    let ctx_new_end = (new_end + 2).min(new_lines.len());
    let old_len = ctx_old_end.saturating_sub(ctx_start);
    let new_len = ctx_new_end.saturating_sub(ctx_start);

    let mut out = format!(
        "--- a/{rel_path}\n+++ b/{rel_path}\n@@ -{},{} +{},{} @@\n",
        if old_len == 0 { 0 } else { ctx_start + 1 },
        old_len,
        if new_len == 0 { 0 } else { ctx_start + 1 },
        new_len,
    );
    for l in &old_lines[ctx_start..prefix] {
        out.push(' ');
        out.push_str(l);
        out.push('\n');
    }
    for l in &old_lines[prefix..old_end] {
        out.push('-');
        out.push_str(l);
        out.push('\n');
    }
    for l in &new_lines[prefix..new_end] {
        out.push('+');
        out.push_str(l);
        out.push('\n');
    }
    for l in &old_lines[old_end..ctx_old_end] {
        out.push(' ');
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// Safely creates a new vault note with privacy check, `dry_run` diff preview, and atomic write.
///
/// # Errors
///
/// Returns `PermissionDenied` on denied paths/tags, `Conflict` if file exists, or I/O error.
pub fn apply_vault_create(
    root_canonical: &Path,
    rel_raw: &str,
    content: &str,
    denied_globs: &[String],
    denied_tags: &[String],
    dry_run: bool,
) -> NgcResult<VaultMutationResult> {
    let (rel, target) = resolve_write_target_confined(root_canonical, rel_raw)?;
    if matches_any_glob(denied_globs, &rel) {
        return Err(forbidden("cannot create note matching denied_globs"));
    }
    let parsed = parse_markdown_note(&rel, content);
    if is_note_private(
        &rel,
        &parsed.frontmatter,
        &parsed.tags,
        denied_globs,
        denied_tags,
    ) {
        return Err(forbidden(
            "cannot create note with private scope or denied tags",
        ));
    }
    if target.exists() {
        return Err(error_with_gap_code(
            NgcErrorCode::Conflict,
            "GAP_IDEMPOTENCY_CONFLICT",
            "note already exists",
        ));
    }
    let new_hash = blake3_hex(content.as_bytes());
    let diff = unified_diff(&rel, "", content);
    if !dry_run {
        atomic_write_sibling(&target, content.as_bytes())?;
    }
    Ok(VaultMutationResult {
        path: rel,
        changed: true,
        dry_run,
        diff,
        previous_blake3: None,
        new_blake3: new_hash,
    })
}

/// Safely appends content to an existing visible note with optimistic `expected_blake3` check,
/// `dry_run` unified diff preview, and atomic write.
#[allow(clippy::too_many_arguments)]
pub fn apply_vault_append(
    root_canonical: &Path,
    rel_raw: &str,
    append_text: &str,
    expected_blake3: Option<&str>,
    max_file_bytes: u64,
    denied_globs: &[String],
    denied_tags: &[String],
    dry_run: bool,
) -> NgcResult<VaultMutationResult> {
    let (rel, canonical) = resolve_existing_confined(root_canonical, rel_raw)?;
    let existing =
        read_visible_note_text(&rel, &canonical, max_file_bytes, denied_globs, denied_tags)?;
    let prev_hash = verify_expected_blake3(&existing, expected_blake3)?;

    let mut updated = existing.clone();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(append_text);
    ensure_updated_not_denied(&rel, &updated, denied_globs, denied_tags)?;
    commit_vault_edit(&rel, &canonical, &existing, &updated, prev_hash, dry_run)
}

/// Safely replaces the body under a target heading inside an existing visible note.
#[allow(clippy::too_many_arguments)]
pub fn apply_vault_update_section(
    root_canonical: &Path,
    rel_raw: &str,
    heading: &str,
    new_body: &str,
    expected_blake3: Option<&str>,
    max_file_bytes: u64,
    denied_globs: &[String],
    denied_tags: &[String],
    dry_run: bool,
) -> NgcResult<VaultMutationResult> {
    let (rel, canonical) = resolve_existing_confined(root_canonical, rel_raw)?;
    let existing =
        read_visible_note_text(&rel, &canonical, max_file_bytes, denied_globs, denied_tags)?;
    let prev_hash = verify_expected_blake3(&existing, expected_blake3)?;

    let updated = replace_heading_section(&existing, heading, new_body)?;
    ensure_updated_not_denied(&rel, &updated, denied_globs, denied_tags)?;
    commit_vault_edit(&rel, &canonical, &existing, &updated, prev_hash, dry_run)
}

/// Safely toggles a Markdown task checkbox (`- [ ]` <-> `- [x]`) on a 1-based line number.
#[allow(clippy::too_many_arguments)]
pub fn apply_vault_toggle_task(
    root_canonical: &Path,
    rel_raw: &str,
    line_number: usize,
    expected_checked: Option<bool>,
    expected_blake3: Option<&str>,
    max_file_bytes: u64,
    denied_globs: &[String],
    denied_tags: &[String],
    dry_run: bool,
) -> NgcResult<VaultMutationResult> {
    if line_number == 0 {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "line_number must be >= 1",
        ));
    }
    let (rel, canonical) = resolve_existing_confined(root_canonical, rel_raw)?;
    let existing =
        read_visible_note_text(&rel, &canonical, max_file_bytes, denied_globs, denied_tags)?;
    let prev_hash = verify_expected_blake3(&existing, expected_blake3)?;

    let mut lines: Vec<String> = existing.split('\n').map(str::to_owned).collect();
    let Some(target_line) = lines.get_mut(line_number - 1) else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            "task line number out of bounds",
        ));
    };
    let toggled = toggle_checkbox_line(target_line, expected_checked)?;
    *target_line = toggled;
    let updated = lines.join("\n");
    commit_vault_edit(&rel, &canonical, &existing, &updated, prev_hash, dry_run)
}

fn read_visible_note_text(
    rel: &str,
    canonical: &Path,
    max_file_bytes: u64,
    denied_globs: &[String],
    denied_tags: &[String],
) -> NgcResult<String> {
    if is_hard_excluded_path(rel) || matches_any_glob(denied_globs, rel) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            "document not found",
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(canonical)
        && meta.file_type().is_symlink()
    {
        return Err(forbidden("refusing to mutate through symlink"));
    }
    let bytes = read_file_bounded(canonical, max_file_bytes)?;
    let text = String::from_utf8(bytes).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "note is not valid UTF-8",
        )
    })?;
    let parsed = parse_markdown_note(rel, &text);
    if is_note_private(
        rel,
        &parsed.frontmatter,
        &parsed.tags,
        denied_globs,
        denied_tags,
    ) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            "document not found",
        ));
    }
    Ok(text)
}

fn verify_expected_blake3(existing: &str, expected: Option<&str>) -> NgcResult<String> {
    let actual = blake3_hex(existing.as_bytes());
    if let Some(exp) = expected.filter(|s| !s.trim().is_empty())
        && !actual.eq_ignore_ascii_case(exp.trim())
    {
        return Err(error_with_gap_code(
            NgcErrorCode::Conflict,
            "GAP_IDEMPOTENCY_CONFLICT",
            "expected_blake3 does not match current document digest (stale edit rejected)",
        ));
    }
    Ok(actual)
}

fn ensure_updated_not_denied(
    rel: &str,
    updated: &str,
    denied_globs: &[String],
    denied_tags: &[String],
) -> NgcResult<()> {
    let parsed = parse_markdown_note(rel, updated);
    if is_note_private(
        rel,
        &parsed.frontmatter,
        &parsed.tags,
        denied_globs,
        denied_tags,
    ) {
        return Err(forbidden(
            "mutation would introduce private scope or denied tags",
        ));
    }
    Ok(())
}

fn commit_vault_edit(
    rel: &str,
    canonical: &Path,
    existing: &str,
    updated: &str,
    prev_hash: String,
    dry_run: bool,
) -> NgcResult<VaultMutationResult> {
    let new_hash = blake3_hex(updated.as_bytes());
    let changed = existing != updated;
    let diff = unified_diff(rel, existing, updated);
    if changed && !dry_run {
        atomic_write_sibling(canonical, updated.as_bytes())?;
    }
    Ok(VaultMutationResult {
        path: rel.to_owned(),
        changed,
        dry_run,
        diff,
        previous_blake3: Some(prev_hash),
        new_blake3: new_hash,
    })
}

fn replace_heading_section(existing: &str, heading: &str, new_body: &str) -> NgcResult<String> {
    let needle = heading.trim().trim_start_matches('#').trim();
    let needle_slug = slugify(needle);
    let lines: Vec<&str> = existing.split_inclusive('\n').collect();
    let mut found_idx: Option<(usize, u8)> = None;
    let mut end_idx = lines.len();
    let mut in_fence: Option<char> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim_start();
        if let Some(ch) = toggle_fence(trimmed, in_fence) {
            in_fence = ch;
            continue;
        }
        if in_fence.is_some() {
            continue;
        }
        if let Some((lvl, title)) = parse_atx_heading(trimmed) {
            if let Some((_, start_lvl)) = found_idx {
                if lvl <= start_lvl {
                    end_idx = idx;
                    break;
                }
            } else if title.eq_ignore_ascii_case(needle) || slugify(title) == needle_slug {
                found_idx = Some((idx, lvl));
            }
        }
    }

    let Some((start_idx, _)) = found_idx else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("heading `{needle}` not found"),
        ));
    };

    let mut out = String::with_capacity(existing.len() + new_body.len() + 2);
    for l in &lines[..=start_idx] {
        out.push_str(l);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(new_body);
    if !new_body.is_empty() && !new_body.ends_with('\n') {
        out.push('\n');
    }
    for l in &lines[end_idx..] {
        out.push_str(l);
    }
    Ok(out)
}

fn toggle_checkbox_line(line: &str, expected_checked: Option<bool>) -> NgcResult<String> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let after_ws = &line[i..];
    let marker = if let Some(rest) = after_ws.strip_prefix("- ") {
        ("- ", rest)
    } else if let Some(rest) = after_ws.strip_prefix("* ") {
        ("* ", rest)
    } else if let Some(rest) = after_ws.strip_prefix("+ ") {
        ("+ ", rest)
    } else {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "target line is not a Markdown task checkbox",
        ));
    };
    let (prefix_list, after_bullet) = marker;
    let (was_checked, tail) = if let Some(r) = after_bullet.strip_prefix("[ ]") {
        (false, r)
    } else if let Some(r) = after_bullet
        .strip_prefix("[x]")
        .or_else(|| after_bullet.strip_prefix("[X]"))
    {
        (true, r)
    } else {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "target line does not contain a [ ] or [x] checkbox",
        ));
    };
    let next_checked = expected_checked.unwrap_or(!was_checked);
    let box_str = if next_checked { "[x]" } else { "[ ]" };
    Ok(format!("{}{prefix_list}{box_str}{tail}", &line[..i]))
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn parse_atx_heading(trimmed: &str) -> Option<(u8, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = trimmed.get(hashes..)?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    Some((
        u8::try_from(hashes).unwrap_or(6),
        rest.trim().trim_end_matches('#').trim(),
    ))
}

fn toggle_fence(trimmed: &str, current: Option<char>) -> Option<Option<char>> {
    if trimmed.starts_with("```") {
        return Some(if current == Some('`') {
            None
        } else {
            Some('`')
        });
    }
    if trimmed.starts_with("~~~") {
        return Some(if current == Some('~') {
            None
        } else {
            Some('~')
        });
    }
    None
}

fn strip_inline_code_spans(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_tick = false;
    for ch in line.chars() {
        if ch == '`' {
            in_tick = !in_tick;
            out.push(' ');
        } else if in_tick {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_wikilinks(line: &str, line_no: usize) -> Vec<WikiLink> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let is_embed = i > 0 && bytes[i - 1] == b'!';
            let start = i + 2;
            if let Some(end_rel) = line[start..].find("]]") {
                let inner = line[start..start + end_rel].trim();
                if !inner.is_empty() {
                    let (target_part, alias) = match inner.split_once('|') {
                        Some((t, a)) => (t.trim(), Some(a.trim().to_owned())),
                        None => (inner, None),
                    };
                    let (target, subpath) = match target_part.split_once('#') {
                        Some((t, sub)) => (t.trim().to_owned(), Some(sub.trim().to_owned())),
                        None => (target_part.to_owned(), None),
                    };
                    out.push(WikiLink {
                        target,
                        subpath,
                        alias,
                        is_embed,
                        line: line_no,
                    });
                }
                i = start + end_rel + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_inline_tags(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        let (byte_pos, ch) = chars[idx];
        if ch == '#' {
            let prev_ok = idx == 0
                || chars[idx - 1].1.is_whitespace()
                || matches!(chars[idx - 1].1, '(' | '[' | ',' | ';' | ':');
            if prev_ok
                && idx + 1 < chars.len()
                && (chars[idx + 1].1.is_ascii_alphabetic() || chars[idx + 1].1 == '_')
            {
                let start = byte_pos + 1;
                let mut end = start;
                let mut j = idx + 1;
                while j < chars.len() {
                    let c = chars[j].1;
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/') {
                        end = chars[j].0 + c.len_utf8();
                        j += 1;
                    } else {
                        break;
                    }
                }
                let raw = line[start..end].trim_end_matches(['/', '-', '_']);
                let norm = normalize_tag(raw);
                if !norm.is_empty() && !out.contains(&norm) {
                    out.push(norm);
                }
                idx = j;
                continue;
            }
        }
        idx += 1;
    }
    out
}

fn extract_trailing_block_id(line: &str) -> Option<String> {
    let trimmed = line.trim_end();
    let (prefix, candidate) = trimmed.rsplit_once('^')?;
    if !prefix.is_empty() && !prefix.ends_with([' ', '\t']) {
        return None;
    }
    if !candidate.is_empty()
        && candidate.len() <= 64
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        Some(candidate.to_owned())
    } else {
        None
    }
}

fn extract_section_block_ids(section: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in section.lines() {
        if let Some(id) = extract_trailing_block_id(line)
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    ids
}

fn parse_task_line(trimmed: &str) -> Option<(bool, String)> {
    let rest = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))?;
    if let Some(t) = rest.strip_prefix("[ ]") {
        Some((false, t.trim().to_owned()))
    } else {
        rest.strip_prefix("[x]")
            .or_else(|| rest.strip_prefix("[X]"))
            .map(|t| (true, t.trim().to_owned()))
    }
}

/// Computes a lowercase URL/anchor slug for a heading title.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}

fn note_title_fallback(rel_path: &str, _fm: &Frontmatter) -> String {
    Path::new(rel_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_owned())
}

fn count_lf(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
