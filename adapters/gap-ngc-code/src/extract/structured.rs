//! Pure-Rust structured documentation and config extractors: Markdown (`pulldown-cmark`),
//! JSON (`serde_json`), TOML (`toml`), and pure-Rust YAML/frontmatter (`ING-060`, `KGR-001`, `KGR-012`).

use std::collections::BTreeSet;

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde_json::Value as JsonValue;

use super::{ExtractedFileGraph, ExtractedNode, ExtractedRef, line_at_byte, slugify};
use crate::model::{
    DocKind, EDGE_DOCUMENTS, EDGE_REFERENCES, EDGE_SUPERSEDES, Language, MAX_AST_RECURSION_DEPTH,
    NODE_CONCEPT, NODE_DOC,
};

fn classify_doc_kind(rel_path: &str) -> DocKind {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("readme") {
        DocKind::Readme
    } else if lower.contains("adr") {
        DocKind::Adr
    } else if lower.contains("api") || lower.contains("spec") {
        DocKind::Api
    } else {
        DocKind::MarkdownSection
    }
}

/// Extracts Markdown hierarchy, frontmatter, ADR concepts, inline-code `DOCUMENTS`,
/// relative link `REFERENCES`, and `SUPERSEDES` edges via `pulldown-cmark` (`ING-060`, `KGR-001`).
pub(crate) fn extract_markdown(rel_path: &str, src: &str) -> ExtractedFileGraph {
    let doc_kind = classify_doc_kind(rel_path);
    let mut nodes = Vec::new();
    let mut refs = Vec::new();
    let mut body_offset = 0usize;

    // Optional YAML frontmatter (`---\n...\n---\n`).
    if let Some((fm_keys, fm_end_byte)) = split_yaml_frontmatter(src) {
        body_offset = fm_end_byte;
        let fm_sig = format!("frontmatter ({} keys)", fm_keys.len());
        let fm_summary = fm_keys.join(", ");
        nodes.push(ExtractedNode {
            local_key: String::from("doc:frontmatter"),
            node_type: NODE_DOC,
            label: String::from("frontmatter"),
            symbol_kind: None,
            doc_kind: Some(DocKind::Api),
            parent_local_key: Some(String::from("doc:root")),
            signature: fm_sig,
            doc_comment: (!fm_summary.is_empty()).then_some(fm_summary),
            start_line: 1,
            end_line: line_at_byte(src, fm_end_byte.saturating_sub(1)),
            start_byte: 0,
            end_byte: fm_end_byte,
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: Vec::new(),
            implements: Vec::new(),
            extends: Vec::new(),
        });
    }

    let md_src = &src[body_offset..];
    let opts = Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TABLES | Options::ENABLE_TASKLISTS;

    // Pass 1: collect headings, inline-code spans, links, and paragraph prose with exact byte spans.
    struct MdHeading {
        level: usize,
        title: String,
        start_byte: usize,
        start_line: usize,
        end_byte: usize,
    }
    struct MdLink {
        target: String,
        start_byte: usize,
    }
    struct MdCode {
        ident: String,
        start_byte: usize,
    }

    let mut headings: Vec<MdHeading> = Vec::new();
    let mut links: Vec<MdLink> = Vec::new();
    let mut codes: Vec<MdCode> = Vec::new();

    let mut in_heading: Option<(usize, usize, String)> = None;
    let mut in_code_block = false;
    let mut current_link_dest: Option<(String, usize)> = None;

    for (event, range) in Parser::new_ext(md_src, opts).into_offset_iter() {
        let abs_start = body_offset + range.start;
        let abs_end = body_offset + range.end;
        match event {
            Event::Start(Tag::CodeBlock(_)) => in_code_block = true,
            Event::End(TagEnd::CodeBlock) => in_code_block = false,
            Event::Start(Tag::Heading { level, .. }) if !in_code_block => {
                in_heading = Some((heading_level_num(level), abs_start, String::new()));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((lvl, start_byte, text)) = in_heading.take() {
                    let title = text.trim().to_owned();
                    if !title.is_empty() {
                        headings.push(MdHeading {
                            level: lvl,
                            title,
                            start_byte,
                            start_line: line_at_byte(src, start_byte),
                            end_byte: abs_end,
                        });
                    }
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) if !in_code_block => {
                let target = dest_url.split('#').next().unwrap_or("").trim().to_owned();
                if !target.is_empty() {
                    current_link_dest = Some((target, abs_start));
                }
            }
            Event::End(TagEnd::Link) => {
                if let Some((target, start_byte)) = current_link_dest.take() {
                    links.push(MdLink { target, start_byte });
                }
            }
            Event::Text(text) => {
                if let Some((_, _, ref mut buf)) = in_heading {
                    buf.push_str(&text);
                }
            }
            Event::Code(code) if !in_code_block => {
                let s = code.as_ref();
                if let Some((_, _, ref mut buf)) = in_heading {
                    buf.push('`');
                    buf.push_str(s);
                    buf.push('`');
                }
                if is_code_identifier(s) {
                    codes.push(MdCode {
                        ident: s.to_owned(),
                        start_byte: abs_start,
                    });
                }
            }
            _ => {}
        }
    }

    let first_h1 = headings
        .iter()
        .find(|h| h.level == 1)
        .map(|h| h.title.as_str());
    let first_prose = first_line_prose(md_src);

    let root_label = first_h1.map_or_else(|| rel_path.to_owned(), ToOwned::to_owned);
    let root_key = String::from("doc:root");
    let total_lines = src.lines().count().max(1);
    nodes.push(ExtractedNode {
        local_key: root_key.clone(),
        node_type: NODE_DOC,
        label: root_label.clone(),
        symbol_kind: None,
        doc_kind: Some(doc_kind),
        parent_local_key: None,
        signature: root_label.clone(),
        doc_comment: first_prose.clone(),
        start_line: 1,
        end_line: total_lines,
        start_byte: 0,
        end_byte: src.len(),
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: Vec::new(),
        implements: Vec::new(),
        extends: Vec::new(),
    });

    if matches!(doc_kind, DocKind::Adr) {
        let concept_key = format!("concept:{}", slugify(&root_label));
        nodes.push(ExtractedNode {
            local_key: concept_key.clone(),
            node_type: NODE_CONCEPT,
            label: root_label.clone(),
            symbol_kind: None,
            doc_kind: None,
            parent_local_key: Some(root_key.clone()),
            signature: format!("Concept: {root_label}"),
            doc_comment: first_prose,
            start_line: 1,
            end_line: total_lines,
            start_byte: 0,
            end_byte: src.len(),
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: Vec::new(),
            implements: Vec::new(),
            extends: Vec::new(),
        });
        refs.push(ExtractedRef {
            from_local_key: Some(root_key.clone()),
            edge_type: EDGE_DOCUMENTS,
            target: concept_key,
            exact_syntax: true,
        });
    }

    // Build section hierarchy and map byte offsets to active section key.
    let mut section_stack: Vec<(usize, String)> = Vec::new();
    let mut section_spans: Vec<(usize, String)> = vec![(0, root_key.clone())];

    for (h_idx, h) in headings.iter().enumerate() {
        while section_stack.last().is_some_and(|(lvl, _)| *lvl >= h.level) {
            section_stack.pop();
        }
        if h.level == 1 && section_stack.is_empty() && first_h1 == Some(h.title.as_str()) {
            section_stack.push((1, root_key.clone()));
            continue;
        }
        let parent_key = section_stack
            .last()
            .map_or_else(|| root_key.clone(), |(_, k)| k.clone());
        let sec_key = format!("doc:sec:{}:{}", h.start_line, slugify(&h.title));
        let end_byte = headings
            .iter()
            .skip(h_idx + 1)
            .find(|next| next.level <= h.level)
            .map_or(src.len(), |next| next.start_byte);
        let end_line = line_at_byte(src, end_byte.saturating_sub(1)).max(h.start_line);

        let body_prose = src.get(h.end_byte..end_byte).and_then(first_line_prose);

        nodes.push(ExtractedNode {
            local_key: sec_key.clone(),
            node_type: NODE_DOC,
            label: h.title.clone(),
            symbol_kind: None,
            doc_kind: Some(DocKind::MarkdownSection),
            parent_local_key: Some(parent_key),
            signature: h.title.clone(),
            doc_comment: body_prose,
            start_line: h.start_line,
            end_line,
            start_byte: h.start_byte,
            end_byte,
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: Vec::new(),
            implements: Vec::new(),
            extends: Vec::new(),
        });
        section_stack.push((h.level, sec_key.clone()));
        section_spans.push((h.start_byte, sec_key));
    }

    let section_for_offset = |offset: usize| -> String {
        section_spans
            .iter()
            .rev()
            .find(|(start, _)| *start <= offset)
            .map_or_else(|| root_key.clone(), |(_, k)| k.clone())
    };

    let mut seen_code_refs = BTreeSet::new();
    for code in codes {
        let active_key = section_for_offset(code.start_byte);
        if seen_code_refs.insert((active_key.clone(), code.ident.clone())) {
            refs.push(ExtractedRef {
                from_local_key: Some(active_key),
                edge_type: EDGE_DOCUMENTS,
                target: code.ident,
                exact_syntax: false,
            });
        }
    }

    let mut seen_link_refs = BTreeSet::new();
    for link in links {
        if link.target.starts_with("http://") || link.target.starts_with("https://") {
            continue;
        }
        let active_key = section_for_offset(link.start_byte);
        if seen_link_refs.insert((active_key.clone(), link.target.clone())) {
            refs.push(ExtractedRef {
                from_local_key: Some(active_key),
                edge_type: EDGE_REFERENCES,
                target: link.target,
                exact_syntax: true,
            });
        }
    }

    // Preserve `Supersedes:` directive edges (`docs/adr-001-caching.md`).
    for raw_line in md_src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.len() > 11
            && trimmed
                .get(..11)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("supersedes:"))
        {
            let rest = trimmed[11..].trim();
            let target = if let Some(start) = rest.find("](")
                && let Some(end) = rest[start + 2..].find(')')
            {
                rest[start + 2..start + 2 + end].trim()
            } else {
                rest.trim_matches('`')
            };
            if !target.is_empty() {
                refs.push(ExtractedRef {
                    from_local_key: Some(root_key.clone()),
                    edge_type: EDGE_SUPERSEDES,
                    target: target.to_owned(),
                    exact_syntax: true,
                });
            }
        }
    }
    ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: Language::Markdown,
        grammar_version: Language::Markdown.grammar_version(),
        nodes,
        refs,
        has_syntax_errors: false,
        diagnostics: Vec::new(),
        imports_hash: String::new(),
    }
}

fn first_line_prose(slice: &str) -> Option<String> {
    slice.lines().find_map(|l| {
        let t = l.trim();
        (!t.is_empty() && !t.starts_with('#') && !t.starts_with("```")).then(|| t.to_owned())
    })
}

const fn heading_level_num(level: HeadingLevel) -> usize {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn is_code_identifier(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
}

/// Extracts hierarchical JSON object keys via `serde_json` (`KGR-001`, `KGR-012`).
pub(crate) fn extract_json(rel_path: &str, src: &str) -> Result<ExtractedFileGraph, String> {
    let value: JsonValue =
        serde_json::from_str(src).map_err(|err| format!("invalid JSON: {err}"))?;
    let total_lines = src.lines().count().max(1);
    let root_key = String::from("doc:root");
    let mut nodes = vec![ExtractedNode {
        local_key: root_key.clone(),
        node_type: NODE_DOC,
        label: rel_path.to_owned(),
        symbol_kind: None,
        doc_kind: Some(DocKind::Api),
        parent_local_key: None,
        signature: format!("json {rel_path}"),
        doc_comment: None,
        start_line: 1,
        end_line: total_lines,
        start_byte: 0,
        end_byte: src.len(),
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: Vec::new(),
        implements: Vec::new(),
        extends: Vec::new(),
    }];
    walk_json_value(&value, &root_key, 0, src, &mut nodes);
    Ok(ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: Language::Json,
        grammar_version: Language::Json.grammar_version(),
        nodes,
        refs: Vec::new(),
        has_syntax_errors: false,
        diagnostics: Vec::new(),
        imports_hash: String::new(),
    })
}

fn walk_json_value(
    value: &JsonValue,
    parent_key: &str,
    depth: usize,
    src: &str,
    out: &mut Vec<ExtractedNode>,
) {
    if depth >= 4.min(MAX_AST_RECURSION_DEPTH) || out.len() >= 2_000 {
        return;
    }
    if let JsonValue::Object(map) = value {
        for (key, val) in map {
            if out.len() >= 2_000 {
                break;
            }
            let local_key = format!("json:{}:{}", depth, slugify(&format!("{parent_key}_{key}")));
            let kind_desc = match val {
                JsonValue::Object(m) => format!("object ({} keys)", m.len()),
                JsonValue::Array(a) => format!("array ({} items)", a.len()),
                JsonValue::String(_) => "string".to_owned(),
                JsonValue::Number(_) => "number".to_owned(),
                JsonValue::Bool(_) => "bool".to_owned(),
                JsonValue::Null => "null".to_owned(),
            };
            let needle = format!("\"{key}\"");
            let start_byte = src.find(&needle).unwrap_or(0);
            let start_line = line_at_byte(src, start_byte);
            out.push(ExtractedNode {
                local_key: local_key.clone(),
                node_type: NODE_DOC,
                label: key.clone(),
                symbol_kind: None,
                doc_kind: Some(DocKind::Api),
                parent_local_key: Some(parent_key.to_owned()),
                signature: format!("{key}: {kind_desc}"),
                doc_comment: None,
                start_line,
                end_line: start_line,
                start_byte,
                end_byte: (start_byte + needle.len()).min(src.len()),
                signature_hash: String::new(),
                body_hash: String::new(),
                calls: Vec::new(),
                implements: Vec::new(),
                extends: Vec::new(),
            });
            walk_json_value(val, &local_key, depth + 1, src, out);
        }
    }
}

/// Extracts hierarchical TOML tables and keys via `toml` (`KGR-001`, `KGR-012`).
pub(crate) fn extract_toml(rel_path: &str, src: &str) -> Result<ExtractedFileGraph, String> {
    let value: toml::Value = toml::from_str(src).map_err(|err| format!("invalid TOML: {err}"))?;
    let total_lines = src.lines().count().max(1);
    let root_key = String::from("doc:root");
    let mut nodes = vec![ExtractedNode {
        local_key: root_key.clone(),
        node_type: NODE_DOC,
        label: rel_path.to_owned(),
        symbol_kind: None,
        doc_kind: Some(DocKind::Api),
        parent_local_key: None,
        signature: format!("toml {rel_path}"),
        doc_comment: None,
        start_line: 1,
        end_line: total_lines,
        start_byte: 0,
        end_byte: src.len(),
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: Vec::new(),
        implements: Vec::new(),
        extends: Vec::new(),
    }];
    walk_toml_value(&value, &root_key, "", 0, src, &mut nodes);
    Ok(ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: Language::Toml,
        grammar_version: Language::Toml.grammar_version(),
        nodes,
        refs: Vec::new(),
        has_syntax_errors: false,
        diagnostics: Vec::new(),
        imports_hash: String::new(),
    })
}

fn walk_toml_value(
    value: &toml::Value,
    parent_key: &str,
    prefix: &str,
    depth: usize,
    src: &str,
    out: &mut Vec<ExtractedNode>,
) {
    if depth >= 4.min(MAX_AST_RECURSION_DEPTH) || out.len() >= 2_000 {
        return;
    }
    if let toml::Value::Table(map) = value {
        for (key, val) in map {
            if out.len() >= 2_000 {
                break;
            }
            let full = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            let local_key = format!("toml:{}", slugify(&full));
            let kind_desc = match val {
                toml::Value::Table(t) => format!("table ({} keys)", t.len()),
                toml::Value::Array(a) => format!("array ({} items)", a.len()),
                toml::Value::String(_) => "string".to_owned(),
                toml::Value::Integer(_) => "integer".to_owned(),
                toml::Value::Float(_) => "float".to_owned(),
                toml::Value::Boolean(_) => "boolean".to_owned(),
                toml::Value::Datetime(_) => "datetime".to_owned(),
            };
            let section_needle = format!("[{full}]");
            let start_byte = src
                .find(&section_needle)
                .or_else(|| src.find(key.as_str()))
                .unwrap_or(0);
            let start_line = line_at_byte(src, start_byte);
            out.push(ExtractedNode {
                local_key: local_key.clone(),
                node_type: NODE_DOC,
                label: key.clone(),
                symbol_kind: None,
                doc_kind: Some(DocKind::Api),
                parent_local_key: Some(parent_key.to_owned()),
                signature: format!("{full}: {kind_desc}"),
                doc_comment: None,
                start_line,
                end_line: start_line,
                start_byte,
                end_byte: (start_byte + key.len()).min(src.len()),
                signature_hash: String::new(),
                body_hash: String::new(),
                calls: Vec::new(),
                implements: Vec::new(),
                extends: Vec::new(),
            });
            walk_toml_value(val, &local_key, &full, depth + 1, src, out);
        }
    }
}

/// Pure-Rust bounded YAML key/section hierarchy extractor (`KGR-001`, `KGR-012`).
pub(crate) fn extract_yaml(rel_path: &str, src: &str) -> Result<ExtractedFileGraph, String> {
    let total_lines = src.lines().count().max(1);
    let root_key = String::from("doc:root");
    let mut nodes = vec![ExtractedNode {
        local_key: root_key.clone(),
        node_type: NODE_DOC,
        label: rel_path.to_owned(),
        symbol_kind: None,
        doc_kind: Some(DocKind::Api),
        parent_local_key: None,
        signature: format!("yaml {rel_path}"),
        doc_comment: None,
        start_line: 1,
        end_line: total_lines,
        start_byte: 0,
        end_byte: src.len(),
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: Vec::new(),
        implements: Vec::new(),
        extends: Vec::new(),
    }];

    // Stack of `(indent_spaces, local_key)`.
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut offset = 0usize;
    let mut seen_keys = BTreeSet::new();

    for (line_idx, raw_line) in src.lines().enumerate() {
        let line_start = offset;
        offset = offset.saturating_add(raw_line.len() + 1).min(src.len());
        let trimmed_end = strip_yaml_comment(raw_line);
        let trimmed = trimmed_end.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if trimmed.contains('\t') && trimmed_end.starts_with('\t') {
            return Err(format!(
                "invalid YAML indentation (tab) at line {}",
                line_idx + 1
            ));
        }

        let indent = trimmed_end.bytes().take_while(|b| *b == b' ').count();
        let effective = trimmed
            .strip_prefix("- ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = effective.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().trim_matches(|c| c == '"' || c == '\'');
        if key.is_empty() || key.contains(' ') && !raw_key.trim().starts_with('"') {
            continue;
        }
        while stack.last().is_some_and(|(ind, _)| *ind >= indent) {
            stack.pop();
        }
        if stack.len() >= MAX_AST_RECURSION_DEPTH || nodes.len() >= 2_000 {
            continue;
        }
        let parent_key = stack
            .last()
            .map_or_else(|| root_key.clone(), |(_, k)| k.clone());
        let base_key = format!("yaml:{}:{}", line_idx + 1, slugify(key));
        if !seen_keys.insert(base_key.clone()) {
            continue;
        }
        let val_preview = raw_val.trim();
        let signature = if val_preview.is_empty() {
            format!("{key}:")
        } else {
            format!("{key}: scalar")
        };
        nodes.push(ExtractedNode {
            local_key: base_key.clone(),
            node_type: NODE_DOC,
            label: key.to_owned(),
            symbol_kind: None,
            doc_kind: Some(DocKind::Api),
            parent_local_key: Some(parent_key),
            signature,
            doc_comment: None,
            start_line: line_idx + 1,
            end_line: line_idx + 1,
            start_byte: line_start,
            end_byte: offset,
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: Vec::new(),
            implements: Vec::new(),
            extends: Vec::new(),
        });
        if val_preview.is_empty() {
            stack.push((indent, base_key));
        }
    }

    Ok(ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: Language::Yaml,
        grammar_version: Language::Yaml.grammar_version(),
        nodes,
        refs: Vec::new(),
        has_syntax_errors: false,
        diagnostics: Vec::new(),
        imports_hash: String::new(),
    })
}

/// Extracts top-level YAML frontmatter keys when a Markdown document starts with `---\n...\n---`.
pub(crate) fn split_yaml_frontmatter(src: &str) -> Option<(Vec<String>, usize)> {
    let rest = src
        .strip_prefix("---\n")
        .or_else(|| src.strip_prefix("---\r\n"))?;
    let header_len = src.len() - rest.len();
    let mut offset = 0usize;
    let mut keys = Vec::new();
    for line in rest.lines() {
        let line_len = line.len();
        let t = line.trim();
        if t == "---" || t == "..." {
            let mut end = header_len + offset + line_len;
            if src.as_bytes().get(end) == Some(&b'\r') {
                end += 1;
            }
            if src.as_bytes().get(end) == Some(&b'\n') {
                end += 1;
            }
            return Some((keys, end.min(src.len())));
        }
        if !line.starts_with(' ')
            && !t.starts_with('#')
            && let Some((k, _)) = t.split_once(':')
        {
            let clean = k.trim().trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                keys.push(clean.to_owned());
            }
        }
        offset += line_len + 1;
        if rest.as_bytes().get(offset.saturating_sub(1)) == Some(&b'\r') {
            offset += 1;
        }
    }
    None
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#'
            && !in_single
            && !in_double
            && (idx == 0
                || line
                    .as_bytes()
                    .get(idx - 1)
                    .is_some_and(|b| b.is_ascii_whitespace()))
        {
            return &line[..idx];
        }
    }
    line
}
