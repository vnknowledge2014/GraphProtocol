//! Multi-language Tree-sitter 0.27 CST/AST extractor for Tier-1 (`lang-core`) and opt-in
//! Tier-2 (`lang-extended`) languages (`ING-060`, `ING-061`, `KGR-001`, `KGR-003`, `KGR-005`,
//! `KGR-006`, `KGR-012`).

use std::collections::BTreeSet;

use tree_sitter::{Node, Parser};

use super::{ExtractedFileGraph, ExtractedNode, ExtractedRef, default_module_name, slugify};
use crate::model::{
    DocKind, EDGE_DEPENDS_ON, EDGE_IMPLEMENTS, EDGE_IMPORTS, Language, MAX_AST_RECURSION_DEPTH,
    NODE_DOC, NODE_MODULE, NODE_SYMBOL, NODE_TEST, SymbolKind,
};

/// Resolves the compiled-in [`tree_sitter::Language`] for `lang`, or returns a descriptive error
/// when the corresponding feature flag (`lang-core` / `lang-extended` / `lang-fp`) is disabled (`KGR-001`).
fn resolve_ts_language(lang: Language, rel_path: &str) -> Result<tree_sitter::Language, String> {
    let lower_path = rel_path.to_ascii_lowercase();
    match lang {
        #[cfg(feature = "lang-core")]
        Language::Rust => Ok(tree_sitter_rust::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::TypeScript => Ok(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        #[cfg(feature = "lang-core")]
        Language::Tsx => Ok(tree_sitter_typescript::LANGUAGE_TSX.into()),
        #[cfg(feature = "lang-core")]
        Language::JavaScript => Ok(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::Python => Ok(tree_sitter_python::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::Go => Ok(tree_sitter_go::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::Java => Ok(tree_sitter_java::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::C => Ok(tree_sitter_c::LANGUAGE.into()),
        #[cfg(feature = "lang-core")]
        Language::Cpp => Ok(tree_sitter_cpp::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::CSharp => Ok(tree_sitter_c_sharp::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Ruby => Ok(tree_sitter_ruby::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Php => Ok(tree_sitter_php::LANGUAGE_PHP.into()),
        #[cfg(feature = "lang-extended")]
        Language::Bash => Ok(tree_sitter_bash::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Html => Ok(tree_sitter_html::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Css => Ok(tree_sitter_css::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Swift => Ok(tree_sitter_swift::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Kotlin => Ok(tree_sitter_kotlin_ng::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Sql => Ok(tree_sitter_sequel::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Protobuf => Ok(tree_sitter_proto::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Graphql => Ok(tree_sitter_graphql::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Dart => Ok(tree_sitter_dart::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Zig => Ok(tree_sitter_zig::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Lua => Ok(tree_sitter_lua::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Hcl => Ok(tree_sitter_hcl::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Dockerfile => Ok(tree_sitter_containerfile::LANGUAGE.into()),
        #[cfg(feature = "lang-extended")]
        Language::Solidity => Ok(tree_sitter_solidity::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Haskell => Ok(tree_sitter_haskell::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::OCaml => {
            if lower_path.ends_with(".mli") {
                Ok(tree_sitter_ocaml::LANGUAGE_OCAML_INTERFACE.into())
            } else {
                Ok(tree_sitter_ocaml::LANGUAGE_OCAML.into())
            }
        }
        #[cfg(feature = "lang-fp")]
        Language::FSharp => {
            if lower_path.ends_with(".fsi") {
                Ok(tree_sitter_fsharp::LANGUAGE_SIGNATURE.into())
            } else {
                Ok(tree_sitter_fsharp::LANGUAGE_FSHARP.into())
            }
        }
        #[cfg(feature = "lang-fp")]
        Language::Elm => Ok(tree_sitter_elm::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Elixir => Ok(tree_sitter_elixir::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Erlang => Ok(tree_sitter_erlang::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Gleam => Ok(tree_sitter_gleam::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Scala => Ok(tree_sitter_scala::LANGUAGE.into()),
        #[cfg(feature = "lang-fp")]
        Language::Nix => Ok(tree_sitter_nix::LANGUAGE.into()),
        other => {
            let _ = lower_path;
            let hint = if other.is_fp_tier() {
                "lang-fp"
            } else if other.is_extended_tier() {
                "lang-extended"
            } else {
                "lang-core"
            };
            Err(format!(
                "tree-sitter grammar for `{}` is not enabled in this build (enable `{hint}`, KGR-001)",
                other.as_str()
            ))
        }
    }
}

/// Parses `src` with the pinned Tree-sitter 0.27 grammar for `lang` and extracts nodes,
/// references, spans, call sites, and structured syntax diagnostics (`KGR-001`, `KGR-006`, `KGR-012`).
pub(crate) fn extract_with_treesitter(
    rel_path: &str,
    lang: Language,
    src: &str,
) -> Result<ExtractedFileGraph, String> {
    let ts_lang = resolve_ts_language(lang, rel_path)?;
    let mut parser = Parser::new();
    parser.set_language(&ts_lang).map_err(|err| {
        format!(
            "failed to load tree-sitter grammar for `{}`: {err}",
            lang.as_str()
        )
    })?;
    let tree = parser
        .parse(src.as_bytes(), None)
        .ok_or_else(|| format!("tree-sitter parser returned no tree for `{rel_path}`"))?;
    let root = tree.root_node();

    let mut diagnostics = Vec::new();
    let has_syntax_errors = root.has_error();
    if has_syntax_errors {
        collect_syntax_errors(root, 0, &mut diagnostics);
        if diagnostics.is_empty() {
            diagnostics.push(format!("syntax error detected in `{rel_path}`"));
        }
    }

    let bytes = src.as_bytes();
    let mut nodes = Vec::new();
    let mut refs = Vec::new();

    match lang {
        Language::Rust => extract_rust(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            extract_ts_js(src, bytes, root, rel_path, &mut nodes, &mut refs)
        }
        Language::Python => extract_python(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Go => extract_go(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Java => extract_java(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::C | Language::Cpp => {
            extract_c_cpp(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        Language::CSharp => extract_csharp(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Ruby => extract_ruby(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Php => extract_php(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Bash => extract_bash(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Html => extract_html(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Css => extract_css(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Swift => extract_swift(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Kotlin => extract_kotlin(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Sql => extract_sql(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Protobuf => extract_protobuf(rel_path, src, bytes, root, &mut nodes, &mut refs),
        Language::Graphql => extract_graphql(rel_path, src, bytes, root, &mut nodes, &mut refs),
        #[cfg(feature = "lang-extended")]
        Language::Dart => {
            super::treesitter_extra::extract_dart(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-extended")]
        Language::Zig => {
            super::treesitter_extra::extract_zig(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-extended")]
        Language::Lua => {
            super::treesitter_extra::extract_lua(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-extended")]
        Language::Hcl => {
            super::treesitter_extra::extract_hcl(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-extended")]
        Language::Dockerfile => super::treesitter_extra::extract_dockerfile(
            rel_path, src, bytes, root, &mut nodes, &mut refs,
        ),
        #[cfg(feature = "lang-extended")]
        Language::Solidity => super::treesitter_extra::extract_solidity(
            rel_path, src, bytes, root, &mut nodes, &mut refs,
        ),
        #[cfg(feature = "lang-fp")]
        Language::Haskell => {
            super::treesitter_fp::extract_haskell(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::OCaml => {
            super::treesitter_fp::extract_ocaml(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::FSharp => {
            super::treesitter_fp::extract_fsharp(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Elm => {
            super::treesitter_fp::extract_elm(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Elixir => {
            super::treesitter_fp::extract_elixir(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Erlang => {
            super::treesitter_fp::extract_erlang(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Gleam => {
            super::treesitter_fp::extract_gleam(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Scala => {
            super::treesitter_fp::extract_scala(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        #[cfg(feature = "lang-fp")]
        Language::Nix => {
            super::treesitter_fp::extract_nix(rel_path, src, bytes, root, &mut nodes, &mut refs)
        }
        _ => {}
    }

    Ok(ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: lang,
        grammar_version: lang.grammar_version(),
        nodes,
        refs,
        has_syntax_errors,
        diagnostics,
        imports_hash: String::new(),
    })
}

fn collect_syntax_errors(node: Node<'_>, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_AST_RECURSION_DEPTH || out.len() >= 16 {
        return;
    }
    if node.is_error() || node.is_missing() {
        let pos = node.start_position();
        let kind = if node.is_missing() {
            "missing"
        } else {
            "error"
        };
        out.push(format!(
            "syntax {kind} (`{}`) at line {}:{}",
            node.kind(),
            pos.row + 1,
            pos.column + 1
        ));
        return;
    }
    if !node.has_error() {
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_error() || child.is_missing() {
            collect_syntax_errors(child, depth + 1, out);
        }
    }
}

pub(super) fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

fn decl_signature(src: &str, node: Node<'_>) -> String {
    let end = if let Some(body) = node.child_by_field_name("body") {
        body.start_byte().min(node.end_byte())
    } else {
        node.end_byte()
    };
    let raw = src.get(node.start_byte()..end).unwrap_or("");
    let header = if node.kind() == "function_signature_item"
        || node.kind() == "type_alias_declaration"
        || node.child_by_field_name("body").is_some()
    {
        raw
    } else if let Some(idx) = raw.find('{') {
        &raw[..idx]
    } else {
        raw.lines().next().unwrap_or(raw)
    };
    let trimmed = header
        .trim()
        .trim_end_matches('{')
        .trim()
        .trim_end_matches(':');
    let trimmed = if node.kind() == "type_alias_declaration" {
        trimmed.trim_end_matches(';')
    } else {
        trimmed
    };
    trimmed.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn span_of(node: Node<'_>) -> (usize, usize, usize, usize) {
    (
        node.start_position().row + 1,
        node.end_position().row + 1,
        node.start_byte(),
        node.end_byte(),
    )
}

pub(super) fn push_module_node(
    nodes: &mut Vec<ExtractedNode>,
    mod_name: String,
    doc_comment: Option<String>,
    sig: String,
    total_lines: usize,
    total_bytes: usize,
) -> String {
    let local_key = format!("mod:{mod_name}");
    nodes.push(ExtractedNode {
        local_key: local_key.clone(),
        node_type: NODE_MODULE,
        label: mod_name,
        symbol_kind: None,
        doc_kind: None,
        parent_local_key: None,
        signature: sig,
        doc_comment,
        start_line: 1,
        end_line: total_lines.max(1),
        start_byte: 0,
        end_byte: total_bytes,
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: Vec::new(),
        implements: Vec::new(),
        extends: Vec::new(),
    });
    local_key
}

fn leading_banner_comment(src: &str) -> Option<String> {
    let mut collected = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//!") || trimmed.starts_with("///") || trimmed.starts_with('#') {
            collected.push(trimmed.to_owned());
        } else if !trimmed.is_empty() {
            break;
        }
    }
    (!collected.is_empty()).then(|| collected.join("\n"))
}

fn prev_doc_comment(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut lines = Vec::new();
    let mut cursor = node.prev_sibling();
    while let Some(sib) = cursor {
        let k = sib.kind();
        if k == "attribute_item"
            || k == "decorator"
            || k == "annotation"
            || k == "marker_annotation"
            || k == "modifier"
        {
            cursor = sib.prev_sibling();
            continue;
        }
        if k.contains("comment") {
            let txt = node_text(sib, bytes).trim().to_owned();
            if !txt.is_empty() {
                lines.push(txt);
            }
            cursor = sib.prev_sibling();
            continue;
        }
        break;
    }
    if lines.is_empty() {
        None
    } else {
        lines.reverse();
        Some(lines.join("\n"))
    }
}

fn extract_calls_from_ast(body: Node<'_>, bytes: &[u8], self_name: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    walk_calls(body, bytes, self_name, 0, &mut out);
    out.into_iter().collect()
}

fn walk_calls(
    node: Node<'_>,
    bytes: &[u8],
    self_name: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let kind = node.kind();
    if kind == "call_expression" || kind == "call" || kind == "invocation_expression" {
        if let Some(func) = node.child_by_field_name("function").or_else(|| {
            if kind == "invocation_expression" {
                node.named_child(0)
            } else {
                None
            }
        }) && let Some(name) = callee_name_from_node(func, bytes)
            && !is_non_call_keyword(&name)
            && name != self_name
        {
            out.insert(name);
        }
    } else if kind == "method_invocation" {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, bytes).trim();
            if !name.is_empty() && !is_non_call_keyword(name) && name != self_name {
                out.insert(name.to_owned());
            }
        }
    } else if (kind == "function_call_expression"
        || kind == "member_call_expression"
        || kind == "scoped_call_expression")
        && let Some(name_node) = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("function"))
    {
        if let Some(name) = callee_name_from_node(name_node, bytes)
            && !is_non_call_keyword(&name)
            && name != self_name
        {
            out.insert(name);
        }
    } else if kind == "macro_invocation"
        && let Some(tokens) = node.child_by_field_name("token_tree").or_else(|| {
            let mut mc = node.walk();
            node.named_children(&mut mc)
                .find(|c| c.kind() == "token_tree")
        })
    {
        // Rust test/assertion macros like `assert!(validate_token(...))` wrap calls in `token_tree`.
        collect_calls_in_token_tree(tokens, bytes, self_name, depth + 1, out);
        return;
    } else if kind == "command"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let name = node_text(name_node, bytes).trim();
        if !name.is_empty() && !is_non_call_keyword(name) && name != self_name {
            out.insert(name.to_owned());
        }
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_calls(child, bytes, self_name, depth + 1, out);
    }
}

fn collect_calls_in_token_tree(
    tree_node: Node<'_>,
    bytes: &[u8],
    self_name: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut prev_ident: Option<&str> = None;
    let mut cursor = tree_node.walk();
    for child in tree_node.children(&mut cursor) {
        match child.kind() {
            "identifier" => {
                prev_ident = Some(node_text(child, bytes).trim());
            }
            "token_tree" => {
                let starts_paren = node_text(child, bytes).starts_with('(');
                if starts_paren
                    && let Some(name) = prev_ident.take()
                    && !name.is_empty()
                    && !is_non_call_keyword(name)
                    && name != self_name
                {
                    out.insert(name.to_owned());
                }
                collect_calls_in_token_tree(child, bytes, self_name, depth + 1, out);
            }
            _ => {
                prev_ident = None;
            }
        }
    }
}

fn callee_name_from_node(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let raw = match node.kind() {
        "identifier" | "field_identifier" | "property_identifier" | "name" | "constant" => {
            node_text(node, bytes)
        }
        "field_expression" | "member_expression" | "selector_expression" | "attribute" => {
            let field = node
                .child_by_field_name("field")
                .or_else(|| node.child_by_field_name("property"))
                .or_else(|| node.child_by_field_name("attribute"))?;
            node_text(field, bytes)
        }
        "scoped_identifier" | "qualified_name" => {
            let name = node.child_by_field_name("name")?;
            node_text(name, bytes)
        }
        "member_access_expression" => {
            let name = node.child_by_field_name("name")?;
            node_text(name, bytes)
        }
        _ => {
            let txt = node_text(node, bytes).trim();
            txt.rsplit(['.', ':', '>']).next().unwrap_or(txt)
        }
    };
    let clean = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_owned())
    }
}

fn is_non_call_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "catch"
            | "try"
            | "return"
            | "sizeof"
            | "typeof"
            | "fn"
            | "def"
            | "func"
            | "function"
            | "class"
            | "struct"
            | "enum"
            | "trait"
            | "interface"
            | "new"
            | "Some"
            | "Ok"
            | "Err"
            | "len"
            | "make"
            | "append"
            | "print"
            | "println"
            | "super"
            | "Self"
            | "self"
            | "async"
            | "await"
            | "test"
    )
}

fn has_preceding_attr(node: Node<'_>, bytes: &[u8], needles: &[&str]) -> bool {
    let mut cursor = node.prev_sibling();
    while let Some(sib) = cursor {
        let k = sib.kind();
        if k == "attribute_item"
            || k == "attribute_list"
            || k == "annotation"
            || k == "marker_annotation"
        {
            let txt = node_text(sib, bytes);
            if needles.iter().any(|n| txt.contains(n)) {
                return true;
            }
            cursor = sib.prev_sibling();
            continue;
        }
        if k.contains("comment") {
            cursor = sib.prev_sibling();
            continue;
        }
        break;
    }
    false
}

fn strip_quotes(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == '<' || c == '>')
        .to_owned()
}

fn split_type_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_end_matches('{').trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Tier 1: Rust (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_rust(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("mod {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_rust_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_rust_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    impl_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "use_declaration" => {
                if let Some(arg) = child.child_by_field_name("argument") {
                    let target = node_text(arg, bytes).trim().to_owned();
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target: target.clone(),
                        exact_syntax: true,
                    });
                    let dep_root = target.split("::").next().unwrap_or(&target).to_owned();
                    if !matches!(dep_root.as_str(), "crate" | "self" | "super" | "std") {
                        refs.push(ExtractedRef {
                            from_local_key: None,
                            edge_type: EDGE_DEPENDS_ON,
                            target: dep_root,
                            exact_syntax: true,
                        });
                    }
                }
            }
            "mod_item" => {
                let name = child
                    .child_by_field_name("name")
                    .map_or("mod", |n| node_text(n, bytes));
                let (start_line, end_line, start_byte, end_byte) = span_of(child);
                nodes.push(ExtractedNode {
                    local_key: format!("submod:{name}"),
                    node_type: NODE_MODULE,
                    label: name.to_owned(),
                    symbol_kind: None,
                    doc_kind: None,
                    parent_local_key: Some(mod_key.to_owned()),
                    signature: decl_signature(src, child),
                    doc_comment: prev_doc_comment(child, bytes),
                    start_line,
                    end_line,
                    start_byte,
                    end_byte,
                    signature_hash: String::new(),
                    body_hash: String::new(),
                    calls: Vec::new(),
                    implements: Vec::new(),
                    extends: Vec::new(),
                });
                if let Some(body) = child.child_by_field_name("body") {
                    walk_rust_items(body, src, bytes, mod_key, None, depth + 1, nodes, refs);
                }
            }
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "const_item" => {
                let kind = match child.kind() {
                    "struct_item" => SymbolKind::Struct,
                    "enum_item" => SymbolKind::Enum,
                    "trait_item" => SymbolKind::Trait,
                    "type_item" => SymbolKind::Type,
                    _ => SymbolKind::Const,
                };
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let parent_local_key =
                        impl_owner.map_or_else(|| mod_key.to_owned(), |ty| format!("sym:{ty}"));
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(parent_local_key),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
                if child.kind() == "trait_item"
                    && let Some(body) = child.child_by_field_name("body")
                {
                    walk_rust_items(body, src, bytes, mod_key, None, depth + 1, nodes, refs);
                }
            }
            "impl_item" => {
                let target_ty = child
                    .child_by_field_name("type")
                    .map(|n| simple_rust_type(node_text(n, bytes)));
                let trait_name = child
                    .child_by_field_name("trait")
                    .map(|n| simple_rust_type(node_text(n, bytes)));
                if let (Some(tr), Some(ty)) = (trait_name.as_deref(), target_ty.as_deref()) {
                    if let Some(existing) = nodes.iter_mut().find(|n| n.label == ty) {
                        existing.implements.push(tr.to_owned());
                    } else {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPLEMENTS,
                            target: tr.to_owned(),
                            exact_syntax: true,
                        });
                    }
                }
                if let Some(body) = child.child_by_field_name("body") {
                    walk_rust_items(
                        body,
                        src,
                        bytes,
                        mod_key,
                        target_ty.as_deref(),
                        depth + 1,
                        nodes,
                        refs,
                    );
                }
            }
            "function_item" | "function_signature_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let is_test = has_preceding_attr(child, bytes, &["#[test]", "tokio::test"]);
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (node_type, symbol_kind, parent_local_key, local_key) = if is_test {
                        (
                            NODE_TEST,
                            None,
                            Some(mod_key.to_owned()),
                            format!("test:{name}"),
                        )
                    } else if let Some(owner) = impl_owner {
                        (
                            NODE_SYMBOL,
                            Some(SymbolKind::Method),
                            Some(format!("sym:{owner}")),
                            format!("sym:{owner}.{name}"),
                        )
                    } else {
                        (
                            NODE_SYMBOL,
                            Some(SymbolKind::Function),
                            Some(mod_key.to_owned()),
                            format!("sym:{name}"),
                        )
                    };
                    nodes.push(ExtractedNode {
                        local_key,
                        node_type,
                        label: name,
                        symbol_kind,
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn simple_rust_type(raw: &str) -> String {
    let no_generics = raw.split('<').next().unwrap_or(raw).trim();
    no_generics
        .rsplit("::")
        .next()
        .unwrap_or(no_generics)
        .trim()
        .to_owned()
}

// ---------------------------------------------------------------------------
// Tier 1: TypeScript / TSX / JavaScript (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_ts_js(
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    rel_path: &str,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("module {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_ts_js_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_ts_js_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let (effective, outer_for_sig_doc) = if child.kind() == "export_statement" {
            match child.child_by_field_name("declaration") {
                Some(decl) => (decl, child),
                None => continue,
            }
        } else {
            (child, child)
        };

        match effective.kind() {
            "import_statement" => {
                if let Some(src_node) = effective.child_by_field_name("source") {
                    let target = strip_quotes(node_text(src_node, bytes));
                    if !target.is_empty() {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let name = effective
                    .child_by_field_name("name")
                    .map_or("AnonymousClass", |n| node_text(n, bytes))
                    .to_owned();
                let mut extends = Vec::new();
                let mut implements = Vec::new();
                let mut ec = effective.walk();
                for part in effective.named_children(&mut ec) {
                    if part.kind() == "class_heritage" {
                        let mut hc = part.walk();
                        for h in part.named_children(&mut hc) {
                            if h.kind() == "extends_clause" {
                                let raw = node_text(h, bytes);
                                let cleaned = raw.trim_start_matches("extends").trim();
                                extends.extend(split_type_list(cleaned));
                            } else if h.kind() == "implements_clause" {
                                let raw = node_text(h, bytes);
                                let cleaned = raw.trim_start_matches("implements").trim();
                                implements.extend(split_type_list(cleaned));
                            }
                        }
                    }
                }
                let (start_line, end_line, start_byte, end_byte) = span_of(outer_for_sig_doc);
                nodes.push(ExtractedNode {
                    local_key: format!("sym:{name}"),
                    node_type: NODE_SYMBOL,
                    label: name.clone(),
                    symbol_kind: Some(SymbolKind::Class),
                    doc_kind: None,
                    parent_local_key: Some(mod_key.to_owned()),
                    signature: decl_signature(src, outer_for_sig_doc),
                    doc_comment: prev_doc_comment(outer_for_sig_doc, bytes),
                    start_line,
                    end_line,
                    start_byte,
                    end_byte,
                    signature_hash: String::new(),
                    body_hash: String::new(),
                    calls: Vec::new(),
                    implements,
                    extends,
                });
                if let Some(body) = effective.child_by_field_name("body") {
                    walk_ts_js_items(
                        body,
                        src,
                        bytes,
                        mod_key,
                        Some(&name),
                        depth + 1,
                        nodes,
                        refs,
                    );
                }
            }
            "interface_declaration" => {
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let mut extends = Vec::new();
                    let mut ec = effective.walk();
                    for part in effective.named_children(&mut ec) {
                        if part.kind() == "extends_type_clause" {
                            let raw = node_text(part, bytes).trim_start_matches("extends").trim();
                            extends.extend(split_type_list(raw));
                        }
                    }
                    let (start_line, end_line, start_byte, end_byte) = span_of(outer_for_sig_doc);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Interface),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, outer_for_sig_doc),
                        doc_comment: prev_doc_comment(outer_for_sig_doc, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends,
                    });
                }
            }
            "type_alias_declaration" | "enum_declaration" => {
                let kind = if effective.kind() == "enum_declaration" {
                    SymbolKind::Enum
                } else {
                    SymbolKind::Type
                };
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let (start_line, end_line, start_byte, end_byte) = span_of(outer_for_sig_doc);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, outer_for_sig_doc),
                        doc_comment: prev_doc_comment(outer_for_sig_doc, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "function_declaration" => {
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let calls = effective
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(outer_for_sig_doc);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Function),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, outer_for_sig_doc),
                        doc_comment: prev_doc_comment(outer_for_sig_doc, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "method_definition" => {
                if let Some(owner) = class_owner
                    && let Some(name_node) = effective.child_by_field_name("name")
                {
                    let name = node_text(name_node, bytes).to_owned();
                    let calls = effective
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(effective);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{owner}.{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Method),
                        doc_kind: None,
                        parent_local_key: Some(format!("sym:{owner}")),
                        signature: decl_signature(src, effective),
                        doc_comment: prev_doc_comment(effective, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "expression_statement" => {
                if let Some(call) = effective.named_child(0)
                    && call.kind() == "call_expression"
                    && let Some(func) = call.child_by_field_name("function")
                {
                    let fname = node_text(func, bytes).trim();
                    if matches!(fname, "test" | "it")
                        && let Some(args) = call.child_by_field_name("arguments")
                        && let Some(first_arg) = args.named_child(0)
                    {
                        let tname = strip_quotes(node_text(first_arg, bytes));
                        if !tname.is_empty() {
                            let calls = extract_calls_from_ast(args, bytes, &tname);
                            let (start_line, end_line, start_byte, end_byte) = span_of(call);
                            nodes.push(ExtractedNode {
                                local_key: format!("test:{}", slugify(&tname)),
                                node_type: NODE_TEST,
                                label: tname,
                                symbol_kind: None,
                                doc_kind: None,
                                parent_local_key: Some(mod_key.to_owned()),
                                signature: decl_signature(src, effective),
                                doc_comment: prev_doc_comment(effective, bytes),
                                start_line,
                                end_line,
                                start_byte,
                                end_byte,
                                signature_hash: String::new(),
                                body_hash: String::new(),
                                calls,
                                implements: Vec::new(),
                                extends: Vec::new(),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Tier 1: Python (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_python(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("module {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_python_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_python_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let effective = if child.kind() == "decorated_definition" {
            match child.child_by_field_name("definition") {
                Some(def) => def,
                None => continue,
            }
        } else {
            child
        };
        match effective.kind() {
            "import_statement" => {
                let mut ic = effective.walk();
                for name_node in effective.named_children(&mut ic) {
                    if name_node.kind() == "dotted_name" {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPORTS,
                            target: node_text(name_node, bytes).trim().to_owned(),
                            exact_syntax: true,
                        });
                    } else if name_node.kind() == "aliased_import"
                        && let Some(orig) = name_node.child_by_field_name("name")
                    {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPORTS,
                            target: node_text(orig, bytes).trim().to_owned(),
                            exact_syntax: true,
                        });
                    }
                }
            }
            "import_from_statement" => {
                if let Some(module_node) = effective.child_by_field_name("module_name") {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target: node_text(module_node, bytes).trim().to_owned(),
                        exact_syntax: true,
                    });
                }
            }
            "class_definition" => {
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let extends = effective
                        .child_by_field_name("superclasses")
                        .map(|s| {
                            let inner = node_text(s, bytes).trim_matches(|c| c == '(' || c == ')');
                            split_type_list(inner)
                                .into_iter()
                                .filter(|b| b != "object")
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let doc_comment = effective
                        .child_by_field_name("body")
                        .and_then(|b| python_docstring(b, bytes));
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(SymbolKind::Class),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, effective),
                        doc_comment,
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends,
                    });
                    if let Some(body) = effective.child_by_field_name("body") {
                        walk_python_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "function_definition" => {
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let is_test = name.starts_with("test_");
                    let body = effective.child_by_field_name("body");
                    let doc_comment = body.and_then(|b| python_docstring(b, bytes));
                    let calls = body
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (node_type, symbol_kind, parent_local_key, local_key) = if is_test {
                        (
                            NODE_TEST,
                            None,
                            Some(mod_key.to_owned()),
                            format!("test:{name}"),
                        )
                    } else if let Some(owner) = class_owner {
                        (
                            NODE_SYMBOL,
                            Some(SymbolKind::Method),
                            Some(format!("sym:{owner}")),
                            format!("sym:{owner}.{name}"),
                        )
                    } else {
                        (
                            NODE_SYMBOL,
                            Some(SymbolKind::Function),
                            Some(mod_key.to_owned()),
                            format!("sym:{name}"),
                        )
                    };
                    nodes.push(ExtractedNode {
                        local_key,
                        node_type,
                        label: name,
                        symbol_kind,
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, effective),
                        doc_comment,
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn python_docstring(body: Node<'_>, bytes: &[u8]) -> Option<String> {
    let first = body.named_child(0)?;
    if first.kind() == "expression_statement"
        && let Some(str_node) = first.named_child(0)
        && str_node.kind() == "string"
    {
        return Some(node_text(str_node, bytes).trim().to_owned());
    }
    None
}

// ---------------------------------------------------------------------------
// Tier 1: Go (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_go(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mut pkg_name = default_module_name(rel_path);
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() == "package_clause"
            && let Some(id_node) = child.named_child(0)
        {
            pkg_name = node_text(id_node, bytes).trim().to_owned();
            break;
        }
    }
    let mod_key = push_module_node(
        nodes,
        pkg_name.clone(),
        leading_banner_comment(src),
        format!("package {pkg_name}"),
        src.lines().count(),
        src.len(),
    );

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => collect_go_imports(child, bytes, &mod_key, refs),
            "type_declaration" => {
                let mut tc = child.walk();
                for spec in child.named_children(&mut tc) {
                    if spec.kind() == "type_spec"
                        && let Some(name_node) = spec.child_by_field_name("name")
                    {
                        let name = node_text(name_node, bytes).to_owned();
                        let kind = match spec.child_by_field_name("type").map(|t| t.kind()) {
                            Some("struct_type") => SymbolKind::Struct,
                            Some("interface_type") => SymbolKind::Interface,
                            _ => SymbolKind::Type,
                        };
                        let (start_line, end_line, start_byte, end_byte) = span_of(child);
                        nodes.push(ExtractedNode {
                            local_key: format!("sym:{name}"),
                            node_type: NODE_SYMBOL,
                            label: name,
                            symbol_kind: Some(kind),
                            doc_kind: None,
                            parent_local_key: Some(mod_key.clone()),
                            signature: decl_signature(src, child),
                            doc_comment: prev_doc_comment(child, bytes),
                            start_line,
                            end_line,
                            start_byte,
                            end_byte,
                            signature_hash: String::new(),
                            body_hash: String::new(),
                            calls: Vec::new(),
                            implements: Vec::new(),
                            extends: Vec::new(),
                        });
                    }
                }
            }
            "function_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let is_test = name.starts_with("Test");
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: if is_test {
                            format!("test:{name}")
                        } else {
                            format!("sym:{name}")
                        },
                        node_type: if is_test { NODE_TEST } else { NODE_SYMBOL },
                        label: name,
                        symbol_kind: (!is_test).then_some(SymbolKind::Function),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.clone()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "method_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let owner = child
                        .child_by_field_name("receiver")
                        .and_then(|r| r.named_child(0))
                        .and_then(|p| p.child_by_field_name("type"))
                        .map(|t| {
                            node_text(t, bytes)
                                .trim()
                                .trim_start_matches('*')
                                .to_owned()
                        })
                        .unwrap_or_else(|| "receiver".to_owned());
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{owner}.{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Method),
                        doc_kind: None,
                        parent_local_key: Some(format!("sym:{owner}")),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn collect_go_imports(node: Node<'_>, bytes: &[u8], mod_key: &str, refs: &mut Vec<ExtractedRef>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "import_spec" {
            if let Some(path_node) = child.child_by_field_name("path") {
                let target = strip_quotes(node_text(path_node, bytes));
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
        } else if child.kind() == "import_spec_list" {
            collect_go_imports(child, bytes, mod_key, refs);
        }
    }
}

// ---------------------------------------------------------------------------
// Tier 1: Java (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_java(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mut pkg_name = default_module_name(rel_path);
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() == "package_declaration"
            && let Some(name_node) = child.named_child(0)
        {
            pkg_name = node_text(name_node, bytes).trim().to_owned();
            break;
        }
    }
    let mod_key = push_module_node(
        nodes,
        pkg_name.clone(),
        leading_banner_comment(src),
        format!("package {pkg_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_java_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_java_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => {
                let raw = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("import")
                    .trim()
                    .trim_start_matches("static")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !raw.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target: raw.to_owned(),
                        exact_syntax: true,
                    });
                }
            }
            "class_declaration" | "record_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let extends = child
                        .child_by_field_name("superclass")
                        .map(|n| {
                            vec![
                                node_text(n, bytes)
                                    .trim_start_matches("extends")
                                    .trim()
                                    .to_owned(),
                            ]
                        })
                        .unwrap_or_default();
                    let implements = child
                        .child_by_field_name("interfaces")
                        .map(|n| {
                            split_type_list(
                                node_text(n, bytes).trim_start_matches("implements").trim(),
                            )
                        })
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(SymbolKind::Class),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements,
                        extends,
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_java_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "interface_declaration" | "enum_declaration" => {
                let kind = if child.kind() == "interface_declaration" {
                    SymbolKind::Interface
                } else {
                    SymbolKind::Enum
                };
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let mut extends = Vec::new();
                    let mut ic = child.walk();
                    for part in child.named_children(&mut ic) {
                        if part.kind() == "extends_interfaces" {
                            extends.extend(split_type_list(
                                node_text(part, bytes).trim_start_matches("extends").trim(),
                            ));
                        }
                    }
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends,
                    });
                }
            }
            "method_declaration" => {
                if let Some(owner) = class_owner
                    && let Some(name_node) = child.child_by_field_name("name")
                {
                    let name = node_text(name_node, bytes).to_owned();
                    let has_test_mod = child.named_child(0).is_some_and(|m| {
                        m.kind() == "modifiers" && node_text(m, bytes).contains("@Test")
                    });
                    let is_test = has_test_mod
                        || has_preceding_attr(child, bytes, &["@Test"])
                        || name.starts_with("test");
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (mut start_line, end_line, start_byte, end_byte) = span_of(child);
                    let mut raw_sig = decl_signature(src, child);
                    if let Some(mods) = child.named_child(0)
                        && mods.kind() == "modifiers"
                    {
                        let mut mc = mods.walk();
                        for m_child in mods.named_children(&mut mc) {
                            if m_child.kind() == "marker_annotation"
                                || m_child.kind() == "annotation"
                            {
                                let ann_txt = node_text(m_child, bytes).trim();
                                raw_sig = raw_sig.replace(ann_txt, "").trim().to_owned();
                                if m_child.end_position().row + 1 >= start_line {
                                    start_line = m_child.end_position().row + 2;
                                }
                            }
                        }
                        if start_line > end_line {
                            start_line = end_line;
                        }
                    }
                    let signature = raw_sig.split_whitespace().collect::<Vec<_>>().join(" ");
                    nodes.push(ExtractedNode {
                        local_key: if is_test {
                            format!("test:{owner}.{name}")
                        } else {
                            format!("sym:{owner}.{name}")
                        },
                        node_type: if is_test { NODE_TEST } else { NODE_SYMBOL },
                        label: name,
                        symbol_kind: (!is_test).then_some(SymbolKind::Method),
                        doc_kind: None,
                        parent_local_key: Some(format!("sym:{owner}")),
                        signature,
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Tier 1: C & C++ (`lang-core`)
// ---------------------------------------------------------------------------

fn extract_c_cpp(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("unit {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_c_cpp_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_c_cpp_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let effective = if child.kind() == "template_declaration" {
            let mut tc = child.walk();
            let found = child
                .named_children(&mut tc)
                .find(|c| c.kind() != "template_parameter_list");
            match found {
                Some(inner) => inner,
                None => continue,
            }
        } else {
            child
        };
        match effective.kind() {
            "preproc_include" => {
                if let Some(path_node) = effective.child_by_field_name("path") {
                    let target = strip_quotes(node_text(path_node, bytes));
                    if !target.is_empty() {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
            }
            "namespace_definition" => {
                let ns_name = effective
                    .child_by_field_name("name")
                    .map_or("anonymous", |n| node_text(n, bytes));
                let ns_key = format!("submod:{ns_name}");
                let (start_line, end_line, start_byte, end_byte) = span_of(effective);
                nodes.push(ExtractedNode {
                    local_key: ns_key.clone(),
                    node_type: NODE_MODULE,
                    label: ns_name.to_owned(),
                    symbol_kind: None,
                    doc_kind: None,
                    parent_local_key: Some(mod_key.to_owned()),
                    signature: decl_signature(src, effective),
                    doc_comment: prev_doc_comment(effective, bytes),
                    start_line,
                    end_line,
                    start_byte,
                    end_byte,
                    signature_hash: String::new(),
                    body_hash: String::new(),
                    calls: Vec::new(),
                    implements: Vec::new(),
                    extends: Vec::new(),
                });
                if let Some(body) = effective.child_by_field_name("body") {
                    walk_c_cpp_items(body, src, bytes, &ns_key, None, depth + 1, nodes, refs);
                }
            }
            "struct_specifier" | "class_specifier" | "enum_specifier" => {
                let kind = match effective.kind() {
                    "class_specifier" => SymbolKind::Class,
                    "enum_specifier" => SymbolKind::Enum,
                    _ => SymbolKind::Struct,
                };
                if let Some(name_node) = effective.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let mut extends = Vec::new();
                    let mut cc = effective.walk();
                    for part in effective.named_children(&mut cc) {
                        if part.kind() == "base_class_clause" {
                            let raw = node_text(part, bytes).trim_start_matches(':').trim();
                            for item in split_type_list(raw) {
                                let clean = item
                                    .trim_start_matches("public")
                                    .trim_start_matches("protected")
                                    .trim_start_matches("private")
                                    .trim()
                                    .to_owned();
                                if !clean.is_empty() {
                                    extends.push(clean);
                                }
                            }
                        }
                    }
                    let (start_line, end_line, start_byte, end_byte) = span_of(effective);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, effective),
                        doc_comment: prev_doc_comment(effective, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends,
                    });
                    if let Some(body) = effective.child_by_field_name("body") {
                        walk_c_cpp_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "type_definition" => {
                if let Some(decl) = effective.child_by_field_name("declarator")
                    && let Some(name) = c_declarator_name(decl, bytes, 0)
                {
                    let (start_line, end_line, start_byte, end_byte) = span_of(effective);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Type),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, effective),
                        doc_comment: prev_doc_comment(effective, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "function_definition" => {
                if let Some(decl) = effective.child_by_field_name("declarator")
                    && let Some(name) = c_declarator_name(decl, bytes, 0)
                {
                    let calls = effective
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (symbol_kind, parent_local_key, local_key) =
                        if let Some(owner) = class_owner {
                            (
                                SymbolKind::Method,
                                Some(format!("sym:{owner}")),
                                format!("sym:{owner}.{name}"),
                            )
                        } else {
                            (
                                SymbolKind::Function,
                                Some(mod_key.to_owned()),
                                format!("sym:{name}"),
                            )
                        };
                    nodes.push(ExtractedNode {
                        local_key,
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(symbol_kind),
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, effective),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn c_declarator_name(node: Node<'_>, bytes: &[u8], depth: usize) -> Option<String> {
    if depth > 32 {
        return None;
    }
    match node.kind() {
        "identifier" | "type_identifier" | "field_identifier" => {
            Some(node_text(node, bytes).trim().to_owned())
        }
        "qualified_identifier" => node
            .child_by_field_name("name")
            .and_then(|n| c_declarator_name(n, bytes, depth + 1)),
        _ => node
            .child_by_field_name("declarator")
            .and_then(|d| c_declarator_name(d, bytes, depth + 1)),
    }
}

// ---------------------------------------------------------------------------
// Tier 2: C#, Ruby, PHP, Bash, HTML, CSS (`lang-extended`)
// ---------------------------------------------------------------------------

fn extract_csharp(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("namespace {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_csharp_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_csharp_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "using_directive" => {
                let raw = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("using")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !raw.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target: raw.to_owned(),
                        exact_syntax: true,
                    });
                }
            }
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_csharp_items(body, src, bytes, mod_key, None, depth + 1, nodes, refs);
                } else {
                    walk_csharp_items(child, src, bytes, mod_key, None, depth + 1, nodes, refs);
                }
            }
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration" => {
                let kind = match child.kind() {
                    "struct_declaration" => SymbolKind::Struct,
                    "interface_declaration" => SymbolKind::Interface,
                    "enum_declaration" => SymbolKind::Enum,
                    _ => SymbolKind::Class,
                };
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_csharp_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "method_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).to_owned();
                    let is_test = has_preceding_attr(child, bytes, &["Fact", "Test", "Theory"]);
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (local_key, parent_local_key) = match class_owner {
                        Some(owner) => {
                            (format!("sym:{owner}.{name}"), Some(format!("sym:{owner}")))
                        }
                        None => (format!("sym:{name}"), Some(mod_key.to_owned())),
                    };
                    nodes.push(ExtractedNode {
                        local_key: if is_test {
                            format!("test:{name}")
                        } else {
                            local_key
                        },
                        node_type: if is_test { NODE_TEST } else { NODE_SYMBOL },
                        label: name,
                        symbol_kind: (!is_test).then_some(SymbolKind::Method),
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn extract_ruby(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("module {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_ruby_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_ruby_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "call" => {
                if let Some(method) = child.child_by_field_name("method") {
                    let mname = node_text(method, bytes).trim();
                    if matches!(mname, "require" | "require_relative")
                        && let Some(args) = child.child_by_field_name("arguments")
                        && let Some(first) = args.named_child(0)
                    {
                        let target = strip_quotes(node_text(first, bytes));
                        if !target.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: Some(mod_key.to_owned()),
                                edge_type: EDGE_IMPORTS,
                                target,
                                exact_syntax: true,
                            });
                        }
                    }
                }
            }
            "module" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let sub_key = format!("submod:{name}");
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: sub_key.clone(),
                        node_type: NODE_MODULE,
                        label: name,
                        symbol_kind: None,
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_ruby_items(body, src, bytes, &sub_key, None, depth + 1, nodes, refs);
                    }
                }
            }
            "class" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let extends = child
                        .child_by_field_name("superclass")
                        .map(|s| {
                            vec![
                                node_text(s, bytes)
                                    .trim_start_matches('<')
                                    .trim()
                                    .to_owned(),
                            ]
                        })
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(SymbolKind::Class),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends,
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_ruby_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "method" | "singleton_method" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (local_key, parent_local_key, symbol_kind) = match class_owner {
                        Some(owner) => (
                            format!("sym:{owner}.{name}"),
                            Some(format!("sym:{owner}")),
                            SymbolKind::Method,
                        ),
                        None => (
                            format!("sym:{name}"),
                            Some(mod_key.to_owned()),
                            SymbolKind::Function,
                        ),
                    };
                    nodes.push(ExtractedNode {
                        local_key,
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(symbol_kind),
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn extract_php(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("php {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    walk_php_items(root, src, bytes, &mod_key, None, 0, nodes, refs);
}

#[allow(clippy::too_many_arguments)]
fn walk_php_items(
    parent: Node<'_>,
    src: &str,
    bytes: &[u8],
    mod_key: &str,
    class_owner: Option<&str>,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "namespace_use_declaration" => {
                let target = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("use")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target: target.to_owned(),
                        exact_syntax: true,
                    });
                }
            }
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => {
                let kind = match child.kind() {
                    "interface_declaration" => SymbolKind::Interface,
                    "trait_declaration" => SymbolKind::Trait,
                    "enum_declaration" => SymbolKind::Enum,
                    _ => SymbolKind::Class,
                };
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name.clone(),
                        symbol_kind: Some(kind),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.to_owned()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_php_items(
                            body,
                            src,
                            bytes,
                            mod_key,
                            Some(&name),
                            depth + 1,
                            nodes,
                            refs,
                        );
                    }
                }
            }
            "function_definition" | "method_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    let (local_key, parent_local_key, symbol_kind) = match class_owner {
                        Some(owner) => (
                            format!("sym:{owner}.{name}"),
                            Some(format!("sym:{owner}")),
                            SymbolKind::Method,
                        ),
                        None => (
                            format!("sym:{name}"),
                            Some(mod_key.to_owned()),
                            SymbolKind::Function,
                        ),
                    };
                    nodes.push(ExtractedNode {
                        local_key,
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(symbol_kind),
                        doc_kind: None,
                        parent_local_key,
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "namespace_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_php_items(body, src, bytes, mod_key, None, depth + 1, nodes, refs);
                }
            }
            _ => {}
        }
    }
}

fn extract_bash(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = default_module_name(rel_path);
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        leading_banner_comment(src),
        format!("bash {mod_name}"),
        src.lines().count(),
        src.len(),
    );
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_definition" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, bytes).trim().to_owned();
                    let calls = child
                        .child_by_field_name("body")
                        .map(|b| extract_calls_from_ast(b, bytes, &name))
                        .unwrap_or_default();
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:{name}"),
                        node_type: NODE_SYMBOL,
                        label: name,
                        symbol_kind: Some(SymbolKind::Function),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.clone()),
                        signature: decl_signature(src, child),
                        doc_comment: prev_doc_comment(child, bytes),
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls,
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            "command" => {
                if let Some(cmd_name) = child.child_by_field_name("name") {
                    let name = node_text(cmd_name, bytes).trim();
                    if matches!(name, "source" | ".")
                        && let Some(arg) = child.named_child(1)
                    {
                        let target = strip_quotes(node_text(arg, bytes));
                        if !target.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: Some(mod_key.clone()),
                                edge_type: EDGE_IMPORTS,
                                target,
                                exact_syntax: true,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_html(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        None,
        format!("html {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_html_elements(root, bytes, &mod_key, 0, nodes, refs);
}

fn walk_html_elements(
    node: Node<'_>,
    bytes: &[u8],
    mod_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH || nodes.len() >= 2_000 {
        return;
    }
    if node.kind() == "element"
        && let Some(start_tag) = node.named_child(0)
        && let Some(tag_name_node) = start_tag.named_child(0)
    {
        let tag = node_text(tag_name_node, bytes).to_ascii_lowercase();
        if matches!(
            tag.as_str(),
            "h1" | "h2" | "h3" | "title" | "section" | "main"
        ) {
            let (start_line, end_line, start_byte, end_byte) = span_of(node);
            let txt = node_text(node, bytes)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let label = format!("<{tag}>");
            nodes.push(ExtractedNode {
                local_key: format!("doc:html:{start_line}:{tag}"),
                node_type: NODE_DOC,
                label: label.clone(),
                symbol_kind: None,
                doc_kind: Some(DocKind::Api),
                parent_local_key: Some(mod_key.to_owned()),
                signature: txt.chars().take(120).collect(),
                doc_comment: None,
                start_line,
                end_line,
                start_byte,
                end_byte,
                signature_hash: String::new(),
                body_hash: String::new(),
                calls: Vec::new(),
                implements: Vec::new(),
                extends: Vec::new(),
            });
        }
        if matches!(tag.as_str(), "script" | "link") {
            let mut ac = start_tag.walk();
            for attr in start_tag.named_children(&mut ac) {
                if attr.kind() == "attribute"
                    && let Some(aname) = attr.named_child(0)
                    && matches!(node_text(aname, bytes), "src" | "href")
                    && let Some(aval) = attr.named_child(1)
                {
                    let target = strip_quotes(node_text(aval, bytes));
                    if !target.is_empty()
                        && !target.starts_with("http://")
                        && !target.starts_with("https://")
                    {
                        refs.push(ExtractedRef {
                            from_local_key: Some(mod_key.to_owned()),
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_html_elements(child, bytes, mod_key, depth + 1, nodes, refs);
    }
}

fn extract_css(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        None,
        format!("css {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                let raw = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("@import")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                let target = strip_quotes(raw);
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(mod_key.clone()),
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "rule_set" => {
                if let Some(selectors) = child.named_child(0) {
                    let sel = node_text(selectors, bytes)
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let (start_line, end_line, start_byte, end_byte) = span_of(child);
                    nodes.push(ExtractedNode {
                        local_key: format!("sym:css:{start_line}:{}", slugify(&sel)),
                        node_type: NODE_SYMBOL,
                        label: sel.clone(),
                        symbol_kind: Some(SymbolKind::Type),
                        doc_kind: None,
                        parent_local_key: Some(mod_key.clone()),
                        signature: sel,
                        doc_comment: None,
                        start_line,
                        end_line,
                        start_byte,
                        end_byte,
                        signature_hash: String::new(),
                        body_hash: String::new(),
                        calls: Vec::new(),
                        implements: Vec::new(),
                        extends: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// M23 Extended Grammars: Swift, Kotlin, SQL, Protobuf, GraphQL (`KGR-013`, `ADR-067`)
// ---------------------------------------------------------------------------

fn first_ident_text<'a>(node: Node<'_>, bytes: &'a [u8], field_names: &[&str]) -> Option<&'a str> {
    for &fname in field_names {
        if let Some(child) = node.child_by_field_name(fname) {
            let txt = node_text(child, bytes).trim();
            if !txt.is_empty() {
                return Some(txt);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "simple_identifier"
                | "type_identifier"
                | "identifier"
                | "name"
                | "object_reference"
                | "field_identifier"
                | "message_name"
                | "enum_name"
                | "service_name"
                | "rpc_name"
        ) {
            let txt = node_text(child, bytes).trim();
            if !txt.is_empty() {
                return Some(txt);
            }
        }
    }
    None
}

fn collect_generic_calls(node: Node<'_>, bytes: &[u8], depth: usize, out: &mut BTreeSet<String>) {
    if depth > MAX_AST_RECURSION_DEPTH || out.len() >= 128 {
        return;
    }
    if matches!(
        node.kind(),
        "call_expression" | "navigation_expression" | "invocation"
    ) && let Some(callee) = node.named_child(0)
    {
        let raw = node_text(callee, bytes).trim();
        let name = raw
            .split(['(', '<', '?'])
            .next()
            .unwrap_or(raw)
            .rsplit(['.', ':'])
            .next()
            .unwrap_or(raw)
            .trim();
        if !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            out.insert(name.to_owned());
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_generic_calls(child, bytes, depth + 1, out);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn push_simple_symbol(
    nodes: &mut Vec<ExtractedNode>,
    lang_tag: &str,
    src: &str,
    bytes: &[u8],
    node: Node<'_>,
    parent_key: &str,
    label: String,
    kind: SymbolKind,
    collect_calls: bool,
) -> String {
    let (start_line, end_line, start_byte, end_byte) = span_of(node);
    let local_key = format!(
        "sym:{lang_tag}:{start_line}:{start_byte}:{}",
        slugify(&label)
    );
    let mut calls = BTreeSet::new();
    if collect_calls {
        collect_generic_calls(node, bytes, 0, &mut calls);
        calls.remove(&label);
    }
    nodes.push(ExtractedNode {
        local_key: local_key.clone(),
        node_type: if label.starts_with("test") || label.starts_with("Test") {
            NODE_TEST
        } else {
            NODE_SYMBOL
        },
        label,
        symbol_kind: Some(kind),
        doc_kind: None,
        parent_local_key: Some(parent_key.to_owned()),
        signature: decl_signature(src, node),
        doc_comment: prev_doc_comment(node, bytes),
        start_line,
        end_line,
        start_byte,
        end_byte,
        signature_hash: String::new(),
        body_hash: String::new(),
        calls: calls.into_iter().collect(),
        implements: Vec::new(),
        extends: Vec::new(),
    });
    local_key
}

fn extract_swift(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        leading_banner_comment(src),
        format!("swift {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_swift(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_swift(
    node: Node<'_>,
    src: &str,
    bytes: &[u8],
    parent_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_declaration" => {
                let target = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("import")
                    .trim()
                    .to_owned();
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(parent_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "class_declaration" | "protocol_declaration" => {
                let kw_kind = if child.kind() == "protocol_declaration" {
                    SymbolKind::Interface
                } else {
                    let head = node_text(child, bytes);
                    let header = head.split('{').next().unwrap_or(head);
                    if header.contains("struct ") {
                        SymbolKind::Struct
                    } else if header.contains("enum ") {
                        SymbolKind::Enum
                    } else {
                        SymbolKind::Class
                    }
                };
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "swift",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        kw_kind,
                        false,
                    );
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_swift(body, src, bytes, &key, depth + 1, nodes, refs);
                    }
                }
            }
            "function_declaration" | "protocol_function_declaration" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let kind = if parent_key.starts_with("sym:") {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes,
                        "swift",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        kind,
                        true,
                    );
                }
            }
            "typealias_declaration" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "swift",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Type,
                        false,
                    );
                }
            }
            _ => {}
        }
    }
}

fn extract_kotlin(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        leading_banner_comment(src),
        format!("kotlin {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_kotlin(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_kotlin(
    node: Node<'_>,
    src: &str,
    bytes: &[u8],
    parent_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_list" => {
                walk_kotlin(child, src, bytes, parent_key, depth + 1, nodes, refs);
            }
            "import_header" | "import" => {
                let target = node_text(child, bytes)
                    .trim()
                    .trim_start_matches("import")
                    .trim()
                    .to_owned();
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(parent_key.to_owned()),
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "class_declaration" | "object_declaration" => {
                let head = node_text(child, bytes);
                let header = head.split('{').next().unwrap_or(head);
                let kind = if header.contains("interface ") {
                    SymbolKind::Interface
                } else if header.contains("enum ") {
                    SymbolKind::Enum
                } else {
                    SymbolKind::Class
                };
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "kotlin",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        kind,
                        false,
                    );
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_kotlin(body, src, bytes, &key, depth + 1, nodes, refs);
                    }
                }
            }
            "function_declaration" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let kind = if parent_key.starts_with("sym:") {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes,
                        "kotlin",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        kind,
                        true,
                    );
                }
            }
            "type_alias" => {
                if let Some(name) = first_ident_text(child, bytes, &["type"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "kotlin",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Type,
                        false,
                    );
                }
            }
            _ => {}
        }
    }
}

fn extract_sql(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        leading_banner_comment(src),
        format!("sql {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_sql(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_sql(
    node: Node<'_>,
    src: &str,
    bytes: &[u8],
    parent_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "statement" => walk_sql(child, src, bytes, parent_key, depth + 1, nodes, refs),
            "create_table"
            | "create_view"
            | "create_materialized_view"
            | "create_type"
            | "create_index"
            | "create_function" => {
                let kind = if child.kind() == "create_function" {
                    SymbolKind::Function
                } else {
                    SymbolKind::Type
                };
                if let Some(name) = find_sql_object_name(child, bytes) {
                    let _ = push_simple_symbol(
                        nodes, "sql", src, bytes, child, parent_key, name, kind, false,
                    );
                }
            }
            "relation" => {
                if let Some(name) = find_sql_object_name(child, bytes) {
                    refs.push(ExtractedRef {
                        from_local_key: Some(parent_key.to_owned()),
                        edge_type: EDGE_DEPENDS_ON,
                        target: name,
                        exact_syntax: true,
                    });
                }
            }
            _ => {
                if child.named_child_count() > 0 {
                    walk_sql(child, src, bytes, parent_key, depth + 1, nodes, refs);
                }
            }
        }
    }
}

fn find_sql_object_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "object_reference" {
            let txt = node_text(child, bytes).trim().trim_matches('"').to_owned();
            if !txt.is_empty() {
                return Some(txt);
            }
        }
    }
    first_ident_text(node, bytes, &["name"]).map(|s| s.trim_matches('"').to_owned())
}

fn extract_protobuf(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        leading_banner_comment(src),
        format!("protobuf {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_protobuf(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_protobuf(
    node: Node<'_>,
    src: &str,
    bytes: &[u8],
    parent_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import" => {
                let mut ic = child.walk();
                for sub in child.named_children(&mut ic) {
                    if sub.kind() == "string" {
                        let target = strip_quotes(node_text(sub, bytes));
                        if !target.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: Some(parent_key.to_owned()),
                                edge_type: EDGE_IMPORTS,
                                target,
                                exact_syntax: true,
                            });
                        }
                    }
                }
            }
            "message" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "protobuf",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Struct,
                        false,
                    );
                    if let Some(body) = child.child_by_field_name("body") {
                        walk_protobuf(body, src, bytes, &key, depth + 1, nodes, refs);
                    }
                }
            }
            "enum" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "protobuf",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Enum,
                        false,
                    );
                }
            }
            "service" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "protobuf",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Interface,
                        false,
                    );
                    walk_protobuf(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "rpc" => {
                if let Some(name) = first_ident_text(child, bytes, &["name"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "protobuf",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name.to_owned(),
                        SymbolKind::Method,
                        false,
                    );
                }
            }
            _ => {}
        }
    }
}

fn extract_graphql(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_key = push_module_node(
        nodes,
        default_module_name(rel_path),
        leading_banner_comment(src),
        format!("graphql {rel_path}"),
        src.lines().count(),
        src.len(),
    );
    walk_graphql(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_graphql(
    node: Node<'_>,
    src: &str,
    bytes: &[u8],
    parent_key: &str,
    depth: usize,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "document"
            | "definition"
            | "type_system_definition"
            | "type_definition"
            | "executable_definition" => {
                walk_graphql(child, src, bytes, parent_key, depth + 1, nodes, refs);
            }
            "object_type_definition" | "input_object_type_definition" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    let key = push_simple_symbol(
                        nodes,
                        "graphql",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Struct,
                        false,
                    );
                    walk_graphql(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "interface_type_definition" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    let key = push_simple_symbol(
                        nodes,
                        "graphql",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Interface,
                        false,
                    );
                    walk_graphql(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "enum_type_definition" | "union_type_definition" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    let key = push_simple_symbol(
                        nodes,
                        "graphql",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Enum,
                        false,
                    );
                    walk_graphql(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "scalar_type_definition" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    let _ = push_simple_symbol(
                        nodes,
                        "graphql",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Type,
                        false,
                    );
                }
            }
            "operation_definition" | "fragment_definition" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    let key = push_simple_symbol(
                        nodes,
                        "graphql",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Function,
                        false,
                    );
                    walk_graphql(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "fields_definition"
            | "field_definition"
            | "input_fields_definition"
            | "input_value_definition"
            | "arguments_definition"
            | "type"
            | "list_type"
            | "non_null_type"
            | "union_member_types"
            | "implements_interfaces" => {
                walk_graphql(child, src, bytes, parent_key, depth + 1, nodes, refs);
            }
            "named_type" => {
                if let Some(name) = find_graphql_name(child, bytes) {
                    refs.push(ExtractedRef {
                        from_local_key: Some(parent_key.to_owned()),
                        edge_type: EDGE_DEPENDS_ON,
                        target: name,
                        exact_syntax: true,
                    });
                }
            }
            _ => {}
        }
    }
}

fn find_graphql_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "name" {
            let txt = node_text(child, bytes).trim().to_owned();
            if !txt.is_empty() {
                return Some(txt);
            }
        }
    }
    None
}
