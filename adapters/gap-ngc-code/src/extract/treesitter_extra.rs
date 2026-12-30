//! Tree-sitter AST extractors for expanded `lang-extended` languages (`KGR-001`, `KGR-013`):
//! Dart, Zig, Lua, HCL/Terraform, Dockerfile/Containerfile, and Solidity.

use tree_sitter::Node;

use super::treesitter::{node_text, push_module_node, push_simple_symbol};
use super::{ExtractedNode, ExtractedRef, default_module_name};
use crate::model::{EDGE_DEPENDS_ON, EDGE_IMPORTS, MAX_AST_RECURSION_DEPTH, SymbolKind};

fn first_child_of_kind<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|&child| kinds.contains(&child.kind()))
}

fn find_name_field_or_kind(node: Node<'_>, bytes: &[u8], kinds: &[&str]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        let t = node_text(n, bytes).trim().trim_matches('"').to_owned();
        if !t.is_empty() {
            return Some(t);
        }
    }
    if let Some(n) = first_child_of_kind(node, kinds) {
        let t = node_text(n, bytes).trim().trim_matches('"').to_owned();
        if !t.is_empty() {
            return Some(t);
        }
    }
    None
}

fn strip_quotes(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_owned()
}

pub(super) fn extract_dart(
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
        None,
        format!("library {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_dart(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_dart(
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
            "import_or_export" | "library_import" | "library_export" => {
                if let Some(uri) =
                    first_child_of_kind(child, &["configurable_uri", "uri", "string_literal"])
                {
                    let target = strip_quotes(node_text(uri, bytes));
                    if !target.is_empty() {
                        refs.push(ExtractedRef {
                            from_local_key: None,
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
            }
            "class_declaration"
            | "extension_declaration"
            | "extension_type_declaration"
            | "mixin_declaration" => {
                if let Some(name) =
                    find_name_field_or_kind(child, bytes, &["identifier", "type_identifier"])
                {
                    let key = push_simple_symbol(
                        nodes,
                        "dart",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Class,
                        false,
                    );
                    walk_dart(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "enum_declaration" => {
                if let Some(name) =
                    find_name_field_or_kind(child, bytes, &["identifier", "type_identifier"])
                {
                    let _ = push_simple_symbol(
                        nodes,
                        "dart",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Enum,
                        false,
                    );
                }
            }
            "function_signature" | "method_signature" => {
                let target_node = if let Some(sig) = first_child_of_kind(
                    child,
                    &[
                        "function_signature",
                        "getter_signature",
                        "setter_signature",
                        "constructor_signature",
                    ],
                ) {
                    sig
                } else {
                    child
                };
                if let Some(name) = find_name_field_or_kind(target_node, bytes, &["identifier"]) {
                    let kind = if depth > 1 {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "dart", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            "function_declaration" => {
                let name = child
                    .child_by_field_name("signature")
                    .or_else(|| first_child_of_kind(child, &["function_signature"]))
                    .and_then(|s| find_name_field_or_kind(s, bytes, &["identifier"]))
                    .or_else(|| find_name_field_or_kind(child, bytes, &["identifier"]));
                if let Some(name) = name {
                    let _ = push_simple_symbol(
                        nodes,
                        "dart",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Function,
                        true,
                    );
                }
            }
            _ => walk_dart(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_zig(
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
        None,
        format!("module {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_zig(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_zig(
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
            "function_declaration" | "function_signature" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let kind = if depth > 1 {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "zig", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            "test_declaration" => {
                let label = first_child_of_kind(child, &["string", "string_literal", "identifier"])
                    .map(|n| strip_quotes(node_text(n, bytes)))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("test_line_{}", child.start_position().row + 1));
                let _ = push_simple_symbol(
                    nodes,
                    "zig",
                    src,
                    bytes,
                    child,
                    parent_key,
                    format!("test_{label}"),
                    SymbolKind::Function,
                    true,
                );
            }
            "variable_declaration" => {
                let raw = node_text(child, bytes);
                if raw.contains("@import(")
                    && let Some(start) = raw.find("@import(")
                {
                    let rest = &raw[start + 8..];
                    if let Some(end) = rest.find(')') {
                        let target = strip_quotes(&rest[..end]);
                        if !target.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: None,
                                edge_type: EDGE_IMPORTS,
                                target,
                                exact_syntax: true,
                            });
                        }
                    }
                }
                if let Some(name) = first_child_of_kind(child, &["identifier"]) {
                    let label = node_text(name, bytes).trim().to_owned();
                    let kind = if raw.contains("struct {")
                        || raw.contains("struct{")
                        || raw.contains("packed struct")
                    {
                        SymbolKind::Struct
                    } else if raw.contains("enum {") || raw.contains("enum(") {
                        SymbolKind::Enum
                    } else {
                        SymbolKind::Const
                    };
                    if !label.is_empty() {
                        let key = push_simple_symbol(
                            nodes, "zig", src, bytes, child, parent_key, label, kind, false,
                        );
                        if matches!(kind, SymbolKind::Struct | SymbolKind::Enum) {
                            walk_zig(child, src, bytes, &key, depth + 1, nodes, refs);
                        }
                    }
                }
            }
            _ => walk_zig(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_lua(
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
        None,
        format!("module {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_lua(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_lua(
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
            "function_declaration" => {
                if let Some(name) = find_name_field_or_kind(
                    child,
                    bytes,
                    &[
                        "identifier",
                        "dot_index_expression",
                        "method_index_expression",
                    ],
                ) {
                    let kind = if name.contains(':') || name.contains('.') {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "lua", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            "function_call" => {
                if let Some(callee) = child.child_by_field_name("name")
                    && node_text(callee, bytes).trim() == "require"
                    && let Some(args) = child.child_by_field_name("arguments")
                    && let Some(arg) = first_child_of_kind(args, &["string"])
                {
                    let target = strip_quotes(node_text(arg, bytes));
                    if !target.is_empty() {
                        refs.push(ExtractedRef {
                            from_local_key: None,
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
                walk_lua(child, src, bytes, parent_key, depth + 1, nodes, refs);
            }
            _ => walk_lua(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_hcl(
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
        None,
        format!("hcl {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_hcl(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_hcl(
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
        if child.kind() == "block" {
            let mut bcur = child.walk();
            let mut parts = Vec::new();
            for part in child.named_children(&mut bcur) {
                if matches!(part.kind(), "identifier" | "string_lit") {
                    let s = strip_quotes(node_text(part, bytes));
                    if !s.is_empty() {
                        parts.push(s);
                    }
                }
            }
            let block_type = parts.first().map(String::as_str).unwrap_or("block");
            let label = if parts.len() > 1 {
                parts[1..].join(".")
            } else {
                block_type.to_owned()
            };
            let kind = match block_type {
                "resource" | "data" | "module" | "provider" => SymbolKind::Struct,
                "variable" | "output" | "locals" => SymbolKind::Const,
                _ => SymbolKind::Type,
            };
            let key = push_simple_symbol(
                nodes,
                "hcl",
                src,
                bytes,
                child,
                parent_key,
                format!("{block_type}.{label}"),
                kind,
                false,
            );
            if block_type == "module" {
                let raw = node_text(child, bytes);
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("source")
                        && let Some(rhs) = rest.trim().strip_prefix('=')
                    {
                        let src_ref = strip_quotes(rhs);
                        if !src_ref.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: Some(key.clone()),
                                edge_type: EDGE_IMPORTS,
                                target: src_ref,
                                exact_syntax: true,
                            });
                        }
                    }
                }
            }
        } else {
            walk_hcl(child, src, bytes, parent_key, depth + 1, nodes, refs);
        }
    }
}

pub(super) fn extract_dockerfile(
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
        None,
        format!("containerfile {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "from_instruction" => {
                let raw = node_text(child, bytes).trim();
                let image = raw
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("unknown")
                    .to_owned();
                let stage_alias = child
                    .child_by_field_name("as")
                    .map(|n| node_text(n, bytes).trim().to_owned())
                    .filter(|s| !s.is_empty());
                let label = stage_alias
                    .clone()
                    .unwrap_or_else(|| format!("from_{image}"));
                let key = push_simple_symbol(
                    nodes,
                    "dockerfile",
                    src,
                    bytes,
                    child,
                    &mod_key,
                    label,
                    SymbolKind::Struct,
                    false,
                );
                if !image.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: Some(key),
                        edge_type: EDGE_DEPENDS_ON,
                        target: image,
                        exact_syntax: true,
                    });
                }
            }
            "arg_instruction" | "env_instruction" => {
                let raw = node_text(child, bytes).trim();
                if let Some(rest) = raw.split_whitespace().nth(1) {
                    let name = rest.split('=').next().unwrap_or(rest).trim().to_owned();
                    if !name.is_empty() {
                        let _ = push_simple_symbol(
                            nodes,
                            "dockerfile",
                            src,
                            bytes,
                            child,
                            &mod_key,
                            name,
                            SymbolKind::Const,
                            false,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) fn extract_solidity(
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
        None,
        format!("solidity {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_solidity(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_solidity(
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
            "import_directive" => {
                if let Some(src_node) = child.child_by_field_name("source") {
                    let target = strip_quotes(node_text(src_node, bytes));
                    if !target.is_empty() {
                        refs.push(ExtractedRef {
                            from_local_key: None,
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
            }
            "contract_declaration" | "library_declaration" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "solidity",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Class,
                        false,
                    );
                    walk_solidity(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "interface_declaration" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "solidity",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Interface,
                        false,
                    );
                    walk_solidity(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "struct_declaration" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "solidity",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Struct,
                        false,
                    );
                }
            }
            "enum_declaration" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "solidity",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Enum,
                        false,
                    );
                }
            }
            "function_definition" | "modifier_definition" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let kind = if depth > 1 {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "solidity", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            "event_definition" | "error_declaration" => {
                if let Some(name) = find_name_field_or_kind(child, bytes, &["identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "solidity",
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
            _ => walk_solidity(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}
