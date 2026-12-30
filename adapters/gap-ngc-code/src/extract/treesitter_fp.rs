//! Tree-sitter AST extractors for functional programming (`lang-fp`) languages (`KGR-001`):
//! Haskell, OCaml, F#, Elm, Elixir, Erlang, Gleam, Scala, and Nix.
//! (Clojure is extracted via pure-Rust `clojure_sexp.rs`.)

use tree_sitter::Node;

use super::treesitter::{node_text, push_module_node, push_simple_symbol};
use super::{ExtractedNode, ExtractedRef, default_module_name};
use crate::model::{EDGE_IMPORTS, MAX_AST_RECURSION_DEPTH, SymbolKind};

fn first_child_of_kind<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|&child| kinds.contains(&child.kind()))
}

fn name_of(node: Node<'_>, bytes: &[u8], kinds: &[&str]) -> Option<String> {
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

fn find_first_descendant_text(
    node: Node<'_>,
    bytes: &[u8],
    kinds: &[&str],
    depth: usize,
) -> Option<String> {
    if depth > 6 {
        return None;
    }
    if kinds.contains(&node.kind()) {
        let t = node_text(node, bytes).trim().trim_matches('"').to_owned();
        if !t.is_empty() {
            return Some(t);
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = find_first_descendant_text(child, bytes, kinds, depth + 1) {
            return Some(found);
        }
    }
    None
}

pub(super) fn extract_haskell(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = find_first_descendant_text(root, bytes, &["module_id"], 0)
        .unwrap_or_else(|| default_module_name(rel_path));
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        None,
        format!("module {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_haskell(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_haskell(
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
                if let Some(mod_id) = child
                    .child_by_field_name("module")
                    .or_else(|| first_child_of_kind(child, &["module_id", "module"]))
                {
                    let target = node_text(mod_id, bytes).trim().to_owned();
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
            "data_type" | "newtype" => {
                if let Some(name) = name_of(child, bytes, &["name", "type_name", "constructor"]) {
                    let kind = if child.kind() == "newtype" {
                        SymbolKind::Struct
                    } else {
                        SymbolKind::Enum
                    };
                    let _ = push_simple_symbol(
                        nodes, "haskell", src, bytes, child, parent_key, name, kind, false,
                    );
                }
            }
            "type_synomym" | "type_synonym" | "type_alias" => {
                if let Some(name) = name_of(child, bytes, &["name", "type_name"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "haskell",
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
            "class" => {
                if let Some(name) = name_of(child, bytes, &["name", "type_name", "constructor"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "haskell",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Trait,
                        false,
                    );
                    walk_haskell(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "function" | "bind" => {
                if let Some(name) = name_of(child, bytes, &["variable", "function_head_parens"])
                    .or_else(|| find_first_descendant_text(child, bytes, &["variable"], 0))
                {
                    let _ = push_simple_symbol(
                        nodes,
                        "haskell",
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
            _ => walk_haskell(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_ocaml(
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
    walk_ocaml(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_ocaml(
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
            "open_module" | "open_statement" => {
                if let Some(target) =
                    find_first_descendant_text(child, bytes, &["module_path", "module_name"], 0)
                {
                    refs.push(ExtractedRef {
                        from_local_key: None,
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "module_binding" | "module_type_definition" => {
                if let Some(name) = find_first_descendant_text(
                    child,
                    bytes,
                    &["module_name", "module_type_name"],
                    0,
                ) {
                    let kind = if child.kind() == "module_type_definition" {
                        SymbolKind::Interface
                    } else {
                        SymbolKind::Struct
                    };
                    let key = push_simple_symbol(
                        nodes, "ocaml", src, bytes, child, parent_key, name, kind, false,
                    );
                    walk_ocaml(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "let_binding" | "value_specification" => {
                if let Some(name) = find_first_descendant_text(child, bytes, &["value_name"], 0) {
                    let _ = push_simple_symbol(
                        nodes,
                        "ocaml",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Function,
                        child.kind() == "let_binding",
                    );
                }
            }
            "type_binding" => {
                if let Some(name) =
                    find_first_descendant_text(child, bytes, &["type_constructor"], 0)
                {
                    let _ = push_simple_symbol(
                        nodes,
                        "ocaml",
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
            _ => walk_ocaml(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_fsharp(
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
    walk_fsharp(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_fsharp(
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
            "import_decl" => {
                if let Some(target) =
                    find_first_descendant_text(child, bytes, &["long_identifier", "identifier"], 0)
                {
                    refs.push(ExtractedRef {
                        from_local_key: None,
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "module_defn" | "named_module" => {
                if let Some(name) =
                    find_first_descendant_text(child, bytes, &["long_identifier", "identifier"], 0)
                {
                    let key = push_simple_symbol(
                        nodes,
                        "fsharp",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Struct,
                        false,
                    );
                    walk_fsharp(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "function_or_value_defn" | "member_defn" => {
                if let Some(name) = find_first_descendant_text(child, bytes, &["identifier"], 0) {
                    let kind = if child.kind() == "member_defn" {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "fsharp", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            "type_definition" | "union_type_defn" | "record_type_defn" | "interface_type_defn" => {
                if let Some(name) = find_first_descendant_text(child, bytes, &["identifier"], 0) {
                    let kind = if child.kind() == "interface_type_defn" {
                        SymbolKind::Interface
                    } else if child.kind() == "union_type_defn" {
                        SymbolKind::Enum
                    } else {
                        SymbolKind::Type
                    };
                    let _ = push_simple_symbol(
                        nodes, "fsharp", src, bytes, child, parent_key, name, kind, false,
                    );
                }
            }
            _ => walk_fsharp(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_elm(
    rel_path: &str,
    src: &str,
    bytes: &[u8],
    root: Node<'_>,
    nodes: &mut Vec<ExtractedNode>,
    refs: &mut Vec<ExtractedRef>,
) {
    let mod_name = find_first_descendant_text(root, bytes, &["upper_case_qid"], 0)
        .unwrap_or_else(|| default_module_name(rel_path));
    let mod_key = push_module_node(
        nodes,
        mod_name.clone(),
        None,
        format!("module {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_clause" => {
                if let Some(m) = child.child_by_field_name("moduleName") {
                    let target = node_text(m, bytes).trim().to_owned();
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
            "value_declaration" => {
                if let Some(name) = child
                    .child_by_field_name("functionDeclarationLeft")
                    .and_then(|l| {
                        find_first_descendant_text(l, bytes, &["lower_case_identifier"], 0)
                    })
                {
                    let _ = push_simple_symbol(
                        nodes,
                        "elm",
                        src,
                        bytes,
                        child,
                        &mod_key,
                        name,
                        SymbolKind::Function,
                        true,
                    );
                }
            }
            "type_declaration" => {
                if let Some(name) = name_of(child, bytes, &["upper_case_identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "elm",
                        src,
                        bytes,
                        child,
                        &mod_key,
                        name,
                        SymbolKind::Enum,
                        false,
                    );
                }
            }
            "type_alias_declaration" => {
                if let Some(name) = name_of(child, bytes, &["upper_case_identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "elm",
                        src,
                        bytes,
                        child,
                        &mod_key,
                        name,
                        SymbolKind::Type,
                        false,
                    );
                }
            }
            _ => {}
        }
    }
}

pub(super) fn extract_elixir(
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
    walk_elixir(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_elixir(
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
        if child.kind() == "call"
            && let Some(target_node) = child.child_by_field_name("target")
        {
            let macro_name = node_text(target_node, bytes).trim();
            match macro_name {
                "defmodule" | "defprotocol" => {
                    let mod_label = first_child_of_kind(child, &["arguments"])
                        .and_then(|a| find_first_descendant_text(a, bytes, &["alias", "atom"], 0));
                    if let Some(name) = mod_label {
                        let kind = if macro_name == "defprotocol" {
                            SymbolKind::Interface
                        } else {
                            SymbolKind::Struct
                        };
                        let key = push_simple_symbol(
                            nodes, "elixir", src, bytes, child, parent_key, name, kind, false,
                        );
                        walk_elixir(child, src, bytes, &key, depth + 1, nodes, refs);
                        continue;
                    }
                }
                "def" | "defp" | "defmacro" | "defmacrop" => {
                    let fn_label = first_child_of_kind(child, &["arguments"])
                        .and_then(|a| find_first_descendant_text(a, bytes, &["identifier"], 0));
                    if let Some(name) = fn_label {
                        let _ = push_simple_symbol(
                            nodes,
                            "elixir",
                            src,
                            bytes,
                            child,
                            parent_key,
                            name,
                            SymbolKind::Function,
                            true,
                        );
                        continue;
                    }
                }
                "alias" | "import" | "require" | "use" => {
                    if let Some(target) = first_child_of_kind(child, &["arguments"])
                        .and_then(|a| find_first_descendant_text(a, bytes, &["alias"], 0))
                    {
                        refs.push(ExtractedRef {
                            from_local_key: None,
                            edge_type: EDGE_IMPORTS,
                            target,
                            exact_syntax: true,
                        });
                    }
                }
                _ => {}
            }
        }
        walk_elixir(child, src, bytes, parent_key, depth + 1, nodes, refs);
    }
}

pub(super) fn extract_erlang(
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
        format!("-module({mod_name})."),
        src.lines().count(),
        bytes.len(),
    );
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import_attribute" | "behaviour_attribute" => {
                if let Some(m) = child
                    .child_by_field_name("module")
                    .or_else(|| child.child_by_field_name("name"))
                {
                    let target = node_text(m, bytes).trim().to_owned();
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
            "fun_decl" => {
                if let Some(name) = find_first_descendant_text(child, bytes, &["atom"], 0) {
                    let _ = push_simple_symbol(
                        nodes,
                        "erlang",
                        src,
                        bytes,
                        child,
                        &mod_key,
                        name,
                        SymbolKind::Function,
                        true,
                    );
                }
            }
            "record_decl" | "type_alias" | "opaque" => {
                if let Some(name) = find_first_descendant_text(child, bytes, &["atom"], 0) {
                    let kind = if child.kind() == "record_decl" {
                        SymbolKind::Struct
                    } else {
                        SymbolKind::Type
                    };
                    let _ = push_simple_symbol(
                        nodes, "erlang", src, bytes, child, &mod_key, name, kind, false,
                    );
                }
            }
            _ => {}
        }
    }
}

pub(super) fn extract_gleam(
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
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "import" => {
                if let Some(target) = find_first_descendant_text(child, bytes, &["module"], 0) {
                    refs.push(ExtractedRef {
                        from_local_key: None,
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "function" | "external_function" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "gleam",
                        src,
                        bytes,
                        child,
                        &mod_key,
                        name,
                        SymbolKind::Function,
                        true,
                    );
                }
            }
            "type_definition" | "type_alias" => {
                if let Some(name) =
                    find_first_descendant_text(child, bytes, &["type_identifier"], 0)
                {
                    let kind = if child.kind() == "type_alias" {
                        SymbolKind::Type
                    } else {
                        SymbolKind::Enum
                    };
                    let _ = push_simple_symbol(
                        nodes, "gleam", src, bytes, child, &mod_key, name, kind, false,
                    );
                }
            }
            "constant" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let _ = push_simple_symbol(
                        nodes,
                        "gleam",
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
            _ => {}
        }
    }
}

pub(super) fn extract_scala(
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
    walk_scala(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_scala(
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
                let raw = node_text(child, bytes).trim();
                let target = raw
                    .strip_prefix("import")
                    .map(str::trim)
                    .unwrap_or("")
                    .to_owned();
                if !target.is_empty() {
                    refs.push(ExtractedRef {
                        from_local_key: None,
                        edge_type: EDGE_IMPORTS,
                        target,
                        exact_syntax: true,
                    });
                }
            }
            "class_definition" | "object_definition" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "scala",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Class,
                        false,
                    );
                    walk_scala(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "trait_definition" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "scala",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Trait,
                        false,
                    );
                    walk_scala(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "enum_definition" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let key = push_simple_symbol(
                        nodes,
                        "scala",
                        src,
                        bytes,
                        child,
                        parent_key,
                        name,
                        SymbolKind::Enum,
                        false,
                    );
                    walk_scala(child, src, bytes, &key, depth + 1, nodes, refs);
                }
            }
            "function_definition" | "function_declaration" => {
                if let Some(name) = name_of(child, bytes, &["identifier"]) {
                    let kind = if depth > 1 {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    };
                    let _ = push_simple_symbol(
                        nodes, "scala", src, bytes, child, parent_key, name, kind, true,
                    );
                }
            }
            _ => walk_scala(child, src, bytes, parent_key, depth + 1, nodes, refs),
        }
    }
}

pub(super) fn extract_nix(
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
        format!("nix {mod_name}"),
        src.lines().count(),
        bytes.len(),
    );
    walk_nix(root, src, bytes, &mod_key, 0, nodes, refs);
}

fn walk_nix(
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
        if child.kind() == "binding" {
            if let Some(attr) = child.child_by_field_name("attrpath") {
                let name = node_text(attr, bytes).trim().to_owned();
                let is_fn = child
                    .child_by_field_name("expression")
                    .is_some_and(|e| e.kind() == "function_expression");
                if name == "imports"
                    && let Some(expr) = child.child_by_field_name("expression")
                {
                    let mut icur = expr.walk();
                    for item in expr.named_children(&mut icur) {
                        let t = node_text(item, bytes).trim().to_owned();
                        if !t.is_empty() {
                            refs.push(ExtractedRef {
                                from_local_key: None,
                                edge_type: EDGE_IMPORTS,
                                target: t,
                                exact_syntax: true,
                            });
                        }
                    }
                }
                if !name.is_empty() {
                    let kind = if is_fn {
                        SymbolKind::Function
                    } else {
                        SymbolKind::Const
                    };
                    let _ = push_simple_symbol(
                        nodes, "nix", src, bytes, child, parent_key, name, kind, false,
                    );
                }
            }
        } else {
            walk_nix(child, src, bytes, parent_key, depth + 1, nodes, refs);
        }
    }
}
