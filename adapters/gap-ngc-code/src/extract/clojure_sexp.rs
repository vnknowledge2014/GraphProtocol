//! Pure-Rust S-expression AST extractor for Clojure (`.clj`, `.cljs`, `.cljc`) (`KGR-001`, `ARC-003`).
//!
//! Avoids pulling duplicate `tree-sitter` runtime versions or C code by parsing balanced
//! Clojure forms directly in safe Rust with bounded recursion depth (`MAX_AST_RECURSION_DEPTH`).

use std::collections::BTreeSet;

use super::{ExtractedFileGraph, ExtractedNode, ExtractedRef, default_module_name, slugify};
use crate::model::{
    EDGE_IMPORTS, Language, MAX_AST_RECURSION_DEPTH, NODE_MODULE, NODE_SYMBOL, NODE_TEST,
    SymbolKind,
};

#[derive(Debug, Clone)]
enum Sexp {
    Symbol {
        text: String,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
    Keyword {
        text: String,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
    StringLit {
        text: String,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
    List {
        items: Vec<Sexp>,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
    Vector {
        items: Vec<Sexp>,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
    Map {
        items: Vec<Sexp>,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
    },
}

impl Sexp {
    fn span(&self) -> (usize, usize, usize, usize) {
        match self {
            Self::Symbol {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            }
            | Self::Keyword {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            }
            | Self::StringLit {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            }
            | Self::List {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            }
            | Self::Vector {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            }
            | Self::Map {
                start_line,
                end_line,
                start_byte,
                end_byte,
                ..
            } => (*start_line, *end_line, *start_byte, *end_byte),
        }
    }

    fn as_symbol(&self) -> Option<&str> {
        match self {
            Self::Symbol { text, .. } => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_keyword(&self) -> Option<&str> {
        match self {
            Self::Keyword { text, .. } => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_items(&self) -> Option<&[Sexp]> {
        match self {
            Self::List { items, .. } | Self::Vector { items, .. } => Some(items.as_slice()),
            _ => None,
        }
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    diagnostics: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            diagnostics: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == b',' {
                let _ = self.advance_byte();
            } else if b == b';' {
                while let Some(c) = self.advance_byte() {
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_all(&mut self) -> Vec<Sexp> {
        let mut forms = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek().is_none() {
                break;
            }
            if let Some(form) = self.parse_form(0) {
                forms.push(form);
            } else {
                let _ = self.advance_byte();
            }
        }
        forms
    }

    fn parse_form(&mut self, depth: usize) -> Option<Sexp> {
        if depth > MAX_AST_RECURSION_DEPTH {
            if self.diagnostics.len() < 16 {
                self.diagnostics.push(format!(
                    "nesting depth exceeds limit {MAX_AST_RECURSION_DEPTH} at line {}",
                    self.line
                ));
            }
            return None;
        }
        self.skip_ws_and_comments();
        let b = self.peek()?;

        // Reader macros: quote, deref, syntax-quote, unquote, metadata, discard.
        match b {
            b'\'' | b'`' | b'@' | b'~' | b'^' => {
                let _ = self.advance_byte();
                if b == b'~' && self.peek() == Some(b'@') {
                    let _ = self.advance_byte();
                }
                if b == b'^' {
                    let _ = self.parse_form(depth + 1);
                    return self.parse_form(depth + 1);
                }
                self.parse_form(depth + 1)
            }
            b'#' => {
                let _ = self.advance_byte();
                match self.peek() {
                    Some(b'_') => {
                        let _ = self.advance_byte();
                        let _ = self.parse_form(depth + 1);
                        self.parse_form(depth + 1)
                    }
                    Some(b'{') => self.parse_delimited(b'{', b'}', depth + 1, "set"),
                    Some(b'(') => self.parse_delimited(b'(', b')', depth + 1, "anon-fn"),
                    Some(b'"') => self.parse_string(),
                    Some(b'\'') | Some(b'?') => {
                        let _ = self.advance_byte();
                        self.parse_form(depth + 1)
                    }
                    _ => self.parse_atom(),
                }
            }
            b'(' => self.parse_delimited(b'(', b')', depth + 1, "list"),
            b'[' => self.parse_delimited(b'[', b']', depth + 1, "vector"),
            b'{' => self.parse_delimited(b'{', b'}', depth + 1, "map"),
            b')' | b']' | b'}' => {
                if self.diagnostics.len() < 16 {
                    self.diagnostics.push(format!(
                        "unexpected closing delimiter `{}` at line {}",
                        b as char, self.line
                    ));
                }
                None
            }
            b'"' => self.parse_string(),
            b'\\' => self.parse_char_literal(),
            _ => self.parse_atom(),
        }
    }

    fn parse_delimited(&mut self, open: u8, close: u8, depth: usize, kind: &str) -> Option<Sexp> {
        let start_byte = self.pos;
        let start_line = self.line;
        if self.advance_byte() != Some(open) {
            return None;
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            match self.peek() {
                None => {
                    if self.diagnostics.len() < 16 {
                        self.diagnostics
                            .push(format!("unclosed {kind} starting at line {start_line}"));
                    }
                    break;
                }
                Some(b) if b == close => {
                    let _ = self.advance_byte();
                    break;
                }
                Some(b')' | b']' | b'}') => {
                    if self.diagnostics.len() < 16 {
                        self.diagnostics.push(format!(
                            "mismatched delimiter in {kind} at line {}",
                            self.line
                        ));
                    }
                    let _ = self.advance_byte();
                    break;
                }
                Some(_) => {
                    if let Some(child) = self.parse_form(depth) {
                        items.push(child);
                    } else {
                        break;
                    }
                }
            }
        }
        let end_byte = self.pos;
        let end_line = self.line;
        Some(match open {
            b'(' => Sexp::List {
                items,
                start_byte,
                end_byte,
                start_line,
                end_line,
            },
            b'[' => Sexp::Vector {
                items,
                start_byte,
                end_byte,
                start_line,
                end_line,
            },
            _ => Sexp::Map {
                items,
                start_byte,
                end_byte,
                start_line,
                end_line,
            },
        })
    }

    fn parse_string(&mut self) -> Option<Sexp> {
        let start_byte = self.pos;
        let start_line = self.line;
        if self.advance_byte() != Some(b'"') {
            return None;
        }
        let mut closed = false;
        while let Some(b) = self.advance_byte() {
            if b == b'\\' {
                let _ = self.advance_byte();
            } else if b == b'"' {
                closed = true;
                break;
            }
        }
        if !closed && self.diagnostics.len() < 16 {
            self.diagnostics
                .push(format!("unterminated string literal at line {start_line}"));
        }
        let end_byte = self.pos;
        let end_line = self.line;
        let inner_start = (start_byte + 1).min(end_byte);
        let inner_end = if closed {
            end_byte.saturating_sub(1)
        } else {
            end_byte
        };
        let text = self
            .src
            .get(inner_start..inner_end)
            .unwrap_or("")
            .to_owned();
        Some(Sexp::StringLit {
            text,
            start_byte,
            end_byte,
            start_line,
            end_line,
        })
    }

    fn parse_char_literal(&mut self) -> Option<Sexp> {
        let start_byte = self.pos;
        let start_line = self.line;
        let _ = self.advance_byte();
        if let Some(first) = self.advance_byte()
            && first.is_ascii_alphabetic()
        {
            while let Some(b) = self.peek() {
                if is_atom_delim(b) {
                    break;
                }
                let _ = self.advance_byte();
            }
        }
        let end_byte = self.pos;
        let text = self.src.get(start_byte..end_byte).unwrap_or("").to_owned();
        Some(Sexp::Symbol {
            text,
            start_byte,
            end_byte,
            start_line,
            end_line: self.line,
        })
    }

    fn parse_atom(&mut self) -> Option<Sexp> {
        let start_byte = self.pos;
        let start_line = self.line;
        while let Some(b) = self.peek() {
            if is_atom_delim(b) {
                break;
            }
            let _ = self.advance_byte();
        }
        let end_byte = self.pos;
        if end_byte == start_byte {
            return None;
        }
        let text = self.src.get(start_byte..end_byte).unwrap_or("").to_owned();
        if text.starts_with(':') {
            Some(Sexp::Keyword {
                text,
                start_byte,
                end_byte,
                start_line,
                end_line: self.line,
            })
        } else {
            Some(Sexp::Symbol {
                text,
                start_byte,
                end_byte,
                start_line,
                end_line: self.line,
            })
        }
    }
}

fn is_atom_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b';'
        )
}

fn collect_calls(forms: &[Sexp], depth: usize, seen: &mut BTreeSet<String>) {
    if depth > MAX_AST_RECURSION_DEPTH {
        return;
    }
    for form in forms {
        match form {
            Sexp::List { items, .. } => {
                if let Some(head) = items.first().and_then(Sexp::as_symbol) {
                    if !matches!(
                        head,
                        "let"
                            | "fn"
                            | "if"
                            | "do"
                            | "when"
                            | "cond"
                            | "loop"
                            | "recur"
                            | "try"
                            | "catch"
                            | "finally"
                            | "quote"
                            | "def"
                            | "defn"
                            | "defn-"
                    ) {
                        seen.insert(head.to_owned());
                    }
                    collect_calls(&items[1..], depth + 1, seen);
                } else {
                    collect_calls(items, depth + 1, seen);
                }
            }
            Sexp::Vector { items, .. } | Sexp::Map { items, .. } => {
                collect_calls(items, depth + 1, seen);
            }
            _ => {}
        }
    }
}

fn collect_ns_imports(clause: &Sexp, refs: &mut Vec<ExtractedRef>) {
    let Some(items) = clause.as_items() else {
        return;
    };
    let Some(kw) = items.first().and_then(Sexp::as_keyword) else {
        return;
    };
    if !matches!(kw, ":require" | ":require-macros" | ":use" | ":import") {
        return;
    }
    for arg in &items[1..] {
        let target = match arg {
            Sexp::Symbol { text, .. } => Some(text.clone()),
            Sexp::List { items: sub, .. } | Sexp::Vector { items: sub, .. } => {
                sub.first().and_then(Sexp::as_symbol).map(str::to_owned)
            }
            _ => None,
        };
        if let Some(t) = target
            && !t.is_empty()
        {
            refs.push(ExtractedRef {
                from_local_key: None,
                edge_type: EDGE_IMPORTS,
                target: t,
                exact_syntax: true,
            });
        }
    }
}

/// Extracts Clojure namespaces, definitions, tests, imports, and S-expression call sites.
pub(crate) fn extract_clojure(rel_path: &str, src: &str) -> Result<ExtractedFileGraph, String> {
    let mut parser = Parser::new(src);
    let forms = parser.parse_all();
    let total_lines = src.lines().count().max(1);
    let total_bytes = src.len();
    let mut nodes = Vec::new();
    let mut refs = Vec::new();
    let mut module_name = default_module_name(rel_path);
    let mut module_key: Option<String> = None;

    for form in &forms {
        let Sexp::List { items, .. } = form else {
            continue;
        };
        let Some(head) = items.first().and_then(Sexp::as_symbol) else {
            continue;
        };
        if head == "ns"
            && let Some(ns_name) = items.get(1).and_then(Sexp::as_symbol)
        {
            module_name = ns_name.to_owned();
            let key = format!("mod:{module_name}");
            let (sl, el, sb, eb) = form.span();
            nodes.push(ExtractedNode {
                local_key: key.clone(),
                node_type: NODE_MODULE,
                label: module_name.clone(),
                symbol_kind: None,
                doc_kind: None,
                parent_local_key: None,
                signature: format!("(ns {module_name})"),
                doc_comment: items.get(2).and_then(|x| match x {
                    Sexp::StringLit { text, .. } => Some(text.clone()),
                    _ => None,
                }),
                start_line: sl,
                end_line: el,
                start_byte: sb,
                end_byte: eb,
                signature_hash: String::new(),
                body_hash: String::new(),
                calls: Vec::new(),
                implements: Vec::new(),
                extends: Vec::new(),
            });
            module_key = Some(key);
            for clause in &items[2..] {
                collect_ns_imports(clause, &mut refs);
            }
            continue;
        }

        let (node_type, symbol_kind) = match head {
            "defn" | "defn-" | "defmacro" | "defmulti" | "defmethod" | "definline" => {
                (NODE_SYMBOL, Some(SymbolKind::Function))
            }
            "deftest" => (NODE_TEST, Some(SymbolKind::Function)),
            "defprotocol" => (NODE_SYMBOL, Some(SymbolKind::Interface)),
            "defrecord" | "deftype" => (NODE_SYMBOL, Some(SymbolKind::Struct)),
            "def" | "defonce" => (NODE_SYMBOL, Some(SymbolKind::Const)),
            _ => continue,
        };

        let Some(name) = items.get(1).and_then(Sexp::as_symbol) else {
            continue;
        };
        let (sl, el, sb, eb) = form.span();
        let mut call_set = BTreeSet::new();
        if items.len() > 2 {
            collect_calls(&items[2..], 0, &mut call_set);
        }
        let doc_comment = items.get(2).and_then(|x| match x {
            Sexp::StringLit { text, .. } => Some(text.clone()),
            _ => None,
        });
        let kind_slug = symbol_kind.map_or("node", SymbolKind::as_str);
        let key_prefix = if node_type == NODE_TEST {
            "test"
        } else {
            "sym"
        };
        nodes.push(ExtractedNode {
            local_key: format!("{key_prefix}:{kind_slug}:{sl}:{}", slugify(name)),
            node_type,
            label: name.to_owned(),
            symbol_kind,
            doc_kind: None,
            parent_local_key: module_key.clone(),
            signature: format!("({head} {name})"),
            doc_comment,
            start_line: sl,
            end_line: el,
            start_byte: sb,
            end_byte: eb,
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: call_set.into_iter().collect(),
            implements: Vec::new(),
            extends: Vec::new(),
        });
    }

    if module_key.is_none() {
        nodes.insert(
            0,
            ExtractedNode {
                local_key: format!("mod:{module_name}"),
                node_type: NODE_MODULE,
                label: module_name.clone(),
                symbol_kind: None,
                doc_kind: None,
                parent_local_key: None,
                signature: format!("module {module_name}"),
                doc_comment: None,
                start_line: 1,
                end_line: total_lines,
                start_byte: 0,
                end_byte: total_bytes,
                signature_hash: String::new(),
                body_hash: String::new(),
                calls: Vec::new(),
                implements: Vec::new(),
                extends: Vec::new(),
            },
        );
    }

    let has_syntax_errors = !parser.diagnostics.is_empty();
    Ok(ExtractedFileGraph {
        rel_path: rel_path.to_owned(),
        language: Language::Clojure,
        grammar_version: Language::Clojure.grammar_version(),
        nodes,
        refs,
        has_syntax_errors,
        diagnostics: parser.diagnostics,
        imports_hash: String::new(),
    })
}
