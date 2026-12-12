use polybound_spec::Language;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Tree};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedImport {
    pub specifier: String,
    pub line: usize,
    pub stmt_line: usize,
    pub column: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub is_type_only: bool,
}

pub fn extract_imports(lang: Language, tree: &Tree, source: &str) -> Vec<ExtractedImport> {
    let mut out = Vec::new();
    let root = tree.root_node();
    match lang {
        Language::TypeScript | Language::JavaScript => {
            extract_js_ts(root, source.as_bytes(), &mut out);
        }
        Language::Python => {
            extract_python(root, source.as_bytes(), &mut out);
        }
        Language::Go => {
            extract_go(root, source.as_bytes(), &mut out);
        }
        Language::Rust => {
            extract_rust(root, source.as_bytes(), &mut out);
        }
    }
    out
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn unquote(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 {
        let first = trimmed.as_bytes()[0];
        let last = trimmed.as_bytes()[trimmed.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return trimmed[1..trimmed.len() - 1].to_string();
        }
    }
    trimmed.to_string()
}

fn pos_and_span(node: Node<'_>) -> (usize, usize, usize, usize) {
    let p = node.start_position();
    (p.row + 1, p.column + 1, node.start_byte(), node.end_byte())
}

// =========================================================================
// TypeScript / TSX / JavaScript / JSX
// =========================================================================

fn extract_js_ts(node: Node<'_>, src: &[u8], out: &mut Vec<ExtractedImport>) {
    match node.kind() {
        "import_statement" => {
            if let Some(source_node) = node.child_by_field_name("source") {
                let raw = unquote(node_text(source_node, src));
                let is_type_only = is_ts_type_only_import(node, src);
                let stmt_line = node.start_position().row + 1;
                let (line, column, byte_start, byte_end) = pos_and_span(source_node);
                if !raw.is_empty() {
                    out.push(ExtractedImport {
                        specifier: raw,
                        line,
                        stmt_line,
                        column,
                        byte_start,
                        byte_end,
                        is_type_only,
                    });
                }
            }
            return;
        }
        "export_statement" => {
            if let Some(source_node) = node.child_by_field_name("source") {
                let raw = unquote(node_text(source_node, src));
                let is_type_only = is_ts_type_only_import(node, src);
                let stmt_line = node.start_position().row + 1;
                let (line, column, byte_start, byte_end) = pos_and_span(source_node);
                if !raw.is_empty() {
                    out.push(ExtractedImport {
                        specifier: raw,
                        line,
                        stmt_line,
                        column,
                        byte_start,
                        byte_end,
                        is_type_only,
                    });
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function") {
                let fn_kind = func.kind();
                let fn_name = node_text(func, src);
                if fn_kind == "import" || fn_name == "require" {
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let stmt_line = node.start_position().row + 1;
                        let mut cursor = args.walk();
                        for child in args.named_children(&mut cursor) {
                            if child.kind() == "string" || child.kind() == "template_string" {
                                let raw = unquote(node_text(child, src));
                                if !raw.is_empty() && !raw.contains("${") {
                                    let (line, column, byte_start, byte_end) = pos_and_span(child);
                                    out.push(ExtractedImport {
                                        specifier: raw,
                                        line,
                                        stmt_line,
                                        column,
                                        byte_start,
                                        byte_end,
                                        is_type_only: false,
                                    });
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_js_ts(child, src, out);
    }
}

fn is_ts_type_only_import(stmt: Node<'_>, src: &[u8]) -> bool {
    let mut cursor = stmt.walk();
    for child in stmt.children(&mut cursor) {
        if child.kind() == "type" && node_text(child, src) == "type" {
            return true;
        }
    }
    false
}

// =========================================================================
// Python
// =========================================================================

fn extract_python(node: Node<'_>, src: &[u8], out: &mut Vec<ExtractedImport>) {
    match node.kind() {
        "import_statement" => {
            let stmt_line = node.start_position().row + 1;
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let target = match child.kind() {
                    "dotted_name" => Some(child),
                    "aliased_import" => child.child_by_field_name("name"),
                    _ => None,
                };
                if let Some(n) = target {
                    let spec = node_text(n, src).trim().to_string();
                    if !spec.is_empty() {
                        let (line, column, byte_start, byte_end) = pos_and_span(n);
                        out.push(ExtractedImport {
                            specifier: spec,
                            line,
                            stmt_line,
                            column,
                            byte_start,
                            byte_end,
                            is_type_only: false,
                        });
                    }
                }
            }
            return;
        }
        "import_from_statement" => {
            let stmt_line = node.start_position().row + 1;
            let module_part = node
                .child_by_field_name("module_name")
                .map(|m| node_text(m, src).trim().to_string())
                .unwrap_or_default();

            let (line, column, byte_start, byte_end) = node
                .child_by_field_name("module_name")
                .map(pos_and_span)
                .unwrap_or_else(|| pos_and_span(node));

            // Collect imported names to allow resolving `from pkg import submod`
            let mut imported_names = Vec::new();
            let mut cursor = node.walk();
            for child in node.children_by_field_name("name", &mut cursor) {
                let name = match child.kind() {
                    "dotted_name" => node_text(child, src).trim(),
                    "aliased_import" => child
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or(""),
                    _ => "",
                };
                if !name.is_empty() {
                    imported_names.push(name.to_string());
                }
            }

            if !module_part.is_empty() {
                if module_part.ends_with('.') && !imported_names.is_empty() {
                    // Relative import like `from . import foo, bar`
                    for name in imported_names {
                        out.push(ExtractedImport {
                            specifier: format!("{module_part}{name}"),
                            line,
                            stmt_line,
                            column,
                            byte_start,
                            byte_end,
                            is_type_only: false,
                        });
                    }
                } else {
                    out.push(ExtractedImport {
                        specifier: module_part.clone(),
                        line,
                        stmt_line,
                        column,
                        byte_start,
                        byte_end,
                        is_type_only: false,
                    });
                }
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_python(child, src, out);
    }
}

// =========================================================================
// Go
// =========================================================================

fn extract_go(node: Node<'_>, src: &[u8], out: &mut Vec<ExtractedImport>) {
    if node.kind() == "import_spec" {
        if let Some(path_node) = node.child_by_field_name("path") {
            let spec = unquote(node_text(path_node, src));
            if !spec.is_empty() {
                let stmt_line = node.start_position().row + 1;
                let (line, column, byte_start, byte_end) = pos_and_span(path_node);
                out.push(ExtractedImport {
                    specifier: spec,
                    line,
                    stmt_line,
                    column,
                    byte_start,
                    byte_end,
                    is_type_only: false,
                });
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_go(child, src, out);
    }
}

// =========================================================================
// Rust
// =========================================================================

fn extract_rust(node: Node<'_>, src: &[u8], out: &mut Vec<ExtractedImport>) {
    match node.kind() {
        "use_declaration" => {
            if let Some(arg) = node.child_by_field_name("argument") {
                let mut paths = Vec::new();
                collect_rust_use_paths(arg, src, "", &mut paths);
                let stmt_line = node.start_position().row + 1;
                let (line, column, byte_start, byte_end) = pos_and_span(arg);
                for p in paths {
                    let clean = p.trim_start_matches("::").to_string();
                    if !clean.is_empty() {
                        out.push(ExtractedImport {
                            specifier: clean,
                            line,
                            stmt_line,
                            column,
                            byte_start,
                            byte_end,
                            is_type_only: false,
                        });
                    }
                }
            }
            return;
        }
        "mod_item" => {
            // External file module declaration: `mod foo;` (no declaration_list body)
            if node.child_by_field_name("body").is_none() {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim();
                    if !name.is_empty() {
                        let stmt_line = node.start_position().row + 1;
                        let (line, column, byte_start, byte_end) = pos_and_span(name_node);
                        out.push(ExtractedImport {
                            specifier: format!("mod::{name}"),
                            line,
                            stmt_line,
                            column,
                            byte_start,
                            byte_end,
                            is_type_only: false,
                        });
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_rust(child, src, out);
    }
}

fn collect_rust_use_paths(node: Node<'_>, src: &[u8], prefix: &str, out: &mut Vec<String>) {
    let join = |p: &str, seg: &str| -> String {
        if p.is_empty() {
            seg.to_string()
        } else if seg == "self" || seg.is_empty() {
            p.to_string()
        } else {
            format!("{p}::{seg}")
        }
    };

    match node.kind() {
        "identifier" | "crate" | "super" | "self" => {
            out.push(join(prefix, node_text(node, src).trim()));
        }
        "scoped_identifier" => {
            let full = node_text(node, src).replace(' ', "");
            out.push(join(prefix, &full));
        }
        "use_as_clause" => {
            if let Some(path) = node.child_by_field_name("path") {
                collect_rust_use_paths(path, src, prefix, out);
            }
        }
        "use_wildcard" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_rust_use_paths(child, src, prefix, out);
            }
        }
        "scoped_use_list" => {
            let new_prefix = node
                .child_by_field_name("path")
                .map(|p| join(prefix, &node_text(p, src).replace(' ', "")))
                .unwrap_or_else(|| prefix.to_string());
            if let Some(list) = node.child_by_field_name("list") {
                collect_rust_use_paths(list, src, &new_prefix, out);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_rust_use_paths(child, src, prefix, out);
            }
        }
        _ => {
            let text = node_text(node, src).trim();
            if !text.is_empty() {
                out.push(join(prefix, text));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_source;

    #[test]
    fn extracts_ts_imports_and_type_only() {
        let code = r#"
import { Order } from './order';
import type { Repo } from '@acme/infra/repo';
export { foo } from '../shared';
const bar = require('./legacy');
"#;
        let (tree, _) = parse_source(Language::TypeScript, false, code).unwrap();
        let imports = extract_imports(Language::TypeScript, &tree, code);
        assert_eq!(imports.len(), 4);
        assert_eq!(imports[0].specifier, "./order");
        assert!(!imports[0].is_type_only);
        assert_eq!(imports[1].specifier, "@acme/infra/repo");
        assert!(imports[1].is_type_only);
        assert_eq!(imports[2].specifier, "../shared");
        assert_eq!(imports[3].specifier, "./legacy");
    }

    #[test]
    fn extracts_python_imports() {
        let code = r#"
import os, services.auth.tokens as tok
from services.auth._internal.cache import raw_get
from ..domain import Order
"#;
        let (tree, _) = parse_source(Language::Python, false, code).unwrap();
        let imports = extract_imports(Language::Python, &tree, code);
        let specs: Vec<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specs.contains(&"services.auth.tokens"));
        assert!(specs.contains(&"services.auth._internal.cache"));
        assert!(specs.contains(&"..domain"));
    }

    #[test]
    fn extracts_go_imports() {
        let code = r#"
package payments
import (
    "fmt"
    orders "github.com/acme/repo/services/orders"
)
"#;
        let (tree, _) = parse_source(Language::Go, false, code).unwrap();
        let imports = extract_imports(Language::Go, &tree, code);
        let specs: Vec<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert_eq!(specs, vec!["fmt", "github.com/acme/repo/services/orders"]);
    }

    #[test]
    fn extracts_rust_uses_and_mods() {
        let code = r#"
mod helpers;
use crate::domain::{Order, ports::Repo};
use polybound_spec::PolyboundSpec;
"#;
        let (tree, _) = parse_source(Language::Rust, false, code).unwrap();
        let imports = extract_imports(Language::Rust, &tree, code);
        let specs: Vec<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specs.contains(&"mod::helpers"));
        assert!(specs.contains(&"crate::domain::Order"));
        assert!(specs.contains(&"crate::domain::ports::Repo"));
        assert!(specs.contains(&"polybound_spec::PolyboundSpec"));
    }
}
