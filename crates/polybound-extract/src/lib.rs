pub mod ast_rules;
pub mod imports;
pub mod resolver;
pub mod suppressions;

use std::path::Path;

use anyhow::{anyhow, Result};
use polybound_spec::{Language, Violation};
use serde::{Deserialize, Serialize};
use tree_sitter::{Language as TsLanguage, Parser, Tree};

pub use ast_rules::CompiledAstEngine;
pub use imports::ExtractedImport;
pub use resolver::WorkspaceManifest;
pub use suppressions::{FileSuppressions, SuppressionDirective};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAnalysis {
    pub imports: Vec<ExtractedImport>,
    pub ast_violations: Vec<Violation>,
    pub suppressions: FileSuppressions,
    pub suppressed_ast_count: usize,
}

pub fn ts_language_for(lang: Language, is_tsx: bool) -> TsLanguage {
    match lang {
        Language::TypeScript => {
            if is_tsx {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            }
        }
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
    }
}

pub fn is_tsx_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("tsx"))
        .unwrap_or(false)
}

pub fn parse_source(lang: Language, is_tsx: bool, source: &str) -> Result<(Tree, TsLanguage)> {
    let ts_lang = ts_language_for(lang, is_tsx);
    let mut parser = Parser::new();
    parser.set_language(&ts_lang).map_err(|e| {
        anyhow!(
            "failed to initialize tree-sitter grammar for {}: {e}",
            lang.as_str()
        )
    })?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| anyhow!("tree-sitter failed to parse source for {}", lang.as_str()))?;
    Ok((tree, ts_lang))
}

/// Single-pass file analysis: parses CST once and runs import extraction, inline suppression
/// scanning, and inline AST rules.
pub fn analyze_file(
    rel_path: &str,
    lang: Language,
    element: Option<&str>,
    source: &str,
    ast_engine: &CompiledAstEngine,
) -> Result<FileAnalysis> {
    let is_tsx = is_tsx_path(rel_path);
    let (tree, ts_lang) = parse_source(lang, is_tsx, source)?;
    let imports = imports::extract_imports(lang, &tree, source);
    let suppressions = suppressions::extract_suppressions(rel_path, lang, element, &tree, source);
    let raw_ast = ast_engine.evaluate_tree(rel_path, lang, element, source, &tree, &ts_lang);

    let mut ast_violations = Vec::with_capacity(raw_ast.len());
    let mut suppressed_ast_count = 0usize;
    for v in raw_ast {
        if let Some(line) = v.line {
            if suppressions.is_suppressed(&v.rule, &[line]) {
                suppressed_ast_count += 1;
                continue;
            }
        }
        ast_violations.push(v);
    }

    Ok(FileAnalysis {
        imports,
        ast_violations,
        suppressions,
        suppressed_ast_count,
    })
}
