use std::collections::HashMap;

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use polybound_spec::{AstRuleSpec, Language, PolyboundSpec, Severity, Violation, ViolationKind};
use regex::Regex;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Language as TsLanguage, Node, Query, QueryCursor, Tree};

use crate::{parse_source, ts_language_for};

const SINGLE_PREFIX: &str = "__PB_META_";
const MULTI_PREFIX: &str = "__PB_MULTI_";
const META_SUFFIX: &str = "__";

struct CompiledPattern {
    lang: Language,
    source: String,
    tree: Tree,
    root_byte_range: (usize, usize),
    root_kind: String,
}

struct CompiledAstRule {
    spec: AstRuleSpec,
    paths: Option<GlobSet>,
    not_paths: Option<GlobSet>,
    where_regexes: Vec<(String, Regex)>,
    not_where_regexes: Vec<(String, Regex)>,
    /// Pre-compiled structural patterns keyed by language.
    patterns: HashMap<Language, CompiledPattern>,
    /// Raw query strings keyed by language (compiled with exact TsLanguage including TSX).
    raw_queries: HashMap<Language, String>,
}

pub struct CompiledAstEngine {
    rules: Vec<CompiledAstRule>,
}

impl CompiledAstEngine {
    pub fn compile(spec: &PolyboundSpec) -> Result<Self> {
        let mut rules = Vec::with_capacity(spec.ast_rules.len());
        for rule in &spec.ast_rules {
            if !rule.severity.is_enabled() {
                continue;
            }
            rules.push(compile_rule(rule, &spec.languages)?);
        }
        Ok(Self { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn evaluate_tree(
        &self,
        rel_path: &str,
        lang: Language,
        element: Option<&str>,
        source: &str,
        tree: &Tree,
        ts_lang: &TsLanguage,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();

        for rule in &self.rules {
            if !rule_applies(rule, rel_path, lang, element) {
                continue;
            }

            // 1. Evaluate structural metavariable pattern if present
            if let Some(pat) = rule.patterns.get(&lang) {
                let mut matches = Vec::new();
                collect_pattern_matches(pat, tree.root_node(), source.as_bytes(), &mut matches);
                for (node, captures) in matches {
                    if passes_context_predicates(rule, node, &captures) {
                        violations.push(build_violation(rule, rel_path, element, node));
                    }
                }
            }

            // 2. Evaluate raw Tree-sitter S-expression query if present
            if let Some(query_str) = rule.raw_queries.get(&lang) {
                if let Ok(query) = Query::new(ts_lang, query_str) {
                    let capture_names = query.capture_names();
                    let mut cursor = QueryCursor::new();
                    let mut matches = cursor.matches(&query, tree.root_node(), source.as_bytes());
                    while let Some(m) = matches.next() {
                        if m.captures.is_empty() {
                            continue;
                        }
                        let primary_node = m.captures[0].node;
                        let mut captures: HashMap<String, String> = HashMap::new();
                        for cap in m.captures {
                            let name = capture_names[cap.index as usize].to_string();
                            let text = cap
                                .node
                                .utf8_text(source.as_bytes())
                                .unwrap_or("")
                                .to_string();
                            captures.insert(name, text);
                        }
                        if passes_context_predicates(rule, primary_node, &captures) {
                            violations.push(build_violation(rule, rel_path, element, primary_node));
                        }
                    }
                }
            }
        }

        violations
    }
}

fn compile_rule(spec: &AstRuleSpec, default_langs: &[Language]) -> Result<CompiledAstRule> {
    let target_langs: Vec<Language> = if spec.languages.is_empty() {
        if !spec.queries.is_empty() {
            spec.queries.keys().copied().collect()
        } else {
            default_langs.to_vec()
        }
    } else {
        spec.languages.clone()
    };

    let paths = build_optional_globset(&spec.paths, &spec.id)?;
    let not_paths = build_optional_globset(&spec.not_paths, &spec.id)?;

    let mut where_regexes = Vec::new();
    for (k, v) in &spec.where_clauses {
        where_regexes.push((k.clone(), Regex::new(v)?));
    }
    let mut not_where_regexes = Vec::new();
    for (k, v) in &spec.not_where {
        not_where_regexes.push((k.clone(), Regex::new(v)?));
    }

    let mut patterns = HashMap::new();
    if let Some(pat_str) = &spec.pattern {
        for &lang in &target_langs {
            let compiled = compile_pattern(lang, pat_str).with_context(|| {
                format!(
                    "failed to compile AST pattern for rule '{}' ({})",
                    spec.id,
                    lang.as_str()
                )
            })?;
            patterns.insert(lang, compiled);
        }
    }

    let mut raw_queries = HashMap::new();
    if let Some(q) = &spec.query {
        for &lang in &target_langs {
            // Validate S-expression query upfront
            let ts_lang = ts_language_for(lang, false);
            Query::new(&ts_lang, q).with_context(|| {
                format!(
                    "invalid tree-sitter query in astRule '{}' for {}",
                    spec.id,
                    lang.as_str()
                )
            })?;
            raw_queries.insert(lang, q.clone());
        }
    }
    for (&lang, q) in &spec.queries {
        let ts_lang = ts_language_for(lang, false);
        Query::new(&ts_lang, q).with_context(|| {
            format!(
                "invalid tree-sitter query in astRule '{}' for {}",
                spec.id,
                lang.as_str()
            )
        })?;
        raw_queries.insert(lang, q.clone());
    }

    Ok(CompiledAstRule {
        spec: spec.clone(),
        paths,
        not_paths,
        where_regexes,
        not_where_regexes,
        patterns,
        raw_queries,
    })
}

fn build_optional_globset(globs: &[String], rule_id: &str) -> Result<Option<GlobSet>> {
    if globs.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for g in globs {
        builder.add(
            Glob::new(g).with_context(|| format!("invalid glob '{g}' in astRule '{rule_id}'"))?,
        );
    }
    Ok(Some(builder.build()?))
}

fn rule_applies(
    rule: &CompiledAstRule,
    rel_path: &str,
    lang: Language,
    element: Option<&str>,
) -> bool {
    if !rule.spec.languages.is_empty() && !rule.spec.languages.contains(&lang) {
        return false;
    }
    if !rule.spec.elements.is_empty() {
        match element {
            Some(e) if rule.spec.elements.iter().any(|allowed| allowed == e) => {}
            _ => return false,
        }
    }
    if let Some(paths) = &rule.paths {
        if !paths.is_match(rel_path) {
            return false;
        }
    }
    if let Some(not_paths) = &rule.not_paths {
        if not_paths.is_match(rel_path) {
            return false;
        }
    }
    true
}

fn passes_context_predicates(
    rule: &CompiledAstRule,
    node: Node<'_>,
    captures: &HashMap<String, String>,
) -> bool {
    // `inside`: at least one ancestor must match one of the specified AST node kinds
    if !rule.spec.inside.is_empty() {
        let mut found = false;
        let mut cur = node.parent();
        while let Some(p) = cur {
            if rule.spec.inside.iter().any(|k| k == p.kind()) {
                found = true;
                break;
            }
            cur = p.parent();
        }
        if !found {
            return false;
        }
    }

    // `notInside`: no ancestor (nor self) may match any forbidden AST node kind
    if !rule.spec.not_inside.is_empty() {
        let mut cur = Some(node);
        while let Some(p) = cur {
            if rule.spec.not_inside.iter().any(|k| k == p.kind()) {
                return false;
            }
            cur = p.parent();
        }
    }

    // `where`: capture text must match regex
    for (cap_name, re) in &rule.where_regexes {
        match captures.get(cap_name) {
            Some(val) if re.is_match(val) => {}
            _ => return false,
        }
    }

    // `notWhere`: capture text must NOT match regex
    for (cap_name, re) in &rule.not_where_regexes {
        if let Some(val) = captures.get(cap_name) {
            if re.is_match(val) {
                return false;
            }
        }
    }

    true
}

fn build_violation(
    rule: &CompiledAstRule,
    rel_path: &str,
    element: Option<&str>,
    node: Node<'_>,
) -> Violation {
    let pos = node.start_position();
    Violation {
        rule: format!("ast/{}", rule.spec.id),
        kind: ViolationKind::AstRule,
        severity: if matches!(rule.spec.severity, Severity::Off) {
            Severity::Error
        } else {
            rule.spec.severity
        },
        file: rel_path.to_string(),
        line: Some(pos.row + 1),
        column: Some(pos.column + 1),
        from_element: element.map(ToString::to_string),
        to_element: None,
        import_specifier: None,
        target_file: None,
        message: rule.spec.message.clone(),
        remediation: rule.spec.remediation.clone(),
        adr: rule.spec.adr.clone(),
    }
}

// =========================================================================
// Structural Metavariable Pattern Engine ($VAR and $$$ARGS)
// =========================================================================

fn rewrite_metavars(pattern: &str) -> String {
    let multi_re = Regex::new(r"\$\$\$([A-Z0-9_]+)?").unwrap();
    let single_re = Regex::new(r"\$([A-Z0-9_]+)").unwrap();

    let step1 = multi_re.replace_all(pattern, |caps: &regex::Captures<'_>| {
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("_");
        format!("{MULTI_PREFIX}{name}{META_SUFFIX}")
    });
    single_re
        .replace_all(&step1, |caps: &regex::Captures<'_>| {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("_");
            format!("{SINGLE_PREFIX}{name}{META_SUFFIX}")
        })
        .into_owned()
}

fn compile_pattern(lang: Language, raw_pattern: &str) -> Result<CompiledPattern> {
    let rewritten = rewrite_metavars(raw_pattern.trim());

    // Try direct parse first; for Go and Rust expressions, fall back to a function-body wrapper.
    let candidates: Vec<String> = match lang {
        Language::Rust => vec![
            rewritten.clone(),
            format!("fn __pb_wrap__() {{ {rewritten}; }}"),
            format!("fn __pb_wrap__() {{ {rewritten} }}"),
        ],
        Language::Go => vec![
            rewritten.clone(),
            format!("package __pb\nfunc __pb_wrap__() {{ {rewritten} }}"),
        ],
        _ => vec![rewritten.clone()],
    };

    let mut chosen: Option<(String, Tree)> = None;
    for candidate in candidates {
        let (tree, _) = parse_source(lang, false, &candidate)?;
        if !tree.root_node().has_error() {
            chosen = Some((candidate, tree));
            break;
        }
    }

    let (source, tree) = match chosen {
        Some(pair) => pair,
        None => {
            let (tree, _) = parse_source(lang, false, &rewritten)?;
            (rewritten, tree)
        }
    };

    let target = unwrap_pattern_root(tree.root_node(), source.as_bytes());
    let root_byte_range = (target.start_byte(), target.end_byte());
    let root_kind = target.kind().to_string();

    Ok(CompiledPattern {
        lang,
        source,
        tree,
        root_byte_range,
        root_kind,
    })
}

fn unwrap_pattern_root<'a>(root: Node<'a>, src: &[u8]) -> Node<'a> {
    // If wrapped in `fn __pb_wrap__() { ... }` or `package __pb; func __pb_wrap__() { ... }`,
    // descend straight into the synthetic function's block body.
    if let Some(body) = find_wrapper_body(root, src) {
        return unwrap_single_containers(body);
    }
    unwrap_single_containers(root)
}

fn find_wrapper_body<'a>(node: Node<'a>, src: &[u8]) -> Option<Node<'a>> {
    if matches!(node.kind(), "function_item" | "function_declaration") {
        if let Some(name) = node.child_by_field_name("name") {
            if name.utf8_text(src).ok() == Some("__pb_wrap__") {
                return node.child_by_field_name("body");
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = find_wrapper_body(child, src) {
            return Some(found);
        }
    }
    None
}

fn unwrap_single_containers<'a>(mut node: Node<'a>) -> Node<'a> {
    loop {
        let is_container = matches!(
            node.kind(),
            "program"
                | "module"
                | "source_file"
                | "expression_statement"
                | "block"
                | "statement_list"
                | "statement_block"
        );
        if is_container && node.named_child_count() == 1 {
            if let Some(only) = node.named_child(0) {
                node = only;
                continue;
            }
        }
        break;
    }
    node
}

fn locate_pattern_node<'a>(pat: &'a CompiledPattern) -> Node<'a> {
    let (start, end) = pat.root_byte_range;
    let mut cur = pat.tree.root_node();
    loop {
        let mut next = None;
        let mut cursor = cur.walk();
        for child in cur.named_children(&mut cursor) {
            if child.start_byte() <= start && child.end_byte() >= end {
                if child.start_byte() == start
                    && child.end_byte() == end
                    && child.kind() == pat.root_kind
                {
                    return child;
                }
                next = Some(child);
                break;
            }
        }
        match next {
            Some(n) => cur = n,
            None => return cur,
        }
    }
}

fn parse_single_meta(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    trimmed
        .strip_prefix(SINGLE_PREFIX)
        .and_then(|s| s.strip_suffix(META_SUFFIX))
}

fn parse_multi_meta(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    trimmed
        .strip_prefix(MULTI_PREFIX)
        .and_then(|s| s.strip_suffix(META_SUFFIX))
}

fn collect_pattern_matches<'a>(
    pat: &CompiledPattern,
    candidate: Node<'a>,
    src: &[u8],
    out: &mut Vec<(Node<'a>, HashMap<String, String>)>,
) {
    let pat_root = locate_pattern_node(pat);
    walk_and_match(
        pat_root,
        pat.source.as_bytes(),
        candidate,
        src,
        pat.lang,
        out,
    );
}

fn walk_and_match<'a>(
    pat_root: Node<'_>,
    pat_src: &[u8],
    node: Node<'a>,
    src: &[u8],
    lang: Language,
    out: &mut Vec<(Node<'a>, HashMap<String, String>)>,
) {
    let _ = lang;
    let mut captures = HashMap::new();
    if nodes_match(pat_root, pat_src, node, src, &mut captures) {
        out.push((node, captures));
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_and_match(pat_root, pat_src, child, src, lang, out);
    }
}

fn nodes_match(
    pat: Node<'_>,
    pat_src: &[u8],
    cand: Node<'_>,
    src: &[u8],
    captures: &mut HashMap<String, String>,
) -> bool {
    let pat_text = pat.utf8_text(pat_src).unwrap_or("");
    let cand_text = cand.utf8_text(src).unwrap_or("");

    // Single-node metavariable matches any AST node and enforces repeated-var equality
    if let Some(meta_name) = parse_single_meta(pat_text) {
        if meta_name != "_" {
            if let Some(existing) = captures.get(meta_name) {
                return existing == cand_text;
            }
            captures.insert(meta_name.to_string(), cand_text.to_string());
        }
        return true;
    }

    // Variadic metavariable appearing as a standalone node
    if let Some(meta_name) = parse_multi_meta(pat_text) {
        if meta_name != "_" {
            captures.insert(meta_name.to_string(), cand_text.to_string());
        }
        return true;
    }

    if pat.kind() != cand.kind() {
        return false;
    }

    // Verify unnamed operator tokens (e.g. `==` vs `!=` in binary_expression)
    if let (Some(p_op), Some(c_op)) = (
        pat.child_by_field_name("operator"),
        cand.child_by_field_name("operator"),
    ) {
        if !p_op.is_named()
            && p_op.utf8_text(pat_src).unwrap_or("") != c_op.utf8_text(src).unwrap_or("")
        {
            return false;
        }
    }

    let mut p_cursor = pat.walk();
    let p_children: Vec<Node<'_>> = pat
        .named_children(&mut p_cursor)
        .filter(|n| {
            n.kind() != "comment" && n.kind() != "line_comment" && n.kind() != "block_comment"
        })
        .collect();

    let mut c_cursor = cand.walk();
    let c_children: Vec<Node<'_>> = cand
        .named_children(&mut c_cursor)
        .filter(|n| {
            n.kind() != "comment" && n.kind() != "line_comment" && n.kind() != "block_comment"
        })
        .collect();

    if p_children.is_empty() && c_children.is_empty() {
        // Leaf comparison (identifiers, literals, operators)
        return pat_text.trim() == cand_text.trim();
    }

    match_child_slices(&p_children, pat_src, &c_children, src, captures)
}

fn match_child_slices(
    p_children: &[Node<'_>],
    pat_src: &[u8],
    c_children: &[Node<'_>],
    src: &[u8],
    captures: &mut HashMap<String, String>,
) -> bool {
    if p_children.is_empty() {
        return c_children.is_empty();
    }

    let first_text = p_children[0].utf8_text(pat_src).unwrap_or("");
    if let Some(multi_name) = parse_multi_meta(first_text) {
        // Variadic `$$$NAME` matches 0..=c_children.len() children with backtracking
        for split in 0..=c_children.len() {
            let mut snapshot = captures.clone();
            if multi_name != "_" {
                let joined = c_children[..split]
                    .iter()
                    .filter_map(|n| n.utf8_text(src).ok())
                    .collect::<Vec<_>>()
                    .join(", ");
                snapshot.insert(multi_name.to_string(), joined);
            }
            if match_child_slices(
                &p_children[1..],
                pat_src,
                &c_children[split..],
                src,
                &mut snapshot,
            ) {
                *captures = snapshot;
                return true;
            }
        }
        return false;
    }

    if c_children.is_empty() {
        return false;
    }

    let mut snapshot = captures.clone();
    if nodes_match(p_children[0], pat_src, c_children[0], src, &mut snapshot)
        && match_child_slices(
            &p_children[1..],
            pat_src,
            &c_children[1..],
            src,
            &mut snapshot,
        )
    {
        *captures = snapshot;
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_file;

    #[test]
    fn matches_metavariable_patterns_across_ts_and_rust() {
        let yaml = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/**"]
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.$METHOD($$$ARGS)"
    where:
      METHOD: "^(log|debug)$"
    message: "No console.log in domain"
  - id: no-unwrap
    languages: [rust]
    elements: [domain]
    pattern: "$EXPR.unwrap()"
    message: "No unwrap in domain"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let ts_src = "console.log('a', 123); console.error('ok');";
        let ts_res = analyze_file(
            "src/a.ts",
            Language::TypeScript,
            Some("domain"),
            ts_src,
            &engine,
        )
        .unwrap();
        assert_eq!(ts_res.ast_violations.len(), 1);
        assert_eq!(ts_res.ast_violations[0].rule, "ast/no-console-log");

        let rs_src = "fn f(x: Option<i32>) -> i32 { x.unwrap() }";
        let rs_res =
            analyze_file("src/a.rs", Language::Rust, Some("domain"), rs_src, &engine).unwrap();
        assert_eq!(rs_res.ast_violations.len(), 1);
        assert_eq!(rs_res.ast_violations[0].rule, "ast/no-unwrap");
    }

    #[test]
    fn matches_raw_tree_sitter_query_with_where_filter() {
        let yaml = r#"
version: 1
elements:
  - type: domain
    patterns: ["services/**"]
astRules:
  - id: no-raw-sql
    languages: [python]
    elements: [domain]
    query: "(call function: (attribute object: (identifier) @obj attribute: (identifier) @method))"
    where:
      obj: "^(db|cursor)$"
      method: "^execute$"
    message: "No raw SQL execution in domain"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let py_src = "db.execute('SELECT 1')\nlogger.info('ok')\n";
        let py_res = analyze_file(
            "services/domain/orders.py",
            Language::Python,
            Some("domain"),
            py_src,
            &engine,
        )
        .unwrap();
        assert_eq!(py_res.ast_violations.len(), 1);
        assert_eq!(py_res.ast_violations[0].rule, "ast/no-raw-sql");
    }
}
