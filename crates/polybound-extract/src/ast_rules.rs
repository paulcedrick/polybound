use std::collections::HashMap;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use polybound_spec::{
    AncestorFilter, AstMatcher, AstRuleSpec, Language, PolyboundSpec, Severity, StopBy,
    SuggestedFix, Violation, ViolationKind,
};
use regex::Regex;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Language as TsLanguage, Node, Query, QueryCursor, Tree};

use crate::{is_tsx_path, parse_source, ts_language_for};

const SINGLE_PREFIX: &str = "__PB_META_";
const MULTI_PREFIX: &str = "__PB_MULTI_";
const META_SUFFIX: &str = "__";

struct CompiledPattern {
    source: String,
    tree: Tree,
    root_byte_range: (usize, usize),
    root_kind: String,
    root_is_metavar: bool,
}

enum CompiledAncestorFilter {
    Kinds(Vec<String>),
    Matcher(Box<CompiledMatcher>),
}

struct CompiledMatcher {
    patterns: HashMap<Language, CompiledPattern>,
    /// Pre-compiled Tree-sitter S-expression queries keyed by `(Language, is_tsx)`.
    queries: HashMap<(Language, bool), Query>,
    kind: Option<String>,
    regex: Option<Regex>,
    has: Option<Box<CompiledMatcher>>,
    not_has: Option<Box<CompiledMatcher>>,
    inside: Option<CompiledAncestorFilter>,
    not_inside: Option<CompiledAncestorFilter>,
    stop_by: StopBy,
    all: Vec<CompiledMatcher>,
    any: Vec<CompiledMatcher>,
    not: Option<Box<CompiledMatcher>>,
    where_regexes: Vec<(String, Regex)>,
    not_where_regexes: Vec<(String, Regex)>,
}

struct CompiledAstRule {
    spec: AstRuleSpec,
    paths: Option<GlobSet>,
    not_paths: Option<GlobSet>,
    matcher: CompiledMatcher,
    target_langs: Vec<Language>,
}

pub struct CompiledAstEngine {
    rules: Vec<CompiledAstRule>,
    /// Per-language index mapping anchor Tree-sitter `node.kind()` -> rule indices for single-pass dispatch.
    by_kind: HashMap<Language, HashMap<String, Vec<usize>>>,
    /// Per-language rules without a fixed root `node.kind()` anchor (e.g. `any` or pure `regex`).
    wildcard: HashMap<Language, Vec<usize>>,
    /// Per-language rules driven by a top-level Tree-sitter S-expression `query` / `queries`.
    query_rules: HashMap<Language, Vec<usize>>,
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

        let mut by_kind: HashMap<Language, HashMap<String, Vec<usize>>> = HashMap::new();
        let mut wildcard: HashMap<Language, Vec<usize>> = HashMap::new();
        let mut query_rules: HashMap<Language, Vec<usize>> = HashMap::new();

        for (idx, rule) in rules.iter().enumerate() {
            for &lang in &rule.target_langs {
                if rule.matcher.is_top_level_query_driven(lang) {
                    query_rules.entry(lang).or_default().push(idx);
                } else if let Some(anchor) = rule.matcher.anchor_kind(lang) {
                    by_kind
                        .entry(lang)
                        .or_default()
                        .entry(anchor)
                        .or_default()
                        .push(idx);
                } else {
                    wildcard.entry(lang).or_default().push(idx);
                }
            }
        }

        Ok(Self {
            rules,
            by_kind,
            wildcard,
            query_rules,
        })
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
        _ts_lang: &TsLanguage,
    ) -> Vec<Violation> {
        if self.rules.is_empty() {
            return Vec::new();
        }

        let applicable: Vec<bool> = self
            .rules
            .iter()
            .map(|r| rule_applies(r, rel_path, lang, element))
            .collect();

        if !applicable.iter().any(|&a| a) {
            return Vec::new();
        }

        let is_tsx = is_tsx_path(rel_path);
        let src_bytes = source.as_bytes();
        let mut violations = Vec::new();

        // 1. Single-pass CST walk dispatching by `node.kind()` + wildcard rules
        let kind_map = self.by_kind.get(&lang);
        let wildcards = self.wildcard.get(&lang).map(Vec::as_slice).unwrap_or(&[]);
        if kind_map.is_some() || !wildcards.is_empty() {
            self.walk_single_pass(
                tree.root_node(),
                lang,
                is_tsx,
                rel_path,
                element,
                src_bytes,
                &applicable,
                kind_map,
                wildcards,
                &mut violations,
            );
        }

        // 2. Top-level pre-compiled Tree-sitter S-expression queries
        if let Some(q_indices) = self.query_rules.get(&lang) {
            for &idx in q_indices {
                if !applicable[idx] {
                    continue;
                }
                let rule = &self.rules[idx];
                let Some(query) = rule.matcher.queries.get(&(lang, is_tsx)) else {
                    continue;
                };
                let capture_names = query.capture_names();
                let mut cursor = QueryCursor::new();
                let mut matches = cursor.matches(query, tree.root_node(), src_bytes);
                while let Some(m) = matches.next() {
                    if m.captures.is_empty() {
                        continue;
                    }
                    let primary_node = m.captures[0].node;
                    let mut captures = HashMap::new();
                    for cap in m.captures {
                        let name = capture_names[cap.index as usize].to_string();
                        let text = cap.node.utf8_text(src_bytes).unwrap_or("").to_string();
                        captures.insert(name, text);
                    }
                    if rule.matcher.matches_post_primary(
                        primary_node,
                        lang,
                        is_tsx,
                        src_bytes,
                        &mut captures,
                    ) {
                        violations.push(build_violation(
                            rule,
                            rel_path,
                            element,
                            primary_node,
                            &captures,
                        ));
                    }
                }
            }
        }

        violations
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_single_pass(
        &self,
        node: Node<'_>,
        lang: Language,
        is_tsx: bool,
        rel_path: &str,
        element: Option<&str>,
        src: &[u8],
        applicable: &[bool],
        kind_map: Option<&HashMap<String, Vec<usize>>>,
        wildcards: &[usize],
        violations: &mut Vec<Violation>,
    ) {
        if let Some(map) = kind_map {
            if let Some(indices) = map.get(node.kind()) {
                for &idx in indices {
                    if !applicable[idx] {
                        continue;
                    }
                    let rule = &self.rules[idx];
                    let mut captures = HashMap::new();
                    if rule
                        .matcher
                        .matches_node(node, lang, is_tsx, src, &mut captures)
                    {
                        violations.push(build_violation(rule, rel_path, element, node, &captures));
                    }
                }
            }
        }

        for &idx in wildcards {
            if !applicable[idx] {
                continue;
            }
            let rule = &self.rules[idx];
            let mut captures = HashMap::new();
            if rule
                .matcher
                .matches_node(node, lang, is_tsx, src, &mut captures)
            {
                violations.push(build_violation(rule, rel_path, element, node, &captures));
            }
        }

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk_single_pass(
                child, lang, is_tsx, rel_path, element, src, applicable, kind_map, wildcards,
                violations,
            );
        }
    }
}

impl CompiledMatcher {
    fn is_top_level_query_driven(&self, lang: Language) -> bool {
        self.queries.contains_key(&(lang, false))
            && !self.patterns.contains_key(&lang)
            && self.kind.is_none()
    }

    fn anchor_kind(&self, lang: Language) -> Option<String> {
        if let Some(k) = &self.kind {
            return Some(k.clone());
        }
        if let Some(pat) = self.patterns.get(&lang) {
            if !pat.root_is_metavar {
                return Some(pat.root_kind.clone());
            }
        }
        for sub in &self.all {
            if let Some(anchor) = sub.anchor_kind(lang) {
                return Some(anchor);
            }
        }
        None
    }

    fn matches_node(
        &self,
        node: Node<'_>,
        lang: Language,
        is_tsx: bool,
        src: &[u8],
        captures: &mut HashMap<String, String>,
    ) -> bool {
        let mut local = captures.clone();

        // 1. Atomic matchers on `node`
        if let Some(expected_kind) = &self.kind {
            if node.kind() != expected_kind {
                return false;
            }
        }

        if let Some(re) = &self.regex {
            let text = node.utf8_text(src).unwrap_or("");
            if !re.is_match(text) {
                return false;
            }
        }

        if let Some(pat) = self.patterns.get(&lang) {
            let pat_root = locate_pattern_node(pat);
            if !nodes_match(pat_root, pat.source.as_bytes(), node, src, &mut local) {
                return false;
            }
        }

        if let Some(query) = self.queries.get(&(lang, is_tsx)) {
            if !query_matches_exact_node(query, node, src, &mut local) {
                return false;
            }
        }

        if !self.matches_post_primary(node, lang, is_tsx, src, &mut local) {
            return false;
        }

        *captures = local;
        true
    }

    /// Evaluates boolean combinators (`all`, `any`, `not`), relational predicates
    /// (`inside`, `notInside`, `has`, `notHas`), and capture regex filters (`where`, `notWhere`).
    fn matches_post_primary(
        &self,
        node: Node<'_>,
        lang: Language,
        is_tsx: bool,
        src: &[u8],
        local: &mut HashMap<String, String>,
    ) -> bool {
        // 2. Boolean combinators
        for sub in &self.all {
            if !sub.matches_node(node, lang, is_tsx, src, local) {
                return false;
            }
        }

        if !self.any.is_empty() {
            let mut matched_any = false;
            for sub in &self.any {
                let mut branch = local.clone();
                if sub.matches_node(node, lang, is_tsx, src, &mut branch) {
                    *local = branch;
                    matched_any = true;
                    break;
                }
            }
            if !matched_any {
                return false;
            }
        }

        if let Some(neg) = &self.not {
            let mut probe = local.clone();
            if neg.matches_node(node, lang, is_tsx, src, &mut probe) {
                return false;
            }
        }

        // 3. Ancestor relational predicates (`inside`, `notInside`)
        if let Some(inside) = &self.inside {
            if !matches_ancestor(inside, node, lang, is_tsx, src, local, false) {
                return false;
            }
        }

        if let Some(not_inside) = &self.not_inside {
            let mut probe = local.clone();
            if matches_ancestor(not_inside, node, lang, is_tsx, src, &mut probe, true) {
                return false;
            }
        }

        // 4. Descendant relational predicates (`has`, `notHas`)
        if let Some(has_matcher) = &self.has {
            if !has_descendant_match(node, has_matcher, lang, is_tsx, src, local) {
                return false;
            }
        }

        if let Some(not_has_matcher) = &self.not_has {
            let mut probe = local.clone();
            if has_descendant_match(node, not_has_matcher, lang, is_tsx, src, &mut probe) {
                return false;
            }
        }

        // 5. Capture regex predicates (`where`, `notWhere`)
        for (cap_name, re) in &self.where_regexes {
            match local.get(cap_name) {
                Some(val) if re.is_match(val) => {}
                _ => return false,
            }
        }

        for (cap_name, re) in &self.not_where_regexes {
            if let Some(val) = local.get(cap_name) {
                if re.is_match(val) {
                    return false;
                }
            }
        }

        true
    }
}

fn query_matches_exact_node(
    query: &Query,
    node: Node<'_>,
    src: &[u8],
    captures: &mut HashMap<String, String>,
) -> bool {
    let capture_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, node, src);
    while let Some(m) = matches.next() {
        if let Some(first) = m.captures.first() {
            if first.node.id() == node.id() {
                for cap in m.captures {
                    let name = capture_names[cap.index as usize].to_string();
                    let text = cap.node.utf8_text(src).unwrap_or("").to_string();
                    captures.insert(name, text);
                }
                return true;
            }
        }
    }
    false
}

fn matches_ancestor(
    filter: &CompiledAncestorFilter,
    node: Node<'_>,
    lang: Language,
    is_tsx: bool,
    src: &[u8],
    captures: &mut HashMap<String, String>,
    include_self_for_kinds: bool,
) -> bool {
    match filter {
        CompiledAncestorFilter::Kinds(kinds) => {
            if kinds.is_empty() {
                return !include_self_for_kinds;
            }
            let mut cur = if include_self_for_kinds {
                Some(node)
            } else {
                node.parent()
            };
            while let Some(p) = cur {
                if kinds.iter().any(|k| k == p.kind()) {
                    return true;
                }
                cur = p.parent();
            }
            false
        }
        CompiledAncestorFilter::Matcher(matcher) => {
            let mut cur = node.parent();
            while let Some(p) = cur {
                let mut attempt = captures.clone();
                if matcher.matches_node(p, lang, is_tsx, src, &mut attempt) {
                    *captures = attempt;
                    return true;
                }
                match &matcher.stop_by {
                    StopBy::Neighbor => break,
                    StopBy::Kind(stop_kind) if p.kind() == stop_kind => break,
                    _ => cur = p.parent(),
                }
            }
            false
        }
    }
}

fn has_descendant_match(
    root: Node<'_>,
    matcher: &CompiledMatcher,
    lang: Language,
    is_tsx: bool,
    src: &[u8],
    captures: &mut HashMap<String, String>,
) -> bool {
    search_descendants(root, matcher, lang, is_tsx, src, captures, true)
}

fn search_descendants(
    parent: Node<'_>,
    matcher: &CompiledMatcher,
    lang: Language,
    is_tsx: bool,
    src: &[u8],
    captures: &mut HashMap<String, String>,
    is_root: bool,
) -> bool {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let mut attempt = captures.clone();
        if matcher.matches_node(child, lang, is_tsx, src, &mut attempt) {
            *captures = attempt;
            return true;
        }

        // For `export async function POST() { ... }`, the outer `export_statement`'s own
        // `declaration` child IS the exported function itself — don't stop before entering its body.
        let is_export_own_decl = is_root
            && parent.kind() == "export_statement"
            && parent
                .child_by_field_name("declaration")
                .map(|d| d.id() == child.id())
                .unwrap_or(false);

        let should_descend = match &matcher.stop_by {
            StopBy::Neighbor => is_export_own_decl,
            StopBy::Kind(stop_kind) => is_export_own_decl || child.kind() != stop_kind,
            StopBy::End => true,
        };

        if should_descend && search_descendants(child, matcher, lang, is_tsx, src, captures, false)
        {
            return true;
        }
    }
    false
}

fn compile_rule(spec: &AstRuleSpec, default_langs: &[Language]) -> Result<CompiledAstRule> {
    let target_langs = spec.effective_languages(default_langs);

    let paths = build_optional_globset(&spec.paths, &spec.id)?;
    let not_paths = build_optional_globset(&spec.not_paths, &spec.id)?;
    let matcher = compile_matcher(&spec.matcher, &spec.id, &target_langs)?;

    Ok(CompiledAstRule {
        spec: spec.clone(),
        paths,
        not_paths,
        matcher,
        target_langs,
    })
}

fn compile_matcher(
    spec: &AstMatcher,
    rule_id: &str,
    target_langs: &[Language],
) -> Result<CompiledMatcher> {
    let mut where_regexes = Vec::new();
    for (k, v) in &spec.where_clauses {
        where_regexes.push((k.clone(), Regex::new(v)?));
    }
    let mut not_where_regexes = Vec::new();
    for (k, v) in &spec.not_where {
        not_where_regexes.push((k.clone(), Regex::new(v)?));
    }

    let regex = match &spec.regex {
        Some(r) => Some(Regex::new(r)?),
        None => None,
    };

    let mut patterns = HashMap::new();
    if let Some(pat_str) = &spec.pattern {
        for &lang in target_langs {
            let compiled = compile_pattern(lang, pat_str).with_context(|| {
                format!(
                    "failed to compile AST pattern for rule '{rule_id}' ({})",
                    lang.as_str()
                )
            })?;
            patterns.insert(lang, compiled);
        }
    }

    let mut queries = HashMap::new();
    if let Some(q) = &spec.query {
        for &lang in target_langs {
            insert_compiled_query(&mut queries, lang, q, rule_id)?;
        }
    }
    for (&lang, q) in &spec.queries {
        insert_compiled_query(&mut queries, lang, q, rule_id)?;
    }

    let has = match &spec.has {
        Some(m) => Some(Box::new(compile_matcher(m, rule_id, target_langs)?)),
        None => None,
    };
    let not_has = match &spec.not_has {
        Some(m) => Some(Box::new(compile_matcher(m, rule_id, target_langs)?)),
        None => None,
    };
    let inside = match &spec.inside {
        Some(AncestorFilter::Kinds(k)) if !k.is_empty() => {
            Some(CompiledAncestorFilter::Kinds(k.clone()))
        }
        Some(AncestorFilter::Kinds(_)) => None,
        Some(AncestorFilter::Matcher(m)) => Some(CompiledAncestorFilter::Matcher(Box::new(
            compile_matcher(m, rule_id, target_langs)?,
        ))),
        None => None,
    };
    let not_inside = match &spec.not_inside {
        Some(AncestorFilter::Kinds(k)) if !k.is_empty() => {
            Some(CompiledAncestorFilter::Kinds(k.clone()))
        }
        Some(AncestorFilter::Kinds(_)) => None,
        Some(AncestorFilter::Matcher(m)) => Some(CompiledAncestorFilter::Matcher(Box::new(
            compile_matcher(m, rule_id, target_langs)?,
        ))),
        None => None,
    };

    let mut all = Vec::with_capacity(spec.all.len());
    for sub in &spec.all {
        all.push(compile_matcher(sub, rule_id, target_langs)?);
    }

    let mut any = Vec::with_capacity(spec.any.len());
    for sub in &spec.any {
        any.push(compile_matcher(sub, rule_id, target_langs)?);
    }

    let not = match &spec.not {
        Some(m) => Some(Box::new(compile_matcher(m, rule_id, target_langs)?)),
        None => None,
    };

    Ok(CompiledMatcher {
        patterns,
        queries,
        kind: spec.kind.clone(),
        regex,
        has,
        not_has,
        inside,
        not_inside,
        stop_by: spec.stop_by.clone(),
        all,
        any,
        not,
        where_regexes,
        not_where_regexes,
    })
}

fn insert_compiled_query(
    queries: &mut HashMap<(Language, bool), Query>,
    lang: Language,
    q: &str,
    rule_id: &str,
) -> Result<()> {
    let ts_lang = ts_language_for(lang, false);
    let compiled = Query::new(&ts_lang, q).with_context(|| {
        format!(
            "invalid tree-sitter query in astRule '{rule_id}' for {}",
            lang.as_str()
        )
    })?;
    queries.insert((lang, false), compiled);

    if lang == Language::TypeScript {
        let tsx_lang = ts_language_for(lang, true);
        if let Ok(compiled_tsx) = Query::new(&tsx_lang, q) {
            queries.insert((lang, true), compiled_tsx);
        }
    }
    Ok(())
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

fn interpolate_captures(template: &str, captures: &HashMap<String, String>) -> String {
    if captures.is_empty() || !template.contains('$') {
        return template.to_string();
    }
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN_RE.get_or_init(|| {
        Regex::new(r"\$\$\$([A-Za-z0-9_]+)|\$([A-Za-z0-9_]+)").expect("valid metavar regex")
    });
    re.replace_all(template, |caps: &regex::Captures<'_>| {
        let name = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        if let Some(val) = captures.get(name) {
            val.clone()
        } else {
            caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
        }
    })
    .into_owned()
}

fn build_violation(
    rule: &CompiledAstRule,
    rel_path: &str,
    element: Option<&str>,
    node: Node<'_>,
    captures: &HashMap<String, String>,
) -> Violation {
    let pos = node.start_position();
    let byte_start = node.start_byte();
    let byte_end = node.end_byte();
    let suggested_fix = rule.spec.fix.as_deref().map(|tpl| SuggestedFix {
        byte_start,
        byte_end,
        replacement: interpolate_captures(tpl, captures),
    });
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
        byte_start: Some(byte_start),
        byte_end: Some(byte_end),
        from_element: element.map(ToString::to_string),
        to_element: None,
        import_specifier: None,
        target_file: None,
        message: interpolate_captures(&rule.spec.message, captures),
        remediation: rule
            .spec
            .remediation
            .as_deref()
            .map(|r| interpolate_captures(r, captures)),
        adr: rule.spec.adr.clone(),
        suggested_fix,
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
    let target_text = target.utf8_text(source.as_bytes()).unwrap_or("");
    let root_is_metavar =
        parse_single_meta(target_text).is_some() || parse_multi_meta(target_text).is_some();

    Ok(CompiledPattern {
        source,
        tree,
        root_byte_range,
        root_kind,
        root_is_metavar,
    })
}

fn unwrap_pattern_root<'a>(root: Node<'a>, src: &[u8]) -> Node<'a> {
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
    let trimmed = text.trim().trim_end_matches(';').trim();
    trimmed
        .strip_prefix(SINGLE_PREFIX)
        .and_then(|s| s.strip_suffix(META_SUFFIX))
}

fn parse_multi_meta(text: &str) -> Option<&str> {
    let trimmed = text.trim().trim_end_matches(';').trim();
    trimmed
        .strip_prefix(MULTI_PREFIX)
        .and_then(|s| s.strip_suffix(META_SUFFIX))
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
        // Empty container/block nodes match regardless of internal whitespace or stripped comments
        if matches!(
            pat.kind(),
            "statement_block"
                | "block"
                | "declaration_list"
                | "formal_parameters"
                | "arguments"
                | "parameters"
                | "argument_list"
                | "compound_statement"
        ) {
            return true;
        }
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
                let joined = if split == 0 {
                    String::new()
                } else {
                    let start = c_children[0].start_byte();
                    let end = c_children[split - 1].end_byte();
                    std::str::from_utf8(&src[start..end])
                        .unwrap_or("")
                        .to_string()
                };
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
        assert!(ts_res.ast_violations[0].byte_start.is_some());
        assert!(ts_res.ast_violations[0].byte_end.is_some());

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

    #[test]
    fn enforces_not_has_with_any_and_capture_interpolation_on_api_handlers() {
        let yaml = r#"
version: 1
elements:
  - type: ui
    patterns: ["apps/web/src/**"]
astRules:
  - id: api-handlers-require-auth
    languages: [typescript]
    elements: [ui]
    paths: ["**/api/**"]
    pattern: "export async function $NAME($$$PARAMS) { $$$BODY }"
    where:
      NAME: "^(GET|POST|PUT|DELETE|PATCH)$"
    notHas:
      any:
        - pattern: "requireAuth($$$)"
        - pattern: "getServerSession($$$)"
    message: "Exported API handler '$NAME' is missing an auth check"
    remediation: "Call requireAuth() inside $NAME."
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let bad_handler = r#"
export async function POST(req: Request) {
  const body = await req.json();
  return Response.json(body);
}
"#;
        let bad_res = analyze_file(
            "apps/web/src/api/orders/route.ts",
            Language::TypeScript,
            Some("ui"),
            bad_handler,
            &engine,
        )
        .unwrap();
        assert_eq!(bad_res.ast_violations.len(), 1);
        assert_eq!(
            bad_res.ast_violations[0].message,
            "Exported API handler 'POST' is missing an auth check"
        );
        assert_eq!(
            bad_res.ast_violations[0].remediation.as_deref(),
            Some("Call requireAuth() inside POST.")
        );

        let good_handler = r#"
export async function GET(req: Request) {
  const session = await getServerSession(req);
  return Response.json({ session });
}
"#;
        let good_res = analyze_file(
            "apps/web/src/api/orders/route.ts",
            Language::TypeScript,
            Some("ui"),
            good_handler,
            &engine,
        )
        .unwrap();
        assert!(good_res.ast_violations.is_empty());
    }

    #[test]
    fn respects_stop_by_in_not_has_for_nested_functions() {
        let yaml = r#"
version: 1
elements:
  - type: ui
    patterns: ["apps/**"]
astRules:
  - id: strict-auth-scope
    languages: [typescript]
    elements: [ui]
    pattern: "export async function $NAME($$$PARAMS) { $$$BODY }"
    where:
      NAME: "^DELETE$"
    notHas:
      stopBy: function_declaration
      pattern: "requireAuth($$$)"
    message: "Handler '$NAME' must call requireAuth directly in its own scope"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        // Auth only exists inside an uncalled inner helper function -> must still flag!
        let nested_only = r#"
export async function DELETE(req: Request) {
  function unusedHelper() {
    requireAuth(req);
  }
  await db.deleteAll();
}
"#;
        let res = analyze_file(
            "apps/api/route.ts",
            Language::TypeScript,
            Some("ui"),
            nested_only,
            &engine,
        )
        .unwrap();
        assert_eq!(res.ast_violations.len(), 1);

        // Auth called directly in DELETE body -> must pass!
        let direct_call = r#"
export async function DELETE(req: Request) {
  await requireAuth(req);
  await db.deleteAll();
}
"#;
        let ok = analyze_file(
            "apps/api/route.ts",
            Language::TypeScript,
            Some("ui"),
            direct_call,
            &engine,
        )
        .unwrap();
        assert!(ok.ast_violations.is_empty());
    }

    #[test]
    fn matches_all_not_has_empty_catch_and_recursive_inside() {
        let yaml = r#"
version: 1
elements:
  - type: app
    patterns: ["src/**"]
astRules:
  - id: no-empty-catch
    languages: [typescript]
    elements: [app]
    pattern: "try { $$$TRY } catch ($ERR) {}"
    message: "Do not swallow errors in empty catch($ERR) block"
  - id: no-fetch-in-loop
    languages: [typescript]
    elements: [app]
    all:
      - pattern: "fetch($$$ARGS)"
      - inside:
          kind: "for_statement"
      - not:
          pattern: "fetch('/health')"
    message: "Avoid calling fetch() inside for loops"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let ts_src = r#"
try {
  doWork();
} catch (err) {
  // silently ignored
}
for (let i = 0; i < 3; i++) {
  fetch('/orders/' + i);
  fetch('/health');
}
"#;
        let res = analyze_file(
            "src/run.ts",
            Language::TypeScript,
            Some("app"),
            ts_src,
            &engine,
        )
        .unwrap();
        let rules: Vec<&str> = res.ast_violations.iter().map(|v| v.rule.as_str()).collect();
        assert!(rules.contains(&"ast/no-empty-catch"), "got: {rules:?}");
        assert!(rules.contains(&"ast/no-fetch-in-loop"), "got: {rules:?}");
        assert_eq!(res.ast_violations.len(), 2);
    }

    #[test]
    fn builtin_presets_compile_and_catch_polyglot_violations() {
        let yaml = r#"
version: 1
extends: ["preset:hexagonal", "preset:agent-guardrails"]
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        // TypeScript: console.log in domain + empty catch + eval()
        let ts_res = analyze_file(
            "src/domain/order.ts",
            Language::TypeScript,
            Some("domain"),
            "console.log('x');\ntry { work(); } catch (e) {}\neval('1+1');\n",
            &engine,
        )
        .unwrap();
        let ts_rules: Vec<&str> = ts_res
            .ast_violations
            .iter()
            .map(|v| v.rule.as_str())
            .collect();
        assert!(
            ts_rules.contains(&"ast/no-console-log-in-core"),
            "got: {ts_rules:?}"
        );
        assert!(
            ts_rules.contains(&"ast/no-empty-catch"),
            "got: {ts_rules:?}"
        );
        assert!(
            ts_rules.contains(&"ast/no-eval-dynamic"),
            "got: {ts_rules:?}"
        );

        // Rust: .unwrap(), todo!(), dbg!()
        let rs_res = analyze_file(
            "src/domain/lib.rs",
            Language::Rust,
            Some("domain"),
            "fn f(x: Option<i32>) { let y = x.unwrap(); dbg!(y); todo!(); }",
            &engine,
        )
        .unwrap();
        let rs_rules: Vec<&str> = rs_res
            .ast_violations
            .iter()
            .map(|v| v.rule.as_str())
            .collect();
        assert!(
            rs_rules.contains(&"ast/no-rust-unwrap"),
            "got: {rs_rules:?}"
        );
        assert!(rs_rules.contains(&"ast/no-rust-todo"), "got: {rs_rules:?}");
        assert!(rs_rules.contains(&"ast/no-rust-dbg"), "got: {rs_rules:?}");

        // Python: bare except pass caught, logged except passes
        let py_bad = "try:\n    work()\nexcept Exception:\n    pass\n";
        let py_res = analyze_file(
            "src/domain/jobs.py",
            Language::Python,
            Some("domain"),
            py_bad,
            &engine,
        )
        .unwrap();
        assert!(
            py_res
                .ast_violations
                .iter()
                .any(|v| v.rule == "ast/no-python-swallowed-except"),
            "expected swallowed except violation, got: {:?}",
            py_res.ast_violations
        );

        let py_good = "try:\n    work()\nexcept Exception as err:\n    log(err)\n";
        let py_ok = analyze_file(
            "src/domain/jobs.py",
            Language::Python,
            Some("domain"),
            py_good,
            &engine,
        )
        .unwrap();
        assert!(py_ok.ast_violations.is_empty());
    }

    #[test]
    fn emits_suggested_fix_with_single_and_variadic_metavar_interpolation() {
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
    fix: "logger.$METHOD($$$ARGS)"
    message: "Use logger.$METHOD instead"
  - id: no-println
    languages: [rust]
    elements: [domain]
    pattern: "println!($$$ARGS)"
    fix: "eprintln!($$$ARGS)"
    message: "Use eprintln! instead"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let ts_src = "console.log('order', id);";
        let ts_res = analyze_file(
            "src/a.ts",
            Language::TypeScript,
            Some("domain"),
            ts_src,
            &engine,
        )
        .unwrap();
        assert_eq!(ts_res.ast_violations.len(), 1);
        let fix = ts_res.ast_violations[0]
            .suggested_fix
            .as_ref()
            .expect("expected suggested_fix");
        assert_eq!(
            &ts_src[fix.byte_start..fix.byte_end],
            "console.log('order', id)"
        );
        assert_eq!(fix.replacement, "logger.log('order', id)");

        let rs_src = "fn main() { println!(\"val={}\", x); }";
        let rs_res =
            analyze_file("src/a.rs", Language::Rust, Some("domain"), rs_src, &engine).unwrap();
        assert_eq!(rs_res.ast_violations.len(), 1);
        let rfix = rs_res.ast_violations[0]
            .suggested_fix
            .as_ref()
            .expect("expected rust suggested_fix");
        assert_eq!(
            &rs_src[rfix.byte_start..rfix.byte_end],
            "println!(\"val={}\", x)"
        );
        assert_eq!(rfix.replacement, "eprintln!(\"val={}\", x)");
    }

    #[test]
    fn suppresses_ast_violations_only_when_reason_is_present() {
        let yaml = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/**"]
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    message: "No console.log"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let engine = CompiledAstEngine::compile(&spec).unwrap();

        let src = r#"
// polybound-ignore ast/no-console-log -- startup diagnostic
console.log('allowed 1');
console.log('allowed 2'); // polybound-ignore no-console-log -- cli output
// polybound-ignore ast/no-console-log
console.log('not suppressed');
"#;
        let res = analyze_file(
            "src/a.ts",
            Language::TypeScript,
            Some("domain"),
            src,
            &engine,
        )
        .unwrap();
        assert_eq!(res.suppressed_ast_count, 2);
        assert_eq!(res.ast_violations.len(), 1);
        assert_eq!(res.ast_violations[0].line, Some(6));
        assert_eq!(res.suppressions.invalid_violations.len(), 1);
        assert_eq!(res.suppressions.invalid_violations[0].line, Some(5));
    }
}
