use std::collections::{BTreeMap, HashSet};

use polybound_spec::{Language, Severity, Violation, ViolationKind};
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Tree};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuppressionDirective {
    pub comment_line: usize,
    pub target_line: usize,
    pub rules: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSuppressions {
    by_target_line: BTreeMap<usize, Vec<SuppressionDirective>>,
    pub directives: Vec<SuppressionDirective>,
    pub invalid_violations: Vec<Violation>,
}

impl FileSuppressions {
    /// Returns `true` if `rule` is validly suppressed on any of `candidate_lines`
    /// (1-indexed line numbers).
    pub fn is_suppressed(&self, rule: &str, candidate_lines: &[usize]) -> bool {
        if rule.starts_with("suppression/") {
            return false;
        }
        for &line in candidate_lines {
            if let Some(list) = self.by_target_line.get(&line) {
                for dir in list {
                    if dir.rules.iter().any(|r| rule_matches(r, rule)) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Returns `true` if `rule` is validly suppressed anywhere in this file
    /// (used for file-level graph rules like `graph/no-orphans` and `graph/deny-transitive`).
    pub fn is_file_suppressed(&self, rule: &str) -> bool {
        if rule.starts_with("suppression/") {
            return false;
        }
        self.directives
            .iter()
            .any(|dir| dir.rules.iter().any(|r| rule_matches(r, rule)))
    }
}

fn rule_matches(directive_rule: &str, violation_rule: &str) -> bool {
    if directive_rule == violation_rule {
        return true;
    }
    if let Some(short) = violation_rule.strip_prefix("ast/") {
        if directive_rule == short {
            return true;
        }
    }
    if let Some(short) = directive_rule.strip_prefix("ast/") {
        if short == violation_rule {
            return true;
        }
    }
    false
}

struct RawDirectiveComment {
    comment_line: usize,
    column: usize,
    byte_start: usize,
    byte_end: usize,
    is_trailing: bool,
    body: String,
}

fn comment_prefix(lang: Language) -> &'static str {
    match lang {
        Language::Python => "#",
        Language::TypeScript | Language::JavaScript | Language::Go | Language::Rust => "//",
    }
}

/// Extracts `polybound-ignore <rule> -- <reason>` directives from Tree-sitter comment nodes
/// in the already-parsed CST. Malformed or reasonless directives are reported in
/// `FileSuppressions::invalid_violations` and never suppress violations.
pub fn extract_suppressions(
    rel_path: &str,
    lang: Language,
    element: Option<&str>,
    tree: &Tree,
    source: &str,
) -> FileSuppressions {
    let prefix = comment_prefix(lang);
    let mut raw_comments = Vec::new();
    collect_directive_comments(tree.root_node(), source, prefix, &mut raw_comments);

    if raw_comments.is_empty() {
        return FileSuppressions::default();
    }

    // Track lines that contain standalone directive comments so stacked directives
    // directly above a statement all target the statement line underneath the stack.
    let standalone_lines: HashSet<usize> = raw_comments
        .iter()
        .filter(|c| !c.is_trailing)
        .map(|c| c.comment_line)
        .collect();

    let mut by_target_line: BTreeMap<usize, Vec<SuppressionDirective>> = BTreeMap::new();
    let mut directives = Vec::new();
    let mut invalid_violations = Vec::new();

    for raw in raw_comments {
        let target_line = if raw.is_trailing {
            raw.comment_line
        } else {
            let mut next = raw.comment_line + 1;
            while standalone_lines.contains(&next) {
                next += 1;
            }
            next
        };

        match parse_directive_body(&raw.body) {
            Ok((rules, reason)) => {
                let directive = SuppressionDirective {
                    comment_line: raw.comment_line,
                    target_line,
                    rules,
                    reason,
                };
                by_target_line
                    .entry(target_line)
                    .or_default()
                    .push(directive.clone());
                directives.push(directive);
            }
            Err(err_msg) => {
                invalid_violations.push(Violation {
                    rule: "suppression/invalid".to_string(),
                    kind: ViolationKind::InvalidSuppression,
                    severity: Severity::Error,
                    file: rel_path.to_string(),
                    line: Some(raw.comment_line),
                    column: Some(raw.column),
                    byte_start: Some(raw.byte_start),
                    byte_end: Some(raw.byte_end),
                    from_element: element.map(ToString::to_string),
                    to_element: None,
                    import_specifier: None,
                    target_file: None,
                    message: format!("malformed polybound-ignore comment: {err_msg}"),
                    remediation: Some(format!(
                        "Use `{prefix} polybound-ignore <rule> -- <reason>` with an explicit rule id and non-empty reason."
                    )),
                    adr: None,
                    suggested_fix: None,
                });
            }
        }
    }

    FileSuppressions {
        by_target_line,
        directives,
        invalid_violations,
    }
}

fn collect_directive_comments(
    node: Node<'_>,
    source: &str,
    prefix: &str,
    out: &mut Vec<RawDirectiveComment>,
) {
    if matches!(node.kind(), "comment" | "line_comment") {
        let raw_text = node.utf8_text(source.as_bytes()).unwrap_or("");
        if let Some(after_prefix) = raw_text.strip_prefix(prefix) {
            let trimmed = after_prefix.trim_start();
            if let Some(rest) = trimmed.strip_prefix("polybound-ignore") {
                if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                    let pos = node.start_position();
                    let start_byte = node.start_byte();
                    let is_trailing = has_code_before_on_line(source, start_byte);
                    out.push(RawDirectiveComment {
                        comment_line: pos.row + 1,
                        column: pos.column + 1,
                        byte_start: start_byte,
                        byte_end: node.end_byte(),
                        is_trailing,
                        body: rest.trim().to_string(),
                    });
                }
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_directive_comments(child, source, prefix, out);
    }
}

fn has_code_before_on_line(source: &str, byte_offset: usize) -> bool {
    let prefix = &source[..byte_offset.min(source.len())];
    let line_start = prefix.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    !source[line_start..byte_offset].trim().is_empty()
}

fn parse_directive_body(body: &str) -> Result<(Vec<String>, String), &'static str> {
    if body.is_empty() {
        return Err("missing rule id and mandatory reason ('-- <reason>')");
    }

    let Some((rules_part, reason_part)) = body.split_once("--") else {
        return Err("missing mandatory reason delimiter ('-- <reason>')");
    };

    let reason = reason_part.trim();
    if reason.is_empty() {
        return Err("reason after '--' must not be empty");
    }

    let rules_raw = rules_part.trim();
    if rules_raw.is_empty() {
        return Err("missing rule id before '--'");
    }

    let mut rules = Vec::new();
    for segment in rules_raw.split(',') {
        let token = segment.trim();
        if token.is_empty() {
            return Err("empty rule id in comma-separated list");
        }
        if token == "*" || token == "all" {
            return Err("wildcard suppressions are not allowed; specify an explicit rule id");
        }
        if token.chars().any(char::is_whitespace) {
            return Err(
                "rule id must not contain whitespace (separate multiple rules with commas)",
            );
        }
        rules.push(token.to_string());
    }

    if rules.is_empty() {
        return Err("missing rule id before '--'");
    }

    Ok((rules, reason.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_source;

    #[test]
    fn parses_trailing_preceding_and_stacked_comments_for_ts_and_python() {
        let ts_src = r#"
// polybound-ignore boundaries/allow-matrix -- temporary adapter bridge
import { db } from '@acme/infra/db';

console.log(db); // polybound-ignore no-console-log -- cli banner

// polybound-ignore ast/rule-a -- reason a
// polybound-ignore rule-b -- reason b
doThing();
"#;
        let (tree, _) = parse_source(Language::TypeScript, false, ts_src).unwrap();
        let sup = extract_suppressions(
            "src/a.ts",
            Language::TypeScript,
            Some("domain"),
            &tree,
            ts_src,
        );
        assert!(sup.invalid_violations.is_empty());
        assert!(sup.is_suppressed("boundaries/allow-matrix", &[3]));
        assert!(!sup.is_suppressed("boundaries/allow-matrix", &[4]));
        assert!(sup.is_suppressed("ast/no-console-log", &[5]));
        assert!(sup.is_suppressed("ast/rule-a", &[9]));
        assert!(sup.is_suppressed("ast/rule-b", &[9]));

        let py_src = "# polybound-ignore boundaries/encapsulate-internals -- legacy shim\nfrom services.auth._internal import x\n";
        let (py_tree, _) = parse_source(Language::Python, false, py_src).unwrap();
        let py_sup = extract_suppressions(
            "src/a.py",
            Language::Python,
            Some("billing"),
            &py_tree,
            py_src,
        );
        assert!(py_sup.invalid_violations.is_empty());
        assert!(py_sup.is_suppressed("boundaries/encapsulate-internals", &[2]));
    }

    #[test]
    fn flags_reasonless_and_malformed_suppressions_and_ignores_strings() {
        let src = r#"
// polybound-ignore ast/no-eval
eval("1+1");
// polybound-ignore ast/no-eval --
eval("2+2");
const literal = "// polybound-ignore ast/no-eval";
"#;
        let (tree, _) = parse_source(Language::TypeScript, false, src).unwrap();
        let sup =
            extract_suppressions("src/a.ts", Language::TypeScript, Some("domain"), &tree, src);
        // Only the 2 real comments should be flagged; the string literal must be ignored
        assert_eq!(sup.invalid_violations.len(), 2);
        assert_eq!(sup.invalid_violations[0].rule, "suppression/invalid");
        assert_eq!(
            sup.invalid_violations[0].kind,
            ViolationKind::InvalidSuppression
        );
        assert!(!sup.is_suppressed("ast/no-eval", &[3]));
        assert!(!sup.is_suppressed("ast/no-eval", &[5]));
    }
}
