use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use polybound_spec::{
    classifier::normalize_rel_path, AstRuleSpec, ElementClassifier, Language, PolyboundSpec,
    RuleTestCase, SuggestedFix,
};
use serde::Serialize;

use crate::{analyze_file, apply_fixes_to_str, CompiledAstEngine};

#[derive(Debug, Clone, Default)]
pub struct RuleTestOptions {
    /// Optional explicit path to a fixture file or directory.
    /// When `None`, automatically scans `<repo_root>/polybound-tests` if it exists.
    pub fixture_path: Option<PathBuf>,
    /// Optional rule ID filter (accepts either `my-rule` or `ast/my-rule`).
    pub rule_filter: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CaseKind {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestCaseResult {
    pub rule_id: String,
    pub source: String,
    pub kind: CaseKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub snippet: String,
    pub passed: bool,
    pub fix_checked: bool,
    pub idempotent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestSummary {
    pub rule_id: String,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<RuleTestCaseResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestReport {
    pub rules_tested: usize,
    pub total_cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub elapsed_ms: u128,
    pub summaries: Vec<RuleTestSummary>,
}

impl RuleTestReport {
    pub fn has_failures(&self) -> bool {
        self.failed > 0
    }
}

/// Runs all declarative AST rule unit tests from:
/// 1. Inline `tests:` blocks defined on `astRules` in `polybound.yaml` (and extended files), and
/// 2. Annotated fixture source files (`// ruleid: <id>`, `// ok: <id>`, `// expect-fix: <line>`,
///    `// polybound-test element: <layer>`) under `opts.fixture_path` or `<repo_root>/polybound-tests/`.
pub fn run_rule_tests(
    repo_root: &Path,
    spec: &PolyboundSpec,
    opts: &RuleTestOptions,
) -> Result<RuleTestReport> {
    let started = Instant::now();
    let engine = CompiledAstEngine::compile(spec)?;
    let classifier = ElementClassifier::compile(spec)?;

    let filter_id = opts
        .rule_filter
        .as_deref()
        .map(|s| s.strip_prefix("ast/").unwrap_or(s).to_string());

    if let Some(ref target_id) = filter_id {
        if !spec.ast_rules.iter().any(|r| &r.id == target_id) {
            bail!(
                "unknown astRule '{}' (available: {})",
                target_id,
                spec.ast_rules
                    .iter()
                    .map(|r| r.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    let mut by_rule: BTreeMap<String, Vec<RuleTestCaseResult>> = BTreeMap::new();

    // 1. Inline YAML `tests:` on each AstRuleSpec
    for rule in &spec.ast_rules {
        if !rule.severity.is_enabled() {
            continue;
        }
        if let Some(ref f) = filter_id {
            if &rule.id != f {
                continue;
            }
        }
        let Some(ref tests) = rule.tests else {
            continue;
        };
        if tests.is_empty() {
            continue;
        }

        let bucket = by_rule.entry(rule.id.clone()).or_default();
        for case in &tests.valid {
            bucket.push(eval_inline_case(
                spec,
                &engine,
                &classifier,
                rule,
                case,
                CaseKind::Valid,
            )?);
        }
        for case in &tests.invalid {
            bucket.push(eval_inline_case(
                spec,
                &engine,
                &classifier,
                rule,
                case,
                CaseKind::Invalid,
            )?);
        }
    }

    // 2. Annotated fixture source files
    let fixture_files = collect_fixture_files(repo_root, opts.fixture_path.as_deref())?;
    for (rel_label, abs_path, lang) in fixture_files {
        let content = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read fixture '{}'", abs_path.display()))?;
        let outcomes = eval_annotated_fixture(
            &rel_label,
            lang,
            &content,
            spec,
            &engine,
            &classifier,
            filter_id.as_deref(),
        )?;
        for res in outcomes {
            by_rule.entry(res.rule_id.clone()).or_default().push(res);
        }
    }

    let mut summaries = Vec::with_capacity(by_rule.len());
    let mut total_cases = 0usize;
    let mut total_passed = 0usize;
    let mut total_failed = 0usize;

    for (rule_id, cases) in by_rule {
        let passed = cases.iter().filter(|c| c.passed).count();
        let failed = cases.len() - passed;
        total_cases += cases.len();
        total_passed += passed;
        total_failed += failed;
        summaries.push(RuleTestSummary {
            rule_id,
            passed,
            failed,
            cases,
        });
    }

    Ok(RuleTestReport {
        rules_tested: summaries.len(),
        total_cases,
        passed: total_passed,
        failed: total_failed,
        elapsed_ms: started.elapsed().as_millis(),
        summaries,
    })
}

fn eval_inline_case(
    spec: &PolyboundSpec,
    engine: &CompiledAstEngine,
    classifier: &ElementClassifier,
    rule: &AstRuleSpec,
    case: &RuleTestCase,
    kind: CaseKind,
) -> Result<RuleTestCaseResult> {
    let lang = case
        .language
        .or_else(|| {
            case.path
                .as_deref()
                .and_then(|p| Language::from_path(Path::new(p)))
        })
        .or_else(|| rule.effective_languages(&spec.languages).into_iter().next())
        .unwrap_or(Language::TypeScript);

    let virtual_path = case
        .path
        .clone()
        .unwrap_or_else(|| synthetic_path_for_lang(lang));

    let virtual_element = case
        .element
        .clone()
        .or_else(|| classifier.classify(&virtual_path).map(ToString::to_string))
        .or_else(|| rule.elements.first().cloned());

    let expected_rule = format!("ast/{}", rule.id);
    let analysis = analyze_file(
        &virtual_path,
        lang,
        virtual_element.as_deref(),
        &case.code,
        engine,
    )?;

    let matching: Vec<_> = analysis
        .ast_violations
        .iter()
        .filter(|v| v.rule == expected_rule)
        .collect();

    let snippet = first_non_empty_line(&case.code);

    match kind {
        CaseKind::Valid => {
            if matching.is_empty() {
                Ok(RuleTestCaseResult {
                    rule_id: rule.id.clone(),
                    source: "inline".to_string(),
                    kind,
                    line: None,
                    snippet,
                    passed: true,
                    fix_checked: false,
                    idempotent: true,
                    failure: None,
                })
            } else {
                Ok(RuleTestCaseResult {
                    rule_id: rule.id.clone(),
                    source: "inline".to_string(),
                    kind,
                    line: matching[0].line,
                    snippet,
                    passed: false,
                    fix_checked: false,
                    idempotent: false,
                    failure: Some(format!(
                        "expected valid snippet to have 0 matches for '{}', but got {} (first: {})",
                        expected_rule,
                        matching.len(),
                        matching[0].message
                    )),
                })
            }
        }
        CaseKind::Invalid => {
            if matching.is_empty() {
                return Ok(RuleTestCaseResult {
                    rule_id: rule.id.clone(),
                    source: "inline".to_string(),
                    kind,
                    line: None,
                    snippet,
                    passed: false,
                    fix_checked: false,
                    idempotent: false,
                    failure: Some(format!(
                        "expected invalid snippet to trigger '{expected_rule}', but got 0 matches"
                    )),
                });
            }

            let fixes: Vec<SuggestedFix> = matching
                .iter()
                .filter_map(|v| v.suggested_fix.clone())
                .collect();

            if let Some(expected_fix) = &case.fix {
                if fixes.is_empty() {
                    return Ok(RuleTestCaseResult {
                        rule_id: rule.id.clone(),
                        source: "inline".to_string(),
                        kind,
                        line: matching[0].line,
                        snippet,
                        passed: false,
                        fix_checked: true,
                        idempotent: false,
                        failure: Some(format!(
                            "test expects fix '{expected_fix}', but rule '{expected_rule}' produced no suggestedFix"
                        )),
                    });
                }

                let applied = apply_fixes_to_str(&case.code, &fixes);
                if applied.output != *expected_fix {
                    return Ok(RuleTestCaseResult {
                        rule_id: rule.id.clone(),
                        source: "inline".to_string(),
                        kind,
                        line: matching[0].line,
                        snippet,
                        passed: false,
                        fix_checked: true,
                        idempotent: false,
                        failure: Some(format!(
                            "autofix mismatch:\n  expected: {}\n  actual:   {}",
                            expected_fix.trim_end(),
                            applied.output.trim_end()
                        )),
                    });
                }

                // Verify autofix idempotency: running the rule on rewritten output emits 0 violations
                let recheck = analyze_file(
                    &virtual_path,
                    lang,
                    virtual_element.as_deref(),
                    &applied.output,
                    engine,
                )?;
                let remaining = recheck
                    .ast_violations
                    .iter()
                    .filter(|v| v.rule == expected_rule)
                    .count();
                if remaining > 0 {
                    return Ok(RuleTestCaseResult {
                        rule_id: rule.id.clone(),
                        source: "inline".to_string(),
                        kind,
                        line: matching[0].line,
                        snippet,
                        passed: false,
                        fix_checked: true,
                        idempotent: false,
                        failure: Some(format!(
                            "autofix is not idempotent: rewritten code '{}' still triggers '{expected_rule}' ({remaining} match(es))",
                            applied.output.trim_end()
                        )),
                    });
                }

                return Ok(RuleTestCaseResult {
                    rule_id: rule.id.clone(),
                    source: "inline".to_string(),
                    kind,
                    line: matching[0].line,
                    snippet,
                    passed: true,
                    fix_checked: true,
                    idempotent: true,
                    failure: None,
                });
            }

            Ok(RuleTestCaseResult {
                rule_id: rule.id.clone(),
                source: "inline".to_string(),
                kind,
                line: matching[0].line,
                snippet,
                passed: true,
                fix_checked: false,
                idempotent: true,
                failure: None,
            })
        }
    }
}

#[derive(Debug)]
struct FixtureAnnotation {
    rule_id: String,
    kind: CaseKind,
    target_line: usize,
    expect_fix: Option<String>,
}

fn eval_annotated_fixture(
    rel_label: &str,
    lang: Language,
    source: &str,
    spec: &PolyboundSpec,
    engine: &CompiledAstEngine,
    classifier: &ElementClassifier,
    rule_filter: Option<&str>,
) -> Result<Vec<RuleTestCaseResult>> {
    let prefix = match lang {
        Language::Python => "#",
        Language::TypeScript | Language::JavaScript | Language::Go | Language::Rust => "//",
    };

    let lines: Vec<&str> = source.lines().collect();
    let mut header_element: Option<String> = None;
    let mut header_path: Option<String> = None;
    let mut annotations: Vec<FixtureAnnotation> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(after_prefix) = trimmed.strip_prefix(prefix) {
            let body = after_prefix.trim();
            if let Some(rest) = body.strip_prefix("polybound-test") {
                let directive = rest.trim();
                if let Some(elem) = directive.strip_prefix("element:") {
                    header_element = Some(elem.trim().to_string());
                } else if let Some(p) = directive.strip_prefix("path:") {
                    header_path = Some(p.trim().to_string());
                }
                i += 1;
                continue;
            }

            if body.starts_with("ruleid:") || body.starts_with("ok:") {
                let mut pending_rules: Vec<(CaseKind, String)> = Vec::new();
                let mut expect_fix: Option<String> = None;

                while i < lines.len() {
                    let t = lines[i].trim();
                    let Some(ap) = t.strip_prefix(prefix) else {
                        break;
                    };
                    let b = ap.trim();
                    if let Some(id) = b.strip_prefix("ruleid:") {
                        let id = id.trim().strip_prefix("ast/").unwrap_or(id.trim());
                        pending_rules.push((CaseKind::Invalid, id.to_string()));
                    } else if let Some(id) = b.strip_prefix("ok:") {
                        let id = id.trim().strip_prefix("ast/").unwrap_or(id.trim());
                        pending_rules.push((CaseKind::Valid, id.to_string()));
                    } else if let Some(fix) = b.strip_prefix("expect-fix:") {
                        expect_fix = Some(fix.trim().to_string());
                    } else {
                        break;
                    }
                    i += 1;
                }

                let target_line = i + 1; // 1-indexed line immediately following the comment stack
                for (kind, rule_id) in pending_rules {
                    annotations.push(FixtureAnnotation {
                        rule_id,
                        kind,
                        target_line,
                        expect_fix: if kind == CaseKind::Invalid {
                            expect_fix.clone()
                        } else {
                            None
                        },
                    });
                }
                continue;
            }
        }
        i += 1;
    }

    if annotations.is_empty() {
        return Ok(Vec::new());
    }

    let eval_path = header_path
        .as_deref()
        .unwrap_or_else(|| synthetic_path_for_lang_static(lang));
    let known_rule_ids: HashSet<&str> = spec.ast_rules.iter().map(|r| r.id.as_str()).collect();

    let mut results = Vec::new();
    for ann in annotations {
        if let Some(f) = rule_filter {
            if ann.rule_id != f {
                continue;
            }
        }
        let target_snippet = lines
            .get(ann.target_line.saturating_sub(1))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        if !known_rule_ids.contains(ann.rule_id.as_str()) {
            results.push(RuleTestCaseResult {
                rule_id: ann.rule_id.clone(),
                source: rel_label.to_string(),
                kind: ann.kind,
                line: Some(ann.target_line),
                snippet: target_snippet,
                passed: false,
                fix_checked: false,
                idempotent: false,
                failure: Some(format!(
                    "fixture references unknown astRule '{}' at {}:{}",
                    ann.rule_id, rel_label, ann.target_line
                )),
            });
            continue;
        }

        let rule_spec = spec.ast_rules.iter().find(|r| r.id == ann.rule_id);
        let eval_element = header_element
            .clone()
            .or_else(|| classifier.classify(eval_path).map(ToString::to_string))
            .or_else(|| rule_spec.and_then(|r| r.elements.first().cloned()));

        let analysis = analyze_file(eval_path, lang, eval_element.as_deref(), source, engine)?;
        let expected_rule = format!("ast/{}", ann.rule_id);
        let line_matches: Vec<_> = analysis
            .ast_violations
            .iter()
            .filter(|v| v.rule == expected_rule && v.line == Some(ann.target_line))
            .collect();

        match ann.kind {
            CaseKind::Valid => {
                if line_matches.is_empty() {
                    results.push(RuleTestCaseResult {
                        rule_id: ann.rule_id,
                        source: rel_label.to_string(),
                        kind: CaseKind::Valid,
                        line: Some(ann.target_line),
                        snippet: target_snippet,
                        passed: true,
                        fix_checked: false,
                        idempotent: true,
                        failure: None,
                    });
                } else {
                    results.push(RuleTestCaseResult {
                        rule_id: ann.rule_id,
                        source: rel_label.to_string(),
                        kind: CaseKind::Valid,
                        line: Some(ann.target_line),
                        snippet: target_snippet,
                        passed: false,
                        fix_checked: false,
                        idempotent: false,
                        failure: Some(format!(
                            "unexpected match for '{expected_rule}' on `ok:` line {}:{}",
                            rel_label, ann.target_line
                        )),
                    });
                }
            }
            CaseKind::Invalid => {
                if line_matches.is_empty() {
                    results.push(RuleTestCaseResult {
                        rule_id: ann.rule_id,
                        source: rel_label.to_string(),
                        kind: CaseKind::Invalid,
                        line: Some(ann.target_line),
                        snippet: target_snippet,
                        passed: false,
                        fix_checked: false,
                        idempotent: false,
                        failure: Some(format!(
                            "expected '{expected_rule}' to match `ruleid:` line {}:{}",
                            rel_label, ann.target_line
                        )),
                    });
                    continue;
                }

                if let Some(expected_line) = ann.expect_fix {
                    let fixes: Vec<SuggestedFix> = line_matches
                        .iter()
                        .filter_map(|v| v.suggested_fix.clone())
                        .collect();
                    if fixes.is_empty() {
                        results.push(RuleTestCaseResult {
                            rule_id: ann.rule_id,
                            source: rel_label.to_string(),
                            kind: CaseKind::Invalid,
                            line: Some(ann.target_line),
                            snippet: target_snippet,
                            passed: false,
                            fix_checked: true,
                            idempotent: false,
                            failure: Some(format!(
                                "fixture expects fix '{expected_line}', but '{expected_rule}' emitted no suggestedFix"
                            )),
                        });
                        continue;
                    }

                    let applied = apply_fixes_to_str(source, &fixes);
                    let actual_line = applied
                        .output
                        .lines()
                        .nth(ann.target_line.saturating_sub(1))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();

                    if actual_line != expected_line {
                        results.push(RuleTestCaseResult {
                            rule_id: ann.rule_id,
                            source: rel_label.to_string(),
                            kind: CaseKind::Invalid,
                            line: Some(ann.target_line),
                            snippet: target_snippet,
                            passed: false,
                            fix_checked: true,
                            idempotent: false,
                            failure: Some(format!(
                                "autofix mismatch on line {}:\n  expected: {expected_line}\n  actual:   {actual_line}",
                                ann.target_line
                            )),
                        });
                        continue;
                    }

                    let recheck = analyze_file(
                        eval_path,
                        lang,
                        eval_element.as_deref(),
                        &applied.output,
                        engine,
                    )?;
                    let still_matches = recheck
                        .ast_violations
                        .iter()
                        .any(|v| v.rule == expected_rule && v.line == Some(ann.target_line));
                    if still_matches {
                        results.push(RuleTestCaseResult {
                            rule_id: ann.rule_id,
                            source: rel_label.to_string(),
                            kind: CaseKind::Invalid,
                            line: Some(ann.target_line),
                            snippet: target_snippet,
                            passed: false,
                            fix_checked: true,
                            idempotent: false,
                            failure: Some(format!(
                                "autofix on line {} is not idempotent: '{actual_line}' still matches '{expected_rule}'",
                                ann.target_line
                            )),
                        });
                        continue;
                    }

                    results.push(RuleTestCaseResult {
                        rule_id: ann.rule_id,
                        source: rel_label.to_string(),
                        kind: CaseKind::Invalid,
                        line: Some(ann.target_line),
                        snippet: target_snippet,
                        passed: true,
                        fix_checked: true,
                        idempotent: true,
                        failure: None,
                    });
                } else {
                    results.push(RuleTestCaseResult {
                        rule_id: ann.rule_id,
                        source: rel_label.to_string(),
                        kind: CaseKind::Invalid,
                        line: Some(ann.target_line),
                        snippet: target_snippet,
                        passed: true,
                        fix_checked: false,
                        idempotent: true,
                        failure: None,
                    });
                }
            }
        }
    }

    Ok(results)
}

fn collect_fixture_files(
    repo_root: &Path,
    explicit_path: Option<&Path>,
) -> Result<Vec<(String, PathBuf, Language)>> {
    let target = match explicit_path {
        Some(p) => {
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                repo_root.join(p)
            };
            if !resolved.exists() {
                bail!("fixture path '{}' does not exist", resolved.display());
            }
            resolved
        }
        None => {
            let default_dir = repo_root.join("polybound-tests");
            if !default_dir.exists() {
                return Ok(Vec::new());
            }
            default_dir
        }
    };

    let mut out = Vec::new();
    if target.is_file() {
        if let Some(lang) = Language::from_path(&target) {
            let label = target
                .strip_prefix(repo_root)
                .map(normalize_rel_path)
                .unwrap_or_else(|_| target.to_string_lossy().to_string());
            out.push((label, target, lang));
        }
        return Ok(out);
    }

    collect_dir_recursive(repo_root, &target, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_dir_recursive(
    repo_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, Language)>,
) -> Result<()> {
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read directory '{}'", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_dir_recursive(repo_root, &path, out)?;
        } else if path.is_file() {
            if let Some(lang) = Language::from_path(&path) {
                let label = path
                    .strip_prefix(repo_root)
                    .map(normalize_rel_path)
                    .unwrap_or_else(|_| path.to_string_lossy().to_string());
                out.push((label, path, lang));
            }
        }
    }
    Ok(())
}

fn synthetic_path_for_lang(lang: Language) -> String {
    synthetic_path_for_lang_static(lang).to_string()
}

fn synthetic_path_for_lang_static(lang: Language) -> &'static str {
    match lang {
        Language::TypeScript => "fixture_case.ts",
        Language::JavaScript => "fixture_case.js",
        Language::Python => "fixture_case.py",
        Language::Go => "fixture_case.go",
        Language::Rust => "fixture_case.rs",
    }
}

fn first_non_empty_line(code: &str) -> String {
    code.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn runs_inline_yaml_valid_invalid_and_autofix_idempotency_tests() {
        let dir = tempdir().unwrap();
        let yaml = r#"
version: 1
languages: [typescript, rust]
elements:
  - type: domain
    patterns: ["src/domain/**"]
  - type: mcp
    patterns: ["crates/mcp/**"]
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    fix: "logger.info($$$ARGS)"
    message: "Use structured logger"
    tests:
      valid:
        - "logger.info('order', id);"
        - "console.error('fatal');"
      invalid:
        - code: "console.log('order', id);"
          fix: "logger.info('order', id);"
  - id: no-println-in-mcp
    languages: [rust]
    elements: [mcp]
    pattern: "println!($$$ARGS)"
    message: "No println! in mcp"
    tests:
      valid:
        - 'fn main() { eprintln!("ok"); }'
      invalid:
        - 'fn main() { println!("bad"); }'
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_rule_tests(dir.path(), &spec, &RuleTestOptions::default()).unwrap();

        assert!(!report.has_failures(), "got: {:?}", report);
        assert_eq!(report.rules_tested, 2);
        assert_eq!(report.total_cases, 5);
        assert_eq!(report.passed, 5);
        assert_eq!(report.failed, 0);
    }

    #[test]
    fn detects_autofix_mismatch_and_non_idempotent_fix() {
        let dir = tempdir().unwrap();
        let yaml = r#"
version: 1
languages: [typescript]
astRules:
  - id: bad-fix-rule
    languages: [typescript]
    pattern: "console.log($$$ARGS)"
    fix: "console.log('still-bad', $$$ARGS)"
    message: "No console.log"
    tests:
      invalid:
        - code: "console.log('x')"
          fix: "console.log('still-bad', 'x')"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_rule_tests(dir.path(), &spec, &RuleTestOptions::default()).unwrap();

        assert!(report.has_failures());
        assert_eq!(report.failed, 1);
        let failure = report.summaries[0].cases[0].failure.as_deref().unwrap();
        assert!(
            failure.contains("not idempotent"),
            "expected idempotency failure, got: {failure}"
        );
    }

    #[test]
    fn runs_annotated_ruleid_ok_and_expect_fix_fixture_files() {
        let dir = tempdir().unwrap();
        let tests_dir = dir.path().join("polybound-tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            tests_dir.join("console_rules.ts"),
            r#"// polybound-test element: domain

// ok: no-console-log
logger.info('created', id);

// ruleid: no-console-log
// expect-fix: logger.info('debug', id);
console.log('debug', id);
"#,
        )
        .unwrap();

        let yaml = r#"
version: 1
languages: [typescript]
elements:
  - type: domain
    patterns: ["src/domain/**"]
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    fix: "logger.info($$$ARGS)"
    message: "No console.log in domain"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_rule_tests(dir.path(), &spec, &RuleTestOptions::default()).unwrap();

        assert!(!report.has_failures(), "got: {:?}", report);
        assert_eq!(report.rules_tested, 1);
        assert_eq!(report.total_cases, 2);
        assert_eq!(report.passed, 2);
        let invalid_case = report.summaries[0]
            .cases
            .iter()
            .find(|c| c.kind == CaseKind::Invalid)
            .unwrap();
        assert!(invalid_case.fix_checked);
        assert!(invalid_case.idempotent);
    }
}
