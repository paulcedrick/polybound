use std::path::Path;

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Serialize;

use crate::{DefaultPolicy, ElementClassifier, Language, PolyboundSpec, Severity};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainedLayoutRule {
    pub pattern: String,
    pub expected: String,
    pub passed: bool,
    pub exempt_entry_file: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainedAstRule {
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub has_fix: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathExplanation {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<Language>,
    pub language_enabled: bool,
    pub ignored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_description: Option<String>,
    pub allowed_targets: Vec<String>,
    pub allow_matrix_explicit: bool,
    pub default_policy: DefaultPolicy,
    pub entry_points: Vec<String>,
    pub is_entry_point: bool,
    pub encapsulate_internals: Severity,
    pub no_orphans: Severity,
    pub orphan_exempt: bool,
    pub deny_transitive_targets: Vec<String>,
    pub layout_rules: Vec<ExplainedLayoutRule>,
    pub ast_rules: Vec<ExplainedAstRule>,
}

/// Computes the complete architectural classification and applicable rule set for `raw_path`.
pub fn explain_path(spec: &PolyboundSpec, raw_path: &str) -> Result<PathExplanation> {
    let classifier = ElementClassifier::compile(spec)?;
    let path = raw_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();

    let language = Language::from_path(Path::new(&path));
    let language_enabled = language
        .map(|lang| spec.languages.contains(&lang))
        .unwrap_or(false);
    let ignored = classifier.is_ignored(&path);

    let (element, matched_pattern) = match classifier.classify_with_pattern(&path) {
        Some((elem, pat)) => (
            Some(elem.to_string()),
            if pat.is_empty() {
                None
            } else {
                Some(pat.to_string())
            },
        ),
        None => (None, None),
    };

    let element_description = element
        .as_deref()
        .and_then(|e| spec.element_spec(e))
        .and_then(|es| es.description.clone());

    let (allowed_targets, allow_matrix_explicit) = match element.as_deref() {
        Some(elem) => match spec.allow_matrix.get(elem) {
            Some(targets) => (targets.clone(), true),
            None => (Vec::new(), false),
        },
        None => (Vec::new(), false),
    };

    let entry_points: Vec<String> = element
        .as_deref()
        .and_then(|e| classifier.entry_points_for(e))
        .map(|eps| eps.to_vec())
        .unwrap_or_default();

    let file_name = Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let is_entry_point = !entry_points.is_empty() && entry_points.iter().any(|ep| ep == file_name);

    let orphan_exempt = classifier.is_orphan_exempt(&path, element.as_deref());

    let deny_transitive_targets: Vec<String> = match element.as_deref() {
        Some(elem) => spec
            .rules
            .deny_transitive
            .iter()
            .filter(|r| r.severity.is_enabled() && r.from == elem)
            .map(|r| r.to.clone())
            .collect(),
        None => Vec::new(),
    };

    let layout_rules: Vec<ExplainedLayoutRule> = classifier
        .matching_layout_rules(&path)
        .into_iter()
        .map(|m| ExplainedLayoutRule {
            pattern: m.pattern,
            expected: m.expected,
            passed: m.passed,
            exempt_entry_file: m.exempt_entry_file,
        })
        .collect();

    let mut ast_rules = Vec::new();
    if let Some(lang) = language {
        if language_enabled && !ignored {
            for rule in &spec.ast_rules {
                if !rule.severity.is_enabled() {
                    continue;
                }
                let target_langs = rule.effective_languages(&spec.languages);
                if !target_langs.contains(&lang) {
                    continue;
                }
                if !rule.elements.is_empty() {
                    match element.as_deref() {
                        Some(e) if rule.elements.iter().any(|allowed| allowed == e) => {}
                        _ => continue,
                    }
                }
                if let Some(paths_set) = build_optional_globset(&rule.paths, &rule.id)? {
                    if !paths_set.is_match(&path) {
                        continue;
                    }
                }
                if let Some(not_paths_set) = build_optional_globset(&rule.not_paths, &rule.id)? {
                    if not_paths_set.is_match(&path) {
                        continue;
                    }
                }
                ast_rules.push(ExplainedAstRule {
                    id: rule.id.clone(),
                    rule: format!("ast/{}", rule.id),
                    severity: rule.severity,
                    origin: rule.origin.clone(),
                    has_fix: rule.fix.is_some(),
                    fix: rule.fix.clone(),
                    message: rule.message.clone(),
                    remediation: rule.remediation.clone(),
                });
            }
        }
    }

    Ok(PathExplanation {
        path,
        language,
        language_enabled,
        ignored,
        element,
        matched_pattern,
        element_description,
        allowed_targets,
        allow_matrix_explicit,
        default_policy: spec.rules.default,
        entry_points,
        is_entry_point,
        encapsulate_internals: spec.rules.encapsulate_internals,
        no_orphans: spec.rules.no_orphans.severity,
        orphan_exempt,
        deny_transitive_targets,
        layout_rules,
        ast_rules,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_path_with_inherited_preset_rules_and_layout() {
        let yaml = r#"
version: 1
extends: ["preset:hexagonal", "preset:agent-guardrails"]
rules:
  layout:
    "src/domain/**": snake_case
astRules:
  - id: no-console-log-in-core
    fix: "logger.$METHOD($$$ARGS)"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let explained = explain_path(&spec, "./src/domain/order_service.ts").unwrap();

        assert_eq!(explained.path, "src/domain/order_service.ts");
        assert_eq!(explained.language, Some(Language::TypeScript));
        assert!(explained.language_enabled);
        assert!(!explained.ignored);
        assert_eq!(explained.element.as_deref(), Some("domain"));
        assert!(explained.allowed_targets.is_empty());
        assert!(explained.allow_matrix_explicit);
        assert!(explained.entry_points.contains(&"index.ts".to_string()));
        assert!(!explained.is_entry_point);
        assert_eq!(explained.layout_rules.len(), 1);
        assert!(explained.layout_rules[0].passed);

        let console_rule = explained
            .ast_rules
            .iter()
            .find(|r| r.id == "no-console-log-in-core")
            .expect("expected hexagonal console rule");
        assert_eq!(console_rule.origin.as_deref(), Some("preset:hexagonal"));
        assert!(console_rule.has_fix);

        let empty_catch = explained
            .ast_rules
            .iter()
            .find(|r| r.id == "no-empty-catch")
            .expect("expected agent-guardrails empty-catch rule");
        assert_eq!(
            empty_catch.origin.as_deref(),
            Some("preset:agent-guardrails")
        );

        // Rust-only rules must not apply to a .ts file
        assert!(!explained.ast_rules.iter().any(|r| r.id == "no-rust-unwrap"));
    }

    #[test]
    fn respects_not_paths_and_entrypoints_in_explain() {
        let yaml = r#"
version: 1
extends: ["preset:hexagonal", "preset:agent-guardrails"]
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();

        let entry = explain_path(&spec, "src/domain/index.ts").unwrap();
        assert!(entry.is_entry_point);

        // Test files are excluded by `notPaths` on agent-guardrails rules
        let test_file = explain_path(&spec, "src/domain/order.test.ts").unwrap();
        assert!(!test_file.ast_rules.iter().any(|r| r.id == "no-empty-catch"));
    }
}
