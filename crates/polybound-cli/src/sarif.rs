use std::collections::BTreeMap;

use polybound_graph::CheckReport;
use polybound_spec::{Severity, Violation, ViolationKind};
use serde_json::{json, Map, Value};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const TOOL_INFO_URI: &str = "https://github.com/paulcedrick/polybound";

/// Render a [`CheckReport`] as a SARIF 2.1.0 document compatible with GitHub Code Scanning.
pub fn render_sarif(report: &CheckReport) -> Value {
    let mut rules_by_id: BTreeMap<&str, &Violation> = BTreeMap::new();
    for v in &report.violations {
        rules_by_id.entry(v.rule.as_str()).or_insert(v);
    }

    let rules: Vec<Value> = rules_by_id
        .into_values()
        .map(build_rule_descriptor)
        .collect();

    let results: Vec<Value> = report.violations.iter().map(build_result).collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "polybound",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ]
    })
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Off => "note",
    }
}

fn kind_tag(kind: &ViolationKind) -> &'static str {
    match kind {
        ViolationKind::DisallowedDependency => "boundary",
        ViolationKind::DeepInternalImport => "encapsulation",
        ViolationKind::CircularDependency => "cycle",
        ViolationKind::OrphanModule => "orphan",
        ViolationKind::ForbiddenTransitiveDependency => "transitive",
        ViolationKind::InvalidLayout => "layout",
        ViolationKind::AstRule => "ast-rule",
        ViolationKind::InvalidSuppression => "suppression",
    }
}

fn rule_short_description(v: &Violation) -> String {
    match v.kind {
        ViolationKind::DisallowedDependency => {
            format!("Architectural boundary rule `{}`", v.rule)
        }
        ViolationKind::DeepInternalImport => {
            format!("Module encapsulation rule `{}`", v.rule)
        }
        ViolationKind::CircularDependency => "Circular module dependency detected".to_string(),
        ViolationKind::OrphanModule => {
            format!("Orphan module detection rule `{}`", v.rule)
        }
        ViolationKind::ForbiddenTransitiveDependency => {
            format!("Transitive dependency reachability rule `{}`", v.rule)
        }
        ViolationKind::InvalidLayout => {
            format!("Filesystem naming/layout rule `{}`", v.rule)
        }
        ViolationKind::AstRule => {
            format!("Inline AST rule `{}`", v.rule)
        }
        ViolationKind::InvalidSuppression => {
            format!("Inline suppression directive rule `{}`", v.rule)
        }
    }
}

fn build_rule_descriptor(v: &Violation) -> Value {
    let mut rule = Map::new();
    rule.insert("id".to_string(), Value::String(v.rule.clone()));
    rule.insert(
        "shortDescription".to_string(),
        json!({ "text": rule_short_description(v) }),
    );
    rule.insert(
        "defaultConfiguration".to_string(),
        json!({ "level": sarif_level(v.severity) }),
    );

    if let Some(help) = build_help(v) {
        rule.insert("help".to_string(), help);
    }

    if let Some(adr) = &v.adr {
        if adr.starts_with("http://") || adr.starts_with("https://") {
            rule.insert("helpUri".to_string(), Value::String(adr.clone()));
        }
    }

    rule.insert(
        "properties".to_string(),
        json!({
            "tags": ["architecture", kind_tag(&v.kind)],
        }),
    );

    Value::Object(rule)
}

fn build_help(v: &Violation) -> Option<Value> {
    let mut text_parts = Vec::new();
    let mut md_parts = Vec::new();

    if let Some(fix) = &v.remediation {
        text_parts.push(fix.clone());
        md_parts.push(format!("**Fix:** {fix}"));
    }
    if let Some(adr) = &v.adr {
        text_parts.push(format!("Docs: {adr}"));
        if adr.starts_with("http://") || adr.starts_with("https://") {
            md_parts.push(format!("**Docs:** [{adr}]({adr})"));
        } else {
            md_parts.push(format!("**Docs:** `{adr}`"));
        }
    }

    if text_parts.is_empty() {
        return None;
    }

    Some(json!({
        "text": text_parts.join("\n"),
        "markdown": md_parts.join("\n\n"),
    }))
}

fn build_result(v: &Violation) -> Value {
    let mut msg = v.message.clone();
    if let Some(fix) = &v.remediation {
        msg.push_str("\n\nFix: ");
        msg.push_str(fix);
    }
    if let Some(adr) = &v.adr {
        msg.push_str("\nDocs: ");
        msg.push_str(adr);
    }

    // GitHub Code Scanning requires startLine >= 1 to attach inline PR annotations.
    let mut region = Map::new();
    region.insert("startLine".to_string(), json!(v.line.unwrap_or(1).max(1)));
    if let Some(col) = v.column.filter(|c| *c >= 1) {
        region.insert("startColumn".to_string(), json!(col));
    }
    if let (Some(start), Some(end)) = (v.byte_start, v.byte_end) {
        if end > start {
            region.insert("byteOffset".to_string(), json!(start));
            region.insert("byteLength".to_string(), json!(end - start));
        }
    }

    let uri = normalize_sarif_uri(&v.file);

    json!({
        "ruleId": v.rule,
        "level": sarif_level(v.severity),
        "message": {
            "text": msg,
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": Value::Object(region),
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": v.fingerprint(),
        },
    })
}

fn normalize_sarif_uri(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .trim_start_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report(violations: Vec<Violation>) -> CheckReport {
        CheckReport {
            files_scanned: 10,
            edges_checked: 20,
            suppressed_by_baseline: 0,
            suppressed_by_comment: 0,
            elapsed_ms: 5,
            cache: Default::default(),
            violations,
            element_edges: vec![],
        }
    }

    #[test]
    fn empty_report_emits_valid_sarif_envelope() {
        let sarif = render_sarif(&sample_report(vec![]));
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["$schema"], SARIF_SCHEMA);
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "polybound");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"], json!([]));
        assert_eq!(sarif["runs"][0]["results"], json!([]));
    }

    #[test]
    fn maps_violations_with_deduped_rules_fingerprints_spans_and_line_fallback() {
        let v1 = Violation {
            rule: "boundary/domain->infra".to_string(),
            kind: ViolationKind::DisallowedDependency,
            severity: Severity::Error,
            file: "./packages\\domain\\order.ts".to_string(),
            line: Some(12),
            column: Some(5),
            byte_start: Some(120),
            byte_end: Some(152),
            from_element: Some("domain".to_string()),
            to_element: Some("infra".to_string()),
            import_specifier: Some("../infra/db".to_string()),
            target_file: Some("packages/infra/db.ts".to_string()),
            message: "domain cannot import infra".to_string(),
            remediation: Some("Use a port interface.".to_string()),
            adr: Some("https://example.com/adrs/001".to_string()),
            suggested_fix: None,
        };
        let v2 = Violation {
            rule: "boundary/domain->infra".to_string(),
            kind: ViolationKind::DisallowedDependency,
            severity: Severity::Error,
            file: "packages/domain/user.ts".to_string(),
            line: None,
            column: None,
            byte_start: None,
            byte_end: None,
            from_element: Some("domain".to_string()),
            to_element: Some("infra".to_string()),
            import_specifier: Some("../infra/http".to_string()),
            target_file: Some("packages/infra/http.ts".to_string()),
            message: "domain cannot import infra".to_string(),
            remediation: Some("Use a port interface.".to_string()),
            adr: None,
            suggested_fix: None,
        };
        let v3 = Violation {
            rule: "layout/snake_case".to_string(),
            kind: ViolationKind::InvalidLayout,
            severity: Severity::Warning,
            file: "crates/app/src/BadName.rs".to_string(),
            line: None,
            column: None,
            byte_start: None,
            byte_end: None,
            from_element: None,
            to_element: None,
            import_specifier: None,
            target_file: None,
            message: "File must use snake_case".to_string(),
            remediation: None,
            adr: Some("docs/adrs/naming.md".to_string()),
            suggested_fix: None,
        };

        let expected_fp = v1.fingerprint();
        let sarif = render_sarif(&sample_report(vec![v1, v2, v3]));

        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "boundary/domain->infra");
        assert_eq!(rules[0]["helpUri"], "https://example.com/adrs/001");
        assert_eq!(rules[1]["id"], "layout/snake_case");
        assert!(rules[1].get("helpUri").is_none());

        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);

        let region0 = &results[0]["locations"][0]["physicalLocation"]["region"];
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "packages/domain/order.ts"
        );
        assert_eq!(region0["startLine"], 12);
        assert_eq!(region0["startColumn"], 5);
        assert_eq!(region0["byteOffset"], 120);
        assert_eq!(region0["byteLength"], 32);
        assert_eq!(
            results[0]["partialFingerprints"]["primaryLocationLineHash"],
            expected_fp
        );
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("Fix: Use a port interface."));

        let region1 = &results[1]["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region1["startLine"], 1);
        assert!(region1.get("startColumn").is_none());
        assert!(region1.get("byteOffset").is_none());

        assert_eq!(results[2]["level"], "warning");
    }
}
