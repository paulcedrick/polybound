use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::{
    AstMatcher, AstRuleSpec, AstRuleTests, DefaultPolicy, ElementSpec, HookTarget, Language,
    NamingStyle, NoOrphansConfig, PolyboundSpec, RemediationHint, RulesConfig, Severity,
    SyncConfig, TransitiveRule,
};

#[derive(Debug, Clone, Copy)]
pub struct PresetInfo {
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub yaml: &'static str,
}

const PRESETS: &[PresetInfo] = &[
    PresetInfo {
        name: "hexagonal",
        category: "topology",
        description: "Hexagonal / Clean layers (domain, application, infra, ui) with strict allowMatrix, cycles, encapsulation, and core logging guardrail",
        yaml: include_str!("../presets/hexagonal.yaml"),
    },
    PresetInfo {
        name: "layered",
        category: "topology",
        description: "Classic layered architecture (presentation -> service -> data -> shared) with cycle detection",
        yaml: include_str!("../presets/layered.yaml"),
    },
    PresetInfo {
        name: "agent-guardrails",
        category: "guardrails",
        description: "Layer-agnostic AST guardrails catching common AI-agent bugs (empty catch, bare except pass, .unwrap(), todo!(), dbg!(), eval())",
        yaml: include_str!("../presets/agent_guardrails.yaml"),
    },
];

pub fn builtin_presets() -> &'static [PresetInfo] {
    PRESETS
}

pub fn find_builtin_preset(specifier: &str) -> Option<&'static PresetInfo> {
    let key = specifier.strip_prefix("preset:").unwrap_or(specifier);
    PRESETS.iter().find(|p| p.name == key)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRulesConfig {
    #[serde(default)]
    default: Option<DefaultPolicy>,
    #[serde(default)]
    allow_type_only: Option<bool>,
    #[serde(default)]
    no_cycles: Option<Severity>,
    #[serde(default)]
    encapsulate_internals: Option<Severity>,
    #[serde(default)]
    no_orphans: Option<NoOrphansConfig>,
    #[serde(default)]
    deny_transitive: Vec<TransitiveRule>,
    #[serde(default)]
    layout: BTreeMap<String, NamingStyle>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAstRuleSpec {
    id: String,
    #[serde(default)]
    languages: Vec<Language>,
    #[serde(default)]
    elements: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    not_paths: Vec<String>,
    #[serde(default)]
    severity: Option<Severity>,
    #[serde(flatten)]
    matcher: AstMatcher,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    adr: Option<String>,
    #[serde(default)]
    tests: Option<AstRuleTests>,
    #[serde(skip)]
    origin: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSyncConfig {
    #[serde(default)]
    agents_md: Option<String>,
    #[serde(default)]
    hooks: Vec<HookTarget>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolyboundSpec {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    extends: Vec<String>,
    #[serde(default)]
    languages: Option<Vec<Language>>,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    elements: Vec<ElementSpec>,
    #[serde(default)]
    allow_matrix: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rules: RawRulesConfig,
    #[serde(default)]
    remediation: BTreeMap<String, RemediationHint>,
    #[serde(default)]
    ast_rules: Vec<RawAstRuleSpec>,
    #[serde(default)]
    sync: RawSyncConfig,
    #[serde(default)]
    baseline: Option<String>,
}

pub(crate) fn load_and_resolve_path(path: &Path) -> Result<PolyboundSpec> {
    let (spec, _) = load_and_resolve_path_with_sources(path)?;
    Ok(spec)
}

pub(crate) fn load_and_resolve_path_with_sources(
    path: &Path,
) -> Result<(PolyboundSpec, Vec<std::path::PathBuf>)> {
    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let canonical_key = canonical_path.to_string_lossy().to_string();
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let raw: RawPolyboundSpec = serde_yaml::from_str(&content)
        .with_context(|| format!("failed to parse YAML in {}", path.display()))?;

    let mut stack = vec![canonical_key];
    let mut sources = vec![canonical_path];
    let merged = resolve_raw(raw, path.parent(), &mut stack, &mut sources)?;
    let spec = materialize(merged)?;
    spec.validate()?;
    Ok((spec, sources))
}

pub(crate) fn load_and_resolve_str(yaml: &str) -> Result<PolyboundSpec> {
    let raw: RawPolyboundSpec =
        serde_yaml::from_str(yaml).context("failed to parse polybound YAML")?;
    let mut stack = vec!["<inline>".to_string()];
    let mut sources = Vec::new();
    let merged = resolve_raw(raw, None, &mut stack, &mut sources)?;
    let spec = materialize(merged)?;
    spec.validate()?;
    Ok(spec)
}

fn resolve_raw(
    raw: RawPolyboundSpec,
    base_dir: Option<&Path>,
    stack: &mut Vec<String>,
    sources: &mut Vec<std::path::PathBuf>,
) -> Result<RawPolyboundSpec> {
    let declared_extends = raw.extends.clone();
    let mut acc = RawPolyboundSpec::default();

    for entry in &declared_extends {
        let (parent_raw, parent_dir, visit_key) = if let Some(preset_name) =
            entry.strip_prefix("preset:")
        {
            let Some(preset) = find_builtin_preset(preset_name) else {
                let available: Vec<&str> = PRESETS.iter().map(|p| p.name).collect();
                bail!(
                    "unknown built-in preset '{entry}' (available presets: {})",
                    available
                        .iter()
                        .map(|n| format!("preset:{n}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            };
            let parsed: RawPolyboundSpec = serde_yaml::from_str(preset.yaml)
                .with_context(|| format!("failed to parse built-in preset '{entry}'"))?;
            (parsed, None, format!("preset:{}", preset.name))
        } else {
            let Some(dir) = base_dir else {
                bail!(
                    "cannot resolve relative extends path '{entry}' from inline YAML (use 'preset:<name>' or load from a file path)"
                );
            };
            let target = dir.join(entry);
            let canonical_target = target.canonicalize().unwrap_or_else(|_| target.clone());
            let key = canonical_target.to_string_lossy().to_string();
            let content = std::fs::read_to_string(&target).with_context(|| {
                format!(
                    "failed to read extended config '{}' (resolved to {})",
                    entry,
                    target.display()
                )
            })?;
            let parsed: RawPolyboundSpec = serde_yaml::from_str(&content)
                .with_context(|| format!("failed to parse extended YAML '{}'", target.display()))?;
            if !sources.contains(&canonical_target) {
                sources.push(canonical_target);
            }
            (parsed, target.parent().map(Path::to_path_buf), key)
        };

        if stack.contains(&visit_key) {
            bail!(
                "circular `extends` detected: {} -> {visit_key}",
                stack.join(" -> ")
            );
        }

        let origin_label = if entry.starts_with("preset:") {
            visit_key.clone()
        } else {
            entry.clone()
        };

        stack.push(visit_key);
        let mut resolved_parent = resolve_raw(parent_raw, parent_dir.as_deref(), stack, sources)?;
        stack.pop();

        for rule in &mut resolved_parent.ast_rules {
            if rule.origin.is_none() {
                rule.origin = Some(origin_label.clone());
            }
        }

        merge_into(&mut acc, resolved_parent);
    }

    merge_into(&mut acc, raw);
    acc.extends = declared_extends;
    Ok(acc)
}

fn merge_into(base: &mut RawPolyboundSpec, overlay: RawPolyboundSpec) {
    if overlay.version.is_some() {
        base.version = overlay.version;
    }
    if overlay.languages.is_some() {
        base.languages = overlay.languages;
    }

    for pat in overlay.ignore {
        if !base.ignore.contains(&pat) {
            base.ignore.push(pat);
        }
    }

    // Merge elements by type_name (overlay replaces matching type, appends new ones)
    for elem in overlay.elements {
        if let Some(existing) = base
            .elements
            .iter_mut()
            .find(|e| e.type_name == elem.type_name)
        {
            *existing = elem;
        } else {
            base.elements.push(elem);
        }
    }

    // Merge allowMatrix by source element
    for (from, targets) in overlay.allow_matrix {
        base.allow_matrix.insert(from, targets);
    }

    // Merge rules
    if overlay.rules.default.is_some() {
        base.rules.default = overlay.rules.default;
    }
    if overlay.rules.allow_type_only.is_some() {
        base.rules.allow_type_only = overlay.rules.allow_type_only;
    }
    if overlay.rules.no_cycles.is_some() {
        base.rules.no_cycles = overlay.rules.no_cycles;
    }
    if overlay.rules.encapsulate_internals.is_some() {
        base.rules.encapsulate_internals = overlay.rules.encapsulate_internals;
    }
    if overlay.rules.no_orphans.is_some() {
        base.rules.no_orphans = overlay.rules.no_orphans;
    }
    for rule in overlay.rules.deny_transitive {
        if let Some(existing) = base
            .rules
            .deny_transitive
            .iter_mut()
            .find(|r| r.from == rule.from && r.to == rule.to)
        {
            *existing = rule;
        } else {
            base.rules.deny_transitive.push(rule);
        }
    }
    for (glob, style) in overlay.rules.layout {
        base.rules.layout.insert(glob, style);
    }

    // Merge remediation by edge key
    for (edge, hint) in overlay.remediation {
        base.remediation.insert(edge, hint);
    }

    // Merge astRules by `id` (supports partial overrides like `severity: off`)
    for rule in overlay.ast_rules {
        if let Some(existing) = base.ast_rules.iter_mut().find(|r| r.id == rule.id) {
            if !rule.languages.is_empty() {
                existing.languages = rule.languages;
            }
            if !rule.elements.is_empty() {
                existing.elements = rule.elements;
            }
            if !rule.paths.is_empty() {
                existing.paths = rule.paths;
            }
            if !rule.not_paths.is_empty() {
                existing.not_paths = rule.not_paths;
            }
            if rule.severity.is_some() {
                existing.severity = rule.severity;
            }
            if rule.matcher.has_primary_clause()
                || rule.matcher.inside.is_some()
                || rule.matcher.not_inside.is_some()
                || !rule.matcher.where_clauses.is_empty()
                || !rule.matcher.not_where.is_empty()
            {
                existing.matcher = rule.matcher;
            }
            if rule.fix.is_some() {
                existing.fix = rule.fix;
            }
            if rule.message.is_some() {
                existing.message = rule.message;
            }
            if rule.remediation.is_some() {
                existing.remediation = rule.remediation;
            }
            if rule.adr.is_some() {
                existing.adr = rule.adr;
            }
            if rule.tests.is_some() {
                existing.tests = rule.tests;
            }
            if existing.origin.is_none() && rule.origin.is_some() {
                existing.origin = rule.origin;
            }
        } else {
            base.ast_rules.push(rule);
        }
    }

    // Merge sync
    if overlay.sync.agents_md.is_some() {
        base.sync.agents_md = overlay.sync.agents_md;
    }
    if !overlay.sync.hooks.is_empty() {
        base.sync.hooks = overlay.sync.hooks;
    }

    if overlay.baseline.is_some() {
        base.baseline = overlay.baseline;
    }
}

fn materialize(raw: RawPolyboundSpec) -> Result<PolyboundSpec> {
    let mut ast_rules = Vec::with_capacity(raw.ast_rules.len());
    for r in raw.ast_rules {
        let severity = r.severity.unwrap_or_default();
        let message = match r.message {
            Some(msg) => msg,
            None if !severity.is_enabled() => String::new(),
            None => bail!(
                "astRule '{}' is missing required field 'message' (only rules with `severity: off` or overriding a preset rule may omit 'message')",
                r.id
            ),
        };
        ast_rules.push(AstRuleSpec {
            id: r.id,
            languages: r.languages,
            elements: r.elements,
            paths: r.paths,
            not_paths: r.not_paths,
            severity,
            matcher: r.matcher,
            fix: r.fix,
            message,
            remediation: r.remediation,
            adr: r.adr,
            tests: r.tests,
            origin: r.origin,
        });
    }

    let defaults = RulesConfig::default();
    let rules = RulesConfig {
        default: raw.rules.default.unwrap_or(defaults.default),
        allow_type_only: raw
            .rules
            .allow_type_only
            .unwrap_or(defaults.allow_type_only),
        no_cycles: raw.rules.no_cycles.unwrap_or(defaults.no_cycles),
        encapsulate_internals: raw
            .rules
            .encapsulate_internals
            .unwrap_or(defaults.encapsulate_internals),
        no_orphans: raw.rules.no_orphans.unwrap_or(defaults.no_orphans),
        deny_transitive: raw.rules.deny_transitive,
        layout: raw.rules.layout,
    };

    Ok(PolyboundSpec {
        version: raw.version.unwrap_or(1),
        extends: raw.extends,
        languages: raw.languages.unwrap_or_else(Language::all),
        ignore: raw.ignore,
        elements: raw.elements,
        allow_matrix: raw.allow_matrix,
        rules,
        remediation: raw.remediation,
        ast_rules,
        sync: SyncConfig {
            agents_md: raw.sync.agents_md,
            hooks: raw.sync.hooks,
        },
        baseline: raw.baseline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_presets_parse_and_validate() {
        for preset in builtin_presets() {
            let spec = PolyboundSpec::from_yaml_str(preset.yaml)
                .unwrap_or_else(|e| panic!("preset '{}' failed to validate: {e:#}", preset.name));
            assert_eq!(spec.version, 1);
        }
    }

    #[test]
    fn extends_merges_hexagonal_and_agent_guardrails_with_id_override() {
        let yaml = r#"
version: 1
extends: ["preset:hexagonal", "preset:agent-guardrails"]
astRules:
  - id: no-rust-unwrap
    severity: off
  - id: no-rust-dbg
    severity: error
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        assert_eq!(spec.elements.len(), 4);
        assert!(!spec.is_edge_allowed("domain", "infra"));
        assert!(spec.is_edge_allowed("application", "domain"));

        let unwrap_rule = spec
            .ast_rules
            .iter()
            .find(|r| r.id == "no-rust-unwrap")
            .unwrap();
        assert_eq!(unwrap_rule.severity, Severity::Off);

        let dbg_rule = spec
            .ast_rules
            .iter()
            .find(|r| r.id == "no-rust-dbg")
            .unwrap();
        assert_eq!(dbg_rule.severity, Severity::Error);

        assert!(spec
            .ast_rules
            .iter()
            .any(|r| r.id == "no-python-swallowed-except"));
    }

    #[test]
    fn agent_guardrails_composes_with_custom_elements_without_error() {
        let yaml = r#"
version: 1
extends: ["preset:agent-guardrails"]
elements:
  - type: billing
    patterns: ["services/billing/**"]
allowMatrix:
  billing: []
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        assert_eq!(spec.elements.len(), 1);
        assert!(spec.ast_rules.len() >= 5);
    }

    #[test]
    fn rejects_unknown_preset_with_helpful_list() {
        let yaml = r#"
version: 1
extends: ["preset:nonexistent"]
"#;
        let err = PolyboundSpec::from_yaml_str(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("preset:hexagonal"), "got: {msg}");
        assert!(msg.contains("preset:agent-guardrails"), "got: {msg}");
    }
}
