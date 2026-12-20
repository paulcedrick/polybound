pub mod baseline;
pub mod classifier;
pub mod explain;
pub mod presets;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

pub use baseline::Baseline;
pub use classifier::{ElementClassifier, LayoutCheck, LayoutRuleMatch};
pub use explain::{explain_path, ExplainedAstRule, ExplainedLayoutRule, PathExplanation};
pub use presets::{builtin_presets, find_builtin_preset, PresetInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    TypeScript,
    JavaScript,
    Python,
    Go,
    Rust,
}

impl Language {
    pub fn all() -> Vec<Self> {
        vec![
            Self::TypeScript,
            Self::JavaScript,
            Self::Python,
            Self::Go,
            Self::Rust,
        ]
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "ts" | "tsx" | "mts" | "cts" => Some(Self::TypeScript),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            "rs" => Some(Self::Rust),
            _ => None,
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        path.extension()
            .and_then(|e| e.to_str())
            .and_then(Self::from_extension)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Rust => "rust",
        }
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.to_ascii_lowercase().as_str() {
            "typescript" | "ts" | "tsx" => Ok(Self::TypeScript),
            "javascript" | "js" | "jsx" => Ok(Self::JavaScript),
            "python" | "py" => Ok(Self::Python),
            "go" | "golang" => Ok(Self::Go),
            "rust" | "rs" => Ok(Self::Rust),
            other => Err(serde::de::Error::custom(format!(
                "unsupported language '{other}' (expected typescript, javascript, python, go, or rust)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Off,
    Warning,
    #[default]
    Error,
}

impl Severity {
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DefaultPolicy {
    Allow,
    #[default]
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum NamingStyle {
    PascalCase,
    CamelCase,
    SnakeCase,
    KebabCase,
    Regex(String),
}

impl NamingStyle {
    pub fn label(&self) -> String {
        match self {
            Self::PascalCase => "PascalCase".to_string(),
            Self::CamelCase => "camelCase".to_string(),
            Self::SnakeCase => "snake_case".to_string(),
            Self::KebabCase => "kebab-case".to_string(),
            Self::Regex(r) => format!("regex:{r}"),
        }
    }
}

impl<'de> Deserialize<'de> for NamingStyle {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "PascalCase" => Ok(Self::PascalCase),
            "camelCase" => Ok(Self::CamelCase),
            "snake_case" => Ok(Self::SnakeCase),
            "kebab-case" => Ok(Self::KebabCase),
            other => {
                if let Some(pat) = other.strip_prefix("regex:") {
                    Ok(Self::Regex(pat.to_string()))
                } else {
                    Ok(Self::Regex(other.to_string()))
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElementSpec {
    #[serde(rename = "type")]
    pub type_name: String,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoOrphansConfig {
    #[serde(default = "default_off")]
    pub severity: Severity,
    #[serde(default = "default_true")]
    pub include_entry_points: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_patterns: Vec<String>,
}

impl Default for NoOrphansConfig {
    fn default() -> Self {
        Self {
            severity: Severity::Off,
            include_entry_points: true,
            ignore_patterns: Vec::new(),
        }
    }
}

impl NoOrphansConfig {
    pub fn is_enabled(&self) -> bool {
        self.severity.is_enabled()
    }
}

impl<'de> Deserialize<'de> for NoOrphansConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Full {
            #[serde(default)]
            severity: Severity,
            #[serde(default = "default_true")]
            include_entry_points: bool,
            #[serde(default)]
            ignore_patterns: Vec<String>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(Severity),
            Full(Full),
        }

        match Helper::deserialize(deserializer)? {
            Helper::Shorthand(severity) => Ok(Self {
                severity,
                include_entry_points: true,
                ignore_patterns: Vec::new(),
            }),
            Helper::Full(f) => Ok(Self {
                severity: f.severity,
                include_entry_points: f.include_entry_points,
                ignore_patterns: f.ignore_patterns,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransitiveRule {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesConfig {
    #[serde(default)]
    pub default: DefaultPolicy,
    #[serde(default = "default_true")]
    pub allow_type_only: bool,
    #[serde(default)]
    pub no_cycles: Severity,
    #[serde(default = "default_off")]
    pub encapsulate_internals: Severity,
    #[serde(default)]
    pub no_orphans: NoOrphansConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_transitive: Vec<TransitiveRule>,
    #[serde(default)]
    pub layout: BTreeMap<String, NamingStyle>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            default: DefaultPolicy::Deny,
            allow_type_only: true,
            no_cycles: Severity::Error,
            encapsulate_internals: Severity::Off,
            no_orphans: NoOrphansConfig::default(),
            deny_transitive: Vec::new(),
            layout: BTreeMap::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_off() -> Severity {
    Severity::Off
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediationHint {
    pub fix: String,
    #[serde(default)]
    pub adr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StopBy {
    #[default]
    End,
    Neighbor,
    Kind(String),
}

impl Serialize for StopBy {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::End => serializer.serialize_str("end"),
            Self::Neighbor => serializer.serialize_str("neighbor"),
            Self::Kind(k) => serializer.serialize_str(k),
        }
    }
}

impl<'de> Deserialize<'de> for StopBy {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "end" => Ok(Self::End),
            "neighbor" => Ok(Self::Neighbor),
            other => Ok(Self::Kind(other.to_string())),
        }
    }
}

/// Filter for `inside` / `notInside`: accepts either the legacy list of Tree-sitter
/// node kind names (e.g. `["function_declaration"]`) or a full recursive `AstMatcher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AncestorFilter {
    Kinds(Vec<String>),
    Matcher(Box<AstMatcher>),
}

impl AncestorFilter {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Kinds(v) => v.is_empty(),
            Self::Matcher(_) => false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AstMatcher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub queries: BTreeMap<Language, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has: Option<Box<AstMatcher>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_has: Option<Box<AstMatcher>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<AncestorFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_inside: Option<AncestorFilter>,
    #[serde(default)]
    pub stop_by: StopBy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<AstMatcher>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any: Vec<AstMatcher>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<AstMatcher>>,
    #[serde(default, rename = "where", skip_serializing_if = "BTreeMap::is_empty")]
    pub where_clauses: BTreeMap<String, String>,
    #[serde(
        default,
        rename = "notWhere",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub not_where: BTreeMap<String, String>,
}

impl AstMatcher {
    pub fn has_primary_clause(&self) -> bool {
        self.pattern.is_some()
            || self.query.is_some()
            || !self.queries.is_empty()
            || self.kind.is_some()
            || self.regex.is_some()
            || self.has.is_some()
            || self.not_has.is_some()
            || !self.all.is_empty()
            || !self.any.is_empty()
            || self.not.is_some()
    }

    pub fn collect_query_languages(&self, out: &mut Vec<Language>) {
        for &lang in self.queries.keys() {
            if !out.contains(&lang) {
                out.push(lang);
            }
        }
        if let Some(m) = &self.has {
            m.collect_query_languages(out);
        }
        if let Some(m) = &self.not_has {
            m.collect_query_languages(out);
        }
        if let Some(AncestorFilter::Matcher(m)) = &self.inside {
            m.collect_query_languages(out);
        }
        if let Some(AncestorFilter::Matcher(m)) = &self.not_inside {
            m.collect_query_languages(out);
        }
        for sub in &self.all {
            sub.collect_query_languages(out);
        }
        for sub in &self.any {
            sub.collect_query_languages(out);
        }
        if let Some(m) = &self.not {
            m.collect_query_languages(out);
        }
    }

    pub fn validate(&self, rule_id: &str) -> Result<()> {
        if let Some(re) = &self.regex {
            regex::Regex::new(re)
                .with_context(|| format!("invalid regex in astRule '{rule_id}': {re}"))?;
        }
        for (cap, pat) in &self.where_clauses {
            regex::Regex::new(pat).with_context(|| {
                format!("invalid regex in astRule '{rule_id}' where.{cap}: {pat}")
            })?;
        }
        for (cap, pat) in &self.not_where {
            regex::Regex::new(pat).with_context(|| {
                format!("invalid regex in astRule '{rule_id}' notWhere.{cap}: {pat}")
            })?;
        }
        if let Some(m) = &self.has {
            m.validate(rule_id)?;
        }
        if let Some(m) = &self.not_has {
            m.validate(rule_id)?;
        }
        if let Some(AncestorFilter::Matcher(m)) = &self.inside {
            m.validate(rule_id)?;
        }
        if let Some(AncestorFilter::Matcher(m)) = &self.not_inside {
            m.validate(rule_id)?;
        }
        for sub in &self.all {
            sub.validate(rule_id)?;
        }
        for sub in &self.any {
            sub.validate(rule_id)?;
        }
        if let Some(m) = &self.not {
            m.validate(rule_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTestCase {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<Language>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl<'de> Deserialize<'de> for RuleTestCase {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Full {
            code: String,
            #[serde(default)]
            language: Option<Language>,
            #[serde(default)]
            element: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            fix: Option<String>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Full(Full),
        }

        match Helper::deserialize(deserializer)? {
            Helper::Shorthand(code) => Ok(Self {
                code,
                language: None,
                element: None,
                path: None,
                fix: None,
            }),
            Helper::Full(f) => Ok(Self {
                code: f.code,
                language: f.language,
                element: f.element,
                path: f.path,
                fix: f.fix,
            }),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AstRuleTests {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub valid: Vec<RuleTestCase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalid: Vec<RuleTestCase>,
}

impl AstRuleTests {
    pub fn is_empty(&self) -> bool {
        self.valid.is_empty() && self.invalid.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AstRuleSpec {
    pub id: String,
    #[serde(default)]
    pub languages: Vec<Language>,
    #[serde(default)]
    pub elements: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub not_paths: Vec<String>,
    #[serde(default)]
    pub severity: Severity,
    #[serde(flatten)]
    pub matcher: AstMatcher,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    pub message: String,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub adr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests: Option<AstRuleTests>,
    /// Optional provenance label when inherited via `extends:` (e.g. `preset:agent-guardrails`).
    #[serde(skip)]
    pub origin: Option<String>,
}

impl AstRuleSpec {
    /// Returns the languages this rule targets, inferring from `queries` keys or
    /// falling back to the workspace's configured `default_langs` when `languages` is empty.
    pub fn effective_languages(&self, default_langs: &[Language]) -> Vec<Language> {
        if !self.languages.is_empty() {
            return self.languages.clone();
        }
        let mut inferred = Vec::new();
        self.matcher.collect_query_languages(&mut inferred);
        if !inferred.is_empty() {
            inferred
        } else {
            default_langs.to_vec()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookTarget {
    ClaudeCode,
    Cursor,
    PreCommit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConfig {
    #[serde(default)]
    pub agents_md: Option<String>,
    #[serde(default)]
    pub hooks: Vec<HookTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolyboundSpec {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default = "Language::all")]
    pub languages: Vec<Language>,
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub elements: Vec<ElementSpec>,
    #[serde(default)]
    pub allow_matrix: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub remediation: BTreeMap<String, RemediationHint>,
    #[serde(default)]
    pub ast_rules: Vec<AstRuleSpec>,
    #[serde(default)]
    pub sync: SyncConfig,
    #[serde(default)]
    pub baseline: Option<String>,
}

impl PolyboundSpec {
    pub fn load(path: &Path) -> Result<Self> {
        presets::load_and_resolve_path(path)
    }

    /// Load and resolve `extends`, returning both the materialized spec and all local
    /// YAML config file paths that contributed to it (root config + extended files).
    pub fn load_with_sources(path: &Path) -> Result<(Self, Vec<std::path::PathBuf>)> {
        presets::load_and_resolve_path_with_sources(path)
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        presets::load_and_resolve_str(yaml)
    }

    /// Deterministic BLAKE3 hex fingerprint over the fully resolved specification
    /// (including all merged `extends` presets and local YAML files).
    pub fn fingerprint(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        blake3::hash(&canonical).to_hex().to_string()
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported polybound config version: {}", self.version);
        }

        let known_elements: std::collections::HashSet<&str> =
            self.elements.iter().map(|e| e.type_name.as_str()).collect();

        for (from, targets) in &self.allow_matrix {
            if !known_elements.contains(from.as_str()) {
                bail!("allowMatrix references unknown source element '{from}'");
            }
            for to in targets {
                if to != "*" && !known_elements.contains(to.as_str()) {
                    bail!("allowMatrix['{from}'] references unknown target element '{to}'");
                }
            }
        }

        for pat in &self.rules.no_orphans.ignore_patterns {
            globset::Glob::new(pat).with_context(|| {
                format!("invalid glob in rules.noOrphans.ignorePatterns: '{pat}'")
            })?;
        }

        for rule in &self.rules.deny_transitive {
            if !known_elements.contains(rule.from.as_str()) {
                bail!(
                    "rules.denyTransitive references unknown source element '{}'",
                    rule.from
                );
            }
            if !known_elements.contains(rule.to.as_str()) {
                bail!(
                    "rules.denyTransitive references unknown target element '{}'",
                    rule.to
                );
            }
            if rule.from == rule.to {
                bail!(
                    "rules.denyTransitive cannot forbid an element from reaching itself ('{}')",
                    rule.from
                );
            }
        }

        for rule in &self.ast_rules {
            if !rule.severity.is_enabled() {
                continue;
            }
            if !rule.matcher.has_primary_clause() {
                bail!(
                    "astRule '{}' must specify at least one matcher clause (pattern, query, queries, kind, regex, has, notHas, all, any, or not)",
                    rule.id
                );
            }
            for elem in &rule.elements {
                if !known_elements.contains(elem.as_str()) {
                    bail!("astRule '{}' references unknown element '{elem}'", rule.id);
                }
            }
            rule.matcher.validate(&rule.id)?;
        }

        Ok(())
    }

    pub fn remediation_for_edge(&self, from: &str, to: &str) -> Option<&RemediationHint> {
        let exact = format!("{from}->{to}");
        self.remediation
            .get(&exact)
            .or_else(|| self.remediation.get(&format!("{from}->*")))
            .or_else(|| self.remediation.get(&format!("*->{to}")))
    }

    pub fn is_edge_allowed(&self, from: &str, to: &str) -> bool {
        if from == to {
            return true;
        }
        match self.allow_matrix.get(from) {
            Some(targets) => targets.iter().any(|t| t == "*" || t == to),
            None => matches!(self.rules.default, DefaultPolicy::Allow),
        }
    }

    pub fn element_spec(&self, name: &str) -> Option<&ElementSpec> {
        self.elements.iter().find(|e| e.type_name == name)
    }

    pub fn starter_yaml() -> &'static str {
        r#"version: 1
languages: [typescript, javascript, python, go, rust]

elements:
  - type: domain
    patterns: ["packages/domain/**", "services/*/domain/**", "src/domain/**"]
    entryPoints: ["index.ts", "__init__.py", "mod.rs"]
    description: "Pure business logic and domain models"
  - type: application
    patterns: ["packages/app/**", "services/*/usecases/**", "src/app/**"]
    description: "Application use cases orchestrating domain logic"
  - type: infra
    patterns: ["packages/infra/**", "services/*/adapters/**", "src/infra/**"]
    description: "Database, HTTP clients, and external adapters"
  - type: ui
    patterns: ["apps/web/src/**", "src/ui/**"]
    description: "Presentation and user interface layer"

allowMatrix:
  domain: []
  application: [domain]
  infra: [domain, application]
  ui: [application, domain]

rules:
  default: deny
  allowTypeOnly: true
  noCycles: error
  encapsulateInternals: error
  layout:
    "apps/web/src/components/**": PascalCase

remediation:
  "domain->infra":
    adr: "docs/adrs/001-hexagonal-boundaries.md"
    fix: "Define a Port interface in the domain layer and inject the adapter from infra."

astRules:
  - id: no-console-log-in-core
    languages: [typescript, javascript]
    elements: [domain, application]
    severity: error
    pattern: "console.$METHOD($$$ARGS)"
    where:
      METHOD: "^(log|debug)$"
    message: "Do not use console.log/debug in core layers"
    remediation: "Inject a structured logger interface instead."

sync:
  agentsMd: "./AGENTS.md"
  hooks: [claude-code, cursor]
"#
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ViolationKind {
    DisallowedDependency,
    DeepInternalImport,
    CircularDependency,
    OrphanModule,
    ForbiddenTransitiveDependency,
    InvalidLayout,
    AstRule,
    InvalidSuppression,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedFix {
    pub byte_start: usize,
    pub byte_end: usize,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Violation {
    pub rule: String,
    pub kind: ViolationKind,
    pub severity: Severity,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_end: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_element: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_element: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_specifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_file: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fix: Option<SuggestedFix>,
}

impl Violation {
    /// Stable hash used for baseline ratcheting (intentionally line-number agnostic so
    /// unrelated edits above a legacy violation do not break the baseline).
    pub fn fingerprint(&self) -> String {
        let mut h: u64 = 0xcbf29ce484222325;
        let parts = [
            self.rule.as_str(),
            self.file.as_str(),
            self.from_element.as_deref().unwrap_or(""),
            self.to_element.as_deref().unwrap_or(""),
            self.import_specifier.as_deref().unwrap_or(""),
            self.target_file.as_deref().unwrap_or(""),
            self.message.as_str(),
        ];
        for part in parts {
            for b in part.as_bytes() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        }
        format!("{h:016x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_yaml_parses_and_validates() {
        let spec = PolyboundSpec::from_yaml_str(PolyboundSpec::starter_yaml()).unwrap();
        assert_eq!(spec.elements.len(), 4);
        assert!(!spec.is_edge_allowed("domain", "infra"));
        assert!(spec.is_edge_allowed("application", "domain"));
        assert!(spec.is_edge_allowed("domain", "domain"));
    }

    #[test]
    fn rejects_unknown_allow_matrix_element() {
        let yaml = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/domain/**"]
allowMatrix:
  domain: [ghost]
"#;
        let err = PolyboundSpec::from_yaml_str(yaml).unwrap_err();
        assert!(err.to_string().contains("unknown target element 'ghost'"));
    }

    #[test]
    fn fingerprint_is_deterministic_and_sensitive_to_spec_and_extends_changes() {
        let dir = tempfile::tempdir().unwrap();
        let base_path = dir.path().join("base.yaml");
        let cfg_path = dir.path().join("polybound.yaml");

        std::fs::write(
            &base_path,
            r#"
version: 1
astRules:
  - id: no-dbg
    languages: [rust]
    pattern: "dbg!($$$ARGS)"
    message: "No dbg!"
"#,
        )
        .unwrap();

        std::fs::write(
            &cfg_path,
            r#"
version: 1
extends: ["./base.yaml"]
elements:
  - type: core
    patterns: ["src/**"]
allowMatrix:
  core: []
"#,
        )
        .unwrap();

        let (spec1, sources) = PolyboundSpec::load_with_sources(&cfg_path).unwrap();
        assert_eq!(sources.len(), 2);
        let fp1 = spec1.fingerprint();

        let spec2 = PolyboundSpec::load(&cfg_path).unwrap();
        assert_eq!(fp1, spec2.fingerprint());

        // Modifying the extended file must change the resolved spec fingerprint
        std::fs::write(
            &base_path,
            r#"
version: 1
astRules:
  - id: no-dbg
    languages: [rust]
    pattern: "dbg!($$$ARGS)"
    severity: warning
    message: "No dbg!"
"#,
        )
        .unwrap();
        let spec3 = PolyboundSpec::load(&cfg_path).unwrap();
        assert_ne!(fp1, spec3.fingerprint());
    }

    #[test]
    fn suggested_fix_does_not_alter_violation_fingerprint() {
        let mut v = Violation {
            rule: "ast/no-console".to_string(),
            kind: ViolationKind::AstRule,
            severity: Severity::Error,
            file: "src/domain/a.ts".to_string(),
            line: Some(1),
            column: Some(1),
            byte_start: Some(0),
            byte_end: Some(15),
            from_element: Some("domain".to_string()),
            to_element: None,
            import_specifier: None,
            target_file: None,
            message: "No console.log".to_string(),
            remediation: None,
            adr: None,
            suggested_fix: None,
        };
        let fp_without = v.fingerprint();
        v.suggested_fix = Some(SuggestedFix {
            byte_start: 0,
            byte_end: 15,
            replacement: "logger.log()".to_string(),
        });
        assert_eq!(fp_without, v.fingerprint());
    }

    #[test]
    fn parses_no_orphans_shorthand_and_full_object_and_validates_deny_transitive() {
        let shorthand = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/domain/**"]
  - type: infra
    patterns: ["src/infra/**"]
rules:
  noOrphans: warning
  denyTransitive:
    - from: domain
      to: infra
      severity: error
"#;
        let spec = PolyboundSpec::from_yaml_str(shorthand).unwrap();
        assert_eq!(spec.rules.no_orphans.severity, Severity::Warning);
        assert!(spec.rules.no_orphans.include_entry_points);
        assert_eq!(spec.rules.deny_transitive.len(), 1);

        let invalid_self = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/domain/**"]
rules:
  denyTransitive:
    - from: domain
      to: domain
"#;
        assert!(PolyboundSpec::from_yaml_str(invalid_self).is_err());

        let invalid_unknown = r#"
version: 1
elements:
  - type: domain
    patterns: ["src/domain/**"]
rules:
  denyTransitive:
    - from: domain
      to: ghost
"#;
        assert!(PolyboundSpec::from_yaml_str(invalid_unknown).is_err());
    }
}
