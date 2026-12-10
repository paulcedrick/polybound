pub mod baseline;
pub mod classifier;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

pub use baseline::Baseline;
pub use classifier::{ElementClassifier, LayoutCheck};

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
    pub layout: BTreeMap<String, NamingStyle>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            default: DefaultPolicy::Deny,
            allow_type_only: true,
            no_cycles: Severity::Error,
            encapsulate_internals: Severity::Off,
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
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub queries: BTreeMap<Language, String>,
    #[serde(default)]
    pub inside: Vec<String>,
    #[serde(default)]
    pub not_inside: Vec<String>,
    #[serde(default, rename = "where")]
    pub where_clauses: BTreeMap<String, String>,
    #[serde(default, rename = "notWhere")]
    pub not_where: BTreeMap<String, String>,
    pub message: String,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub adr: Option<String>,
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
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config at {}", path.display()))?;
        let spec: Self = serde_yaml::from_str(&content)
            .with_context(|| format!("failed to parse YAML in {}", path.display()))?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        let spec: Self = serde_yaml::from_str(yaml).context("failed to parse polybound YAML")?;
        spec.validate()?;
        Ok(spec)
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

        for rule in &self.ast_rules {
            if rule.pattern.is_none() && rule.query.is_none() && rule.queries.is_empty() {
                bail!(
                    "astRule '{}' must specify at least one of 'pattern', 'query', or 'queries'",
                    rule.id
                );
            }
            for elem in &rule.elements {
                if !known_elements.contains(elem.as_str()) {
                    bail!("astRule '{}' references unknown element '{elem}'", rule.id);
                }
            }
            for (cap, pat) in &rule.where_clauses {
                regex::Regex::new(pat).with_context(|| {
                    format!("invalid regex in astRule '{}' where.{cap}: {pat}", rule.id)
                })?;
            }
            for (cap, pat) in &rule.not_where {
                regex::Regex::new(pat).with_context(|| {
                    format!(
                        "invalid regex in astRule '{}' notWhere.{cap}: {pat}",
                        rule.id
                    )
                })?;
            }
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
    InvalidLayout,
    AstRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}
