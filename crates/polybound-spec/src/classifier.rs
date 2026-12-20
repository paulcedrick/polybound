use std::path::Path;

use anyhow::{Context, Result};
use globset::{Glob, GlobMatcher, GlobSet, GlobSetBuilder};
use regex::Regex;

use crate::{NamingStyle, PolyboundSpec};

pub struct CompiledElement {
    pub type_name: String,
    pub patterns: Vec<(String, GlobMatcher)>,
    pub matcher: GlobSet,
    pub entry_points: Vec<String>,
}

pub struct CompiledLayoutRule {
    pub pattern: String,
    pub matcher: GlobMatcher,
    pub style: NamingStyle,
    pub regex: Regex,
}

pub struct LayoutCheck {
    pub pattern: String,
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutRuleMatch {
    pub pattern: String,
    pub expected: String,
    pub passed: bool,
    pub exempt_entry_file: bool,
}

pub struct ElementClassifier {
    elements: Vec<CompiledElement>,
    ignore: GlobSet,
    orphan_ignore: GlobSet,
    orphan_include_entry_points: bool,
    layout_rules: Vec<CompiledLayoutRule>,
}

impl ElementClassifier {
    pub fn compile(spec: &PolyboundSpec) -> Result<Self> {
        let mut elements = Vec::with_capacity(spec.elements.len());
        for elem in &spec.elements {
            let mut builder = GlobSetBuilder::new();
            let mut compiled_patterns = Vec::with_capacity(elem.patterns.len());
            for pat in &elem.patterns {
                let glob = Glob::new(pat).with_context(|| {
                    format!("invalid element glob '{pat}' in '{}'", elem.type_name)
                })?;
                compiled_patterns.push((pat.clone(), glob.compile_matcher()));
                builder.add(glob);
            }
            elements.push(CompiledElement {
                type_name: elem.type_name.clone(),
                patterns: compiled_patterns,
                matcher: builder.build()?,
                entry_points: elem.entry_points.clone(),
            });
        }

        let mut ignore_builder = GlobSetBuilder::new();
        for pat in &spec.ignore {
            let glob = Glob::new(pat).with_context(|| format!("invalid ignore glob '{pat}'"))?;
            ignore_builder.add(glob);
        }
        let ignore = ignore_builder.build()?;

        let mut orphan_ignore_builder = GlobSetBuilder::new();
        for pat in &spec.rules.no_orphans.ignore_patterns {
            let glob =
                Glob::new(pat).with_context(|| format!("invalid noOrphans ignore glob '{pat}'"))?;
            orphan_ignore_builder.add(glob);
        }
        let orphan_ignore = orphan_ignore_builder.build()?;

        let mut layout_rules = Vec::with_capacity(spec.rules.layout.len());
        for (pat, style) in &spec.rules.layout {
            let matcher = Glob::new(pat)
                .with_context(|| format!("invalid layout glob '{pat}'"))?
                .compile_matcher();
            let regex = compile_naming_regex(style)
                .with_context(|| format!("invalid layout regex for '{pat}'"))?;
            layout_rules.push(CompiledLayoutRule {
                pattern: pat.clone(),
                matcher,
                style: style.clone(),
                regex,
            });
        }

        Ok(Self {
            elements,
            ignore,
            orphan_ignore,
            orphan_include_entry_points: spec.rules.no_orphans.include_entry_points,
            layout_rules,
        })
    }

    pub fn is_ignored(&self, rel_path: &str) -> bool {
        self.ignore.is_match(rel_path)
    }

    /// Returns `true` if `rel_path` is exempt from `graph/no-orphans` (conventional language
    /// entrypoint, configured element entrypoint when `includeEntryPoints: true`, or matched by
    /// `rules.noOrphans.ignorePatterns`).
    pub fn is_orphan_exempt(&self, rel_path: &str, element: Option<&str>) -> bool {
        let file_name = Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if matches!(file_name, "main.rs" | "lib.rs" | "main.go" | "__main__.py") {
            return true;
        }
        if self.orphan_include_entry_points {
            if let Some(elem) = element {
                if let Some(eps) = self.entry_points_for(elem) {
                    if eps.iter().any(|ep| ep == file_name) {
                        return true;
                    }
                }
            }
        }
        self.orphan_ignore.is_match(rel_path)
    }

    /// Ordered first-match-wins classification against relative POSIX paths.
    pub fn classify(&self, rel_path: &str) -> Option<&str> {
        self.classify_with_pattern(rel_path).map(|(elem, _)| elem)
    }

    /// Ordered first-match-wins classification returning `(element_type, matched_glob_pattern)`.
    pub fn classify_with_pattern(&self, rel_path: &str) -> Option<(&str, &str)> {
        for elem in &self.elements {
            if elem.matcher.is_match(rel_path) {
                for (pat, m) in &elem.patterns {
                    if m.is_match(rel_path) {
                        return Some((elem.type_name.as_str(), pat.as_str()));
                    }
                }
                return Some((elem.type_name.as_str(), ""));
            }
        }
        None
    }

    pub fn entry_points_for(&self, element_type: &str) -> Option<&[String]> {
        self.elements
            .iter()
            .find(|e| e.type_name == element_type)
            .map(|e| e.entry_points.as_slice())
    }

    pub fn check_layout(&self, rel_path: &str) -> Option<LayoutCheck> {
        let file_name = Path::new(rel_path).file_name()?.to_str()?;
        let stem = strip_compound_stem(file_name);
        // Allow canonical index / __init__ / mod / lib / main entry files everywhere
        if matches!(stem, "index" | "__init__" | "mod" | "lib" | "main") {
            return None;
        }
        for rule in &self.layout_rules {
            if rule.matcher.is_match(rel_path) && !rule.regex.is_match(stem) {
                return Some(LayoutCheck {
                    pattern: rule.pattern.clone(),
                    expected: rule.style.label(),
                });
            }
        }
        None
    }

    /// Returns every layout rule whose glob matches `rel_path`, along with pass/fail status.
    pub fn matching_layout_rules(&self, rel_path: &str) -> Vec<LayoutRuleMatch> {
        let Some(file_name) = Path::new(rel_path).file_name().and_then(|n| n.to_str()) else {
            return Vec::new();
        };
        let stem = strip_compound_stem(file_name);
        let exempt_entry_file = matches!(stem, "index" | "__init__" | "mod" | "lib" | "main");

        let mut matches = Vec::new();
        for rule in &self.layout_rules {
            if rule.matcher.is_match(rel_path) {
                let passed = exempt_entry_file || rule.regex.is_match(stem);
                matches.push(LayoutRuleMatch {
                    pattern: rule.pattern.clone(),
                    expected: rule.style.label(),
                    passed,
                    exempt_entry_file,
                });
            }
        }
        matches
    }
}

fn strip_compound_stem(file_name: &str) -> &str {
    // Strip known multi-dot suffixes like .test.ts, .spec.tsx, .d.ts, _test.go
    let stem = file_name.split('.').next().unwrap_or(file_name);
    stem.strip_suffix("_test").unwrap_or(stem)
}

fn compile_naming_regex(style: &NamingStyle) -> Result<Regex> {
    let pat = match style {
        NamingStyle::PascalCase => r"^[A-Z][a-zA-Z0-9]*$",
        NamingStyle::CamelCase => r"^[a-z][a-zA-Z0-9]*$",
        NamingStyle::SnakeCase => r"^[a-z][a-z0-9_]*$",
        NamingStyle::KebabCase => r"^[a-z][a-z0-9-]*$",
        NamingStyle::Regex(custom) => custom.as_str(),
    };
    Ok(Regex::new(pat)?)
}

pub fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_checks_layout() {
        let spec = PolyboundSpec::from_yaml_str(PolyboundSpec::starter_yaml()).unwrap();
        let classifier = ElementClassifier::compile(&spec).unwrap();
        assert_eq!(
            classifier.classify("packages/domain/orders/order.ts"),
            Some("domain")
        );
        assert_eq!(
            classifier.classify("apps/web/src/components/Button.tsx"),
            Some("ui")
        );
        assert!(classifier
            .check_layout("apps/web/src/components/Button.tsx")
            .is_none());
        assert!(classifier
            .check_layout("apps/web/src/components/sql_helper.ts")
            .is_some());
    }
}
