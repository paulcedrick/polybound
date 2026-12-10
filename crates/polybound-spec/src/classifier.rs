use std::path::Path;

use anyhow::{Context, Result};
use globset::{Glob, GlobMatcher, GlobSet, GlobSetBuilder};
use regex::Regex;

use crate::{NamingStyle, PolyboundSpec};

pub struct CompiledElement {
    pub type_name: String,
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

pub struct ElementClassifier {
    elements: Vec<CompiledElement>,
    ignore: GlobSet,
    layout_rules: Vec<CompiledLayoutRule>,
}

impl ElementClassifier {
    pub fn compile(spec: &PolyboundSpec) -> Result<Self> {
        let mut elements = Vec::with_capacity(spec.elements.len());
        for elem in &spec.elements {
            let mut builder = GlobSetBuilder::new();
            for pat in &elem.patterns {
                let glob = Glob::new(pat).with_context(|| {
                    format!("invalid element glob '{pat}' in '{}'", elem.type_name)
                })?;
                builder.add(glob);
            }
            elements.push(CompiledElement {
                type_name: elem.type_name.clone(),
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
            layout_rules,
        })
    }

    pub fn is_ignored(&self, rel_path: &str) -> bool {
        self.ignore.is_match(rel_path)
    }

    /// Ordered first-match-wins classification against relative POSIX paths.
    pub fn classify(&self, rel_path: &str) -> Option<&str> {
        for elem in &self.elements {
            if elem.matcher.is_match(rel_path) {
                return Some(elem.type_name.as_str());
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
