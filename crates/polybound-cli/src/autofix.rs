use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use polybound_spec::Violation;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedEdit {
    pub rule: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub byte_start: usize,
    pub byte_end: usize,
    pub original: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileFixPreview {
    pub file: String,
    pub edits: Vec<PlannedEdit>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofixSummary {
    pub files_modified: usize,
    pub edits_applied: usize,
    pub edits_skipped_overlapping: usize,
    pub previews: Vec<FileFixPreview>,
}

/// Plans and optionally applies non-overlapping byte-span autofixes grouped by file.
///
/// Overlapping spans within the same file are skipped safely (keeping the earliest span)
/// and accepted edits are applied in reverse byte order so earlier offsets stay valid.
pub fn apply_fixes(
    repo_root: &Path,
    violations: &[Violation],
    dry_run: bool,
) -> Result<AutofixSummary> {
    let mut by_file: BTreeMap<&str, Vec<&Violation>> = BTreeMap::new();
    for v in violations {
        if v.suggested_fix.is_some() {
            by_file.entry(v.file.as_str()).or_default().push(v);
        }
    }

    let mut summary = AutofixSummary::default();

    for (rel_path, mut file_violations) in by_file {
        let abs_path = repo_root.join(rel_path);
        let original_src = std::fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read '{}' for autofix", abs_path.display()))?;

        // Sort by ascending start byte, then descending end byte (prefer outer span when starts match)
        file_violations.sort_by(|a, b| {
            let fa = a.suggested_fix.as_ref().unwrap();
            let fb = b.suggested_fix.as_ref().unwrap();
            fa.byte_start
                .cmp(&fb.byte_start)
                .then_with(|| fb.byte_end.cmp(&fa.byte_end))
                .then_with(|| a.rule.cmp(&b.rule))
        });

        let mut accepted: Vec<PlannedEdit> = Vec::new();
        let mut last_end = 0usize;

        for v in file_violations {
            let fix = v.suggested_fix.as_ref().unwrap();
            if fix.byte_start > fix.byte_end
                || fix.byte_end > original_src.len()
                || !original_src.is_char_boundary(fix.byte_start)
                || !original_src.is_char_boundary(fix.byte_end)
            {
                continue;
            }

            if !accepted.is_empty() && fix.byte_start < last_end {
                summary.edits_skipped_overlapping += 1;
                continue;
            }

            let original = original_src[fix.byte_start..fix.byte_end].to_string();
            if original == fix.replacement {
                continue;
            }

            last_end = fix.byte_end;
            accepted.push(PlannedEdit {
                rule: v.rule.clone(),
                line: v.line,
                byte_start: fix.byte_start,
                byte_end: fix.byte_end,
                original,
                replacement: fix.replacement.clone(),
            });
        }

        if accepted.is_empty() {
            continue;
        }

        if !dry_run {
            let mut updated = original_src;
            for edit in accepted.iter().rev() {
                updated.replace_range(edit.byte_start..edit.byte_end, &edit.replacement);
            }
            std::fs::write(&abs_path, updated).with_context(|| {
                format!("failed to write autofixed file '{}'", abs_path.display())
            })?;
        }

        summary.files_modified += 1;
        summary.edits_applied += accepted.len();
        summary.previews.push(FileFixPreview {
            file: rel_path.to_string(),
            edits: accepted,
        });
    }

    Ok(summary)
}

pub fn render_fix_summary(summary: &AutofixSummary, dry_run: bool) -> String {
    let mut out = String::new();
    if summary.edits_applied == 0 {
        if dry_run {
            let _ = writeln!(out, "[dry-run] No autofixes available to apply.");
        }
        return out;
    }

    if dry_run {
        for preview in &summary.previews {
            for edit in &preview.edits {
                let loc = match edit.line {
                    Some(l) => format!("{}:{l}", preview.file),
                    None => preview.file.clone(),
                };
                let _ = writeln!(out, "[dry-run] {loc} ({})", edit.rule);
                for line in edit.original.lines() {
                    let _ = writeln!(out, "  - {line}");
                }
                for line in edit.replacement.lines() {
                    let _ = writeln!(out, "  + {line}");
                }
            }
        }
        let _ = writeln!(
            out,
            "[dry-run] Would apply {} autofix(es) across {} file(s){}.",
            summary.edits_applied,
            summary.files_modified,
            skipped_suffix(summary.edits_skipped_overlapping)
        );
    } else {
        let _ = writeln!(
            out,
            "✓ Applied {} autofix(es) across {} file(s){}.",
            summary.edits_applied,
            summary.files_modified,
            skipped_suffix(summary.edits_skipped_overlapping)
        );
    }

    out
}

fn skipped_suffix(skipped: usize) -> String {
    if skipped > 0 {
        format!(" ({skipped} overlapping edit(s) skipped)")
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use polybound_spec::{Severity, SuggestedFix, ViolationKind};
    use tempfile::tempdir;

    fn make_fix_violation(
        file: &str,
        rule: &str,
        line: usize,
        byte_start: usize,
        byte_end: usize,
        replacement: &str,
    ) -> Violation {
        Violation {
            rule: rule.to_string(),
            kind: ViolationKind::AstRule,
            severity: Severity::Error,
            file: file.to_string(),
            line: Some(line),
            column: Some(1),
            byte_start: Some(byte_start),
            byte_end: Some(byte_end),
            from_element: Some("domain".to_string()),
            to_element: None,
            import_specifier: None,
            target_file: None,
            message: "test".to_string(),
            remediation: None,
            adr: None,
            suggested_fix: Some(SuggestedFix {
                byte_start,
                byte_end,
                replacement: replacement.to_string(),
            }),
        }
    }

    #[test]
    fn applies_multiple_non_overlapping_edits_and_skips_overlaps() {
        let dir = tempdir().unwrap();
        let rel = "src/app.ts";
        let full = dir.path().join(rel);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        let src = "console.log('a');\nconsole.debug('b', 2);\n";
        std::fs::write(&full, src).unwrap();

        let first_start = src.find("console.log('a')").unwrap();
        let first_end = first_start + "console.log('a')".len();
        let second_start = src.find("console.debug('b', 2)").unwrap();
        let second_end = second_start + "console.debug('b', 2)".len();

        // Include an overlapping inner edit inside the first span
        let overlap_start = first_start + 8;
        let overlap_end = first_start + 11;

        let violations = vec![
            make_fix_violation(
                rel,
                "ast/no-console",
                1,
                first_start,
                first_end,
                "logger.log('a')",
            ),
            make_fix_violation(rel, "ast/inner", 1, overlap_start, overlap_end, "NOPE"),
            make_fix_violation(
                rel,
                "ast/no-console",
                2,
                second_start,
                second_end,
                "logger.debug('b', 2)",
            ),
        ];

        // Dry run must leave disk untouched
        let dry = apply_fixes(dir.path(), &violations, true).unwrap();
        assert_eq!(dry.files_modified, 1);
        assert_eq!(dry.edits_applied, 2);
        assert_eq!(dry.edits_skipped_overlapping, 1);
        assert_eq!(std::fs::read_to_string(&full).unwrap(), src);
        let preview_txt = render_fix_summary(&dry, true);
        assert!(preview_txt.contains("- console.log('a')"));
        assert!(preview_txt.contains("+ logger.log('a')"));

        // Real apply writes non-overlapping edits cleanly
        let applied = apply_fixes(dir.path(), &violations, false).unwrap();
        assert_eq!(applied.files_modified, 1);
        assert_eq!(applied.edits_applied, 2);
        assert_eq!(applied.edits_skipped_overlapping, 1);
        assert_eq!(
            std::fs::read_to_string(&full).unwrap(),
            "logger.log('a');\nlogger.debug('b', 2);\n"
        );
    }
}
