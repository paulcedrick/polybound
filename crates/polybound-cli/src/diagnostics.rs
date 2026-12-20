use std::collections::HashMap;
use std::fmt;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;

use miette::{
    Diagnostic, GraphicalReportHandler, GraphicalTheme, LabeledSpan, NamedSource, SourceCode,
    SourceSpan,
};
use polybound_graph::CheckReport;
use polybound_spec::{Severity, Violation, ViolationKind};

/// Maximum number of lines to underline directly before clamping a multi-line AST
/// span (e.g. an entire function matched by `notHas`) down to its opening line.
const MAX_HIGHLIGHT_LINES: usize = 3;

struct ViolationDiagnostic {
    rule: String,
    message: String,
    severity: miette::Severity,
    help: Option<String>,
    source: Option<NamedSource<Arc<String>>>,
    span: Option<SourceSpan>,
    label: Option<String>,
}

impl fmt::Debug for ViolationDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViolationDiagnostic")
            .field("rule", &self.rule)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for ViolationDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ViolationDiagnostic {}

impl Diagnostic for ViolationDiagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(&self.rule))
    }

    fn severity(&self) -> Option<miette::Severity> {
        Some(self.severity)
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.help
            .as_deref()
            .map(|h| Box::new(h) as Box<dyn fmt::Display + 'a>)
    }

    fn source_code(&self) -> Option<&dyn SourceCode> {
        self.source.as_ref().map(|s| s as &dyn SourceCode)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.span?;
        let label = self.label.clone();
        Some(Box::new(std::iter::once(LabeledSpan::new_with_span(
            label, span,
        ))))
    }
}

fn make_handler(color: bool) -> GraphicalReportHandler {
    let theme = if color {
        GraphicalTheme::unicode()
    } else {
        GraphicalTheme::unicode_nocolor()
    };
    GraphicalReportHandler::new_themed(theme).with_context_lines(2)
}

fn should_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stderr().is_terminal()
}

fn build_help(v: &Violation) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(fix) = &v.remediation {
        parts.push(fix.clone());
    }
    if let Some(suggested) = &v.suggested_fix {
        parts.push(format!(
            "Autofix available: `{}` (run `polybound check --fix` to apply)",
            suggested.replacement
        ));
    }
    if let Some(adr) = &v.adr {
        parts.push(format!("ADR: {adr}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn build_label(v: &Violation) -> String {
    match v.kind {
        ViolationKind::DisallowedDependency => match (&v.from_element, &v.to_element) {
            (Some(from), Some(to)) => format!("{from} -> {to} is forbidden"),
            _ => "forbidden dependency".to_string(),
        },
        ViolationKind::DeepInternalImport => match &v.to_element {
            Some(to) => format!("bypasses '{to}' public entrypoints"),
            None => "deep internal import".to_string(),
        },
        ViolationKind::AstRule => format!("matched {}", v.rule),
        ViolationKind::CircularDependency => "circular dependency".to_string(),
        ViolationKind::OrphanModule => "orphan module (0 incoming imports)".to_string(),
        ViolationKind::ForbiddenTransitiveDependency => match (&v.from_element, &v.to_element) {
            (Some(from), Some(to)) => format!("{from} transitively reaches {to}"),
            _ => "forbidden transitive dependency".to_string(),
        },
        ViolationKind::InvalidLayout => "invalid filename/layout".to_string(),
        ViolationKind::InvalidSuppression => "invalid suppression comment".to_string(),
    }
}

/// Clamps a byte span to valid UTF-8 boundaries and trims overly tall multi-line spans
/// (such as a 40-line function body matched by `notHas`) to its opening signature line.
fn clamp_span(src: &str, start: usize, end: usize) -> Option<SourceSpan> {
    if start >= src.len() || start > end {
        return None;
    }
    let clamped_end = end.min(src.len());
    if !src.is_char_boundary(start) || !src.is_char_boundary(clamped_end) {
        return None;
    }

    let slice = &src[start..clamped_end];
    let newline_count = slice.bytes().filter(|&b| b == b'\n').count();
    let final_end = if newline_count >= MAX_HIGHLIGHT_LINES {
        match slice.find('\n') {
            Some(nl_rel) => {
                let line_end = start + nl_rel;
                // Trim trailing `\r` on CRLF files
                if line_end > start && src.as_bytes()[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                }
            }
            None => clamped_end,
        }
    } else {
        clamped_end
    };

    let len = final_end.saturating_sub(start).max(1);
    Some(SourceSpan::new(start.into(), len))
}

fn load_source_cached(
    repo_root: &Path,
    rel_path: &str,
    cache: &mut HashMap<String, Option<Arc<String>>>,
) -> Option<Arc<String>> {
    if let Some(entry) = cache.get(rel_path) {
        return entry.clone();
    }
    let loaded = std::fs::read_to_string(repo_root.join(rel_path))
        .ok()
        .map(Arc::new);
    cache.insert(rel_path.to_string(), loaded.clone());
    loaded
}

pub fn format_violation(v: &Violation, source_text: Option<Arc<String>>, color: bool) -> String {
    let severity = match v.severity {
        Severity::Error => miette::Severity::Error,
        Severity::Warning => miette::Severity::Warning,
        Severity::Off => miette::Severity::Advice,
    };

    let (source, span, label, message) = match (source_text, v.byte_start, v.byte_end) {
        (Some(src), Some(start), Some(end)) => {
            if let Some(clamped) = clamp_span(&src, start, end) {
                (
                    Some(NamedSource::new(&v.file, src)),
                    Some(clamped),
                    Some(build_label(v)),
                    v.message.clone(),
                )
            } else {
                (None, None, None, format!("{} ({})", v.message, v.file))
            }
        }
        _ => {
            let loc = match (v.line, v.column) {
                (Some(l), Some(c)) => format!("{}:{l}:{c}", v.file),
                (Some(l), None) => format!("{}:{l}", v.file),
                _ => v.file.clone(),
            };
            (None, None, None, format!("{} [{}]", v.message, loc))
        }
    };

    let diag = ViolationDiagnostic {
        rule: v.rule.clone(),
        message,
        severity,
        help: build_help(v),
        source,
        span,
        label,
    };

    let handler = make_handler(color);
    let mut out = String::new();
    if handler.render_report(&mut out, &diag).is_err() {
        out = format!("{}: {}\n", v.rule, v.message);
    }
    out
}

fn format_cache_line(report: &CheckReport) -> String {
    if report.cache.enabled {
        format!(
            "  cache: {} hit(s) ({} stat, {} hash), {} miss(es)\n",
            report.cache.hits, report.cache.stat_hits, report.cache.hash_hits, report.cache.misses
        )
    } else {
        "  cache: disabled (--no-cache)\n".to_string()
    }
}

pub fn render_human_report(
    repo_root: &Path,
    report: &CheckReport,
    color: bool,
    verbose: bool,
) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    if report.violations.is_empty() {
        let mut extras = String::new();
        if report.suppressed_by_baseline > 0 {
            let _ = write!(extras, ", {} baselined", report.suppressed_by_baseline);
        }
        if report.suppressed_by_comment > 0 {
            let _ = write!(
                extras,
                ", {} suppressed by comment",
                report.suppressed_by_comment
            );
        }
        let _ = writeln!(
            out,
            "✓ polybound passed ({} files, {} edges checked{} in {}ms)",
            report.files_scanned, report.edges_checked, extras, report.elapsed_ms
        );
        if verbose {
            out.push_str(&format_cache_line(report));
        }
        return out;
    }

    let mut source_cache: HashMap<String, Option<Arc<String>>> = HashMap::new();

    for v in &report.violations {
        let src = if v.byte_start.is_some() && v.byte_end.is_some() {
            load_source_cached(repo_root, &v.file, &mut source_cache)
        } else {
            None
        };
        out.push_str(&format_violation(v, src, color));
    }

    let _ = writeln!(
        out,
        "✗ polybound found {} error(s), {} warning(s) across {} files ({}ms)",
        report.error_count(),
        report.warning_count(),
        report.files_scanned,
        report.elapsed_ms
    );
    if verbose {
        out.push_str(&format_cache_line(report));
    }
    out
}

pub fn print_human_report(repo_root: &Path, report: &CheckReport, verbose: bool) {
    let rendered = render_human_report(repo_root, report, should_use_color(), verbose);
    if report.violations.is_empty() {
        print!("{rendered}");
    } else {
        eprint!("{rendered}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_underlined_source_frame_for_spanned_violation() {
        let src =
            Arc::new("import { db } from '@acme/infra/db';\nexport const x = 1;\n".to_string());
        let start = src.find("'@acme/infra/db'").unwrap();
        let end = start + "'@acme/infra/db'".len();

        let v = Violation {
            rule: "boundaries/allow-matrix".to_string(),
            kind: ViolationKind::DisallowedDependency,
            severity: Severity::Error,
            file: "packages/domain/order.ts".to_string(),
            line: Some(1),
            column: Some(20),
            byte_start: Some(start),
            byte_end: Some(end),
            from_element: Some("domain".to_string()),
            to_element: Some("infra".to_string()),
            import_specifier: Some("@acme/infra/db".to_string()),
            target_file: Some("packages/infra/db.ts".to_string()),
            message: "element 'domain' is not allowed to import from 'infra'".to_string(),
            remediation: Some("Define a Port interface in domain.".to_string()),
            adr: Some("docs/adrs/001.md".to_string()),
            suggested_fix: None,
        };

        let rendered = format_violation(&v, Some(src), false);
        assert!(rendered.contains("boundaries/allow-matrix"));
        assert!(rendered.contains("packages/domain/order.ts:1:20"));
        assert!(rendered.contains("domain -> infra is forbidden"));
        assert!(rendered.contains("Define a Port interface in domain."));
        assert!(rendered.contains("ADR: docs/adrs/001.md"));
    }

    #[test]
    fn clamps_tall_multiline_ast_spans_to_opening_line() {
        let src = Arc::new(
            "export async function POST(req: Request) {\n  const a = 1;\n  const b = 2;\n  const c = 3;\n  const d = 4;\n  return Response.json({ a, b, c, d });\n}\n"
                .to_string(),
        );
        let v = Violation {
            rule: "ast/api-handlers-require-auth".to_string(),
            kind: ViolationKind::AstRule,
            severity: Severity::Error,
            file: "apps/web/src/api/orders/route.ts".to_string(),
            line: Some(1),
            column: Some(1),
            byte_start: Some(0),
            byte_end: Some(src.len() - 1),
            from_element: Some("ui".to_string()),
            to_element: None,
            import_specifier: None,
            target_file: None,
            message: "Exported API handler 'POST' is missing an auth check".to_string(),
            remediation: Some("Call requireAuth(req).".to_string()),
            adr: None,
            suggested_fix: None,
        };

        let rendered = format_violation(&v, Some(src), false);
        assert!(rendered.contains("export async function POST(req: Request) {"));
        // Clamped span should NOT dump line 6 (`return Response.json`) into the frame
        assert!(!rendered.contains("return Response.json"));
    }

    #[test]
    fn renders_file_level_violation_without_span_gracefully() {
        let v = Violation {
            rule: "boundaries/no-cycles".to_string(),
            kind: ViolationKind::CircularDependency,
            severity: Severity::Error,
            file: "services/orders/orders.go".to_string(),
            line: None,
            column: None,
            byte_start: None,
            byte_end: None,
            from_element: None,
            to_element: None,
            import_specifier: None,
            target_file: Some(
                "services/orders/orders.go -> services/payments/payments.go".to_string(),
            ),
            message: "circular dependency detected".to_string(),
            remediation: Some("Break the cycle.".to_string()),
            adr: None,
            suggested_fix: None,
        };

        let rendered = format_violation(&v, None, false);
        assert!(rendered.contains("boundaries/no-cycles"));
        assert!(rendered.contains("services/orders/orders.go"));
        assert!(rendered.contains("Break the cycle."));
    }

    #[test]
    fn renders_verbose_cache_stats_when_enabled() {
        let report = CheckReport {
            files_scanned: 12,
            edges_checked: 30,
            suppressed_by_baseline: 0,
            suppressed_by_comment: 0,
            elapsed_ms: 4,
            cache: polybound_graph::CacheStats {
                enabled: true,
                hits: 10,
                stat_hits: 8,
                hash_hits: 2,
                misses: 2,
            },
            violations: vec![],
            element_edges: vec![],
        };

        let quiet = render_human_report(Path::new("."), &report, false, false);
        assert!(!quiet.contains("cache:"));

        let verbose = render_human_report(Path::new("."), &report, false, true);
        assert!(verbose.contains("cache: 10 hit(s) (8 stat, 2 hash), 2 miss(es)"));
    }
}
