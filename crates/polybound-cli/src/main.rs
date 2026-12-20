mod autofix;
mod diagnostics;
mod sarif;
mod watch;

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use polybound_extract::{run_rule_tests, CaseKind, RuleTestOptions, RuleTestReport};
use polybound_graph::{render_mermaid, run_check, CheckOptions};
use polybound_mcp::serve_stdio;
use polybound_spec::{
    builtin_presets, explain_path, find_builtin_preset, Baseline, DefaultPolicy, PathExplanation,
    PolyboundSpec, Severity,
};
use polybound_sync::apply_sync;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "polybound",
    version,
    about = "Polyglot architecture boundaries, inline AST rules, and AI agent unification"
)]
struct Cli {
    /// Path to polybound config file
    #[arg(short, long, global = true, default_value = "polybound.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Human,
    Agent,
    Json,
    Sarif,
}

#[derive(Subcommand)]
enum Commands {
    /// Scaffold a starter polybound.yaml in the current directory
    Init {
        /// Overwrite existing polybound.yaml
        #[arg(long)]
        force: bool,
    },
    /// Verify boundaries, public entrypoints, cycles, layout, and inline AST rules
    Check {
        /// Restrict reported violations to git-modified / untracked files
        #[arg(long)]
        changed: bool,
        /// Output format (`agent` is silent on pass and exits 2 with remediation JSON on error; `sarif` emits SARIF 2.1.0 for GitHub Code Scanning)
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Write check output to a file instead of stdout/stderr (recommended with `--format sarif` in CI)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Ignore any baseline file and report all violations
        #[arg(long)]
        no_baseline: bool,
        /// Snapshot current violations into the baseline file (.polybound-baseline.json)
        #[arg(long)]
        update_baseline: bool,
        /// Disable reading and writing the persistent analysis disk cache
        #[arg(long)]
        no_cache: bool,
        /// Override directory for the persistent analysis disk cache (defaults to `.git/polybound-cache.json`)
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Show detailed execution telemetry including cache hit/miss statistics
        #[arg(short, long)]
        verbose: bool,
        /// Watch source and config files and incrementally re-run checks on save
        #[arg(short, long)]
        watch: bool,
        /// Apply available AST autofix templates (`fix:`) safely in-place
        #[arg(long)]
        fix: bool,
        /// Preview AST autofixes without modifying files on disk (requires --fix)
        #[arg(long, requires = "fix")]
        dry_run: bool,
    },
    /// Unit-test custom inline AST rules (`tests:` in polybound.yaml and `// ruleid:` fixtures)
    Test {
        /// Optional path to an annotated fixture file or directory (defaults to `polybound-tests/` if present)
        path: Option<PathBuf>,
        /// Filter execution to a single AST rule ID (e.g. `no-console-log-in-core`)
        #[arg(long)]
        rule: Option<String>,
        /// Emit machine-readable JSON test report
        #[arg(long)]
        json: bool,
        /// Print every passing test case, not just rule summaries and failures
        #[arg(short, long)]
        verbose: bool,
    },
    /// Explain which element layer, allowMatrix targets, entrypoints, layout rules, and AST rules apply to a path
    Explain {
        /// File path to explain (repository-relative or absolute path inside the repo)
        path: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Sync AGENTS.md, Claude Code hooks, Cursor rules, and pre-commit hooks from polybound.yaml
    Sync {
        /// Print planned changes without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Start the stdio MCP server for AI coding agents
    Mcp,
    /// Start the stdio Language Server Protocol (LSP) server for editors (VS Code, Neovim, Cursor, Zed)
    Lsp,
    /// Print a Mermaid flowchart of declared & discovered layer dependencies
    Map,
    /// List or inspect built-in rule packs / presets usable via `extends:`
    Presets {
        /// Print the full YAML definition of a specific preset (e.g. `hexagonal` or `preset:agent-guardrails`)
        #[arg(long)]
        show: Option<String>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("polybound error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let repo_root = std::env::current_dir().context("failed to read current working directory")?;
    let config_path = if cli.config.is_absolute() {
        cli.config
    } else {
        repo_root.join(cli.config)
    };

    match cli.command {
        Commands::Init { force } => {
            if config_path.exists() && !force {
                bail!(
                    "{} already exists (pass --force to overwrite)",
                    config_path.display()
                );
            }
            std::fs::write(&config_path, PolyboundSpec::starter_yaml())?;
            println!("Created {}", config_path.display());
            println!(
                "Next: customize elements/astRules and run `polybound check` or `polybound sync`."
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            changed,
            format,
            output,
            no_baseline,
            update_baseline,
            no_cache,
            cache_dir,
            verbose,
            watch: watch_mode,
            fix,
            dry_run,
        } => {
            let resolved_cache_dir = cache_dir.map(|p| {
                if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                }
            });

            if watch_mode {
                if update_baseline {
                    bail!("--watch cannot be combined with --update-baseline");
                }
                if output.is_some() {
                    bail!("--watch cannot be combined with --output");
                }
                if fix {
                    bail!("--watch cannot be combined with --fix");
                }
                watch::run_watch(&watch::WatchConfig {
                    repo_root,
                    config_path,
                    format,
                    changed,
                    no_baseline,
                    no_cache,
                    cache_dir: resolved_cache_dir,
                    verbose,
                    debounce_ms: 50,
                })?;
                return Ok(ExitCode::SUCCESS);
            }

            let spec = PolyboundSpec::load(&config_path)?;
            let only_files = if changed {
                Some(git_changed_files(&repo_root)?)
            } else {
                None
            };

            if update_baseline {
                let full_report = run_check(
                    &repo_root,
                    &spec,
                    &CheckOptions {
                        only_files: None,
                        apply_baseline: false,
                        baseline_path: None,
                        no_cache,
                        cache_dir: resolved_cache_dir,
                    },
                )?;
                let baseline_path = spec
                    .baseline
                    .as_ref()
                    .map(|p| repo_root.join(p))
                    .unwrap_or_else(|| repo_root.join(".polybound-baseline.json"));
                let baseline = Baseline::from_violations(&full_report.violations);
                baseline.save(&baseline_path)?;
                println!(
                    "Updated {} with {} baselined violation(s).",
                    baseline_path.display(),
                    baseline.fingerprints.len()
                );
                return Ok(ExitCode::SUCCESS);
            }

            let check_opts = CheckOptions {
                only_files,
                apply_baseline: !no_baseline,
                baseline_path: None,
                no_cache,
                cache_dir: resolved_cache_dir,
            };

            let mut report = run_check(&repo_root, &spec, &check_opts)?;
            let fix_summary = if fix {
                let summary = autofix::apply_fixes(&repo_root, &report.violations, dry_run)?;
                if !dry_run && summary.edits_applied > 0 {
                    report = run_check(&repo_root, &spec, &check_opts)?;
                }
                Some(summary)
            } else {
                None
            };

            let output_path = output.map(|p| {
                if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                }
            });

            match format {
                OutputFormat::Agent => {
                    if !report.has_errors() {
                        // Silent success: 0 bytes stdout/stderr to conserve agent context tokens
                        return Ok(ExitCode::SUCCESS);
                    }
                    let mut payload = json!({
                        "status": "blocked",
                        "exitCode": 2,
                        "errors": report.error_count(),
                        "warnings": report.warning_count(),
                        "elapsedMs": report.elapsed_ms,
                        "violations": report.violations,
                    });
                    if let Some(summary) = &fix_summary {
                        payload["autofix"] = serde_json::to_value(summary)?;
                    }
                    let rendered = serde_json::to_string_pretty(&payload)?;
                    if let Some(path) = output_path {
                        write_output_file(&path, &rendered)?;
                    } else {
                        eprintln!("{rendered}");
                    }
                    Ok(ExitCode::from(2))
                }
                OutputFormat::Json => {
                    let rendered = if let Some(summary) = &fix_summary {
                        let mut val = serde_json::to_value(&report)?;
                        val["autofix"] = serde_json::to_value(summary)?;
                        serde_json::to_string_pretty(&val)?
                    } else {
                        serde_json::to_string_pretty(&report)?
                    };
                    if let Some(path) = output_path {
                        write_output_file(&path, &rendered)?;
                    } else {
                        println!("{rendered}");
                    }
                    Ok(if report.has_errors() {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                OutputFormat::Sarif => {
                    let rendered = serde_json::to_string_pretty(&sarif::render_sarif(&report))?;
                    if let Some(path) = output_path {
                        write_output_file(&path, &rendered)?;
                    } else {
                        println!("{rendered}");
                    }
                    Ok(if report.has_errors() {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                OutputFormat::Human => {
                    let fix_banner = fix_summary
                        .as_ref()
                        .map(|s| autofix::render_fix_summary(s, dry_run))
                        .unwrap_or_default();
                    if let Some(path) = output_path {
                        let mut rendered = fix_banner;
                        rendered.push_str(&diagnostics::render_human_report(
                            &repo_root, &report, false, verbose,
                        ));
                        write_output_file(&path, &rendered)?;
                    } else {
                        if !fix_banner.is_empty() {
                            print!("{fix_banner}");
                        }
                        diagnostics::print_human_report(&repo_root, &report, verbose);
                    }
                    Ok(if report.has_errors() {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
            }
        }
        Commands::Test {
            path,
            rule,
            json: as_json,
            verbose,
        } => {
            let spec = PolyboundSpec::load(&config_path)?;
            let report = run_rule_tests(
                &repo_root,
                &spec,
                &RuleTestOptions {
                    fixture_path: path,
                    rule_filter: rule,
                },
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_rule_test_human(&report, verbose));
            }
            Ok(if report.has_failures() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Explain {
            path,
            json: as_json,
        } => {
            let spec = PolyboundSpec::load(&config_path)?;
            let rel_path = normalize_cli_path(&repo_root, &path);
            let explained = explain_path(&spec, &rel_path)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&explained)?);
            } else {
                print!("{}", render_explain_human(&explained));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sync { dry_run } => {
            let spec = PolyboundSpec::load(&config_path)?;
            let actions = apply_sync(&repo_root, &spec, dry_run)?;
            if actions.is_empty() {
                println!(
                    "Nothing configured under `sync:` in {}.",
                    config_path.display()
                );
            } else {
                for action in actions {
                    let prefix = if dry_run { "[dry-run]" } else { "✓" };
                    println!(
                        "{prefix} {} ({})",
                        action.path.display(),
                        action.description
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp => {
            serve_stdio(repo_root, config_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Lsp => {
            polybound_lsp::serve_stdio(repo_root, config_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Map => {
            let spec = PolyboundSpec::load(&config_path)?;
            let report = run_check(&repo_root, &spec, &CheckOptions::default())?;
            print!("{}", render_mermaid(&spec, &report));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Presets { show } => {
            if let Some(name) = show {
                let Some(preset) = find_builtin_preset(&name) else {
                    let available: Vec<String> = builtin_presets()
                        .iter()
                        .map(|p| format!("preset:{}", p.name))
                        .collect();
                    bail!(
                        "unknown preset '{name}' (available: {})",
                        available.join(", ")
                    );
                };
                print!("{}", preset.yaml);
            } else {
                println!("Available built-in presets (use via `extends: [\"preset:<name>\"]`):\n");
                for preset in builtin_presets() {
                    let spec = PolyboundSpec::from_yaml_str(preset.yaml)?;
                    println!(
                        "  preset:{:<18} [{}]  ({} layers, {} AST rules)",
                        preset.name,
                        preset.category,
                        spec.elements.len(),
                        spec.ast_rules.len()
                    );
                    println!("    {}\n", preset.description);
                }
                println!("Inspect a preset with: `polybound presets --show <name>`");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn normalize_cli_path(repo_root: &Path, path: &Path) -> String {
    let stripped = if path.is_absolute() {
        path.strip_prefix(repo_root).unwrap_or(path)
    } else {
        path
    };
    stripped
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn severity_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Off => "off",
    }
}

fn default_policy_label(policy: DefaultPolicy) -> &'static str {
    match policy {
        DefaultPolicy::Allow => "allow",
        DefaultPolicy::Deny => "deny",
    }
}

fn render_explain_human(exp: &PathExplanation) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Path:          {}", exp.path);
    let lang_line = match exp.language {
        Some(lang) if exp.language_enabled => lang.as_str().to_string(),
        Some(lang) => format!("{} (not enabled in `languages:`)", lang.as_str()),
        None => "(unsupported / unknown)".to_string(),
    };
    let _ = writeln!(out, "Language:      {lang_line}");
    let _ = writeln!(
        out,
        "Ignored:       {}",
        if exp.ignored {
            "yes (excluded by `ignore:`)"
        } else {
            "no"
        }
    );

    match &exp.element {
        Some(elem) => {
            let pat = exp
                .matched_pattern
                .as_deref()
                .map(|p| format!("  (matched: `{p}`)"))
                .unwrap_or_default();
            let _ = writeln!(out, "Element:       {elem}{pat}");
            if let Some(desc) = &exp.element_description {
                let _ = writeln!(out, "Description:   {desc}");
            }
        }
        None => {
            let _ = writeln!(out, "Element:       (unclassified)");
        }
    }

    let policy_lbl = default_policy_label(exp.default_policy);
    if exp.element.is_some() {
        let allowed_str = if exp.allow_matrix_explicit {
            if exp.allowed_targets.is_empty() {
                "(none)".to_string()
            } else {
                exp.allowed_targets.join(", ")
            }
        } else {
            format!("(not in allowMatrix -> default policy: {policy_lbl})")
        };
        let _ = writeln!(
            out,
            "Allowed deps:  {allowed_str}  (default policy: {policy_lbl})"
        );

        let ep_str = if exp.entry_points.is_empty() {
            "(none configured)".to_string()
        } else {
            let status = if exp.is_entry_point {
                "this file IS a public entrypoint"
            } else {
                "internal module"
            };
            format!("{}  ({status})", exp.entry_points.join(", "))
        };
        let _ = writeln!(out, "Entrypoints:   {ep_str}");
        let _ = writeln!(
            out,
            "Encapsulation: {}",
            severity_label(exp.encapsulate_internals)
        );
        if exp.no_orphans.is_enabled() {
            let status = if exp.orphan_exempt {
                "exempt (entrypoint / root / ignorePatterns)"
            } else {
                "enforced (must have >= 1 incoming import)"
            };
            let _ = writeln!(
                out,
                "Orphan check:  {}  ({status})",
                severity_label(exp.no_orphans)
            );
        }
        if !exp.deny_transitive_targets.is_empty() {
            let _ = writeln!(
                out,
                "Deny trans.:   cannot transitively reach [{}]",
                exp.deny_transitive_targets.join(", ")
            );
        }
    }

    let _ = writeln!(out);
    if exp.layout_rules.is_empty() {
        let _ = writeln!(out, "Layout rules:  (none matching)");
    } else {
        let _ = writeln!(out, "Layout rules ({}):", exp.layout_rules.len());
        for rule in &exp.layout_rules {
            let icon = if rule.passed { "✓" } else { "✗" };
            let status = if rule.exempt_entry_file {
                "pass (canonical entry file)"
            } else if rule.passed {
                "pass"
            } else {
                "fail"
            };
            let _ = writeln!(
                out,
                "  {icon} {}  ->  {}  ({status})",
                rule.pattern, rule.expected
            );
        }
    }

    let _ = writeln!(out);
    if exp.ast_rules.is_empty() {
        let _ = writeln!(out, "Applicable AST rules: (none)");
    } else {
        let _ = writeln!(out, "Applicable AST rules ({}):", exp.ast_rules.len());
        for rule in &exp.ast_rules {
            let origin = rule
                .origin
                .as_deref()
                .map(|o| format!(" (from {o})"))
                .unwrap_or_default();
            let fix_tag = if rule.has_fix { " [autofix]" } else { "" };
            let _ = writeln!(
                out,
                "  • {} [{}]{origin}{fix_tag}",
                rule.rule,
                severity_label(rule.severity)
            );
            let _ = writeln!(out, "    {}", rule.message);
            if let Some(fix) = &rule.fix {
                let _ = writeln!(out, "    fix: `{fix}`");
            }
        }
    }

    out
}

fn render_rule_test_human(report: &RuleTestReport, verbose: bool) -> String {
    let mut out = String::new();
    if report.total_cases == 0 {
        let _ = writeln!(
            out,
            "No AST rule tests found (add `tests:` to `astRules` in polybound.yaml or create annotated fixtures under `polybound-tests/`)."
        );
        return out;
    }

    let _ = writeln!(
        out,
        "polybound test · {} rule(s), {} case(s) ({}ms)\n",
        report.rules_tested, report.total_cases, report.elapsed_ms
    );

    for summary in &report.summaries {
        let status = if summary.failed == 0 { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "  {status}  ast/{}  ({}/{} passed)",
            summary.rule_id,
            summary.passed,
            summary.cases.len()
        );
        for case in &summary.cases {
            if case.passed && !verbose {
                continue;
            }
            let icon = if case.passed { "✓" } else { "✗" };
            let kind_lbl = match case.kind {
                CaseKind::Valid => "valid  ",
                CaseKind::Invalid => "invalid",
            };
            let loc = match case.line {
                Some(l) if case.source != "inline" => format!(" [{}:{l}]", case.source),
                _ if case.source != "inline" => format!(" [{}]", case.source),
                _ => String::new(),
            };
            let fix_note = if case.fix_checked && case.passed {
                " · fix diff exact · idempotent"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "        {icon} {kind_lbl}{loc} {}{fix_note}",
                case.snippet
            );
            if let Some(err) = &case.failure {
                for line in err.lines() {
                    let _ = writeln!(out, "          {line}");
                }
            }
        }
    }

    let _ = writeln!(out);
    if report.has_failures() {
        let _ = writeln!(
            out,
            "✗ {} test case(s) failed ({} passed).",
            report.failed, report.passed
        );
    } else {
        let _ = writeln!(
            out,
            "✓ All {} test case(s) passed across {} rule(s).",
            report.passed, report.rules_tested
        );
    }

    out
}

fn write_output_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create output directory {}", parent.display())
            })?;
        }
    }
    let mut bytes = content.as_bytes().to_vec();
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    std::fs::write(path, bytes)
        .with_context(|| format!("failed to write check output to {}", path.display()))?;
    Ok(())
}

pub(crate) fn git_changed_files(repo_root: &Path) -> Result<HashSet<String>> {
    let output = Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(repo_root)
        .output()
        .context("failed to run `git status` for --changed")?;

    if !output.status.success() {
        bail!("`git status --porcelain` failed; is this a git repository?");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut files = HashSet::new();
    for line in stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let path_part = line[3..].trim();
        let target = path_part
            .rsplit(" -> ")
            .next()
            .unwrap_or(path_part)
            .trim_matches('"')
            .replace('\\', "/");
        if !target.is_empty() {
            files.insert(target);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn renders_human_explain_with_preset_origin_and_autofix_badge() {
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
        let explained = explain_path(&spec, "src/domain/order_repo.ts").unwrap();
        let rendered = render_explain_human(&explained);

        assert!(rendered.contains("Element:       domain"));
        assert!(rendered.contains("Entrypoints:   index.ts"));
        assert!(rendered.contains("src/domain/**  ->  snake_case  (pass)"));
        assert!(rendered
            .contains("ast/no-console-log-in-core [error] (from preset:hexagonal) [autofix]"));
        assert!(rendered.contains("ast/no-empty-catch [error] (from preset:agent-guardrails)"));
    }

    #[test]
    fn check_fix_roundtrip_eliminates_fixable_ast_violations() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/domain")).unwrap();
        let target = root.join("src/domain/order.ts");
        std::fs::write(&target, "console.log('hi', 1);\nconsole.debug('d');\n").unwrap();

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
    pattern: "console.$METHOD($$$ARGS)"
    where:
      METHOD: "^(log|debug)$"
    fix: "logger.$METHOD($$$ARGS)"
    message: "Use logger.$METHOD instead"
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();

        let before = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert_eq!(before.violations.len(), 2);

        let summary = autofix::apply_fixes(root, &before.violations, false).unwrap();
        assert_eq!(summary.files_modified, 1);
        assert_eq!(summary.edits_applied, 2);

        let after = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert!(after.violations.is_empty(), "got: {:?}", after.violations);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "logger.log('hi', 1);\nlogger.debug('d');\n"
        );
    }
}
