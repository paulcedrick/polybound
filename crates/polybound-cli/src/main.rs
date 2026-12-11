mod diagnostics;
mod sarif;
mod watch;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use polybound_graph::{render_mermaid, run_check, CheckOptions};
use polybound_mcp::serve_stdio;
use polybound_spec::{builtin_presets, find_builtin_preset, Baseline, PolyboundSpec};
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
    },
    /// Sync AGENTS.md, Claude Code hooks, Cursor rules, and pre-commit hooks from polybound.yaml
    Sync {
        /// Print planned changes without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Start the stdio MCP server for AI coding agents
    Mcp,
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

            let report = run_check(
                &repo_root,
                &spec,
                &CheckOptions {
                    only_files,
                    apply_baseline: !no_baseline,
                    baseline_path: None,
                    no_cache,
                    cache_dir: resolved_cache_dir,
                },
            )?;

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
                    let payload = json!({
                        "status": "blocked",
                        "exitCode": 2,
                        "errors": report.error_count(),
                        "warnings": report.warning_count(),
                        "elapsedMs": report.elapsed_ms,
                        "violations": report.violations,
                    });
                    let rendered = serde_json::to_string_pretty(&payload)?;
                    if let Some(path) = output_path {
                        write_output_file(&path, &rendered)?;
                    } else {
                        eprintln!("{rendered}");
                    }
                    Ok(ExitCode::from(2))
                }
                OutputFormat::Json => {
                    let rendered = serde_json::to_string_pretty(&report)?;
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
                    if let Some(path) = output_path {
                        let rendered =
                            diagnostics::render_human_report(&repo_root, &report, false, verbose);
                        write_output_file(&path, &rendered)?;
                    } else {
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
