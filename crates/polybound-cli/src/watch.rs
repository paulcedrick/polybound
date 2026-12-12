use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use anyhow::{Context, Result};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use polybound_graph::{is_manifest_file, CheckOptions, CheckReport, CheckSession};
use polybound_spec::{Language, PolyboundSpec};
use serde_json::json;

use crate::{diagnostics, git_changed_files, sarif, OutputFormat};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".polybound-tmp",
];

pub struct WatchConfig {
    pub repo_root: PathBuf,
    pub config_path: PathBuf,
    pub format: OutputFormat,
    pub changed: bool,
    pub no_baseline: bool,
    pub no_cache: bool,
    pub cache_dir: Option<PathBuf>,
    pub verbose: bool,
    pub debounce_ms: u64,
}

pub fn run_watch(cfg: &WatchConfig) -> Result<()> {
    let (spec, mut config_sources) = PolyboundSpec::load_with_sources(&cfg.config_path)?;
    let opts = build_check_options(cfg)?;
    let (mut session, initial_report) = CheckSession::new(&cfg.repo_root, spec, &opts)?;

    render_watch_cycle(
        cfg,
        &initial_report,
        "initial check",
        &[],
        session.cache_path(),
    )?;

    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .context("failed to initialize filesystem watcher")?;

    watcher
        .watch(&cfg.repo_root, RecursiveMode::Recursive)
        .with_context(|| format!("failed to watch {}", cfg.repo_root.display()))?;

    let canonical_root = cfg
        .repo_root
        .canonicalize()
        .unwrap_or_else(|_| cfg.repo_root.clone());
    watch_external_config_dirs(&mut watcher, &canonical_root, &config_sources);

    let debounce = Duration::from_millis(cfg.debounce_ms.max(10));
    let mut pending: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    while let Ok(first) = rx.recv() {
        if let Ok(event) = first {
            collect_relevant_paths(
                &event,
                &canonical_root,
                session.cache_path(),
                &config_sources,
                session.spec(),
                &mut pending,
                &mut seen,
            );
        }

        if pending.is_empty() {
            continue;
        }

        // Debounce rapid bursts (e.g. editor temp-file + atomic rename)
        loop {
            match rx.recv_timeout(debounce) {
                Ok(Ok(event)) => {
                    collect_relevant_paths(
                        &event,
                        &canonical_root,
                        session.cache_path(),
                        &config_sources,
                        session.spec(),
                        &mut pending,
                        &mut seen,
                    );
                }
                Ok(Err(err)) => {
                    eprintln!("polybound watch warning: {err}");
                }
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }

        let batch = std::mem::take(&mut pending);
        seen.clear();
        if batch.is_empty() {
            continue;
        }

        if batch.iter().any(|p| is_config_source(p, &config_sources)) {
            match PolyboundSpec::load_with_sources(&cfg.config_path) {
                Ok((new_spec, new_sources)) => {
                    config_sources = new_sources;
                    watch_external_config_dirs(&mut watcher, &canonical_root, &config_sources);
                    let next_opts = build_check_options(cfg)?;
                    match CheckSession::new(&cfg.repo_root, new_spec, &next_opts) {
                        Ok((new_session, report)) => {
                            session = new_session;
                            render_watch_cycle(
                                cfg,
                                &report,
                                "config reloaded",
                                &[],
                                session.cache_path(),
                            )?;
                        }
                        Err(err) => {
                            eprintln!("✗ polybound watch check error: {err:#}");
                        }
                    }
                }
                Err(err) => {
                    eprintln!("✗ config reload error: {err:#} (waiting for next save...)");
                }
            }
            continue;
        }

        let next_opts = build_check_options(cfg)?;
        match session.recheck_paths(&batch, &next_opts) {
            Ok(inc) => {
                if inc.reanalyzed_files.is_empty()
                    && inc.removed_files.is_empty()
                    && !inc.manifest_rebuilt
                    && !cfg.verbose
                {
                    continue;
                }
                let mut touched = inc.reanalyzed_files;
                touched.extend(inc.removed_files);
                let reason = if touched.is_empty() && inc.manifest_rebuilt {
                    "manifest updated"
                } else {
                    "incremental check"
                };
                render_watch_cycle(cfg, &inc.report, reason, &touched, session.cache_path())?;
            }
            Err(err) => {
                eprintln!("✗ polybound watch check error: {err:#}");
            }
        }
    }

    Ok(())
}

fn build_check_options(cfg: &WatchConfig) -> Result<CheckOptions> {
    let only_files = if cfg.changed {
        Some(git_changed_files(&cfg.repo_root)?)
    } else {
        None
    };
    Ok(CheckOptions {
        only_files,
        apply_baseline: !cfg.no_baseline,
        baseline_path: None,
        no_cache: cfg.no_cache,
        cache_dir: cfg.cache_dir.clone(),
    })
}

fn watch_external_config_dirs(
    watcher: &mut RecommendedWatcher,
    canonical_root: &Path,
    config_sources: &[PathBuf],
) {
    let mut watched_parents = HashSet::new();
    for src in config_sources {
        let canonical = src.canonicalize().unwrap_or_else(|_| src.clone());
        if canonical.starts_with(canonical_root) {
            continue;
        }
        if let Some(parent) = canonical.parent() {
            if watched_parents.insert(parent.to_path_buf()) {
                let _ = watcher.watch(parent, RecursiveMode::NonRecursive);
            }
        }
    }
}

fn render_watch_cycle(
    cfg: &WatchConfig,
    report: &CheckReport,
    reason: &str,
    changed_files: &[String],
    _cache_path: Option<&Path>,
) -> Result<()> {
    match cfg.format {
        OutputFormat::Human => {
            if std::io::stderr().is_terminal() {
                // Clear screen and move cursor to top-left for crisp re-renders
                let mut err = std::io::stderr().lock();
                let _ = write!(err, "\x1b[2J\x1b[H");
                let _ = err.flush();
            }
            let detail = if changed_files.is_empty() {
                reason.to_string()
            } else if changed_files.len() <= 3 {
                format!("{reason}: {}", changed_files.join(", "))
            } else {
                format!(
                    "{reason}: {}, +{} more",
                    changed_files[..2].join(", "),
                    changed_files.len() - 2
                )
            };
            eprintln!("── polybound watch ({detail}) ──");
            diagnostics::print_human_report(&cfg.repo_root, report, cfg.verbose);
            eprintln!("Watching for file changes... (Ctrl-C to stop)");
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
        OutputFormat::Sarif => {
            println!(
                "{}",
                serde_json::to_string_pretty(&sarif::render_sarif(report))?
            );
        }
        OutputFormat::Agent => {
            if report.has_errors() {
                let payload = json!({
                    "status": "blocked",
                    "exitCode": 2,
                    "errors": report.error_count(),
                    "warnings": report.warning_count(),
                    "elapsedMs": report.elapsed_ms,
                    "violations": report.violations,
                });
                eprintln!("{}", serde_json::to_string_pretty(&payload)?);
            }
        }
    }
    Ok(())
}

pub(crate) fn collect_relevant_paths(
    event: &Event,
    canonical_root: &Path,
    cache_path: Option<&Path>,
    config_sources: &[PathBuf],
    spec: &PolyboundSpec,
    pending: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
) {
    // Pure read/open access notifications never mutate source files
    if matches!(event.kind, EventKind::Access(_)) {
        return;
    }

    for path in &event.paths {
        if should_ignore_watch_path(path, canonical_root, cache_path) {
            continue;
        }
        let relevant = is_config_source(path, config_sources)
            || is_manifest_file(path)
            || path.is_dir()
            || Language::from_path(path).is_some_and(|l| spec.languages.contains(&l));

        if relevant && seen.insert(path.clone()) {
            pending.push(path.clone());
        }
    }
}

pub(crate) fn is_config_source(path: &Path, config_sources: &[PathBuf]) -> bool {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    config_sources.iter().any(|src| {
        if src == path || src == &canonical {
            return true;
        }
        src.canonicalize().map(|c| c == canonical).unwrap_or(false)
    })
}

pub(crate) fn should_ignore_watch_path(
    path: &Path,
    canonical_root: &Path,
    cache_path: Option<&Path>,
) -> bool {
    // Explicitly ignore the active cache file and its atomic temp files to prevent self-triggers
    if let Some(cp) = cache_path {
        if path == cp {
            return true;
        }
        if let (Some(p_parent), Some(c_parent), Some(p_name), Some(c_name)) = (
            path.parent(),
            cp.parent(),
            path.file_name().and_then(|n| n.to_str()),
            cp.file_name().and_then(|n| n.to_str()),
        ) {
            if p_parent == c_parent && p_name.starts_with(&format!(".{c_name}.tmp.")) {
                return true;
            }
        }
    }

    if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
        if file_name == ".polybound-cache.json"
            || file_name.starts_with("..polybound-cache.json.tmp.")
            || file_name.starts_with(".polybound-cache.json.tmp.")
            || file_name.ends_with(".swp")
            || file_name.ends_with(".swo")
            || file_name.ends_with(".swx")
            || file_name.ends_with('~')
            || file_name.starts_with(".#")
            || (file_name.starts_with('#') && file_name.ends_with('#'))
        {
            return true;
        }
    }

    let rel = path.strip_prefix(canonical_root).unwrap_or(path);
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            if let Some(s) = os.to_str() {
                if IGNORED_DIRS.contains(&s) {
                    return true;
                }
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, CreateKind, ModifyKind};

    #[test]
    fn ignores_noisy_directories_swap_files_and_cache_files() {
        let root = PathBuf::from("/workspace/repo");
        let cache = root.join(".git/polybound-cache.json");

        assert!(should_ignore_watch_path(
            &root.join(".git/index.lock"),
            &root,
            Some(&cache)
        ));
        assert!(should_ignore_watch_path(
            &root.join("target/debug/polybound"),
            &root,
            Some(&cache)
        ));
        assert!(should_ignore_watch_path(
            &root.join("node_modules/pkg/index.ts"),
            &root,
            Some(&cache)
        ));
        assert!(should_ignore_watch_path(&cache, &root, Some(&cache)));
        assert!(should_ignore_watch_path(
            &root.join(".polybound-cache.json"),
            &root,
            Some(&cache)
        ));
        assert!(should_ignore_watch_path(
            &root.join("src/.lib.rs.swp"),
            &root,
            Some(&cache)
        ));
        assert!(should_ignore_watch_path(
            &root.join("src/lib.rs~"),
            &root,
            Some(&cache)
        ));

        // Real source, config, and manifest files must NOT be ignored
        assert!(!should_ignore_watch_path(
            &root.join("src/lib.rs"),
            &root,
            Some(&cache)
        ));
        assert!(!should_ignore_watch_path(
            &root.join("polybound.yaml"),
            &root,
            Some(&cache)
        ));
        assert!(!should_ignore_watch_path(
            &root.join("tsconfig.json"),
            &root,
            Some(&cache)
        ));
    }

    #[test]
    fn collects_only_relevant_non_access_events() {
        let root = PathBuf::from("/workspace/repo");
        let cfg = root.join("polybound.yaml");
        let cache = root.join(".git/polybound-cache.json");
        let spec = PolyboundSpec::from_yaml_str(
            r#"
version: 1
languages: [rust, typescript]
"#,
        )
        .unwrap();

        let mut pending = Vec::new();
        let mut seen = HashSet::new();

        // Access events are ignored
        let access_ev = Event {
            kind: EventKind::Access(AccessKind::Any),
            paths: vec![root.join("src/lib.rs")],
            attrs: Default::default(),
        };
        collect_relevant_paths(
            &access_ev,
            &root,
            Some(&cache),
            std::slice::from_ref(&cfg),
            &spec,
            &mut pending,
            &mut seen,
        );
        assert!(pending.is_empty());

        // Modify events keep configured languages, config, and manifests; drop unrelated extensions
        let modify_ev = Event {
            kind: EventKind::Modify(ModifyKind::Any),
            paths: vec![
                root.join("src/lib.rs"),
                root.join("README.md"),
                root.join("script.py"), // not in spec.languages
                cfg.clone(),
                root.join("Cargo.toml"),
                root.join("target/debug/foo.rs"),
            ],
            attrs: Default::default(),
        };
        collect_relevant_paths(
            &modify_ev,
            &root,
            Some(&cache),
            std::slice::from_ref(&cfg),
            &spec,
            &mut pending,
            &mut seen,
        );
        assert_eq!(
            pending,
            vec![
                root.join("src/lib.rs"),
                cfg.clone(),
                root.join("Cargo.toml"),
            ]
        );

        // Duplicate create event for an already-queued path is deduplicated
        let dup_ev = Event {
            kind: EventKind::Create(CreateKind::File),
            paths: vec![root.join("src/lib.rs")],
            attrs: Default::default(),
        };
        collect_relevant_paths(
            &dup_ev,
            &root,
            Some(&cache),
            std::slice::from_ref(&cfg),
            &spec,
            &mut pending,
            &mut seen,
        );
        assert_eq!(pending.len(), 3);
    }
}
