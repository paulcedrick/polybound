pub mod cache;
pub mod session;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Result;
use ignore::WalkBuilder;
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex};
use polybound_extract::{CompiledAstEngine, FileAnalysis, WorkspaceManifest};
use polybound_spec::{
    classifier::normalize_rel_path, Baseline, ElementClassifier, Language, PolyboundSpec, Severity,
    Violation, ViolationKind,
};
use serde::Serialize;

pub use cache::{resolve_cache_path, CacheStats};
pub use session::{is_manifest_file, CheckSession, IncrementalResult};

#[derive(Debug, Default, Clone)]
pub struct CheckOptions {
    /// If set, only report violations belonging to these relative file paths
    /// (cycles touching these files are also included).
    pub only_files: Option<HashSet<String>>,
    /// Apply baseline suppression if configured / present.
    pub apply_baseline: bool,
    /// Optional explicit baseline file path override.
    pub baseline_path: Option<PathBuf>,
    /// Bypass reading and writing the persistent analysis disk cache.
    pub no_cache: bool,
    /// Optional explicit directory for storing the persistent analysis cache.
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckReport {
    pub files_scanned: usize,
    pub edges_checked: usize,
    pub suppressed_by_baseline: usize,
    pub suppressed_by_comment: usize,
    pub elapsed_ms: u128,
    pub cache: CacheStats,
    pub violations: Vec<Violation>,
    pub element_edges: Vec<(String, String)>,
}

impl CheckReport {
    pub fn error_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|v| matches!(v.severity, Severity::Error))
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|v| matches!(v.severity, Severity::Warning))
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlacementVerdict {
    pub path: String,
    pub element: Option<String>,
    pub allowed_targets: Vec<String>,
    pub verdict: String,
    pub violations: Vec<Violation>,
}

pub(crate) struct DiscoveredFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub lang: Language,
    pub element: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedFile {
    pub rel_path: String,
    pub lang: Language,
    pub element: Option<String>,
    pub content_hash: String,
    pub analysis: FileAnalysis,
}

pub fn discover_source_files(
    repo_root: &Path,
    spec: &PolyboundSpec,
    classifier: &ElementClassifier,
) -> Vec<(String, PathBuf, Language)> {
    let mut files = Vec::new();
    let mut builder = WalkBuilder::new(repo_root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__" | "dist" | "build"
            )
        });

    for entry in builder.build().flatten() {
        if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
            continue;
        }
        let abs = entry.into_path();
        let Ok(rel) = abs.strip_prefix(repo_root) else {
            continue;
        };
        let rel_str = normalize_rel_path(rel);
        if classifier.is_ignored(&rel_str) {
            continue;
        }
        if let Some(lang) = Language::from_path(&abs) {
            if spec.languages.contains(&lang) {
                files.push((rel_str, abs, lang));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

pub fn run_check(
    repo_root: &Path,
    spec: &PolyboundSpec,
    opts: &CheckOptions,
) -> Result<CheckReport> {
    let started = Instant::now();
    let classifier = ElementClassifier::compile(spec)?;
    let ast_engine = CompiledAstEngine::compile(spec)?;
    let spec_fingerprint = spec.fingerprint();

    let raw_files = discover_source_files(repo_root, spec, &classifier);
    let indexed_set: HashSet<String> = raw_files.iter().map(|(r, _, _)| r.clone()).collect();
    let manifest = WorkspaceManifest::discover(repo_root, indexed_set);

    let discovered: Vec<DiscoveredFile> = raw_files
        .into_iter()
        .map(|(rel_path, abs_path, lang)| {
            let element = classifier.classify(&rel_path).map(ToString::to_string);
            DiscoveredFile {
                rel_path,
                abs_path,
                lang,
                element,
            }
        })
        .collect();

    let (cache_path, mut disk_cache, loaded_from_disk) = if opts.no_cache {
        (None, None, false)
    } else {
        let path = resolve_cache_path(repo_root, opts.cache_dir.as_deref());
        let (cache, loaded) = cache::DiskCache::load_or_new(&path, &spec_fingerprint);
        (Some(path), Some(cache), loaded)
    };

    let (parsed, cache_stats, cache_dirty) = session::analyze_batch(
        &discovered,
        &ast_engine,
        disk_cache.as_mut(),
        loaded_from_disk,
        true,
    );

    if let (Some(path), Some(cache)) = (cache_path.as_ref(), disk_cache.as_mut()) {
        if cache_dirty {
            let _ = cache.save_atomic(path);
        }
    }

    evaluate_parsed_files(
        repo_root,
        spec,
        &classifier,
        &manifest,
        &parsed,
        opts,
        cache_stats,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_parsed_files(
    repo_root: &Path,
    spec: &PolyboundSpec,
    classifier: &ElementClassifier,
    manifest: &WorkspaceManifest,
    parsed: &BTreeMap<String, ParsedFile>,
    opts: &CheckOptions,
    cache_stats: CacheStats,
    started: Instant,
) -> Result<CheckReport> {
    let files_scanned = parsed.len();
    let mut violations: Vec<Violation> = Vec::new();
    let mut element_edges_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut edges_checked = 0usize;
    let mut suppressed_by_comment = 0usize;

    // Build petgraph file graph for cycle detection
    let mut graph: DiGraph<String, ()> = DiGraph::new();
    let mut node_map: HashMap<String, NodeIndex> = HashMap::new();
    for pf in parsed.values() {
        let idx = graph.add_node(pf.rel_path.clone());
        node_map.insert(pf.rel_path.clone(), idx);
    }

    for pf in parsed.values() {
        // 1. Filesystem layout & naming check
        if let Some(layout_err) = classifier.check_layout(&pf.rel_path) {
            violations.push(Violation {
                rule: "layout/naming".to_string(),
                kind: ViolationKind::InvalidLayout,
                severity: Severity::Error,
                file: pf.rel_path.clone(),
                line: None,
                column: None,
                byte_start: None,
                byte_end: None,
                from_element: pf.element.clone(),
                to_element: None,
                import_specifier: None,
                target_file: None,
                message: format!(
                    "file '{}' violates layout rule '{}' (expected {})",
                    pf.rel_path, layout_err.pattern, layout_err.expected
                ),
                remediation: Some(format!(
                    "Rename the file to match {} or move it to the appropriate architectural layer.",
                    layout_err.expected
                )),
                adr: None,
                suggested_fix: None,
            });
        }

        // 2. Inline AST rule violations & malformed inline suppression comments
        suppressed_by_comment += pf.analysis.suppressed_ast_count;
        violations.extend(pf.analysis.ast_violations.clone());
        violations.extend(pf.analysis.suppressions.invalid_violations.clone());

        // 3. Import boundary & encapsulation checks
        let from_idx = node_map.get(&pf.rel_path).copied();
        for imp in &pf.analysis.imports {
            let Some(target_rel) = manifest.resolve(pf.lang, &pf.rel_path, &imp.specifier) else {
                continue;
            };
            if target_rel == pf.rel_path {
                continue;
            }
            edges_checked += 1;

            if let (Some(u), Some(&v)) = (from_idx, node_map.get(&target_rel)) {
                if !graph.contains_edge(u, v) {
                    graph.add_edge(u, v, ());
                }
            }

            let target_elem = classifier.classify(&target_rel);
            let Some(from_elem) = pf.element.as_deref() else {
                continue;
            };
            let Some(to_elem) = target_elem else {
                continue;
            };

            if from_elem != to_elem {
                element_edges_set.insert((from_elem.to_string(), to_elem.to_string()));
            }

            // Type-only carve-out (TS `import type`)
            if imp.is_type_only && spec.rules.allow_type_only {
                continue;
            }

            let imp_lines = [imp.line, imp.stmt_line];

            // 3a. allowMatrix check
            if !spec.is_edge_allowed(from_elem, to_elem) {
                if pf
                    .analysis
                    .suppressions
                    .is_suppressed("boundaries/allow-matrix", &imp_lines)
                {
                    suppressed_by_comment += 1;
                    continue;
                }
                let hint = spec.remediation_for_edge(from_elem, to_elem);
                let allowed_list = spec
                    .allow_matrix
                    .get(from_elem)
                    .map(|v| {
                        if v.is_empty() {
                            "none".to_string()
                        } else {
                            v.join(", ")
                        }
                    })
                    .unwrap_or_else(|| "none".to_string());

                violations.push(Violation {
                    rule: "boundaries/allow-matrix".to_string(),
                    kind: ViolationKind::DisallowedDependency,
                    severity: Severity::Error,
                    file: pf.rel_path.clone(),
                    line: Some(imp.line),
                    column: Some(imp.column),
                    byte_start: Some(imp.byte_start),
                    byte_end: Some(imp.byte_end),
                    from_element: Some(from_elem.to_string()),
                    to_element: Some(to_elem.to_string()),
                    import_specifier: Some(imp.specifier.clone()),
                    target_file: Some(target_rel.clone()),
                    message: format!(
                        "element '{from_elem}' is not allowed to import from '{to_elem}' ('{}')",
                        imp.specifier
                    ),
                    remediation: Some(hint.map(|h| h.fix.clone()).unwrap_or_else(|| {
                        format!(
                            "Remove this dependency or invert it through an allowed layer. '{from_elem}' may only import: [{allowed_list}]."
                        )
                    })),
                    adr: hint.and_then(|h| h.adr.clone()),
                    suggested_fix: None,
                });
                continue;
            }

            // 3b. Public entrypoint encapsulation check (across distinct elements)
            if spec.rules.encapsulate_internals.is_enabled() && from_elem != to_elem {
                if let Some(entry_points) = classifier.entry_points_for(to_elem) {
                    if !entry_points.is_empty() {
                        let target_name = Path::new(&target_rel)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("");
                        if !entry_points.iter().any(|ep| ep == target_name) {
                            if pf
                                .analysis
                                .suppressions
                                .is_suppressed("boundaries/encapsulate-internals", &imp_lines)
                            {
                                suppressed_by_comment += 1;
                                continue;
                            }
                            violations.push(Violation {
                                rule: "boundaries/encapsulate-internals".to_string(),
                                kind: ViolationKind::DeepInternalImport,
                                severity: spec.rules.encapsulate_internals,
                                file: pf.rel_path.clone(),
                                line: Some(imp.line),
                                column: Some(imp.column),
                                byte_start: Some(imp.byte_start),
                                byte_end: Some(imp.byte_end),
                                from_element: Some(from_elem.to_string()),
                                to_element: Some(to_elem.to_string()),
                                import_specifier: Some(imp.specifier.clone()),
                                target_file: Some(target_rel.clone()),
                                message: format!(
                                    "deep internal import into '{to_elem}' ('{}' -> '{target_rel}') bypasses public entrypoints",
                                    imp.specifier
                                ),
                                remediation: Some(format!(
                                    "Import only from one of '{to_elem}' public entrypoints: [{}]. Re-export the symbol there if it should be public.",
                                    entry_points.join(", ")
                                )),
                                adr: None,
                                suggested_fix: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // 4. Circular dependency detection (Tarjan SCC)
    if spec.rules.no_cycles.is_enabled() {
        let mut sccs = tarjan_scc(&graph);
        for scc in &mut sccs {
            if scc.len() > 1 {
                let mut cycle_files: Vec<String> =
                    scc.iter().map(|&idx| graph[idx].clone()).collect();
                cycle_files.sort();
                let anchor = cycle_files[0].clone();
                let mut display_chain = cycle_files.clone();
                display_chain.push(anchor.clone());
                violations.push(Violation {
                    rule: "boundaries/no-cycles".to_string(),
                    kind: ViolationKind::CircularDependency,
                    severity: spec.rules.no_cycles,
                    file: anchor,
                    line: None,
                    column: None,
                    byte_start: None,
                    byte_end: None,
                    from_element: classifier.classify(&cycle_files[0]).map(ToString::to_string),
                    to_element: None,
                    import_specifier: None,
                    target_file: Some(cycle_files.join(" -> ")),
                    message: format!("circular dependency detected: {}", display_chain.join(" -> ")),
                    remediation: Some(
                        "Break the cycle by extracting shared types/interfaces into a lower-level module or decoupling via events."
                            .to_string(),
                    ),
                    adr: None,
                    suggested_fix: None,
                });
            }
        }
    }

    // 5. Orphan / unreferenced module detection (`graph/no-orphans`)
    if spec.rules.no_orphans.is_enabled() {
        for pf in parsed.values() {
            let Some(&idx) = node_map.get(&pf.rel_path) else {
                continue;
            };
            if graph
                .neighbors_directed(idx, petgraph::Direction::Incoming)
                .next()
                .is_some()
            {
                continue;
            }
            if classifier.is_orphan_exempt(&pf.rel_path, pf.element.as_deref()) {
                continue;
            }
            if pf
                .analysis
                .suppressions
                .is_file_suppressed("graph/no-orphans")
            {
                suppressed_by_comment += 1;
                continue;
            }
            violations.push(Violation {
                rule: "graph/no-orphans".to_string(),
                kind: ViolationKind::OrphanModule,
                severity: spec.rules.no_orphans.severity,
                file: pf.rel_path.clone(),
                line: None,
                column: None,
                byte_start: None,
                byte_end: None,
                from_element: pf.element.clone(),
                to_element: None,
                import_specifier: None,
                target_file: None,
                message: format!(
                    "orphan module '{}' has 0 incoming workspace imports",
                    pf.rel_path
                ),
                remediation: Some(
                    "Remove the unused module, import/re-export it from a public entrypoint, add it to `rules.noOrphans.ignorePatterns`, or suppress with `polybound-ignore graph/no-orphans -- <reason>`."
                        .to_string(),
                ),
                adr: None,
                suggested_fix: None,
            });
        }
    }

    // 6. Forbidden transitive dependency reachability (`graph/deny-transitive`)
    if !spec.rules.deny_transitive.is_empty() {
        for rule in &spec.rules.deny_transitive {
            if !rule.severity.is_enabled() {
                continue;
            }
            let direct_already_forbidden = !spec.is_edge_allowed(&rule.from, &rule.to);

            for pf in parsed.values() {
                if pf.element.as_deref() != Some(rule.from.as_str()) {
                    continue;
                }
                let Some(&start_idx) = node_map.get(&pf.rel_path) else {
                    continue;
                };

                let Some(witness_chain) = find_shortest_transitive_witness(
                    &graph,
                    start_idx,
                    classifier,
                    &rule.to,
                    direct_already_forbidden,
                ) else {
                    continue;
                };

                if pf
                    .analysis
                    .suppressions
                    .is_file_suppressed("graph/deny-transitive")
                {
                    suppressed_by_comment += 1;
                    continue;
                }

                let chain_display = witness_chain.join(" -> ");
                let reached_file = witness_chain.last().cloned().unwrap_or_default();
                let hint = spec.remediation_for_edge(&rule.from, &rule.to);

                let message = match &rule.message {
                    Some(custom) => format!("{custom} ({chain_display})"),
                    None => format!(
                        "element '{}' transitively reaches '{}' ('{reached_file}') via {chain_display}",
                        rule.from, rule.to
                    ),
                };

                let remediation = rule
                    .remediation
                    .clone()
                    .or_else(|| hint.map(|h| h.fix.clone()))
                    .unwrap_or_else(|| {
                        format!(
                            "Break the intermediate dependency chain ({chain_display}) so '{}' does not transitively pull in '{}'.",
                            rule.from, rule.to
                        )
                    });

                let adr = rule
                    .adr
                    .clone()
                    .or_else(|| hint.and_then(|h| h.adr.clone()));

                violations.push(Violation {
                    rule: "graph/deny-transitive".to_string(),
                    kind: ViolationKind::ForbiddenTransitiveDependency,
                    severity: rule.severity,
                    file: pf.rel_path.clone(),
                    line: None,
                    column: None,
                    byte_start: None,
                    byte_end: None,
                    from_element: Some(rule.from.clone()),
                    to_element: Some(rule.to.clone()),
                    import_specifier: None,
                    target_file: Some(chain_display),
                    message,
                    remediation: Some(remediation),
                    adr,
                    suggested_fix: None,
                });
            }
        }
    }

    // Optional changed-file scope filter (for fast PostToolUse hooks)
    if let Some(only) = &opts.only_files {
        violations.retain(|v| {
            if only.contains(&v.file) {
                return true;
            }
            if matches!(
                v.kind,
                ViolationKind::CircularDependency | ViolationKind::ForbiddenTransitiveDependency
            ) {
                if let Some(chain) = &v.target_file {
                    return chain.split(" -> ").any(|f| only.contains(f));
                }
            }
            false
        });
    }

    // Optional baseline ratcheting
    let mut suppressed_by_baseline = 0usize;
    if opts.apply_baseline {
        let baseline_file = opts
            .baseline_path
            .clone()
            .or_else(|| spec.baseline.as_ref().map(|p| repo_root.join(p)))
            .unwrap_or_else(|| repo_root.join(".polybound-baseline.json"));
        if baseline_file.exists() {
            let baseline = Baseline::load(&baseline_file)?;
            let before = violations.len();
            violations.retain(|v| !baseline.contains(v));
            suppressed_by_baseline = before - violations.len();
        }
    }

    // Deterministic sorting for clean diffs & stable CI logs
    violations.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.message.cmp(&b.message))
    });

    Ok(CheckReport {
        files_scanned,
        edges_checked,
        suppressed_by_baseline,
        suppressed_by_comment,
        elapsed_ms: started.elapsed().as_millis(),
        cache: cache_stats,
        violations,
        element_edges: element_edges_set.into_iter().collect(),
    })
}

/// Runs deterministic breadth-first search from `start` on the file dependency graph to locate the
/// shortest path reaching any file classified as `target_element`.
///
/// When `skip_direct_hop` is true (because `allowMatrix` already forbids the direct `from -> to`
/// edge), 1-hop direct edges are ignored so `graph/deny-transitive` does not duplicate
/// `boundaries/allow-matrix` violations while still catching every multi-hop indirect leak.
fn find_shortest_transitive_witness(
    graph: &DiGraph<String, ()>,
    start: NodeIndex,
    classifier: &ElementClassifier,
    target_element: &str,
    skip_direct_hop: bool,
) -> Option<Vec<String>> {
    use std::collections::VecDeque;

    let mut visited: HashSet<NodeIndex> = HashSet::new();
    let mut parent: HashMap<NodeIndex, NodeIndex> = HashMap::new();
    let mut depth: HashMap<NodeIndex, usize> = HashMap::new();
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();

    visited.insert(start);
    depth.insert(start, 0);
    queue.push_back(start);

    while let Some(curr) = queue.pop_front() {
        let curr_depth = depth[&curr];
        let mut neighbors: Vec<NodeIndex> = graph
            .neighbors_directed(curr, petgraph::Direction::Outgoing)
            .collect();
        neighbors.sort_by(|a, b| graph[*a].cmp(&graph[*b]));

        for next in neighbors {
            let next_depth = curr_depth + 1;
            let is_target = classifier.classify(&graph[next]) == Some(target_element);
            if is_target {
                if skip_direct_hop && next_depth == 1 {
                    // Direct hop is already reported by `boundaries/allow-matrix`; do not
                    // treat it as a transitive leak, and do not expand through it.
                    continue;
                }
                let mut chain = vec![graph[next].clone()];
                let mut cursor = curr;
                chain.push(graph[cursor].clone());
                while let Some(&prev) = parent.get(&cursor) {
                    chain.push(graph[prev].clone());
                    cursor = prev;
                }
                chain.reverse();
                return Some(chain);
            }

            if visited.insert(next) {
                parent.insert(next, curr);
                depth.insert(next, next_depth);
                queue.push_back(next);
            }
        }
    }

    None
}

/// Virtual pre-flight evaluation used by MCP `check_file_placement` before an agent creates a file.
pub fn evaluate_virtual_placement(
    repo_root: &Path,
    spec: &PolyboundSpec,
    planned_path: &str,
    planned_imports: &[String],
) -> Result<PlacementVerdict> {
    let classifier = ElementClassifier::compile(spec)?;
    let rel_path = planned_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let element = classifier.classify(&rel_path).map(ToString::to_string);
    let allowed_targets = element
        .as_deref()
        .and_then(|e| spec.allow_matrix.get(e))
        .cloned()
        .unwrap_or_default();

    let mut violations = Vec::new();

    if let Some(layout_err) = classifier.check_layout(&rel_path) {
        violations.push(Violation {
            rule: "layout/naming".to_string(),
            kind: ViolationKind::InvalidLayout,
            severity: Severity::Error,
            file: rel_path.clone(),
            line: None,
            column: None,
            byte_start: None,
            byte_end: None,
            from_element: element.clone(),
            to_element: None,
            import_specifier: None,
            target_file: None,
            message: format!(
                "planned path '{}' violates layout rule '{}' (expected {})",
                rel_path, layout_err.pattern, layout_err.expected
            ),
            remediation: Some(format!(
                "Use {} naming or place the file in a matching layer directory.",
                layout_err.expected
            )),
            adr: None,
            suggested_fix: None,
        });
    }

    if !planned_imports.is_empty() {
        let raw_files = discover_source_files(repo_root, spec, &classifier);
        let mut indexed: HashSet<String> = raw_files.into_iter().map(|(r, _, _)| r).collect();
        indexed.insert(rel_path.clone());
        let manifest = WorkspaceManifest::discover(repo_root, indexed);
        let lang = Language::from_path(Path::new(&rel_path)).unwrap_or(Language::TypeScript);

        for imp in planned_imports {
            let Some(target_rel) = manifest.resolve(lang, &rel_path, imp) else {
                continue;
            };
            if let (Some(from_e), Some(to_e)) =
                (element.as_deref(), classifier.classify(&target_rel))
            {
                if !spec.is_edge_allowed(from_e, to_e) {
                    let hint = spec.remediation_for_edge(from_e, to_e);
                    violations.push(Violation {
                        rule: "boundaries/allow-matrix".to_string(),
                        kind: ViolationKind::DisallowedDependency,
                        severity: Severity::Error,
                        file: rel_path.clone(),
                        line: None,
                        column: None,
                        byte_start: None,
                        byte_end: None,
                        from_element: Some(from_e.to_string()),
                        to_element: Some(to_e.to_string()),
                        import_specifier: Some(imp.clone()),
                        target_file: Some(target_rel.clone()),
                        message: format!(
                            "element '{from_e}' cannot import from '{to_e}' ('{imp}')"
                        ),
                        remediation: Some(hint.map(|h| h.fix.clone()).unwrap_or_else(|| {
                            format!(
                                "'{from_e}' may only import: [{}].",
                                allowed_targets.join(", ")
                            )
                        })),
                        adr: hint.and_then(|h| h.adr.clone()),
                        suggested_fix: None,
                    });
                } else if spec.rules.encapsulate_internals.is_enabled() && from_e != to_e {
                    if let Some(eps) = classifier.entry_points_for(to_e) {
                        if !eps.is_empty() {
                            let target_name = Path::new(&target_rel)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("");
                            if !eps.iter().any(|ep| ep == target_name) {
                                violations.push(Violation {
                                    rule: "boundaries/encapsulate-internals".to_string(),
                                    kind: ViolationKind::DeepInternalImport,
                                    severity: spec.rules.encapsulate_internals,
                                    file: rel_path.clone(),
                                    line: None,
                                    column: None,
                                    byte_start: None,
                                    byte_end: None,
                                    from_element: Some(from_e.to_string()),
                                    to_element: Some(to_e.to_string()),
                                    import_specifier: Some(imp.clone()),
                                    target_file: Some(target_rel.clone()),
                                    message: format!(
                                        "planned import '{imp}' bypasses '{to_e}' public entrypoints [{}]",
                                        eps.join(", ")
                                    ),
                                    remediation: Some(format!(
                                        "Import via one of: [{}].",
                                        eps.join(", ")
                                    )),
                                    adr: None,
                                    suggested_fix: None,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let verdict = if violations.is_empty() {
        "ALLOW"
    } else {
        "DENY"
    }
    .to_string();

    Ok(PlacementVerdict {
        path: rel_path,
        element,
        allowed_targets,
        verdict,
        violations,
    })
}

/// Renders a Mermaid flowchart showing declared architectural elements and discovered edges.
pub fn render_mermaid(spec: &PolyboundSpec, report: &CheckReport) -> String {
    let mut out = String::from("flowchart LR\n");
    let mut declared_edges: BTreeMap<(String, String), bool> = BTreeMap::new();

    for elem in &spec.elements {
        out.push_str(&format!("  {}[\"{}\"]\n", elem.type_name, elem.type_name));
    }
    for (from, targets) in &spec.allow_matrix {
        for to in targets {
            if to != "*" {
                declared_edges.insert((from.clone(), to.clone()), true);
            }
        }
    }
    for (from, to) in &report.element_edges {
        let allowed = spec.is_edge_allowed(from, to);
        declared_edges.insert((from.clone(), to.clone()), allowed);
    }

    for ((from, to), allowed) in declared_edges {
        if allowed {
            out.push_str(&format!("  {from} --> {to}\n"));
        } else {
            out.push_str(&format!("  {from} -. forbidden .-> {to}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn write(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    #[test]
    fn enforces_polyglot_boundaries_cycles_encapsulation_layout_and_ast() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // Write manifests for TS, Go, Rust
        fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "baseUrl": ".", "paths": { "@acme/*": ["packages/*"] } } }"#,
        )
        .unwrap();
        fs::write(
            root.join("go.mod"),
            "module github.com/acme/mono\n\ngo 1.22\n",
        )
        .unwrap();

        // 1. TypeScript: domain -> infra violation + AST console.log violation + layout violation
        fs::create_dir_all(root.join("packages/domain")).unwrap();
        fs::create_dir_all(root.join("packages/infra")).unwrap();
        fs::create_dir_all(root.join("apps/web/src/components")).unwrap();
        fs::write(root.join("packages/infra/db.ts"), "export const db = {};").unwrap();
        fs::write(
            root.join("packages/domain/order.ts"),
            "import { db } from '@acme/infra/db';\nconsole.log(db);\n",
        )
        .unwrap();
        fs::write(
            root.join("apps/web/src/components/bad_name.tsx"),
            "export const X = () => null;",
        )
        .unwrap();

        // 2. Python: deep internal import violating encapsulation
        fs::create_dir_all(root.join("services/auth/_internal")).unwrap();
        fs::create_dir_all(root.join("services/billing/usecases")).unwrap();
        fs::write(root.join("services/auth/__init__.py"), "def ok(): pass\n").unwrap();
        fs::write(
            root.join("services/auth/_internal/secret.py"),
            "def raw(): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("services/billing/usecases/charge.py"),
            "from services.auth._internal.secret import raw\n",
        )
        .unwrap();

        // 3. Go: circular dependency between orders and payments
        fs::create_dir_all(root.join("services/orders")).unwrap();
        fs::create_dir_all(root.join("services/payments")).unwrap();
        fs::write(
            root.join("services/orders/orders.go"),
            "package orders\nimport _ \"github.com/acme/mono/services/payments\"\n",
        )
        .unwrap();
        fs::write(
            root.join("services/payments/payments.go"),
            "package payments\nimport _ \"github.com/acme/mono/services/orders\"\n",
        )
        .unwrap();

        // 4. Rust: inline AST rule catching .unwrap() in domain
        fs::create_dir_all(root.join("crates/core/src")).unwrap();
        fs::write(
            root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"acme-core\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core/src/lib.rs"),
            "pub fn run(v: Option<i32>) -> i32 { v.unwrap() }\n",
        )
        .unwrap();

        let yaml = r#"
version: 1
languages: [typescript, javascript, python, go, rust]

elements:
  - type: domain
    patterns: ["packages/domain/**", "crates/core/src/**"]
  - type: infra
    patterns: ["packages/infra/**"]
  - type: auth
    patterns: ["services/auth/**"]
    entryPoints: ["__init__.py"]
  - type: billing
    patterns: ["services/billing/**"]
  - type: go_svc
    patterns: ["services/orders/**", "services/payments/**"]
  - type: ui
    patterns: ["apps/web/src/**"]

allowMatrix:
  domain: []
  infra: [domain]
  auth: []
  billing: [auth]
  go_svc: []
  ui: [domain]

rules:
  default: deny
  noCycles: error
  encapsulateInternals: error
  layout:
    "apps/web/src/components/**": PascalCase

astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    message: "No console.log in domain"
  - id: no-unwrap
    languages: [rust]
    elements: [domain]
    pattern: "$X.unwrap()"
    message: "No unwrap in domain"
"#;

        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_check(root, &spec, &CheckOptions::default()).unwrap();

        let rules: Vec<&str> = report.violations.iter().map(|v| v.rule.as_str()).collect();
        assert!(
            rules.contains(&"boundaries/allow-matrix"),
            "expected allow-matrix violation, got: {rules:?}"
        );
        assert!(
            rules.contains(&"boundaries/encapsulate-internals"),
            "expected encapsulation violation, got: {rules:?}"
        );
        assert!(
            rules.contains(&"boundaries/no-cycles"),
            "expected cycle violation, got: {rules:?}"
        );
        assert!(
            rules.contains(&"layout/naming"),
            "expected layout violation, got: {rules:?}"
        );
        assert!(
            rules.contains(&"ast/no-console-log"),
            "expected TS AST violation, got: {rules:?}"
        );
        assert!(
            rules.contains(&"ast/no-unwrap"),
            "expected Rust AST violation, got: {rules:?}"
        );
    }

    #[test]
    fn disk_cache_hits_on_unchanged_and_invalidates_on_source_or_spec_or_extends_change() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("src/domain")).unwrap();
        fs::create_dir_all(root.join("src/infra")).unwrap();

        let base_cfg = root.join("base.yaml");
        let main_cfg = root.join("polybound.yaml");

        fs::write(
            &base_cfg,
            r#"
version: 1
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    message: "No console.log in domain"
"#,
        )
        .unwrap();

        fs::write(
            &main_cfg,
            r#"
version: 1
extends: ["./base.yaml"]
languages: [typescript]
elements:
  - type: domain
    patterns: ["src/domain/**"]
  - type: infra
    patterns: ["src/infra/**"]
allowMatrix:
  domain: []
  infra: [domain]
"#,
        )
        .unwrap();

        fs::write(root.join("src/infra/db.ts"), "export const db = 1;\n").unwrap();
        fs::write(
            root.join("src/domain/order.ts"),
            "export const order = 1;\n",
        )
        .unwrap();

        let spec = PolyboundSpec::load(&main_cfg).unwrap();

        // 1. Cold run: all misses, cache saved under .git/polybound-cache.json
        let r1 = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert_eq!(r1.files_scanned, 2);
        assert!(r1.cache.enabled);
        assert_eq!(r1.cache.hits, 0);
        assert_eq!(r1.cache.misses, 2);
        assert!(r1.violations.is_empty());
        let cache_file = resolve_cache_path(root, None);
        assert_eq!(cache_file, root.join(".git/polybound-cache.json"));
        assert!(cache_file.exists());

        // 2. Warm run with unchanged files: 100% cache hits
        let r2 = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert_eq!(r2.cache.hits, 2);
        assert_eq!(r2.cache.misses, 0);
        assert_eq!(r2.violations, r1.violations);

        // 3. Simulate aged cache saved_at so stat (mtime, size) fast-path engages without hashing
        {
            let mut raw: cache::DiskCache =
                serde_json::from_slice(&fs::read(&cache_file).unwrap()).unwrap();
            raw.saved_at_secs = raw.saved_at_secs.saturating_add(10);
            fs::write(&cache_file, serde_json::to_vec(&raw).unwrap()).unwrap();
        }
        let r_stat = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert_eq!(r_stat.cache.stat_hits, 2);
        assert_eq!(r_stat.cache.hash_hits, 0);
        assert_eq!(r_stat.cache.misses, 0);

        // 4. Modify a single source file (introducing an AST + boundary violation):
        //    only that 1 file misses while the untouched file stays a cache hit!
        fs::write(
            root.join("src/domain/order.ts"),
            "import { db } from '../infra/db';\nconsole.log(db);\n",
        )
        .unwrap();
        let r3 = run_check(root, &spec, &CheckOptions::default()).unwrap();
        assert_eq!(r3.cache.hits, 1);
        assert_eq!(r3.cache.misses, 1);
        assert_eq!(r3.violations.len(), 2);

        // 5. Modify extended base.yaml (disable AST rule): spec fingerprint changes -> full invalidation
        fs::write(
            &base_cfg,
            r#"
version: 1
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    severity: off
    pattern: "console.log($$$ARGS)"
    message: "No console.log in domain"
"#,
        )
        .unwrap();
        let spec_after_extends = PolyboundSpec::load(&main_cfg).unwrap();
        let r4 = run_check(root, &spec_after_extends, &CheckOptions::default()).unwrap();
        assert_eq!(r4.cache.hits, 0);
        assert_eq!(r4.cache.misses, 2);
        assert_eq!(r4.violations.len(), 1);
        assert_eq!(r4.violations[0].rule, "boundaries/allow-matrix");

        // 6. Modify polybound.yaml directly (allow domain -> infra): spec fingerprint changes -> full invalidation
        fs::write(
            &main_cfg,
            r#"
version: 1
extends: ["./base.yaml"]
languages: [typescript]
elements:
  - type: domain
    patterns: ["src/domain/**"]
  - type: infra
    patterns: ["src/infra/**"]
allowMatrix:
  domain: [infra]
  infra: [domain]
"#,
        )
        .unwrap();
        let spec_after_main = PolyboundSpec::load(&main_cfg).unwrap();
        let r5 = run_check(root, &spec_after_main, &CheckOptions::default()).unwrap();
        assert_eq!(r5.cache.hits, 0);
        assert_eq!(r5.cache.misses, 2);
        assert!(r5.violations.is_empty());

        // 7. --no-cache skips reading and writing cache
        let custom_cache_dir = root.join("custom-cache");
        let r_nocache = run_check(
            root,
            &spec_after_main,
            &CheckOptions {
                no_cache: true,
                cache_dir: Some(custom_cache_dir.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!r_nocache.cache.enabled);
        assert_eq!(r_nocache.cache.hits, 0);
        assert_eq!(r_nocache.cache.misses, 2);
        assert!(!custom_cache_dir.exists());
    }

    #[test]
    fn incremental_session_reanalyzes_only_changed_files_and_tracks_cycles() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src/a")).unwrap();
        fs::create_dir_all(root.join("src/b")).unwrap();
        fs::write(root.join("src/a/one.ts"), "export const one = 1;\n").unwrap();
        fs::write(
            root.join("src/b/two.ts"),
            "import { one } from '../a/one';\nexport const two = one;\n",
        )
        .unwrap();

        let yaml = r#"
version: 1
languages: [typescript]
elements:
  - type: a
    patterns: ["src/a/**"]
  - type: b
    patterns: ["src/b/**"]
allowMatrix:
  a: [b]
  b: [a]
rules:
  noCycles: error
"#;
        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let opts = CheckOptions::default();

        let (mut session, initial) = CheckSession::new(root, spec, &opts).unwrap();
        assert_eq!(initial.files_scanned, 2);
        assert!(initial.violations.is_empty());

        // Introduce a cycle by modifying ONLY src/a/one.ts
        let one_path = root.join("src/a/one.ts");
        fs::write(
            &one_path,
            "import { two } from '../b/two';\nexport const one = two;\n",
        )
        .unwrap();

        let inc1 = session
            .recheck_paths(std::slice::from_ref(&one_path), &opts)
            .unwrap();
        assert_eq!(inc1.reanalyzed_files, vec!["src/a/one.ts".to_string()]);
        assert_eq!(inc1.report.cache.misses, 1);
        assert_eq!(inc1.report.cache.hits, 1);
        assert!(inc1
            .report
            .violations
            .iter()
            .any(|v| v.rule == "boundaries/no-cycles"));

        // Re-running with identical content skips Tree-sitter completely
        let inc_same = session
            .recheck_paths(std::slice::from_ref(&one_path), &opts)
            .unwrap();
        assert!(inc_same.reanalyzed_files.is_empty());
        assert_eq!(inc_same.report.cache.misses, 0);
        assert_eq!(inc_same.report.cache.hash_hits, 1);

        // Fix the cycle and verify violation clears
        fs::write(&one_path, "export const one = 1;\n").unwrap();
        let inc2 = session.recheck_paths(&[one_path], &opts).unwrap();
        assert_eq!(inc2.reanalyzed_files, vec!["src/a/one.ts".to_string()]);
        assert!(inc2.report.violations.is_empty());

        // Add and then delete a new file
        let extra_path = root.join("src/a/extra.ts");
        fs::write(&extra_path, "export const extra = 42;\n").unwrap();
        let inc_add = session
            .recheck_paths(std::slice::from_ref(&extra_path), &opts)
            .unwrap();
        assert_eq!(inc_add.report.files_scanned, 3);
        assert!(inc_add.manifest_rebuilt);

        fs::remove_file(&extra_path).unwrap();
        let inc_del = session.recheck_paths(&[extra_path], &opts).unwrap();
        assert_eq!(inc_del.report.files_scanned, 2);
        assert_eq!(inc_del.removed_files, vec!["src/a/extra.ts".to_string()]);
        assert!(inc_del.manifest_rebuilt);
    }

    #[test]
    fn cache_invalidates_on_same_size_edit_and_preset_change() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        let file = root.join("src/lib.rs");
        // Exact same byte length (41 bytes) before and after edit
        fs::write(&file, "pub fn a(x: Option<i32>) { let _ = x;  }\n").unwrap();

        let cfg = root.join("polybound.yaml");
        fs::write(
            &cfg,
            r#"
version: 1
extends: ["preset:agent-guardrails"]
languages: [rust]
"#,
        )
        .unwrap();

        let spec1 = PolyboundSpec::load(&cfg).unwrap();
        let r1 = run_check(root, &spec1, &CheckOptions::default()).unwrap();
        assert!(r1.violations.is_empty());
        assert_eq!(r1.cache.misses, 1);

        // Immediately overwrite with same-length source triggering preset AST rule `dbg!()`
        fs::write(&file, "pub fn a(x: Option<i32>) { dbg!(x);    }\n").unwrap();
        let r2 = run_check(root, &spec1, &CheckOptions::default()).unwrap();
        assert_eq!(r2.cache.misses, 1);
        assert!(
            r2.violations.iter().any(|v| v.rule == "ast/no-rust-dbg"),
            "same-size edit within racy-mtime window must invalidate cache, got: {:?}",
            r2.violations
        );

        // Removing the preset from `extends:` invalidates the cache via spec_fingerprint
        fs::write(
            &cfg,
            r#"
version: 1
languages: [rust]
"#,
        )
        .unwrap();
        let spec2 = PolyboundSpec::load(&cfg).unwrap();
        let r3 = run_check(root, &spec2, &CheckOptions::default()).unwrap();
        assert_eq!(r3.cache.hits, 0);
        assert_eq!(r3.cache.misses, 1);
        assert!(r3.violations.is_empty());
    }

    #[test]
    fn inline_suppressions_filter_boundaries_encapsulation_and_ast_and_flag_reasonless() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("packages/domain")).unwrap();
        fs::create_dir_all(root.join("packages/infra")).unwrap();
        fs::create_dir_all(root.join("services/auth/_internal")).unwrap();
        fs::create_dir_all(root.join("services/billing")).unwrap();

        fs::write(root.join("packages/infra/db.ts"), "export const db = {};\n").unwrap();
        fs::write(
            root.join("packages/domain/order.ts"),
            "// polybound-ignore boundaries/allow-matrix -- temporary migration bridge\nimport {\n  db\n} from '../infra/db';\nconsole.log(db); // polybound-ignore no-console-log -- cli debug\n",
        )
        .unwrap();

        // Python: valid suppression on one import, malformed reasonless suppression on another
        fs::write(root.join("services/auth/__init__.py"), "def ok(): pass\n").unwrap();
        fs::write(
            root.join("services/auth/_internal/secret.py"),
            "def raw(): pass\n",
        )
        .unwrap();
        fs::write(
            root.join("services/billing/ok_bridge.py"),
            "# polybound-ignore boundaries/encapsulate-internals -- tracked in TICKET-42\nfrom services.auth._internal.secret import raw\n",
        )
        .unwrap();
        fs::write(
            root.join("services/billing/bad_bridge.py"),
            "# polybound-ignore boundaries/encapsulate-internals\nfrom services.auth._internal.secret import raw\n",
        )
        .unwrap();

        let yaml = r#"
version: 1
languages: [typescript, python]
elements:
  - type: domain
    patterns: ["packages/domain/**"]
  - type: infra
    patterns: ["packages/infra/**"]
  - type: auth
    patterns: ["services/auth/**"]
    entryPoints: ["__init__.py"]
  - type: billing
    patterns: ["services/billing/**"]
allowMatrix:
  domain: []
  infra: [domain]
  auth: []
  billing: [auth]
rules:
  default: deny
  encapsulateInternals: error
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    message: "No console.log"
"#;

        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_check(root, &spec, &CheckOptions::default()).unwrap();

        // 3 valid suppressions: TS allow-matrix, TS AST console.log, Python encapsulation
        assert_eq!(report.suppressed_by_comment, 3);
        // Only bad_bridge.py should produce violations: invalid suppression + unsuppressed encapsulation
        assert_eq!(report.violations.len(), 2, "got: {:?}", report.violations);
        assert!(report
            .violations
            .iter()
            .all(|v| v.file == "services/billing/bad_bridge.py"));
        let rules: Vec<&str> = report.violations.iter().map(|v| v.rule.as_str()).collect();
        assert!(rules.contains(&"suppression/invalid"), "got: {rules:?}");
        assert!(
            rules.contains(&"boundaries/encapsulate-internals"),
            "got: {rules:?}"
        );
    }

    #[test]
    fn detects_orphans_respects_entrypoints_ignores_and_suppressions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "packages/domain/index.ts",
            "export { Order } from './order';\n",
        );
        write(
            root,
            "packages/domain/order.ts",
            "export interface Order { id: string }\n",
        );
        write(
            root,
            "packages/domain/dead_legacy.ts",
            "export const unused = 42;\n",
        );
        write(
            root,
            "packages/domain/dynamic_plugin.ts",
            "// polybound-ignore graph/no-orphans -- loaded dynamically at runtime\nexport const plugin = true;\n",
        );
        write(
            root,
            "packages/domain/order.test.ts",
            "export const testCase = 1;\n",
        );

        let yaml = r#"
version: 1
languages: [typescript]
elements:
  - type: domain
    patterns: ["packages/domain/**"]
    entryPoints: ["index.ts"]
allowMatrix:
  domain: []
rules:
  default: deny
  noOrphans:
    severity: warning
    includeEntryPoints: true
    ignorePatterns: ["**/*.test.ts"]
"#;

        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_check(root, &spec, &CheckOptions::default()).unwrap();

        assert_eq!(report.suppressed_by_comment, 1);
        assert_eq!(report.violations.len(), 1, "got: {:?}", report.violations);
        let v = &report.violations[0];
        assert_eq!(v.rule, "graph/no-orphans");
        assert_eq!(v.kind, ViolationKind::OrphanModule);
        assert_eq!(v.severity, Severity::Warning);
        assert_eq!(v.file, "packages/domain/dead_legacy.ts");
    }

    #[test]
    fn detects_transitive_leaks_with_witness_path_and_changed_filter() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        write(
            root,
            "packages/domain/order.ts",
            "import { fetchJson } from '../shared/http';\nexport const run = () => fetchJson();\n",
        );
        write(
            root,
            "packages/shared/http.ts",
            "import { pgPool } from '../infra/pg';\nexport const fetchJson = () => pgPool;\n",
        );
        write(root, "packages/infra/pg.ts", "export const pgPool = {};\n");
        write(
            root,
            "packages/domain/direct_bad.ts",
            "import { pgPool } from '../infra/pg';\nexport const bad = pgPool;\n",
        );
        write(
            root,
            "packages/domain/suppressed.ts",
            "// polybound-ignore graph/deny-transitive -- temporary migration bridge\nimport { fetchJson } from '../shared/http';\nexport const ok = fetchJson;\n",
        );

        let yaml = r#"
version: 1
languages: [typescript]
elements:
  - type: domain
    patterns: ["packages/domain/**"]
  - type: shared
    patterns: ["packages/shared/**"]
  - type: infra
    patterns: ["packages/infra/**"]
allowMatrix:
  domain: [shared]
  shared: [infra]
  infra: []
rules:
  default: deny
  denyTransitive:
    - from: domain
      to: infra
      severity: error
      message: "Domain must never transitively reach infra"
      remediation: "Invert shared/http.ts via a domain Port interface."
      adr: "docs/adrs/001-hexagonal.md"
"#;

        let spec = PolyboundSpec::from_yaml_str(yaml).unwrap();
        let report = run_check(root, &spec, &CheckOptions::default()).unwrap();

        assert_eq!(report.suppressed_by_comment, 1);

        // Expect 1 direct boundary violation (direct_bad.ts) + 1 transitive violation (order.ts)
        let transitive: Vec<&Violation> = report
            .violations
            .iter()
            .filter(|v| v.kind == ViolationKind::ForbiddenTransitiveDependency)
            .collect();
        assert_eq!(transitive.len(), 1, "got: {:?}", report.violations);
        let tv = transitive[0];
        assert_eq!(tv.rule, "graph/deny-transitive");
        assert_eq!(tv.file, "packages/domain/order.ts");
        assert_eq!(tv.from_element.as_deref(), Some("domain"));
        assert_eq!(tv.to_element.as_deref(), Some("infra"));
        assert_eq!(
            tv.target_file.as_deref(),
            Some("packages/domain/order.ts -> packages/shared/http.ts -> packages/infra/pg.ts")
        );
        assert_eq!(tv.adr.as_deref(), Some("docs/adrs/001-hexagonal.md"));

        // Editing the intermediate bridge file (`packages/shared/http.ts`) must surface the transitive violation under --changed
        let mut only = HashSet::new();
        only.insert("packages/shared/http.ts".to_string());
        let scoped = run_check(
            root,
            &spec,
            &CheckOptions {
                only_files: Some(only),
                ..CheckOptions::default()
            },
        )
        .unwrap();
        assert_eq!(scoped.violations.len(), 1, "got: {:?}", scoped.violations);
        assert_eq!(scoped.violations[0].rule, "graph/deny-transitive");
    }
}
