use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Result;
use polybound_extract::{analyze_file, CompiledAstEngine, WorkspaceManifest};
use polybound_spec::{classifier::normalize_rel_path, ElementClassifier, Language, PolyboundSpec};
use rayon::prelude::*;

use crate::cache::{hash_content, resolve_cache_path, CacheEntry, CacheStats, DiskCache, FileStat};
use crate::{
    discover_source_files, evaluate_parsed_files, CheckOptions, CheckReport, DiscoveredFile,
    ParsedFile,
};

/// Result of an incremental re-check triggered by filesystem changes in watch mode.
#[derive(Debug, Clone)]
pub struct IncrementalResult {
    pub report: CheckReport,
    pub reanalyzed_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub manifest_rebuilt: bool,
}

/// Long-lived checking session that keeps compiled classifiers, AST rules, workspace manifests,
/// and parsed file analyses in memory so incremental watch checks only re-parse changed files.
pub struct CheckSession {
    repo_root: PathBuf,
    spec: PolyboundSpec,
    classifier: ElementClassifier,
    ast_engine: CompiledAstEngine,
    manifest: WorkspaceManifest,
    parsed_files: BTreeMap<String, ParsedFile>,
    cache_path: Option<PathBuf>,
    disk_cache: Option<DiskCache>,
}

enum AnalysisOutcome {
    StatHit,
    HashHit { stat: FileStat },
    Miss { entry: CacheEntry },
    Uncached,
}

impl CheckSession {
    /// Initializes a session, loads/updates the persistent disk cache (unless `opts.no_cache`),
    /// runs the initial full check, and returns both the live session and initial report.
    pub fn new(
        repo_root: &Path,
        spec: PolyboundSpec,
        opts: &CheckOptions,
    ) -> Result<(Self, CheckReport)> {
        let started = Instant::now();
        let classifier = ElementClassifier::compile(&spec)?;
        let ast_engine = CompiledAstEngine::compile(&spec)?;
        let spec_fingerprint = spec.fingerprint();

        let raw_files = discover_source_files(repo_root, &spec, &classifier);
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
            let (cache, loaded) = DiskCache::load_or_new(&path, &spec_fingerprint);
            (Some(path), Some(cache), loaded)
        };

        let (parsed_files, cache_stats, cache_dirty) = analyze_batch(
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

        let report = evaluate_parsed_files(
            repo_root,
            &spec,
            &classifier,
            &manifest,
            &parsed_files,
            opts,
            cache_stats,
            started,
        )?;

        let session = Self {
            repo_root: repo_root.to_path_buf(),
            spec,
            classifier,
            ast_engine,
            manifest,
            parsed_files,
            cache_path,
            disk_cache,
        };

        Ok((session, report))
    }

    pub fn spec(&self) -> &PolyboundSpec {
        &self.spec
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn cache_path(&self) -> Option<&Path> {
        self.cache_path.as_deref()
    }

    /// Re-analyzes a single in-memory buffer (e.g. an unsaved editor document from `polybound lsp`)
    /// without mutating the persistent on-disk cache, then re-evaluates the full workspace graph.
    pub fn update_in_memory_buffer(
        &mut self,
        rel_path: &str,
        source: &str,
        opts: &CheckOptions,
    ) -> Result<CheckReport> {
        let started = Instant::now();
        let rel_str = normalize_rel_path(Path::new(rel_path));
        let mut misses = 0usize;
        let mut hash_hits = 0usize;

        if !rel_str.is_empty() && !self.classifier.is_ignored(&rel_str) {
            if let Some(lang) = Language::from_path(Path::new(&rel_str)) {
                if self.spec.languages.contains(&lang) {
                    let content_hash = hash_content(source);
                    let unchanged = self
                        .parsed_files
                        .get(&rel_str)
                        .map(|existing| existing.content_hash == content_hash)
                        .unwrap_or(false);

                    if unchanged {
                        hash_hits += 1;
                    } else {
                        let is_new_file = !self.parsed_files.contains_key(&rel_str);
                        let element = self.classifier.classify(&rel_str).map(ToString::to_string);
                        let analysis = analyze_file(
                            &rel_str,
                            lang,
                            element.as_deref(),
                            source,
                            &self.ast_engine,
                        )?;
                        self.parsed_files.insert(
                            rel_str,
                            ParsedFile {
                                rel_path: normalize_rel_path(Path::new(rel_path)),
                                lang,
                                element,
                                content_hash,
                                analysis,
                            },
                        );
                        misses += 1;
                        if is_new_file {
                            let indexed_set: HashSet<String> =
                                self.parsed_files.keys().cloned().collect();
                            self.manifest =
                                WorkspaceManifest::discover(&self.repo_root, indexed_set);
                        }
                    }
                }
            }
        }

        let total_files = self.parsed_files.len();
        let untouched = total_files.saturating_sub(misses + hash_hits);
        let cache_stats = CacheStats {
            enabled: !opts.no_cache,
            hits: untouched + hash_hits,
            stat_hits: untouched,
            hash_hits,
            misses,
        };

        evaluate_parsed_files(
            &self.repo_root,
            &self.spec,
            &self.classifier,
            &self.manifest,
            &self.parsed_files,
            opts,
            cache_stats,
            started,
        )
    }

    /// Restores a file's state from disk (or removes it if it does not exist on disk) after an
    /// editor closes an unsaved buffer.
    pub fn clear_in_memory_buffer(
        &mut self,
        rel_path: &str,
        opts: &CheckOptions,
    ) -> Result<CheckReport> {
        let abs = self.repo_root.join(rel_path);
        let res = self.recheck_paths(&[abs], opts)?;
        Ok(res.report)
    }

    /// Incrementally re-analyzes only the changed paths and re-evaluates the full dependency
    /// graph (boundaries, encapsulation, cycles, layout, baseline) using the in-memory `ParsedFile` map.
    pub fn recheck_paths(
        &mut self,
        changed_abs_paths: &[PathBuf],
        opts: &CheckOptions,
    ) -> Result<IncrementalResult> {
        let started = Instant::now();
        let mut reanalyzed_files = Vec::new();
        let mut removed_files = Vec::new();
        let mut needs_manifest_rebuild = false;
        let mut needs_full_sync = false;
        let mut cache_dirty = false;
        let mut hash_hits = 0usize;
        let mut misses = 0usize;

        let canonical_root = self
            .repo_root
            .canonicalize()
            .unwrap_or_else(|_| self.repo_root.clone());

        let mut candidate_rel_paths: BTreeMap<String, PathBuf> = BTreeMap::new();

        for raw_path in changed_abs_paths {
            let abs = if raw_path.is_absolute() {
                raw_path.clone()
            } else {
                self.repo_root.join(raw_path)
            };

            if is_manifest_file(&abs) {
                needs_manifest_rebuild = true;
                continue;
            }

            if abs.is_dir() {
                needs_full_sync = true;
                continue;
            }

            let rel = abs
                .strip_prefix(&self.repo_root)
                .or_else(|_| abs.strip_prefix(&canonical_root));
            let Ok(rel) = rel else {
                continue;
            };
            let rel_str = normalize_rel_path(rel);
            if rel_str.is_empty() || self.classifier.is_ignored(&rel_str) {
                continue;
            }

            // If a previously known directory was deleted, it won't be a file or dir anymore;
            // detect if any tracked file lived beneath that prefix.
            let dir_prefix = format!("{rel_str}/");
            if !abs.exists() && self.parsed_files.keys().any(|k| k.starts_with(&dir_prefix)) {
                needs_full_sync = true;
                continue;
            }

            let Some(lang) = Language::from_path(&abs) else {
                continue;
            };
            if !self.spec.languages.contains(&lang) {
                continue;
            }

            candidate_rel_paths.insert(rel_str, self.repo_root.join(rel));
        }

        if needs_full_sync {
            let raw_files = discover_source_files(&self.repo_root, &self.spec, &self.classifier);
            let live_set: HashSet<String> = raw_files.iter().map(|(r, _, _)| r.clone()).collect();

            let stale_keys: Vec<String> = self
                .parsed_files
                .keys()
                .filter(|k| !live_set.contains(*k))
                .cloned()
                .collect();
            for stale in stale_keys {
                self.parsed_files.remove(&stale);
                if let Some(cache) = self.disk_cache.as_mut() {
                    if cache.entries.remove(&stale).is_some() {
                        cache_dirty = true;
                    }
                }
                removed_files.push(stale);
                needs_manifest_rebuild = true;
            }

            for (rel_path, abs_path, _) in raw_files {
                if !self.parsed_files.contains_key(&rel_path) {
                    candidate_rel_paths.insert(rel_path, abs_path);
                    needs_manifest_rebuild = true;
                }
            }
        }

        for (rel_path, abs_path) in candidate_rel_paths {
            if !abs_path.is_file() {
                if self.parsed_files.remove(&rel_path).is_some() {
                    removed_files.push(rel_path.clone());
                    needs_manifest_rebuild = true;
                }
                if let Some(cache) = self.disk_cache.as_mut() {
                    if cache.entries.remove(&rel_path).is_some() {
                        cache_dirty = true;
                    }
                }
                continue;
            }

            let Some(lang) = Language::from_path(&abs_path) else {
                continue;
            };

            let Ok(source) = std::fs::read_to_string(&abs_path) else {
                continue;
            };
            let stat = FileStat::from_path(&abs_path).unwrap_or(FileStat {
                mtime_secs: 0,
                mtime_nanos: 0,
                size: source.len() as u64,
            });
            let content_hash = hash_content(&source);

            let is_new_file = !self.parsed_files.contains_key(&rel_path);
            if is_new_file {
                needs_manifest_rebuild = true;
            }

            // Skip Tree-sitter if we already have this exact content_hash parsed in memory
            if let Some(existing) = self.parsed_files.get(&rel_path) {
                if existing.content_hash == content_hash {
                    hash_hits += 1;
                    if let Some(cache) = self.disk_cache.as_mut() {
                        if let Some(entry) = cache.entries.get_mut(&rel_path) {
                            if !stat.matches(entry) {
                                entry.mtime_secs = stat.mtime_secs;
                                entry.mtime_nanos = stat.mtime_nanos;
                                entry.size = stat.size;
                                cache_dirty = true;
                            }
                        }
                    }
                    continue;
                }
            }

            let element = self.classifier.classify(&rel_path).map(ToString::to_string);
            let analysis = analyze_file(
                &rel_path,
                lang,
                element.as_deref(),
                &source,
                &self.ast_engine,
            )?;

            if let Some(cache) = self.disk_cache.as_mut() {
                cache.entries.insert(
                    rel_path.clone(),
                    CacheEntry {
                        mtime_secs: stat.mtime_secs,
                        mtime_nanos: stat.mtime_nanos,
                        size: stat.size,
                        content_hash: content_hash.clone(),
                        analysis: analysis.clone(),
                    },
                );
                cache_dirty = true;
            }

            self.parsed_files.insert(
                rel_path.clone(),
                ParsedFile {
                    rel_path: rel_path.clone(),
                    lang,
                    element,
                    content_hash,
                    analysis,
                },
            );
            misses += 1;
            reanalyzed_files.push(rel_path);
        }

        if needs_manifest_rebuild {
            let indexed_set: HashSet<String> = self.parsed_files.keys().cloned().collect();
            self.manifest = WorkspaceManifest::discover(&self.repo_root, indexed_set);
        }

        if cache_dirty {
            if let (Some(path), Some(cache)) = (self.cache_path.as_ref(), self.disk_cache.as_mut())
            {
                let _ = cache.save_atomic(path);
            }
        }

        let total_files = self.parsed_files.len();
        let untouched = total_files.saturating_sub(misses + hash_hits);
        let cache_stats = CacheStats {
            enabled: !opts.no_cache,
            hits: untouched + hash_hits,
            stat_hits: untouched,
            hash_hits,
            misses,
        };

        let report = evaluate_parsed_files(
            &self.repo_root,
            &self.spec,
            &self.classifier,
            &self.manifest,
            &self.parsed_files,
            opts,
            cache_stats,
            started,
        )?;

        Ok(IncrementalResult {
            report,
            reanalyzed_files,
            removed_files,
            manifest_rebuilt: needs_manifest_rebuild,
        })
    }
}

pub(crate) fn analyze_batch(
    discovered: &[DiscoveredFile],
    ast_engine: &CompiledAstEngine,
    mut disk_cache: Option<&mut DiskCache>,
    loaded_from_disk: bool,
    prune_stale: bool,
) -> (BTreeMap<String, ParsedFile>, CacheStats, bool) {
    let cache_ref: Option<&DiskCache> = disk_cache.as_deref();

    let results: Vec<(ParsedFile, AnalysisOutcome)> = discovered
        .par_iter()
        .filter_map(|df| analyze_one(df, ast_engine, cache_ref))
        .collect();

    let mut stats = CacheStats {
        enabled: disk_cache.is_some(),
        ..CacheStats::default()
    };
    let mut parsed_files = BTreeMap::new();
    let mut dirty = disk_cache.is_some() && !loaded_from_disk;

    for (pf, outcome) in results {
        match outcome {
            AnalysisOutcome::StatHit => {
                stats.hits += 1;
                stats.stat_hits += 1;
            }
            AnalysisOutcome::HashHit { stat } => {
                stats.hits += 1;
                stats.hash_hits += 1;
                if let Some(cache) = disk_cache.as_deref_mut() {
                    if let Some(entry) = cache.entries.get_mut(&pf.rel_path) {
                        if !stat.matches(entry) {
                            entry.mtime_secs = stat.mtime_secs;
                            entry.mtime_nanos = stat.mtime_nanos;
                            entry.size = stat.size;
                            dirty = true;
                        }
                    }
                }
            }
            AnalysisOutcome::Miss { entry } => {
                stats.misses += 1;
                if let Some(cache) = disk_cache.as_deref_mut() {
                    cache.entries.insert(pf.rel_path.clone(), entry);
                    dirty = true;
                }
            }
            AnalysisOutcome::Uncached => {
                stats.misses += 1;
            }
        }
        parsed_files.insert(pf.rel_path.clone(), pf);
    }

    if prune_stale {
        if let Some(cache) = disk_cache {
            let before = cache.entries.len();
            cache.entries.retain(|k, _| parsed_files.contains_key(k));
            if cache.entries.len() != before {
                dirty = true;
            }
        }
    }

    (parsed_files, stats, dirty)
}

fn analyze_one(
    df: &DiscoveredFile,
    ast_engine: &CompiledAstEngine,
    disk_cache: Option<&DiskCache>,
) -> Option<(ParsedFile, AnalysisOutcome)> {
    if let Some(cache) = disk_cache {
        let stat = FileStat::from_path(&df.abs_path)?;
        if let Some(analysis) = cache.lookup_stat(&df.rel_path, stat) {
            let content_hash = cache
                .entries
                .get(&df.rel_path)
                .map(|e| e.content_hash.clone())
                .unwrap_or_default();
            return Some((
                ParsedFile {
                    rel_path: df.rel_path.clone(),
                    lang: df.lang,
                    element: df.element.clone(),
                    content_hash,
                    analysis: analysis.clone(),
                },
                AnalysisOutcome::StatHit,
            ));
        }

        let source = std::fs::read_to_string(&df.abs_path).ok()?;
        let content_hash = hash_content(&source);
        if let Some(analysis) = cache.lookup_hash(&df.rel_path, &content_hash) {
            return Some((
                ParsedFile {
                    rel_path: df.rel_path.clone(),
                    lang: df.lang,
                    element: df.element.clone(),
                    content_hash,
                    analysis: analysis.clone(),
                },
                AnalysisOutcome::HashHit { stat },
            ));
        }

        let analysis = analyze_file(
            &df.rel_path,
            df.lang,
            df.element.as_deref(),
            &source,
            ast_engine,
        )
        .ok()?;
        let entry = CacheEntry {
            mtime_secs: stat.mtime_secs,
            mtime_nanos: stat.mtime_nanos,
            size: stat.size,
            content_hash: content_hash.clone(),
            analysis: analysis.clone(),
        };
        return Some((
            ParsedFile {
                rel_path: df.rel_path.clone(),
                lang: df.lang,
                element: df.element.clone(),
                content_hash,
                analysis,
            },
            AnalysisOutcome::Miss { entry },
        ));
    }

    let source = std::fs::read_to_string(&df.abs_path).ok()?;
    let content_hash = hash_content(&source);
    let analysis = analyze_file(
        &df.rel_path,
        df.lang,
        df.element.as_deref(),
        &source,
        ast_engine,
    )
    .ok()?;
    Some((
        ParsedFile {
            rel_path: df.rel_path.clone(),
            lang: df.lang,
            element: df.element.clone(),
            content_hash,
            analysis,
        },
        AnalysisOutcome::Uncached,
    ))
}

pub fn is_manifest_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(
            "package.json"
                | "tsconfig.json"
                | "jsconfig.json"
                | "pyproject.toml"
                | "go.mod"
                | "Cargo.toml"
        )
    )
}
