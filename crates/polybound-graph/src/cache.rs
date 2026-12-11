use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use polybound_extract::FileAnalysis;
use serde::{Deserialize, Serialize};

/// Bump whenever the serialized cache layout or semantics change.
pub const CACHE_SCHEMA_VERSION: u32 = 1;

/// Binary/crate version baked into the cache key so upgrades invalidate stale analyses.
pub const BINARY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Safety margin (seconds) before trusting `(mtime, size)` without re-hashing file bytes
/// (prevents false hits on sub-second / coarse-filesystem edits, analogous to Git's racy-git check).
const RACY_MTIME_WINDOW_SECS: u64 = 2;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheStats {
    pub enabled: bool,
    pub hits: usize,
    pub stat_hits: usize,
    pub hash_hits: usize,
    pub misses: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub size: u64,
}

impl FileStat {
    pub fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        let size = meta.len();
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        Some(Self {
            mtime_secs,
            mtime_nanos,
            size,
        })
    }

    pub fn matches(&self, entry: &CacheEntry) -> bool {
        self.size == entry.size
            && self.mtime_secs == entry.mtime_secs
            && self.mtime_nanos == entry.mtime_nanos
    }

    /// Returns true only when `mtime` is safely older than `saved_at_secs - RACY_MTIME_WINDOW_SECS`.
    pub fn is_safe_for_stat_fast_path(&self, saved_at_secs: u64) -> bool {
        self.mtime_secs > 0
            && saved_at_secs > RACY_MTIME_WINDOW_SECS
            && self.mtime_secs <= saved_at_secs - RACY_MTIME_WINDOW_SECS
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheEntry {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub size: u64,
    pub content_hash: String,
    pub analysis: FileAnalysis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskCache {
    pub schema_version: u32,
    pub binary_version: String,
    pub spec_fingerprint: String,
    pub saved_at_secs: u64,
    pub entries: BTreeMap<String, CacheEntry>,
}

impl DiskCache {
    pub fn empty(spec_fingerprint: &str) -> Self {
        Self {
            schema_version: CACHE_SCHEMA_VERSION,
            binary_version: BINARY_VERSION.to_string(),
            spec_fingerprint: spec_fingerprint.to_string(),
            saved_at_secs: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Loads an existing disk cache if present and matching `(schema_version, binary_version, spec_fingerprint)`.
    /// Returns `(cache, loaded_valid_from_disk)`.
    pub fn load_or_new(path: &Path, spec_fingerprint: &str) -> (Self, bool) {
        let Ok(bytes) = std::fs::read(path) else {
            return (Self::empty(spec_fingerprint), false);
        };
        let Ok(parsed) = serde_json::from_slice::<Self>(&bytes) else {
            return (Self::empty(spec_fingerprint), false);
        };
        if parsed.schema_version != CACHE_SCHEMA_VERSION
            || parsed.binary_version != BINARY_VERSION
            || parsed.spec_fingerprint != spec_fingerprint
        {
            return (Self::empty(spec_fingerprint), false);
        }
        (parsed, true)
    }

    /// Fast-path stat lookup: returns cached analysis without reading or hashing the file
    /// when `(mtime, size)` match and the file is outside the racy-mtime window.
    pub fn lookup_stat(&self, rel_path: &str, stat: FileStat) -> Option<&FileAnalysis> {
        if !stat.is_safe_for_stat_fast_path(self.saved_at_secs) {
            return None;
        }
        let entry = self.entries.get(rel_path)?;
        if stat.matches(entry) {
            Some(&entry.analysis)
        } else {
            None
        }
    }

    /// Content-hash lookup: returns cached analysis when `content_hash` matches.
    pub fn lookup_hash(&self, rel_path: &str, content_hash: &str) -> Option<&FileAnalysis> {
        let entry = self.entries.get(rel_path)?;
        if entry.content_hash == content_hash {
            Some(&entry.analysis)
        } else {
            None
        }
    }

    /// Atomically writes the cache file via a sibling temporary file + rename.
    pub fn save_atomic(&mut self, path: &Path) -> Result<()> {
        self.saved_at_secs = now_unix_secs();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create cache directory {}", parent.display())
                })?;
            }
        }
        let payload = serde_json::to_vec(self).context("failed to serialize analysis cache")?;
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("polybound-cache.json");
        let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{nanos}"));
        std::fs::write(&tmp_path, payload)
            .with_context(|| format!("failed to write temp cache file {}", tmp_path.display()))?;
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!("failed to atomically replace cache file {}", path.display())
            });
        }
        Ok(())
    }
}

/// Computes the BLAKE3 hex digest for a file's UTF-8 content.
pub fn hash_content(source: &str) -> String {
    blake3::hash(source.as_bytes()).to_hex().to_string()
}

/// Resolves the persistent cache file path for a repository:
/// 1. Explicit `cache_dir_override` -> `<cache_dir>/analysis-cache.json`
/// 2. Git directory (`.git/` or git worktree `gitdir:` target) -> `<gitdir>/polybound-cache.json`
/// 3. Fallback (non-git workspace) -> `<repo_root>/.polybound-cache.json`
pub fn resolve_cache_path(repo_root: &Path, cache_dir_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = cache_dir_override {
        return dir.join("analysis-cache.json");
    }

    let git_entry = repo_root.join(".git");
    if git_entry.is_dir() {
        return git_entry.join("polybound-cache.json");
    }
    if git_entry.is_file() {
        if let Ok(content) = std::fs::read_to_string(&git_entry) {
            if let Some(raw) = content
                .lines()
                .find_map(|line| line.trim().strip_prefix("gitdir:"))
            {
                let gitdir_raw = PathBuf::from(raw.trim());
                let resolved = if gitdir_raw.is_absolute() {
                    gitdir_raw
                } else {
                    repo_root.join(gitdir_raw)
                };
                if resolved.is_dir() {
                    return resolved.join("polybound-cache.json");
                }
            }
        }
    }

    repo_root.join(".polybound-cache.json")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
