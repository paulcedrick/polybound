use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use polybound_spec::{classifier::normalize_rel_path, Language};

/// Lightweight manifest index built once per repo scan (no compilers/LSPs needed).
#[derive(Debug, Default, Clone)]
pub struct WorkspaceManifest {
    /// Indexed repository source files (normalized POSIX paths).
    pub files: HashSet<String>,
    /// JS/TS package name -> package directory (relative to repo root).
    pub js_packages: HashMap<String, String>,
    /// JS/TS tsconfig path aliases: (prefix_before_star, target_prefix).
    pub ts_path_aliases: Vec<(String, String)>,
    /// Go module prefixes -> module root directory.
    pub go_modules: Vec<(String, String)>,
    /// Rust crate ident (hyphens normalized to `_`) -> crate `src` dir (relative to repo root).
    pub rust_crates: HashMap<String, String>,
    /// Rust crate root directories (for resolving `crate::...` from any file inside a crate).
    pub rust_crate_roots: Vec<String>,
    /// Python source roots (e.g., `""`, `"src"`).
    pub python_roots: Vec<String>,
}

impl WorkspaceManifest {
    pub fn discover(repo_root: &Path, indexed_files: HashSet<String>) -> Self {
        let mut manifest = Self {
            files: indexed_files,
            python_roots: vec![String::new(), "src".to_string()],
            ..Self::default()
        };

        manifest.load_js_ts_manifests(repo_root);
        manifest.load_go_manifests(repo_root);
        manifest.load_rust_manifests(repo_root);
        manifest.load_python_manifests(repo_root);

        // Sort longest prefixes first for deterministic matching
        manifest
            .go_modules
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        manifest
            .ts_path_aliases
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        manifest
            .rust_crate_roots
            .sort_by_key(|b| std::cmp::Reverse(b.len()));

        manifest
    }

    pub fn resolve(&self, lang: Language, from_rel_path: &str, specifier: &str) -> Option<String> {
        match lang {
            Language::TypeScript | Language::JavaScript => {
                self.resolve_js_ts(from_rel_path, specifier)
            }
            Language::Python => self.resolve_python(from_rel_path, specifier),
            Language::Go => self.resolve_go(specifier),
            Language::Rust => self.resolve_rust(from_rel_path, specifier),
        }
    }

    // ---------------------------------------------------------------------
    // JS / TS Manifest Loading & Resolution
    // ---------------------------------------------------------------------

    fn load_js_ts_manifests(&mut self, repo_root: &Path) {
        // Scan tsconfig.json at repo root
        let tsconfig = repo_root.join("tsconfig.json");
        if let Ok(raw) = std::fs::read_to_string(&tsconfig) {
            let cleaned = strip_json_comments(&raw);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&cleaned) {
                let base_url = val
                    .pointer("/compilerOptions/baseUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or(".")
                    .trim_start_matches("./")
                    .trim_end_matches('/');
                if let Some(paths) = val
                    .pointer("/compilerOptions/paths")
                    .and_then(|v| v.as_object())
                {
                    for (alias, targets) in paths {
                        if let Some(first) = targets
                            .as_array()
                            .and_then(|arr| arr.first())
                            .and_then(|v| v.as_str())
                        {
                            let alias_prefix = alias.trim_end_matches('*').to_string();
                            let target_rel = first
                                .trim_start_matches("./")
                                .trim_end_matches('*')
                                .to_string();
                            let full_target = if base_url.is_empty() || base_url == "." {
                                target_rel
                            } else {
                                format!("{base_url}/{target_rel}")
                            };
                            self.ts_path_aliases.push((alias_prefix, full_target));
                        }
                    }
                }
            }
        }

        // Find package.json files from known file directories & root
        let mut candidate_dirs: HashSet<PathBuf> = HashSet::new();
        candidate_dirs.insert(PathBuf::new());
        for f in &self.files {
            let mut cur = Path::new(f).parent();
            while let Some(dir) = cur {
                if !candidate_dirs.insert(dir.to_path_buf()) {
                    break;
                }
                cur = dir.parent();
            }
        }

        for rel_dir in candidate_dirs {
            let pkg_path = repo_root.join(&rel_dir).join("package.json");
            if let Ok(raw) = std::fs::read_to_string(&pkg_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                        let dir_str = normalize_rel_path(&rel_dir);
                        self.js_packages.insert(name.to_string(), dir_str);
                    }
                }
            }
        }
    }

    fn resolve_js_ts(&self, from_rel_path: &str, specifier: &str) -> Option<String> {
        let from_dir = Path::new(from_rel_path).parent().unwrap_or(Path::new(""));

        // 1. Relative imports
        if specifier.starts_with('.') {
            let joined = clean_posix_path(&from_dir.join(specifier));
            return self.match_js_ts_file(&joined);
        }

        // 2. tsconfig.json path aliases
        for (prefix, target) in &self.ts_path_aliases {
            if let Some(rest) = specifier.strip_prefix(prefix.as_str()) {
                let joined = format!("{target}{rest}");
                if let Some(found) = self.match_js_ts_file(&joined) {
                    return Some(found);
                }
            }
        }

        // 3. Workspace package.json names (`@org/pkg` or `@org/pkg/sub/file`)
        for (pkg_name, pkg_dir) in &self.js_packages {
            if specifier == pkg_name {
                let candidates = [join_rel(pkg_dir, "src/index"), join_rel(pkg_dir, "index")];
                for c in candidates {
                    if let Some(found) = self.match_js_ts_file(&c) {
                        return Some(found);
                    }
                }
            } else if let Some(subpath) = specifier
                .strip_prefix(pkg_name.as_str())
                .and_then(|s| s.strip_prefix('/'))
            {
                let candidates = [
                    join_rel(pkg_dir, &format!("src/{subpath}")),
                    join_rel(pkg_dir, subpath),
                ];
                for c in candidates {
                    if let Some(found) = self.match_js_ts_file(&c) {
                        return Some(found);
                    }
                }
            }
        }

        None
    }

    fn match_js_ts_file(&self, base: &str) -> Option<String> {
        let stripped = base
            .trim_end_matches(".js")
            .trim_end_matches(".mjs")
            .trim_end_matches(".cjs");

        let exact_candidates = [
            base.to_string(),
            format!("{stripped}.ts"),
            format!("{stripped}.tsx"),
            format!("{stripped}.mts"),
            format!("{stripped}.js"),
            format!("{stripped}.jsx"),
            format!("{stripped}.mjs"),
            format!("{base}/index.ts"),
            format!("{base}/index.tsx"),
            format!("{base}/index.js"),
            format!("{base}/index.jsx"),
        ];

        exact_candidates
            .into_iter()
            .find(|cand| self.files.contains(cand))
    }

    // ---------------------------------------------------------------------
    // Python Manifest Loading & Resolution
    // ---------------------------------------------------------------------

    fn load_python_manifests(&mut self, repo_root: &Path) {
        let pyproject = repo_root.join("pyproject.toml");
        if let Ok(raw) = std::fs::read_to_string(pyproject) {
            if let Ok(val) = raw.parse::<toml::Value>() {
                if let Some(paths) = val
                    .get("tool")
                    .and_then(|v| v.get("pytest"))
                    .and_then(|v| v.get("ini_options"))
                    .and_then(|v| v.get("pythonpath"))
                    .and_then(|v| v.as_array())
                {
                    for p in paths {
                        if let Some(s) = p.as_str() {
                            self.python_roots
                                .push(s.trim_start_matches("./").to_string());
                        }
                    }
                }
            }
        }
    }

    fn resolve_python(&self, from_rel_path: &str, specifier: &str) -> Option<String> {
        if specifier.starts_with('.') {
            let dots = specifier.chars().take_while(|&c| c == '.').count();
            let rest = &specifier[dots..];
            let mut dir = Path::new(from_rel_path)
                .parent()
                .unwrap_or(Path::new(""))
                .to_path_buf();
            for _ in 1..dots {
                dir.pop();
            }
            let base = if rest.is_empty() {
                normalize_rel_path(&dir)
            } else {
                join_rel(&normalize_rel_path(&dir), &rest.replace('.', "/"))
            };
            return self.match_python_file(&base);
        }

        let dotted_path = specifier.replace('.', "/");
        for root in &self.python_roots {
            let base = join_rel(root, &dotted_path);
            if let Some(found) = self.match_python_file(&base) {
                return Some(found);
            }
        }
        // Fallback: strip last segment if importing a symbol from a module (`from pkg.mod.Symbol`)
        if let Some((parent_mod, _)) = dotted_path.rsplit_once('/') {
            for root in &self.python_roots {
                let base = join_rel(root, parent_mod);
                if let Some(found) = self.match_python_file(&base) {
                    return Some(found);
                }
            }
        }
        None
    }

    fn match_python_file(&self, base: &str) -> Option<String> {
        let candidates = [
            format!("{base}.py"),
            format!("{base}.pyi"),
            format!("{base}/__init__.py"),
        ];
        candidates
            .into_iter()
            .find(|cand| self.files.contains(cand))
    }

    // ---------------------------------------------------------------------
    // Go Manifest Loading & Resolution
    // ---------------------------------------------------------------------

    fn load_go_manifests(&mut self, repo_root: &Path) {
        let mut dirs: HashSet<PathBuf> = HashSet::new();
        dirs.insert(PathBuf::new());
        for f in &self.files {
            if f.ends_with(".go") {
                let mut cur = Path::new(f).parent();
                while let Some(d) = cur {
                    if !dirs.insert(d.to_path_buf()) {
                        break;
                    }
                    cur = d.parent();
                }
            }
        }

        for rel_dir in dirs {
            let go_mod = repo_root.join(&rel_dir).join("go.mod");
            if let Ok(raw) = std::fs::read_to_string(go_mod) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if let Some(mod_path) = trimmed.strip_prefix("module ") {
                        let clean_mod = mod_path.trim().trim_matches('"').to_string();
                        self.go_modules
                            .push((clean_mod, normalize_rel_path(&rel_dir)));
                        break;
                    }
                }
            }
        }
    }

    fn resolve_go(&self, specifier: &str) -> Option<String> {
        for (mod_prefix, mod_dir) in &self.go_modules {
            let sub_dir = if specifier == mod_prefix {
                mod_dir.clone()
            } else if let Some(rest) = specifier
                .strip_prefix(mod_prefix.as_str())
                .and_then(|s| s.strip_prefix('/'))
            {
                join_rel(mod_dir, rest)
            } else {
                continue;
            };

            // Pick a deterministic representative non-test .go file in that package dir
            let prefix = if sub_dir.is_empty() {
                String::new()
            } else {
                format!("{sub_dir}/")
            };
            let mut matches: Vec<&String> = self
                .files
                .iter()
                .filter(|f| {
                    f.ends_with(".go")
                        && !f.ends_with("_test.go")
                        && f.starts_with(&prefix)
                        && !f[prefix.len()..].contains('/')
                })
                .collect();
            matches.sort();
            if let Some(first) = matches.first() {
                return Some((*first).clone());
            }
        }
        None
    }

    // ---------------------------------------------------------------------
    // Rust Manifest Loading & Resolution
    // ---------------------------------------------------------------------

    fn load_rust_manifests(&mut self, repo_root: &Path) {
        let mut dirs: HashSet<PathBuf> = HashSet::new();
        dirs.insert(PathBuf::new());
        for f in &self.files {
            if f.ends_with(".rs") {
                let mut cur = Path::new(f).parent();
                while let Some(d) = cur {
                    if !dirs.insert(d.to_path_buf()) {
                        break;
                    }
                    cur = d.parent();
                }
            }
        }

        for rel_dir in dirs {
            let cargo_toml = repo_root.join(&rel_dir).join("Cargo.toml");
            if let Ok(raw) = std::fs::read_to_string(cargo_toml) {
                if let Ok(val) = raw.parse::<toml::Value>() {
                    if let Some(name) = val
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(|n| n.as_str())
                    {
                        let crate_ident = name.replace('-', "_");
                        let src_dir = join_rel(&normalize_rel_path(&rel_dir), "src");
                        self.rust_crates.insert(crate_ident, src_dir.clone());
                        self.rust_crate_roots.push(src_dir);
                    }
                }
            }
        }
    }

    fn resolve_rust(&self, from_rel_path: &str, specifier: &str) -> Option<String> {
        let from_dir = Path::new(from_rel_path)
            .parent()
            .map(normalize_rel_path)
            .unwrap_or_default();

        // 1. `mod foo;` declaration
        if let Some(mod_name) = specifier.strip_prefix("mod::") {
            let base = join_rel(&from_dir, mod_name);
            return self.match_rust_file(&base);
        }

        let segments: Vec<&str> = specifier.split("::").filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return None;
        }

        // 2. `crate::...`
        if segments[0] == "crate" {
            let crate_src = self
                .rust_crate_roots
                .iter()
                .find(|root| from_rel_path.starts_with(root.as_str()))
                .cloned()?;
            return self.resolve_rust_subpath(&crate_src, &segments[1..]);
        }

        // 3. `super::...`
        if segments[0] == "super" {
            let mut dir = PathBuf::from(&from_dir);
            let mut idx = 0;
            while idx < segments.len() && segments[idx] == "super" {
                dir.pop();
                idx += 1;
            }
            return self.resolve_rust_subpath(&normalize_rel_path(&dir), &segments[idx..]);
        }

        // 4. Workspace crate `my_crate::...`
        if let Some(crate_src) = self.rust_crates.get(segments[0]) {
            if segments.len() > 1 {
                if let Some(sub) = self.resolve_rust_subpath(crate_src, &segments[1..]) {
                    return Some(sub);
                }
            }
            let lib_rs = join_rel(crate_src, "lib.rs");
            if self.files.contains(&lib_rs) {
                return Some(lib_rs);
            }
            let main_rs = join_rel(crate_src, "main.rs");
            if self.files.contains(&main_rs) {
                return Some(main_rs);
            }
        }

        None
    }

    fn resolve_rust_subpath(&self, base_dir: &str, segments: &[&str]) -> Option<String> {
        // Try longest prefix down to 1 segment (because trailing segment is often a type/fn symbol)
        for len in (1..=segments.len()).rev() {
            let rel = segments[..len].join("/");
            let candidate_base = join_rel(base_dir, &rel);
            if let Some(found) = self.match_rust_file(&candidate_base) {
                return Some(found);
            }
        }
        None
    }

    fn match_rust_file(&self, base: &str) -> Option<String> {
        let candidates = [format!("{base}.rs"), format!("{base}/mod.rs")];
        candidates
            .into_iter()
            .find(|cand| self.files.contains(cand))
    }
}

fn join_rel(dir: &str, child: &str) -> String {
    let d = dir.trim_matches('/');
    let c = child.trim_start_matches('/');
    if d.is_empty() {
        c.to_string()
    } else if c.is_empty() {
        d.to_string()
    } else {
        format!("{d}/{c}")
    }
}

fn clean_posix_path(path: &Path) -> String {
    let mut stack: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(os) => {
                stack.push(os.to_string_lossy().to_string());
            }
            _ => {}
        }
    }
    stack.join("/")
}

fn strip_json_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escape = false;

    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }

        if c == '"' {
            in_string = true;
            out.push(c);
        } else if c == '/' && chars.peek() == Some(&'/') {
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
