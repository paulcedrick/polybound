use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use polybound_graph::{is_manifest_file, CheckOptions, CheckReport, CheckSession};
use polybound_spec::{
    classifier::normalize_rel_path, explain_path, Language, PolyboundSpec, Severity, Violation,
};
use serde_json::{json, Value};

/// Runs a standards-compliant LSP 3.17 server (`Content-Length` JSON-RPC 2.0) over stdin/stdout.
/// Stdout is strictly reserved for LSP protocol frames.
pub fn serve_stdio(repo_root: PathBuf, config_path: PathBuf) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    let mut server = LspServer::new(repo_root, config_path);

    while let Some(msg) = read_lsp_message(&mut reader)? {
        let outgoing = server.handle_message(&msg);
        for payload in outgoing {
            write_lsp_message(&mut writer, &payload)?;
        }
        if server.should_exit() {
            break;
        }
    }

    Ok(())
}

/// Reads a single `Content-Length`-framed JSON-RPC 2.0 LSP message.
/// Returns `Ok(None)` cleanly on EOF.
pub fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut header_line = String::new();

    loop {
        header_line.clear();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if content_length.is_some() {
                break;
            }
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let len = val
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid LSP Content-Length header: '{val}'"))?;
                content_length = Some(len);
            }
        }
    }

    let len = content_length.ok_or_else(|| anyhow!("missing LSP Content-Length header"))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let msg: Value =
        serde_json::from_slice(&body).context("failed to parse LSP JSON-RPC payload")?;
    Ok(Some(msg))
}

/// Writes a single `Content-Length`-framed JSON-RPC 2.0 LSP message and flushes.
pub fn write_lsp_message<W: Write>(writer: &mut W, msg: &Value) -> Result<()> {
    let body = serde_json::to_string(msg)?;
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()?;
    Ok(())
}

/// Stateful LSP session holding the live incremental `CheckSession`, open editor buffers,
/// latest violations per file, and config provenance paths for live reload.
pub struct LspServer {
    repo_root: PathBuf,
    canonical_root: PathBuf,
    config_path: PathBuf,
    config_sources: Vec<PathBuf>,
    session: Option<CheckSession>,
    open_buffers: HashMap<String, String>,
    violations_by_file: BTreeMap<String, Vec<Violation>>,
    published_uris: HashSet<String>,
    shutdown_requested: bool,
    exit_requested: bool,
}

impl LspServer {
    pub fn new(repo_root: PathBuf, config_path: PathBuf) -> Self {
        let canonical_root = repo_root
            .canonicalize()
            .unwrap_or_else(|_| repo_root.clone());
        Self {
            repo_root,
            canonical_root,
            config_path,
            config_sources: Vec::new(),
            session: None,
            open_buffers: HashMap::new(),
            violations_by_file: BTreeMap::new(),
            published_uris: HashSet::new(),
            shutdown_requested: false,
            exit_requested: false,
        }
    }

    pub fn should_exit(&self) -> bool {
        self.exit_requested
    }

    /// Processes one incoming LSP request or notification and returns zero or more outgoing
    /// JSON-RPC responses and notifications (e.g. `textDocument/publishDiagnostics`).
    pub fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => {
                // Honor workspace rootUri / rootPath if editor launched from a different cwd
                if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str) {
                    if let Some(root_path) = uri_to_abs_path(root_uri) {
                        self.retarget_root(root_path);
                    }
                } else if let Some(root_path) = params.get("rootPath").and_then(Value::as_str) {
                    self.retarget_root(PathBuf::from(root_path));
                }

                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "capabilities": {
                            "textDocumentSync": {
                                "openClose": true,
                                "change": 1,
                                "save": { "includeText": true }
                            },
                            "hoverProvider": true,
                            "codeActionProvider": {
                                "codeActionKinds": ["quickfix"]
                            }
                        },
                        "serverInfo": {
                            "name": "polybound-lsp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })]
            }
            "initialized" => self.reload_session_and_publish(),
            "shutdown" => {
                self.shutdown_requested = true;
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": Value::Null
                })]
            }
            "exit" => {
                self.exit_requested = true;
                Vec::new()
            }
            "textDocument/didOpen" => {
                let Some(doc) = params.get("textDocument") else {
                    return Vec::new();
                };
                let Some(uri) = doc.get("uri").and_then(Value::as_str) else {
                    return Vec::new();
                };
                let Some(text) = doc.get("text").and_then(Value::as_str) else {
                    return Vec::new();
                };
                self.on_buffer_update(uri, text)
            }
            "textDocument/didChange" => {
                let Some(uri) = params
                    .get("textDocument")
                    .and_then(|d| d.get("uri"))
                    .and_then(Value::as_str)
                else {
                    return Vec::new();
                };
                let Some(changes) = params.get("contentChanges").and_then(Value::as_array) else {
                    return Vec::new();
                };
                let Some(text) = changes
                    .last()
                    .and_then(|c| c.get("text"))
                    .and_then(Value::as_str)
                else {
                    return Vec::new();
                };
                self.on_buffer_update(uri, text)
            }
            "textDocument/didSave" => {
                let Some(uri) = params
                    .get("textDocument")
                    .and_then(|d| d.get("uri"))
                    .and_then(Value::as_str)
                else {
                    return Vec::new();
                };
                if let Some(abs_path) = uri_to_abs_path(uri) {
                    if self.is_config_source(&abs_path) {
                        return self.reload_session_and_publish();
                    }
                    if is_manifest_file(&abs_path) {
                        return self.recheck_disk_paths(&[abs_path]);
                    }
                }
                if let Some(text) = params.get("text").and_then(Value::as_str) {
                    self.on_buffer_update(uri, text)
                } else if let Some(abs_path) = uri_to_abs_path(uri) {
                    self.recheck_disk_paths(&[abs_path])
                } else {
                    Vec::new()
                }
            }
            "textDocument/didClose" => {
                let Some(uri) = params
                    .get("textDocument")
                    .and_then(|d| d.get("uri"))
                    .and_then(Value::as_str)
                else {
                    return Vec::new();
                };
                let Some(rel) = self.uri_to_rel_path(uri) else {
                    return Vec::new();
                };
                self.open_buffers.remove(&rel);
                self.ensure_session();
                let opts = CheckOptions {
                    apply_baseline: true,
                    ..CheckOptions::default()
                };
                let report = self
                    .session
                    .as_mut()
                    .and_then(|s| s.clear_in_memory_buffer(&rel, &opts).ok());
                match report {
                    Some(rep) => self.publish_report(rep),
                    None => Vec::new(),
                }
            }
            "workspace/didChangeWatchedFiles" => {
                let Some(changes) = params.get("changes").and_then(Value::as_array) else {
                    return Vec::new();
                };
                let mut disk_paths = Vec::new();
                let mut config_changed = false;
                for ch in changes {
                    if let Some(uri) = ch.get("uri").and_then(Value::as_str) {
                        if let Some(abs) = uri_to_abs_path(uri) {
                            if self.is_config_source(&abs) {
                                config_changed = true;
                            } else {
                                disk_paths.push(abs);
                            }
                        }
                    }
                }
                if config_changed {
                    self.reload_session_and_publish()
                } else if !disk_paths.is_empty() {
                    self.recheck_disk_paths(&disk_paths)
                } else {
                    Vec::new()
                }
            }
            "textDocument/codeAction" => {
                let Some(req_id) = id else {
                    return Vec::new();
                };
                let actions = self.handle_code_action(&params);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": actions
                })]
            }
            "textDocument/hover" => {
                let Some(req_id) = id else {
                    return Vec::new();
                };
                let hover = self.handle_hover(&params);
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": hover
                })]
            }
            _ => {
                if let Some(req_id) = id {
                    vec![json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32601,
                            "message": format!("Method not found: {method}")
                        }
                    })]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn retarget_root(&mut self, new_root: PathBuf) {
        if new_root.exists() {
            let candidate_cfg = if self.config_path.is_absolute() {
                if self.config_path.exists() {
                    self.config_path.clone()
                } else {
                    new_root.join("polybound.yaml")
                }
            } else {
                new_root.join(&self.config_path)
            };
            self.canonical_root = new_root.canonicalize().unwrap_or_else(|_| new_root.clone());
            self.repo_root = new_root;
            self.config_path = candidate_cfg;
        }
    }

    fn ensure_session(&mut self) {
        if self.session.is_none() {
            let _ = self.reload_session_internal();
        }
    }

    fn reload_session_internal(&mut self) -> Option<CheckReport> {
        let Ok((spec, sources)) = PolyboundSpec::load_with_sources(&self.config_path) else {
            return None;
        };
        self.config_sources = sources;
        let opts = CheckOptions {
            apply_baseline: true,
            ..CheckOptions::default()
        };
        let Ok((mut session, mut report)) = CheckSession::new(&self.repo_root, spec, &opts) else {
            return None;
        };

        // Re-apply any unsaved open editor buffers on top of the reloaded session
        let buffers: Vec<(String, String)> = self
            .open_buffers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (rel, content) in buffers {
            if let Ok(updated) = session.update_in_memory_buffer(&rel, &content, &opts) {
                report = updated;
            }
        }

        self.session = Some(session);
        Some(report)
    }

    fn reload_session_and_publish(&mut self) -> Vec<Value> {
        match self.reload_session_internal() {
            Some(report) => self.publish_report(report),
            None => Vec::new(),
        }
    }

    fn on_buffer_update(&mut self, uri: &str, text: &str) -> Vec<Value> {
        let Some(rel) = self.uri_to_rel_path(uri) else {
            return Vec::new();
        };
        self.open_buffers.insert(rel.clone(), text.to_string());
        self.ensure_session();
        let opts = CheckOptions {
            apply_baseline: true,
            ..CheckOptions::default()
        };
        let report = self
            .session
            .as_mut()
            .and_then(|s| s.update_in_memory_buffer(&rel, text, &opts).ok());
        match report {
            Some(rep) => self.publish_report(rep),
            None => Vec::new(),
        }
    }

    fn recheck_disk_paths(&mut self, paths: &[PathBuf]) -> Vec<Value> {
        self.ensure_session();
        let opts = CheckOptions {
            apply_baseline: true,
            ..CheckOptions::default()
        };
        let report = self
            .session
            .as_mut()
            .and_then(|s| s.recheck_paths(paths, &opts).ok())
            .map(|res| res.report);
        match report {
            Some(rep) => self.publish_report(rep),
            None => Vec::new(),
        }
    }

    fn publish_report(&mut self, report: CheckReport) -> Vec<Value> {
        let mut grouped: BTreeMap<String, Vec<Violation>> = BTreeMap::new();
        for v in report.violations {
            grouped.entry(v.file.clone()).or_default().push(v);
        }
        self.violations_by_file = grouped.clone();

        let mut notifications = Vec::new();
        let mut next_published = HashSet::new();

        for (rel_path, file_violations) in &grouped {
            let uri = self.rel_path_to_uri(rel_path);
            let source = self.source_for_rel_path(rel_path);
            let line_index = source.as_deref().map(LineIndex::new);
            let diagnostics: Vec<Value> = file_violations
                .iter()
                .map(|v| violation_to_diagnostic(v, line_index.as_ref()))
                .collect();

            next_published.insert(uri.clone());
            notifications.push(json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": uri,
                    "diagnostics": diagnostics
                }
            }));
        }

        // Clear stale diagnostics for files that are now clean
        let mut stale_uris: Vec<String> = self
            .published_uris
            .difference(&next_published)
            .cloned()
            .collect();
        stale_uris.sort();
        for stale in stale_uris {
            notifications.push(json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": stale,
                    "diagnostics": []
                }
            }));
        }

        self.published_uris = next_published;
        notifications
    }

    fn handle_code_action(&self, params: &Value) -> Value {
        let Some(uri) = params
            .get("textDocument")
            .and_then(|d| d.get("uri"))
            .and_then(Value::as_str)
        else {
            return json!([]);
        };
        let Some(rel) = self.uri_to_rel_path(uri) else {
            return json!([]);
        };
        let Some(file_violations) = self.violations_by_file.get(&rel) else {
            return json!([]);
        };
        let req_range = params.get("range").and_then(parse_lsp_range);
        let source = self.source_for_rel_path(&rel).unwrap_or_default();
        let line_index = LineIndex::new(&source);
        let lang = Language::from_path(Path::new(&rel)).unwrap_or(Language::TypeScript);
        let comment_prefix = match lang {
            Language::Python => "#",
            Language::TypeScript | Language::JavaScript | Language::Go | Language::Rust => "//",
        };

        let mut actions = Vec::new();
        for v in file_violations {
            let v_range = violation_range(v, Some(&line_index));
            if let Some(req) = req_range {
                if !ranges_overlap(req, v_range) {
                    continue;
                }
            }

            // 1. Preferred Quick Fix from `SuggestedFix`
            if let Some(fix) = &v.suggested_fix {
                let start = line_index.position(fix.byte_start);
                let end = line_index.position(fix.byte_end);
                actions.push(json!({
                    "title": format!("Polybound: Apply fix for {}", v.rule),
                    "kind": "quickfix",
                    "isPreferred": true,
                    "edit": {
                        "changes": {
                            uri: [{
                                "range": {
                                    "start": { "line": start.0, "character": start.1 },
                                    "end": { "line": end.0, "character": end.1 }
                                },
                                "newText": fix.replacement
                            }]
                        }
                    }
                }));
            }

            // 2. Mandatory-reason inline suppression template for suppressible rules
            if is_suppressible_rule(&v.rule) {
                let target_line_zero = v.line.map(|l| l.saturating_sub(1)).unwrap_or(0);
                let indent = line_leading_whitespace(&source, target_line_zero);
                let insert_text = format!(
                    "{indent}{comment_prefix} polybound-ignore {} -- TODO: explain reason\n",
                    v.rule
                );
                actions.push(json!({
                    "title": format!("Polybound: Suppress {} with reason", v.rule),
                    "kind": "quickfix",
                    "isPreferred": false,
                    "edit": {
                        "changes": {
                            uri: [{
                                "range": {
                                    "start": { "line": target_line_zero, "character": 0 },
                                    "end": { "line": target_line_zero, "character": 0 }
                                },
                                "newText": insert_text
                            }]
                        }
                    }
                }));
            }
        }

        Value::Array(actions)
    }

    fn handle_hover(&self, params: &Value) -> Value {
        let Some(uri) = params
            .get("textDocument")
            .and_then(|d| d.get("uri"))
            .and_then(Value::as_str)
        else {
            return Value::Null;
        };
        let Some(rel) = self.uri_to_rel_path(uri) else {
            return Value::Null;
        };
        let Some(session) = &self.session else {
            return Value::Null;
        };
        let hover_line = params
            .get("position")
            .and_then(|p| p.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        let mut sections = Vec::new();

        if let Some(file_violations) = self.violations_by_file.get(&rel) {
            let source = self.source_for_rel_path(&rel);
            let line_index = source.as_deref().map(LineIndex::new);
            for v in file_violations {
                let ((s_line, _), (e_line, _)) = violation_range(v, line_index.as_ref());
                if hover_line >= s_line && hover_line <= e_line {
                    let mut block = format!("**`{}`** — {}", v.rule, v.message);
                    if let Some(rem) = &v.remediation {
                        block.push_str(&format!("\n\n**Fix:** {rem}"));
                    }
                    if let Some(adr) = &v.adr {
                        block.push_str(&format!("\n\n**ADR:** `{adr}`"));
                    }
                    sections.push(block);
                }
            }
        }

        if let Ok(exp) = explain_path(session.spec(), &rel) {
            if let Some(elem) = &exp.element {
                let allowed = if exp.allowed_targets.is_empty() {
                    "*(none)*".to_string()
                } else {
                    exp.allowed_targets
                        .iter()
                        .map(|t| format!("`{t}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut ctx = format!("**Polybound Layer:** `{elem}` · may import: {allowed}");
                if !exp.deny_transitive_targets.is_empty() {
                    let denied = exp
                        .deny_transitive_targets
                        .iter()
                        .map(|t| format!("`{t}`"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    ctx.push_str(&format!(" · deny transitive: {denied}"));
                }
                sections.push(ctx);
            }
        }

        if sections.is_empty() {
            return Value::Null;
        }

        json!({
            "contents": {
                "kind": "markdown",
                "value": sections.join("\n\n---\n\n")
            }
        })
    }

    fn is_config_source(&self, abs_path: &Path) -> bool {
        let canonical = abs_path
            .canonicalize()
            .unwrap_or_else(|_| abs_path.to_path_buf());
        if self.config_sources.iter().any(|s| s == &canonical) {
            return true;
        }
        let cfg_canonical = self
            .config_path
            .canonicalize()
            .unwrap_or_else(|_| self.config_path.clone());
        canonical == cfg_canonical
    }

    fn source_for_rel_path(&self, rel_path: &str) -> Option<String> {
        if let Some(buf) = self.open_buffers.get(rel_path) {
            return Some(buf.clone());
        }
        std::fs::read_to_string(self.repo_root.join(rel_path)).ok()
    }

    fn uri_to_rel_path(&self, uri: &str) -> Option<String> {
        let abs = uri_to_abs_path(uri)?;
        let rel = abs
            .strip_prefix(&self.repo_root)
            .or_else(|_| abs.strip_prefix(&self.canonical_root))
            .ok()?;
        let normalized = normalize_rel_path(rel);
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }

    fn rel_path_to_uri(&self, rel_path: &str) -> String {
        abs_path_to_uri(&self.repo_root.join(rel_path))
    }
}

fn is_suppressible_rule(rule: &str) -> bool {
    rule.starts_with("ast/")
        || matches!(
            rule,
            "boundaries/allow-matrix"
                | "boundaries/encapsulate-internals"
                | "graph/no-orphans"
                | "graph/deny-transitive"
        )
}

fn violation_to_diagnostic(v: &Violation, line_index: Option<&LineIndex>) -> Value {
    let ((sl, sc), (el, ec)) = violation_range(v, line_index);
    let severity = match v.severity {
        Severity::Error => 1,
        Severity::Warning => 2,
        Severity::Off => 3,
    };

    let mut message = v.message.clone();
    if let Some(rem) = &v.remediation {
        message.push_str(&format!("\nFix: {rem}"));
    }
    if let Some(adr) = &v.adr {
        if !adr.starts_with("http://") && !adr.starts_with("https://") {
            message.push_str(&format!("\nADR: {adr}"));
        }
    }

    let mut diag = json!({
        "range": {
            "start": { "line": sl, "character": sc },
            "end": { "line": el, "character": ec }
        },
        "severity": severity,
        "code": v.rule,
        "source": "polybound",
        "message": message
    });

    if let Some(adr) = &v.adr {
        if adr.starts_with("http://") || adr.starts_with("https://") {
            diag["codeDescription"] = json!({ "href": adr });
        }
    }

    diag
}

fn violation_range(
    v: &Violation,
    line_index: Option<&LineIndex>,
) -> ((usize, usize), (usize, usize)) {
    if let (Some(idx), Some(bs), Some(be)) = (line_index, v.byte_start, v.byte_end) {
        if bs <= be && be <= idx.source_len {
            let start = idx.position(bs);
            let mut end = idx.position(be);
            if end == start {
                end.1 += 1;
            }
            return (start, end);
        }
    }
    let line_zero = v.line.map(|l| l.saturating_sub(1)).unwrap_or(0);
    let col_zero = v.column.map(|c| c.saturating_sub(1)).unwrap_or(0);
    let end_col = line_index
        .map(|idx| idx.line_utf16_len(line_zero))
        .unwrap_or(col_zero + 1)
        .max(col_zero + 1);
    ((line_zero, col_zero), (line_zero, end_col))
}

fn parse_lsp_range(val: &Value) -> Option<((usize, usize), (usize, usize))> {
    let s = val.get("start")?;
    let e = val.get("end")?;
    Some((
        (
            s.get("line")?.as_u64()? as usize,
            s.get("character")?.as_u64()? as usize,
        ),
        (
            e.get("line")?.as_u64()? as usize,
            e.get("character")?.as_u64()? as usize,
        ),
    ))
}

fn ranges_overlap(
    a: ((usize, usize), (usize, usize)),
    b: ((usize, usize), (usize, usize)),
) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn line_leading_whitespace(source: &str, line_zero: usize) -> &str {
    let Some(line) = source.lines().nth(line_zero) else {
        return "";
    };
    let ws_len = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    &line[..ws_len]
}

/// Fast UTF-8 byte offset -> LSP UTF-16 `(line, character)` converter.
struct LineIndex<'a> {
    source: &'a str,
    source_len: usize,
    line_starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(source: &'a str) -> Self {
        let mut line_starts = vec![0usize];
        for (i, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self {
            source,
            source_len: source.len(),
            line_starts,
        }
    }

    fn position(&self, byte_offset: usize) -> (usize, usize) {
        let clamped = byte_offset.min(self.source_len);
        let line = match self.line_starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts[line];
        let mut safe_end = clamped;
        while safe_end > line_start && !self.source.is_char_boundary(safe_end) {
            safe_end -= 1;
        }
        let utf16_col: usize = self.source[line_start..safe_end]
            .chars()
            .map(char::len_utf16)
            .sum();
        (line, utf16_col)
    }

    fn line_utf16_len(&self, line_zero: usize) -> usize {
        let Some(&start) = self.line_starts.get(line_zero) else {
            return 0;
        };
        let end = self
            .line_starts
            .get(line_zero + 1)
            .copied()
            .unwrap_or(self.source_len);
        self.source[start..end]
            .trim_end_matches(['\r', '\n'])
            .chars()
            .map(char::len_utf16)
            .sum()
    }
}

fn uri_to_abs_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    let decoded = percent_decode(raw);
    // Handle Windows drive URIs like `/C:/foo`
    #[cfg(windows)]
    let normalized = {
        let bytes = decoded.as_bytes();
        if bytes.len() >= 3 && bytes[0] == b'/' && bytes[2] == b':' {
            decoded[1..].to_string()
        } else {
            decoded
        }
    };
    #[cfg(not(windows))]
    let normalized = decoded;
    Some(PathBuf::from(normalized))
}

fn abs_path_to_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let prefixed = if raw.starts_with('/') {
        raw
    } else {
        format!("/{raw}")
    };
    let mut encoded = String::with_capacity(prefixed.len() + 7);
    encoded.push_str("file://");
    for b in prefixed.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' | b':' => {
                encoded.push(b as char)
            }
            other => {
                encoded.push_str(&format!("%{other:02X}"));
            }
        }
    }
    encoded
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn frames_and_parses_content_length_lsp_messages() {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"});
        let mut wire = Vec::new();
        write_lsp_message(&mut wire, &msg).unwrap();

        let mut reader = BufReader::new(&wire[..]);
        let parsed = read_lsp_message(&mut reader).unwrap().unwrap();
        assert_eq!(parsed, msg);
        assert!(read_lsp_message(&mut reader).unwrap().is_none());
    }

    #[test]
    fn utf16_line_index_handles_multibyte_unicode_correctly() {
        // '🚀' is 4 UTF-8 bytes and 2 UTF-16 code units
        let src = "// 🚀 test\nconsole.log('hi');\n";
        let idx = LineIndex::new(src);
        let rocket_end = "// 🚀".len();
        assert_eq!(idx.position(rocket_end), (0, 5)); // '/', '/', ' ', high+low surrogate = 5
        let log_start = src.find("console.log").unwrap();
        assert_eq!(idx.position(log_start), (1, 0));
    }

    #[test]
    fn lsp_lifecycle_publishes_unsaved_diagnostics_quickfix_hover_and_clears_on_close() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("packages/domain")).unwrap();
        fs::create_dir_all(root.join("packages/infra")).unwrap();
        fs::write(root.join("packages/infra/db.ts"), "export const db = 1;\n").unwrap();
        fs::write(
            root.join("packages/domain/order.ts"),
            "export const ok = true;\n",
        )
        .unwrap();
        let cfg = root.join("polybound.yaml");
        fs::write(
            &cfg,
            r#"
version: 1
languages: [typescript]
elements:
  - type: domain
    patterns: ["packages/domain/**"]
  - type: infra
    patterns: ["packages/infra/**"]
allowMatrix:
  domain: []
  infra: [domain]
rules:
  default: deny
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.log($$$ARGS)"
    fix: "logger.info($$$ARGS)"
    message: "Use structured logger"
    remediation: "Replace console.log with logger.info"
    adr: "docs/adrs/002-logging.md"
"#,
        )
        .unwrap();

        let mut server = LspServer::new(root.to_path_buf(), cfg);
        let root_uri = abs_path_to_uri(root);
        let order_uri = abs_path_to_uri(&root.join("packages/domain/order.ts"));

        // 1. initialize + initialized
        let init_resp = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }));
        assert_eq!(init_resp.len(), 1);
        assert_eq!(
            init_resp[0]["result"]["capabilities"]["hoverProvider"],
            true
        );
        let _ = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "initialized",
            "params": {}
        }));

        // 2. didOpen with unsaved AST + boundary violation (disk file is still clean!)
        let unsaved = "import { db } from '../infra/db';\nconsole.log('hi', db);\n";
        let open_notifs = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": order_uri,
                    "languageId": "typescript",
                    "version": 1,
                    "text": unsaved
                }
            }
        }));
        assert_eq!(open_notifs.len(), 1);
        let diags = open_notifs[0]["params"]["diagnostics"].as_array().unwrap();
        assert_eq!(
            diags.len(),
            2,
            "expected boundary + AST diags, got: {diags:?}"
        );

        // 3. codeAction on line 1 (AST violation) returns preferred Quick Fix + suppress action
        let ca_resp = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": order_uri },
                "range": {
                    "start": { "line": 1, "character": 0 },
                    "end": { "line": 1, "character": 10 }
                }
            }
        }));
        let actions = ca_resp[0]["result"].as_array().unwrap();
        assert!(actions.iter().any(|a| {
            a["isPreferred"] == true
                && a["edit"]["changes"][&order_uri][0]["newText"] == "logger.info('hi', db)"
        }));
        assert!(actions.iter().any(|a| {
            a["title"]
                .as_str()
                .unwrap_or("")
                .contains("Suppress ast/no-console-log")
        }));

        // 4. hover on line 1 includes violation ADR + architectural layer context
        let hover_resp = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": order_uri },
                "position": { "line": 1, "character": 4 }
            }
        }));
        let hover_md = hover_resp[0]["result"]["contents"]["value"]
            .as_str()
            .unwrap();
        assert!(hover_md.contains("ast/no-console-log"));
        assert!(hover_md.contains("docs/adrs/002-logging.md"));
        assert!(hover_md.contains("**Polybound Layer:** `domain`"));

        // 5. didClose restores clean on-disk file and clears published diagnostics
        let close_notifs = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": { "textDocument": { "uri": order_uri } }
        }));
        assert_eq!(close_notifs.len(), 1);
        assert_eq!(
            close_notifs[0]["params"]["diagnostics"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }
}
