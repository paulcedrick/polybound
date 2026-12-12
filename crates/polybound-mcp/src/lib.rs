use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use polybound_extract::{analyze_file, CompiledAstEngine};
use polybound_graph::{evaluate_virtual_placement, run_check, CheckOptions};
use polybound_spec::{ElementClassifier, Language, PolyboundSpec};
use serde_json::{json, Value};

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
/// Stdout is strictly reserved for JSON-RPC frames.
pub fn serve_stdio(repo_root: PathBuf, config_path: PathBuf) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            writeln!(out, "{err}")?;
            out.flush()?;
            continue;
        };

        if let Some(resp) = handle_request(&req, &repo_root, &config_path) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }

    Ok(())
}

pub fn handle_request(req: &Value, repo_root: &Path, config_path: &Path) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str)?;
    let id = req.get("id").cloned();

    // JSON-RPC notifications have no id and expect no reply
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "polybound",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Use get_architecture_map and check_file_placement before creating files, and validate_changes after editing code."
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(tool_name, &args, repo_root, config_path) {
                Ok(payload) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                        }],
                        "isError": false
                    }
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": format!("polybound error: {err}")
                        }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        }),
    };

    Some(response)
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_architecture_map",
            "description": "Return the repository's declared architectural elements, allowMatrix, public entrypoints, naming rules, and inline AST rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "element": {
                        "type": "string",
                        "description": "Optional element name to inspect in isolation"
                    }
                }
            }
        },
        {
            "name": "check_file_placement",
            "description": "Pre-flight check before creating or moving a file: verifies directory/naming layout and whether planned imports obey boundary and encapsulation rules.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Repository-relative file path (e.g. packages/domain/orders/createOrder.ts)"
                    },
                    "plannedImports": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of planned import specifiers to validate before writing code"
                    }
                }
            }
        },
        {
            "name": "validate_changes",
            "description": "Run polybound boundary, encapsulation, cycle, layout, and inline AST rules across the repository or a specific list of modified files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of repository-relative file paths to focus violations on"
                    }
                }
            }
        },
        {
            "name": "check_ast_rules",
            "description": "Run polybound inline AST rules (including inline suppression validation and structured autofix suggestions) against an in-memory code snippet for a given target file path before writing it to disk.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "code"],
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Repository-relative file path (used to infer language and element layer)"
                    },
                    "code": {
                        "type": "string",
                        "description": "Source code to validate against matching inline AST rules"
                    }
                }
            }
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value, repo_root: &Path, config_path: &Path) -> Result<Value> {
    let spec = PolyboundSpec::load(config_path)?;

    match name {
        "get_architecture_map" => {
            if let Some(elem_filter) = args.get("element").and_then(Value::as_str) {
                let elem = spec.element_spec(elem_filter);
                let allowed = spec
                    .allow_matrix
                    .get(elem_filter)
                    .cloned()
                    .unwrap_or_default();
                let ast_rules: Vec<_> = spec
                    .ast_rules
                    .iter()
                    .filter(|r| {
                        r.elements.is_empty() || r.elements.iter().any(|e| e == elem_filter)
                    })
                    .map(|r| {
                        json!({
                            "id": r.id,
                            "message": r.message,
                            "remediation": r.remediation,
                            "fix": r.fix
                        })
                    })
                    .collect();
                Ok(json!({
                    "element": elem,
                    "allowedTargets": allowed,
                    "astRules": ast_rules
                }))
            } else {
                Ok(json!({
                    "languages": spec.languages,
                    "elements": spec.elements,
                    "allowMatrix": spec.allow_matrix,
                    "rules": spec.rules,
                    "astRules": spec.ast_rules.iter().map(|r| json!({
                        "id": r.id,
                        "languages": r.languages,
                        "elements": r.elements,
                        "message": r.message,
                        "remediation": r.remediation,
                        "fix": r.fix,
                        "adr": r.adr
                    })).collect::<Vec<_>>()
                }))
            }
        }
        "check_file_placement" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing required argument 'path'"))?;
            let planned: Vec<String> = args
                .get("plannedImports")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let verdict = evaluate_virtual_placement(repo_root, &spec, path, &planned)?;
            Ok(serde_json::to_value(verdict)?)
        }
        "validate_changes" => {
            let only_files: Option<HashSet<String>> =
                args.get("files").and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                });
            let report = run_check(
                repo_root,
                &spec,
                &CheckOptions {
                    only_files,
                    apply_baseline: true,
                    ..Default::default()
                },
            )?;
            Ok(serde_json::to_value(report)?)
        }
        "check_ast_rules" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing required argument 'path'"))?;
            let code = args
                .get("code")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing required argument 'code'"))?;
            let lang = Language::from_path(Path::new(path))
                .ok_or_else(|| anyhow::anyhow!("unsupported file extension for '{path}'"))?;
            let classifier = ElementClassifier::compile(&spec)?;
            let element = classifier.classify(path);
            let ast_engine = CompiledAstEngine::compile(&spec)?;
            let analysis = analyze_file(path, lang, element, code, &ast_engine)?;
            let mut violations = analysis.ast_violations;
            violations.extend(analysis.suppressions.invalid_violations);
            let fixable_count = violations
                .iter()
                .filter(|v| v.suggested_fix.is_some())
                .count();
            Ok(json!({
                "path": path,
                "element": element,
                "verdict": if violations.is_empty() { "ALLOW" } else { "DENY" },
                "suppressedByComment": analysis.suppressed_ast_count,
                "fixableCount": fixable_count,
                "violations": violations
            }))
        }
        other => anyhow::bail!("unknown MCP tool '{other}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn handles_mcp_initialize_list_and_ast_check() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("polybound.yaml");
        std::fs::write(&cfg, PolyboundSpec::starter_yaml()).unwrap();

        let init = handle_request(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            dir.path(),
            &cfg,
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "polybound");

        let list = handle_request(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            dir.path(),
            &cfg,
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);

        let ast_call = handle_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "check_ast_rules",
                    "arguments": {
                        "path": "packages/domain/order.ts",
                        "code": "console.log('leak');"
                    }
                }
            }),
            dir.path(),
            &cfg,
        )
        .unwrap();
        let text = ast_call["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"verdict\": \"DENY\""));
        assert!(text.contains("ast/no-console-log-in-core"));
    }

    #[test]
    fn check_ast_rules_exposes_suggested_fix_and_respects_inline_suppressions() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("polybound.yaml");
        std::fs::write(
            &cfg,
            r#"
version: 1
elements:
  - type: domain
    patterns: ["packages/domain/**"]
astRules:
  - id: no-console-log
    languages: [typescript]
    elements: [domain]
    pattern: "console.$METHOD($$$ARGS)"
    where:
      METHOD: "^(log|debug)$"
    fix: "logger.$METHOD($$$ARGS)"
    message: "Use logger.$METHOD instead"
"#,
        )
        .unwrap();

        let fix_call = handle_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "check_ast_rules",
                    "arguments": {
                        "path": "packages/domain/order.ts",
                        "code": "console.log('order', id);"
                    }
                }
            }),
            dir.path(),
            &cfg,
        )
        .unwrap();
        let payload: Value =
            serde_json::from_str(fix_call["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload["verdict"], "DENY");
        assert_eq!(payload["fixableCount"], 1);
        assert_eq!(
            payload["violations"][0]["suggestedFix"]["replacement"],
            "logger.log('order', id)"
        );

        let suppressed_call = handle_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "check_ast_rules",
                    "arguments": {
                        "path": "packages/domain/order.ts",
                        "code": "// polybound-ignore no-console-log -- startup probe\nconsole.log('ok');\n"
                    }
                }
            }),
            dir.path(),
            &cfg,
        )
        .unwrap();
        let sup_payload: Value = serde_json::from_str(
            suppressed_call["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sup_payload["verdict"], "ALLOW");
        assert_eq!(sup_payload["suppressedByComment"], 1);
    }
}
