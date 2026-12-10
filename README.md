# polybound

**Polyglot architecture boundaries, element-scoped inline AST rules, and AI agent unification — in one fast Rust binary.**

`polybound` enforces structural invariants across **TypeScript/JavaScript**, **Python**, **Go**, and **Rust** using Tree-sitter without requiring compilers or heavy language servers. One `polybound.yaml` drives your CLI checks, CI quality gates, `AGENTS.md` architecture map, Claude Code / Cursor hooks, and a built-in stdio **MCP server** so humans and every AI coding agent build to the same architecture.

## Why polybound?

- **Polyglot from day one**: Parses TS/TSX, JS/JSX, Python, Go, and Rust in parallel using `tree-sitter` + `ignore` + `rayon`, resolving internal workspace imports via lightweight manifest readers (`package.json`, `tsconfig.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`).
- **Module boundaries + encapsulation + cycles + layout**:
  - `elements` + `allowMatrix` (with optional `allowTypeOnly` carve-outs)
  - Public entrypoint encapsulation (`entryPoints: ["index.ts", "__init__.py", "mod.rs"]`)
  - Circular dependency detection (`petgraph` Tarjan SCC)
  - Filesystem naming/layout rules (`PascalCase`, `camelCase`, `snake_case`, `kebab-case`, or custom regex)
  - Baseline ratcheting (`.polybound-baseline.json`) to quarantine legacy debt while blocking new violations
- **Element-scoped inline AST rules**: Write structural rules using ergonomic code patterns with metavariables (`$EXPR.unwrap()`, `console.$METHOD($$$ARGS)`) **or** raw Tree-sitter S-expression queries — scoped to specific architectural layers, with `inside` / `notInside` / `where` filters, evaluated on the exact same parse tree.
- **Built for AI coding agents**:
  - `--format agent`: **Silent on pass** (0 tokens wasted, exit `0`); structured remediation JSON with ADR links and exit code `2` on failure for blocking `PostToolUse` / `Stop` hooks.
  - `polybound sync`: Auto-syncs a live architecture summary into `AGENTS.md`, Claude Code hooks (`.claude/settings.json`), and Cursor rules (`.cursor/rules/polybound.mdc`).
  - `polybound mcp`: Built-in stdio MCP server exposing `get_architecture_map`, `check_file_placement`, `validate_changes`, and `check_ast_rules`.

## Quick Start

```bash
# Build from source
cargo install --path crates/polybound-cli

# Scaffold a polybound.yaml in your repository
polybound init

# Run all boundary, cycle, layout, and AST rules
polybound check

# Run in agent hook mode (silent on pass, remediation JSON + exit 2 on failure)
polybound check --changed --format agent

# Sync AGENTS.md + Claude Code / Cursor hooks from polybound.yaml
polybound sync

# Start the stdio MCP server
polybound mcp

# Export a Mermaid architecture graph
polybound map
```

## Example `polybound.yaml`

```yaml
version: 1
languages: [typescript, javascript, python, go, rust]

elements:
  - type: domain
    patterns: ["packages/domain/**", "services/*/domain/**"]
    entryPoints: ["index.ts", "__init__.py", "mod.rs"]
  - type: application
    patterns: ["packages/app/**", "services/*/usecases/**"]
  - type: infra
    patterns: ["packages/infra/**", "services/*/adapters/**"]
  - type: ui
    patterns: ["apps/web/src/**"]

allowMatrix:
  domain: []
  application: [domain]
  infra: [domain, application]
  ui: [application, domain]

rules:
  default: deny
  allowTypeOnly: true
  noCycles: error
  encapsulateInternals: error
  layout:
    "apps/web/src/components/**": PascalCase
    "services/*/domain/**": snake_case

remediation:
  "domain->infra":
    adr: "docs/adrs/002-hexagonal-ports.md"
    fix: "Define a Port interface in domain/ports and inject the implementation from infra."

astRules:
  - id: no-console-log-in-core
    languages: [typescript, javascript]
    elements: [domain, application]
    severity: error
    pattern: "console.$METHOD($$$ARGS)"
    where:
      METHOD: "^(log|debug)$"
    message: "Do not use console.log/debug in core layers"
    remediation: "Inject the structured Logger interface instead."

  - id: no-unwrap-in-core
    languages: [rust]
    elements: [domain, application]
    severity: error
    pattern: "$EXPR.unwrap()"
    notPaths: ["**/tests/**", "**/*_test.rs"]
    message: "Avoid .unwrap() in core logic"
    remediation: "Return Result and propagate errors with `?`."

sync:
  agentsMd: "./AGENTS.md"
  hooks: [claude-code, cursor]
```

## Workspace Architecture

`polybound` dogfoods its own [`polybound.yaml`](./polybound.yaml):

```text
crates/
├── polybound-spec     # YAML config schema, glob classifier, baseline & violation types
├── polybound-extract  # Tree-sitter import extractor, manifest resolvers, inline AST rule engine
├── polybound-graph    # Parallel walker, petgraph matrix/encapsulation/cycle/layout evaluator
├── polybound-sync     # AGENTS.md + Claude Code & Cursor hook/rule generator
├── polybound-mcp      # Zero-overhead JSON-RPC 2.0 stdio MCP server
└── polybound-cli      # CLI entrypoint (`check`, `sync`, `mcp`, `init`, `map`)
```

## License

MIT
