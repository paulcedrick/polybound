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
- **Element-scoped inline AST rules & autofixes**: Write structural rules using ergonomic code patterns with metavariables (`$EXPR.unwrap()`, `console.$METHOD($$$ARGS)`) **or** raw Tree-sitter S-expression queries — scoped to specific architectural layers, with relational & boolean combinators (`has`, `notHas`, `all`, `any`, `not`, `inside`, `notInside`, `stopBy`, `kind`, `regex`, `where`, `notWhere`), `$VAR`/`$$$ARGS` capture interpolation, and optional `fix:` rewrite templates applied safely via `polybound check --fix` (with `--dry-run` preview).
- **Auditable inline suppressions**: Suppress one-off AST, boundary, or encapsulation violations inline with a mandatory reason (`// polybound-ignore <rule> -- <reason>` for TS/JS/Go/Rust, `# polybound-ignore <rule> -- <reason>` for Python) on the same or immediately preceding line; reasonless or malformed suppressions are flagged as `suppression/invalid` and never suppress violations.
- **Built-in rule packs & `extends`**: Start in 5 lines of YAML with `extends: ["preset:hexagonal", "preset:agent-guardrails"]` (plus `preset:layered` and relative local YAML inheritance), and customize or disable individual preset rules by `id`.
- **Compiler-grade source-frame diagnostics (`miette`)**: `--format human` underlines exact offending spans with surrounding source context, remediation guidance, autofix hints, and ADR links (clamping tall multi-line AST matches to their opening signature).
- **Monorepo performance & incremental watch mode**:
  - Persistent content-hash `FileAnalysis` cache (`.git/polybound-cache.json`, or `--cache-dir <PATH>`, disabled via `--no-cache`) with a racy-mtime-safe `(mtime, size)` fast path and BLAKE3 invalidation on source, `polybound.yaml`, extended preset/file, or binary version changes.
  - `polybound check --watch`: Debounced incremental file watcher (ignoring `.git`, `target`, `node_modules`, and cache files) that re-parses only modified files in memory and re-renders `miette` diagnostics with sub-50ms turnaround, live-reloading `polybound.yaml` and extended YAML files on save.
- **Built for AI coding agents**:
  - `--format agent`: **Silent on pass** (0 tokens wasted, exit `0`); structured remediation JSON with `suggestedFix` byte replacements, ADR links, and exit code `2` on failure for blocking `PostToolUse` / `Stop` hooks.
  - `polybound explain <path>`: Inspect which element layer, `allowMatrix` targets, `entryPoints`, `layout` rules, and applicable `astRules` (including inherited preset rules) apply to any file path.
  - `polybound sync`: Auto-syncs a live architecture summary into `AGENTS.md`, Claude Code hooks (`.claude/settings.json`), and Cursor rules (`.cursor/rules/polybound.mdc`).
  - `polybound mcp`: Built-in stdio MCP server exposing `get_architecture_map`, `check_file_placement`, `validate_changes`, and `check_ast_rules` (including structured `suggestedFix` suggestions).

## Install

```bash
brew install paulcedrick/tap/polybound   # macOS and Linux
npm install --save-dev polybound         # or run it once with `npx polybound check`
pipx install polybound                   # or `uv tool install polybound`
cargo install --path crates/polybound-cli  # from a checkout of this repository
```

Prebuilt binaries cover macOS and Linux (arm64, x64) and Windows (x64).

## Quick Start

```bash
# Scaffold a polybound.yaml in your repository
polybound init

# Inspect built-in rule packs / presets
polybound presets
polybound presets --show agent-guardrails

# Run all boundary, cycle, layout, and AST rules (with miette source frames)
polybound check

# Show cache hit/miss telemetry, override cache dir, or bypass cache
polybound check --verbose
polybound check --cache-dir .cache/polybound
polybound check --no-cache

# Watch files and incrementally re-check on save (<50ms turnaround)
polybound check --watch

# Preview or apply AST autofixes (`fix:` templates) safely in-place
polybound check --fix --dry-run
polybound check --fix

# Explain which layer, allowMatrix targets, entrypoints, layout, and AST rules apply to a path
polybound explain packages/domain/orders/createOrder.ts
polybound explain packages/domain/orders/createOrder.ts --json

# Emit SARIF 2.1.0 for GitHub Code Scanning
polybound check --format sarif --output polybound.sarif

# Run in agent hook mode (silent on pass, remediation JSON + exit 2 on failure)
polybound check --changed --format agent

# Sync AGENTS.md + Claude Code / Cursor hooks from polybound.yaml
polybound sync

# Start the stdio MCP server
polybound mcp

# Export a Mermaid architecture graph
polybound map
```

## Inline Suppressions (Mandatory Reason)

When an intentional architectural exception is needed without bloating `.polybound-baseline.json`, add a language-native inline suppression comment on the **same line** or **immediately preceding line** with a mandatory `-- <reason>`:

```ts
// TypeScript / JavaScript / Go / Rust
// polybound-ignore boundaries/allow-matrix -- temporary adapter bridge (ADR-014)
import { legacyDb } from '@acme/infra/db';

console.log(banner); // polybound-ignore ast/no-console-log-in-core -- CLI startup banner
```

```python
# Python
# polybound-ignore boundaries/encapsulate-internals -- compatibility shim during v2 migration
from services.auth._internal.tokens import decode_legacy
```

- Works for AST rules (`ast/<id>` or shorthand `<id>`) and import boundary/encapsulation rules (`boundaries/allow-matrix`, `boundaries/encapsulate-internals`).
- Reasonless or malformed directives (e.g. `// polybound-ignore ast/no-eval` without `-- <reason>`) **do not suppress** the violation and emit a `suppression/invalid` error so escape hatches stay auditable.

## GitHub Actions & Inline PR Annotations (SARIF)

```yaml
name: Architecture Boundaries
on: [pull_request, push]

jobs:
  polybound:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # required for inline PR annotations via Code Scanning
    steps:
      - uses: actions/checkout@v4
      - uses: paulcedrick/polybound@v0
        with:
          upload-sarif: true
          # Set annotations: true for private repos without GitHub Advanced Security
```

## 5-Line Setup with Built-In Presets

```yaml
version: 1
extends: ["preset:hexagonal", "preset:agent-guardrails"]

astRules:
  - id: no-rust-unwrap
    severity: off # override or disable any preset rule by id
```

Built-in presets ship embedded in the binary:

- **`preset:hexagonal`** *(topology)*: `domain`, `application`, `infra`, `ui` layers, strict `allowMatrix`, cycle & entrypoint encapsulation rules, port-inversion hints, and core `console.log`/`debug` guard.
- **`preset:layered`** *(topology)*: `presentation` → `service` → `data` → `shared` 4-layer matrix with cycle detection.
- **`preset:agent-guardrails`** *(guardrails, layer-agnostic)*: catches common AI-agent bugs across TS/JS, Python, and Rust — empty `catch` blocks, swallowed Python `except: pass`, dynamic `eval()`, `.unwrap()`, `todo!()`/`unimplemented!()`, and leftover `dbg!()`.

## Relational Combinators & Full `polybound.yaml` Example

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
    fix: "logger.$METHOD($$$ARGS)"
    message: "Do not use console.$METHOD() in core layers"
    remediation: "Inject the structured Logger interface instead."

  - id: api-handlers-require-auth
    languages: [typescript]
    elements: [ui]
    paths: ["**/api/**"]
    severity: error
    pattern: "export async function $NAME($$$PARAMS) { $$$BODY }"
    where:
      NAME: "^(GET|POST|PUT|DELETE|PATCH)$"
    notHas:
      stopBy: function_declaration
      any:
        - pattern: "requireAuth($$$)"
        - pattern: "getServerSession($$$)"
    message: "Exported API handler '$NAME' is missing an auth check"
    remediation: "Call requireAuth(req) or getServerSession() inside $NAME."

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
├── polybound-spec     # YAML config schema, presets/extends resolver, spec fingerprinting, glob classifier, explain, baseline & violation types
├── polybound-extract  # Tree-sitter import extractor, inline suppressions, manifest resolvers, single-pass relational AST + autofix engine
├── polybound-graph    # Parallel walker, persistent content-hash cache, incremental CheckSession, petgraph boundary/cycle/layout engine
├── polybound-sync     # AGENTS.md + Claude Code & Cursor hook/rule generator
├── polybound-mcp      # Zero-overhead JSON-RPC 2.0 stdio MCP server
└── polybound-cli      # CLI entrypoint (`check [--watch] [--fix]`, `explain`, `sync`, `mcp`, `init`, `map`, `presets`) + miette & SARIF diagnostics
```

## License

MIT
