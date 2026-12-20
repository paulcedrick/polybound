---
name: openartifactd-memory
description: Read and update OpenArtifactd project memory (MEMORY.md and topic notebooks) and publish artifacts/interactive guides for paulcedrick/polybound on https://app.openartifactd.dev. Uses OpenArtifactd MCP tools when connected locally and falls back automatically to the HTTP REST API with $OA_KEY in Remote Agent cloud sessions.
---
# OpenArtifactd Memory & Artifacts (`project: "polybound"`)

Shared project memory and published guides for `paulcedrick/polybound` live at:
- Memory: `https://app.openartifactd.dev/p/polybound/memory`
- Artifacts: `https://app.openartifactd.dev/api/artifacts?project=polybound`

## 1. Choose Transport Automatically

### A. Local sessions (OpenArtifactd MCP plugin connected)
- **Memory:** Use `memory_list`, `memory_read`, `memory_edit`, `memory_append`, `memory_write`, `memory_forget` with `project: "polybound"` and `if_version` from `memory_read` (or `"new"` for a new notebook).
- **Artifacts:** Call `guide` once per session before creating the first HTML page, check `list_artifacts(project: "polybound")` and `list_tags()`, then publish via `start_upload` or `publish_artifact`.

### B. Remote Agent cloud sessions (HTTP REST fallback with `$OA_KEY`)
Never print or echo `$OA_KEY`, and never combine `-f` with `--fail-with-body` in `curl`.

```bash
# Session start index + rules
curl -sS --fail-with-body "https://app.openartifactd.dev/api/projects/polybound/memory/start" \
  -H "Authorization: Bearer $OA_KEY"

# Read a notebook (capture `version` for If-Match)
curl -sS --fail-with-body "https://app.openartifactd.dev/api/projects/polybound/memory/current-state.md" \
  -H "Authorization: Bearer $OA_KEY"

# Update an existing notebook (optimistic concurrency via If-Match)
curl -sS --fail-with-body -X PUT "https://app.openartifactd.dev/api/projects/polybound/memory/current-state.md" \
  -H "Authorization: Bearer $OA_KEY" \
  -H "Content-Type: application/json" \
  -H 'If-Match: "<version>"' \
  --data-binary '{"text":"..."}'

# Create a new notebook (If-None-Match: *)
curl -sS --fail-with-body -X PUT "https://app.openartifactd.dev/api/projects/polybound/memory/<name>.md" \
  -H "Authorization: Bearer $OA_KEY" \
  -H "Content-Type: application/json" \
  -H "If-None-Match: *" \
  --data-binary '{"text":"..."}'

# Publish a new self-contained HTML artifact (or POST /api/artifacts/<id>/versions to update)
curl -sS --fail-with-body -X POST "https://app.openartifactd.dev/api/artifacts" \
  -H "Authorization: Bearer $OA_KEY" \
  -F title="<Finding-Driven Title>" \
  -F project="polybound" \
  -F tags="architecture,memory" \
  -F file=@/path/to/index.html
```

## 2. Notebook Routing & Rules

- `current-state.md` — merged PRs, release status, open blockers, and next milestones
- `architecture-and-crates.md` — 6-crate workspace DAG and `polybound.yaml` invariants
- `decisions.md` — architectural, AST engine, cache, preset, suppression, and exit-code decisions
- `agent-and-cli-contracts.md` — CLI flags, watch mode, 4 MCP tools, and `polybound sync` targets
- `release-and-distribution.md` — version source (`Cargo.toml`), targets, `action.yml`, Homebrew, npm, PyPI OIDC
- `canonical-artifacts.md` — pinned OpenArtifactd artifact IDs & URLs to version in place
- **Constraints:** Topic notebooks must be flat lowercase `.md` with `name:` and `description:` YAML frontmatter, stay under 4 KB (soft warning at 4 KB, hard refuse at 32 KB), never store secrets, and be linked in `MEMORY.md` on creation.
