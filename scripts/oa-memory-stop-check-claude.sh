#!/usr/bin/env bash
# Claude Code Stop hook: nudges once per turn when high-signal architectural,
# CLI/MCP contract, or release files changed in the working tree so OpenArtifactd
# project memory stays up to date without nagging on routine edits.
set -euo pipefail

INPUT="$(cat || true)"

if ! command -v jq >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  exit 0
fi

STOP_ACTIVE="$(printf '%s' "${INPUT}" | jq -r '.stop_hook_active // false' 2>/dev/null || echo "false")"
if [[ "${STOP_ACTIVE}" == "true" ]]; then
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PATTERN='^(Cargo\.toml|polybound\.yaml|action\.yml|\.github/workflows/|crates/polybound-spec/|crates/polybound-cli/src/main\.rs|crates/polybound-mcp/)'

MATCHED="$(
  {
    git -C "${REPO_ROOT}" diff --name-only HEAD 2>/dev/null || true
    git -C "${REPO_ROOT}" ls-files --others --exclude-standard 2>/dev/null || true
  } | sort -u | grep -E "${PATTERN}" || true
)"

if [[ -z "${MATCHED}" ]]; then
  exit 0
fi

FILES_LIST="$(printf '%s\n' "${MATCHED}" | paste -sd ', ' -)"
REASON="OpenArtifactd memory check: high-signal files changed (${FILES_LIST}). If any decision, status, crate boundary, CLI/MCP contract, or release workflow changed, update the matching notebook in OpenArtifactd project memory (project \"polybound\") before concluding."

jq -n --arg reason "${REASON}" '{
  decision: "block",
  reason: $reason
}'
