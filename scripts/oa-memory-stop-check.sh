#!/usr/bin/env bash
# Antigravity Stop hook: nudges once per turn when high-signal architectural,
# CLI/MCP contract, or release files changed in the working tree so OpenArtifactd
# project memory stays up to date without nagging on routine edits.
set -euo pipefail

INPUT="$(cat || true)"

if ! command -v jq >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  echo "{}"
  exit 0
fi

CONT="$(printf '%s' "${INPUT}" | jq -r '.continuationActive // false' 2>/dev/null || echo "false")"
REASON="$(printf '%s' "${INPUT}" | jq -r '.terminationReason // ""' 2>/dev/null || echo "")"

# Never loop on a continuation turn, and only check on normal completion.
if [[ "${CONT}" == "true" || "${REASON}" != "NO_TOOL_CALL" ]]; then
  echo "{}"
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
  echo "{}"
  exit 0
fi

FILES_LIST="$(printf '%s\n' "${MATCHED}" | paste -sd ', ' -)"
MSG="OpenArtifactd memory check: high-signal files changed (${FILES_LIST}). If any decision, status, crate boundary, CLI/MCP contract, or release workflow changed, update the matching notebook in OpenArtifactd project memory (project \"polybound\") before concluding; otherwise continue to wrap up."

jq -n --arg msg "${MSG}" '{
  terminationBehavior: "force_continue",
  injectSteps: [
    {
      systemMessage: {
        systemMessage: $msg
      }
    }
  ]
}'
