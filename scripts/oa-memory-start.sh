#!/usr/bin/env bash
# Antigravity SessionStart hook: injects OpenArtifactd project memory index
# (MEMORY.md + rules) at session start. Fails open silently if OA_KEY is unset,
# curl/jq are unavailable, or the server is unreachable.
set -euo pipefail

# Consume stdin so the caller never receives SIGPIPE.
cat >/dev/null || true

if [[ -z "${OA_KEY:-}" ]] || ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  echo "{}"
  exit 0
fi

OA_URL="${OA_URL:-https://app.openartifactd.dev}"
OA_PROJECT="${OA_PROJECT:-polybound}"

BODY="$(curl -fsS --max-time 5 \
  -H "Authorization: Bearer ${OA_KEY}" \
  "${OA_URL%/}/api/projects/${OA_PROJECT}/memory/start" 2>/dev/null || true)"

if [[ -z "${BODY}" ]]; then
  echo "{}"
  exit 0
fi

jq -n --arg msg "${BODY}" '{
  injectSteps: [
    {
      systemMessage: {
        systemMessage: $msg
      }
    }
  ]
}'
