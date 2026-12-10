#!/usr/bin/env bash
# Installs the packed npm tarballs for this machine into an empty project and checks that
# polybound runs, and that the exit code 2 that agent hooks rely on gets through.
#
# Usage: packaging/npm/smoke-test.sh <dir with npm tarballs>
set -euo pipefail

packages="$(cd "$1" && pwd)"
platform="$(node -p '`${process.platform}-${process.arch}`')"
project="$(mktemp -d)"
trap 'rm -rf "$project"' EXIT
cd "$project"

npm init --yes >/dev/null
# The other platforms' packages are not on npm before the first release, so skip
# optional dependencies and install this platform's package directly.
npm install --omit=optional --no-audit --no-fund \
  "$packages"/paulcedrick-polybound-"$platform"-*.tgz "$packages"/polybound-[0-9]*.tgz

npx --no-install polybound --version

cat > polybound.yaml <<'YAML'
version: 1
extends: ["preset:agent-guardrails"]
YAML
echo 'eval("1");' > bad.js
status=0
npx --no-install polybound check --format agent || status=$?
if [ "$status" -ne 2 ]; then
  echo "expected exit code 2 from a failing check, got $status" >&2
  exit 1
fi
echo "npm packages OK on $platform"
