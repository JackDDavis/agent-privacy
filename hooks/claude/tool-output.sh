#!/usr/bin/env bash
# Claude Code PostToolUse hook — scans file reads for PII.
# Install: copy to ~/.claude/hooks/ and register in ~/.claude/settings.json
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${PRIVACY_FILTER_REPO:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
PYTHON="$REPO_DIR/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then PYTHON=python3; fi
payload=$(cat)
PYTHONPATH="$REPO_DIR" "$PYTHON" -m privacy_router.hook_runner tool_output "$payload"
exit 0
