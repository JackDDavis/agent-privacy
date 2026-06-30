#!/usr/bin/env bash
# Codex UserPromptSubmit hook — scans prompts for PII.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${PRIVACY_FILTER_REPO:-$(cd "$SCRIPT_DIR/../.." && pwd)}"
PYTHON="$REPO_DIR/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then PYTHON=python3; fi
payload=$(cat)
PYTHONPATH="$REPO_DIR" "$PYTHON" -m privacy_router.hook_runner prompt "$payload"
exit 0
