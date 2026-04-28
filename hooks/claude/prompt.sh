#!/usr/bin/env bash
# Claude Code UserPromptSubmit hook — scans prompts for PII.
# Install: copy to ~/.claude/hooks/ and register in ~/.claude/settings.json
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
payload=$(cat)
python3 -m privacy_router.hook_runner prompt "$payload"
exit 0
