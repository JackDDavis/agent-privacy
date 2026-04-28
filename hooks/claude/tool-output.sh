#!/usr/bin/env bash
# Claude Code PostToolUse hook — scans file reads for PII.
# Install: copy to ~/.claude/hooks/ and register in ~/.claude/settings.json
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
payload=$(cat)
python3 -m privacy_router.hook_runner tool_output "$payload"
exit 0
