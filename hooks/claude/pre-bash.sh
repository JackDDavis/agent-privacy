#!/usr/bin/env bash
# Claude Code PreToolUse Bash hook — intercepts risky commands before execution.
# Install: copy to ~/.claude/hooks/ and register in ~/.claude/settings.json
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
payload=$(cat)
python3 -m privacy_router.hook_runner pre_bash "$payload"
exit 0
