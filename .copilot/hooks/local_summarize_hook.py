#!/usr/bin/env python3
"""Copilot CLI preToolUse Bash hook — local summarization via Ollama.

When an agent appends '# summarize' to a read command (e.g. 'cat file.md # summarize'),
this hook intercepts the command, reads the file, sends the content to qwen3:32b on the
local Ollama host, and returns the summary as a [LOCAL SUMMARY] result. The raw file
content never reaches the frontier model.

The summary is scanned for PII via the privacy-filter service before being returned.
If PII is found, the redacted version is returned instead.

Fail-open: any error (Ollama unreachable, file not found, parse failure) returns {}
so the command executes normally.
"""

import json
import os
import re
import shlex
import sys
from pathlib import Path

import requests

OLLAMA_URL = os.environ.get("PII_GUARD_OLLAMA_URL")
OLLAMA_MODEL = "qwen3:32b"
OLLAMA_TIMEOUT = 180
FILTER_URL = os.environ.get("PII_GUARD_FILTER_URL")
FILTER_TIMEOUT = 30
SUMMARIZE_RE = re.compile(r"#\s*summarize\b", re.IGNORECASE)


def _ollama_url() -> str | None:
    return os.environ.get("PII_GUARD_OLLAMA_URL")


def _filter_url() -> str | None:
    return os.environ.get("PII_GUARD_FILTER_URL")

PROMPT_TEMPLATE = (
    "Summarize the following content. Extract and list key points, decisions, "
    "action items, and open questions where present. Be concise.\n\n{content}"
)


def _extract_file_path(command: str) -> Path | None:
    """Return the first resolvable file path from the command tokens."""
    clean = SUMMARIZE_RE.sub("", command).strip()
    try:
        tokens = shlex.split(clean)
    except ValueError:
        tokens = clean.split()

    for tok in tokens[1:]:  # skip the command name itself
        p = Path(tok)
        if p.exists() and p.is_file():
            return p
    return None


def _call_ollama(content: str) -> str:
    resp = requests.post(
        _ollama_url(),
        json={
            "model": OLLAMA_MODEL,
            "prompt": PROMPT_TEMPLATE.format(content=content),
            "stream": False,
        },
        timeout=OLLAMA_TIMEOUT,
    )
    resp.raise_for_status()
    return resp.json().get("response", "").strip()


def _scan_for_pii(text: str) -> str:
    """Scan text via the privacy-filter service and return safe content for the frontier.

    The configured /filter endpoint runs openai/privacy-filter (OPF), a local 1.5B-param
    bidirectional token classifier. It returns:
      - redacted: text with all PII/secrets replaced by placeholders ([SECRET], [PRIVATE_EMAIL], etc.)
      - changed: bool — whether OPF replaced anything
      - spans: token-level detections with entity_group + score (multiple spans per entity)
      - url_replacements: private URLs detected separately (NOT applied to redacted field)

    Since OPF already replaces sensitive values with safe placeholders, we always prefer
    the redacted field over blocking — the frontier sees [SECRET] not the actual value.

    If /filter ever adds an action field, that will be used directly.
    """
    try:
        resp = requests.post(
            _filter_url(),
            json={"text": text},
            timeout=FILTER_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return f"[PRIVACY FILTER UNAVAILABLE — summary not scanned]\n\n{text}"

    # Use service action if exposed (TODO: add action field to /filter response).
    action = data.get("action")
    if action == "block":
        return "[LOCAL SUMMARY WITHHELD — blocked by privacy filter.]"
    if action in ("redact", "allow"):
        return data.get("redacted", text) if action == "redact" else text

    # Fallback: OPF redacted field is authoritative — use it whenever anything changed.
    # url_replacements and safe_path_ranges are audit metadata only — URLs and local paths
    # are intentionally left intact so the frontier can act on them (config edits, etc.).
    if data.get("changed"):
        return data.get("redacted", text)
    return text


def main() -> int:
    payload = json.load(sys.stdin)

    tool_input = payload.get("tool_input", {})
    command = ""
    if isinstance(tool_input, dict):
        command = tool_input.get("command", "")
    elif isinstance(tool_input, str):
        command = tool_input

    if not command or not SUMMARIZE_RE.search(command):
        return 0  # not a summarize command — pass through

    if not _ollama_url() or not _filter_url():
        return 0  # configuration missing — pass through

    file_path = _extract_file_path(command)
    if file_path is None:
        return 0  # can't resolve file — pass through

    try:
        content = file_path.read_text(errors="replace")
        summary = _call_ollama(content)
    except Exception:
        return 0  # fail-open — let the command execute normally

    safe_summary = _scan_for_pii(summary)

    print(json.dumps({
        "continue": False,
        "stopReason": f"[LOCAL SUMMARY via {OLLAMA_MODEL}]\n\n{safe_summary}",
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

