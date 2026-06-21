"""Codex file-read non-gap (FR-3 / US2 / SC-3).

Codex has no dedicated file-read tool in the verified path: it reads files by
running shell commands (e.g. ``cat``) under ``Bash``. So shell-mediated reads
ARE scanned via the Bash matcher, while ``apply_patch``/edit is a write/outbound
path that is intentionally NOT counted as model-visible read ingress.

These tests pin both halves so a future change can't quietly reclassify
``apply_patch`` as a read gap or drop shell-mediated read scanning.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pii_guard.coverage_model import (
    CanonicalToolCategory,
    HARNESS_VOCAB,
    category_delivered,
    matcher_tokens,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
HOME = Path.home()
PYTHON = REPO_ROOT / ".venv" / "bin" / "python"

CODEX_POST_MATCHER = "^(?:Bash|mcp__.*)$"
DUMMY_SECRET_OUTPUT = 'password = "dummy-secret-value"'
REDACTED = "[REDACTED CREDENTIAL: KeywordDetector]"
CODEX_HOOK = HOME / ".codex/hooks/pii_post_bash_hook.py"


def test_codex_shell_mediated_file_read_is_covered_by_matcher():
    # A file read surfaces as Bash output, which the post-tool matcher delivers.
    assert category_delivered(
        "codex", CanonicalToolCategory.file_read, CODEX_POST_MATCHER
    ) is True


def test_codex_apply_patch_is_not_a_read_ingress_gap():
    # apply_patch / edit is a write path: not an exfiltration-relevant category,
    # and not delivered by the Codex post-tool matcher.
    tokens = matcher_tokens(CODEX_POST_MATCHER)
    assert "apply_patch" not in tokens
    assert "edit" not in tokens
    # Codex vocabulary intentionally has no file_write delivery mapping.
    assert CanonicalToolCategory.file_write not in HARNESS_VOCAB["codex"]


@pytest.mark.integration
def test_codex_shell_file_read_output_is_scanned():
    if not CODEX_HOOK.exists():
        pytest.skip("installed codex post-tool adapter not present")
    env = os.environ.copy()
    env["PRIVACY_FILTER_REPO"] = str(REPO_ROOT)
    env["PII_GUARD_DECISION_ID"] = "codex-read-nongap-test"
    payload = {"toolName": "Bash", "tool_response": {"output": DUMMY_SECRET_OUTPUT}}
    proc = subprocess.run(
        [str(PYTHON if PYTHON.exists() else sys.executable), str(CODEX_HOOK)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    response = json.loads(proc.stdout.strip())
    assert response["decision"] == "block"
    assert REDACTED in response["reason"]
    assert "dummy-secret-value" not in json.dumps(response)
