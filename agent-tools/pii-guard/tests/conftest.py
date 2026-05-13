"""Shared test fixtures for pii_guard tests."""
from __future__ import annotations

import json
import time
import pathlib

import pytest


@pytest.fixture
def tmp_audit_log(tmp_path, monkeypatch):
    """Redirect the audit log to a tmp_path file via PII_GUARD_AUDIT_LOG.

    Returns the Path. The audit module reads the env var on every call to
    log_decision, so this fixture is sufficient without re-importing.
    """
    path = tmp_path / "decisions.jsonl"
    monkeypatch.setenv("PII_GUARD_AUDIT_LOG", str(path))
    # Also patch module-level constant so any code that captured AUDIT_LOG_PATH
    # at import-time sees the new value during tests.
    import pii_guard.audit as audit
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", path)
    return path


@pytest.fixture
def make_entry():
    """Return a factory producing a minimal valid AuditEntry."""
    from pii_guard.audit import AuditEntry, new_decision_id, content_fingerprint

    def _make(**overrides):
        sha, n = content_fingerprint(overrides.get("content", "hello"))
        base = dict(
            decision_id=new_decision_id(),
            timestamp=time.time(),
            agent="claude",
            hook_event="prompt",
            tool_name="",
            risk_level="None",
            action="allow",
            matched_policy="clean",
            reason="",
            latency_ms=1.0,
            content_sha256=sha,
            content_len=n,
            scanners={},
            degraded=False,
        )
        overrides.pop("content", None)
        base.update(overrides)
        return AuditEntry(**base)

    return _make


@pytest.fixture
def load_jsonl():
    def _load(path: pathlib.Path) -> list[dict]:
        if not path.exists():
            return []
        out = []
        for line in path.read_text().splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out
    return _load
