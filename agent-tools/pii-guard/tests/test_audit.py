"""Tests for pii_guard.audit."""
from __future__ import annotations

import json
import multiprocessing
import os
import time

import pytest

from pii_guard.audit import (
    AuditEntry,
    content_fingerprint,
    log_decision,
    new_decision_id,
    resolve_decision_id,
    write_correlation_token,
)


def test_audit_entry_redacts_content(tmp_audit_log, make_entry, load_jsonl):
    raw = "hello AKIAIOSFODNN7EXAMPLE world"  # pragma: allowlist secret
    entry = make_entry(content=raw, agent="claude", hook_event="prompt")
    log_decision(entry)
    rows = load_jsonl(tmp_audit_log)
    assert len(rows) == 1
    row = rows[0]
    # No raw content fields
    for v in row.values():
        if isinstance(v, str):
            assert "AKIA" not in v
    assert "content_sha256" in row
    assert len(row["content_sha256"]) == 16
    assert row["content_len"] == len(raw.encode("utf-8"))


def test_log_decision_appends_jsonl(tmp_audit_log, make_entry, load_jsonl):
    log_decision(make_entry())
    log_decision(make_entry())
    rows = load_jsonl(tmp_audit_log)
    assert len(rows) == 2
    for r in rows:
        assert r["decision_id"]
        assert r["timestamp"] > 0


def _writer_worker(log_path: str, count: int) -> None:
    os.environ["PII_GUARD_AUDIT_LOG"] = log_path
    # Re-import in subprocess so module state is fresh
    from pii_guard.audit import AuditEntry, log_decision, new_decision_id, content_fingerprint
    import time as _t
    for i in range(count):
        sha, n = content_fingerprint(f"msg-{os.getpid()}-{i}")
        log_decision(AuditEntry(
            decision_id=new_decision_id(),
            timestamp=_t.time(),
            agent="claude",
            hook_event="prompt",
            tool_name="",
            risk_level="None",
            action="allow",
            matched_policy="clean",
            reason="",
            latency_ms=0.5,
            content_sha256=sha,
            content_len=n,
            scanners={},
            degraded=False,
        ))


def test_log_decision_concurrent_writes(tmp_audit_log, load_jsonl):
    n_procs = 10
    per_proc = 20
    procs = [multiprocessing.Process(target=_writer_worker, args=(str(tmp_audit_log), per_proc))
             for _ in range(n_procs)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
        assert p.exitcode == 0
    rows = load_jsonl(tmp_audit_log)
    assert len(rows) == n_procs * per_proc
    # Every line parsed cleanly (load_jsonl would have raised otherwise)
    for r in rows:
        assert r["agent"] == "claude"


def test_log_decision_rotation(tmp_audit_log, make_entry):
    import pii_guard.audit as audit
    # Pre-fill the log file just above the rotation threshold
    tmp_audit_log.parent.mkdir(parents=True, exist_ok=True)
    big = "x" * (audit.MAX_LOG_BYTES + 100)
    tmp_audit_log.write_text(big)
    log_decision(make_entry())
    rotated = tmp_audit_log.with_suffix(tmp_audit_log.suffix + ".1")
    assert rotated.exists()
    # New current log should contain exactly one fresh JSONL line
    fresh = tmp_audit_log.read_text().splitlines()
    assert len(fresh) == 1
    json.loads(fresh[0])  # parses


def test_decision_id_correlation(tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_AUDIT_LOG", str(tmp_path / "decisions.jsonl"))
    monkeypatch.delenv("PII_GUARD_DECISION_ID", raising=False)
    # Pick a fake PPID and write a token for it, then resolve with the same PPID.
    fake_ppid = 999999
    did = new_decision_id()
    write_correlation_token(did, ppid=fake_ppid)
    resolved = resolve_decision_id(ppid=fake_ppid)
    assert resolved == did
    # Cleanup
    p = __import__("pathlib").Path(f"/tmp/pii-guard-turn-{fake_ppid}.json")
    p.unlink(missing_ok=True)


def test_decision_id_env_override(monkeypatch):
    monkeypatch.setenv("PII_GUARD_DECISION_ID", "a" * 32)
    assert resolve_decision_id(ppid=12345) == "a" * 32


def test_log_decision_never_raises(monkeypatch, make_entry):
    # Force an unwritable path
    monkeypatch.setenv("PII_GUARD_AUDIT_LOG", "/proc/1/no_such_path/decisions.jsonl")
    log_decision(make_entry())  # must not raise
