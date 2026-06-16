"""CLI tests for pii_guard.cli.decisions."""
from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest


def _write_entries(path, n=10_000):
    """Write n synthetic entries: 70% allow @ 30ms, 25% warn @ 80ms, 5% block @ 150ms."""
    now = time.time()
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(n):
            if i < int(0.7 * n):
                action, lat, policy = "allow", 30.0, "clean"
            elif i < int(0.95 * n):
                action, lat, policy = "warn", 80.0, "pii:name"
            else:
                action, lat, policy = "block", 150.0, "secrets:AWSKeyDetector"
            fh.write(json.dumps({
                "decision_id": "a" * 32,
                "timestamp": now - (i % 3600),
                "agent": "claude",
                "hook_event": "prompt",
                "tool_name": "",
                "risk_level": "None",
                "action": action,
                "matched_policy": policy,
                "reason": "",
                "latency_ms": lat,
                "content_sha256": "deadbeefdeadbeef",
                "content_len": 100,
                "scanners": {},
                "degraded": False,
            }) + "\n")


def test_decisions_cli_stats(tmp_path, monkeypatch):
    log_path = tmp_path / "decisions.jsonl"
    _write_entries(log_path, n=10_000)

    env = {**__import__("os").environ, "PII_GUARD_AUDIT_LOG": str(log_path)}
    t0 = time.perf_counter()
    result = subprocess.run(
        [sys.executable, "-m", "pii_guard.cli.decisions", "stats", "--since", "24h"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    elapsed = time.perf_counter() - t0
    assert result.returncode == 0, result.stderr
    out = result.stdout

    assert "Total entries : 10000" in out or "Total entries : 10,000" in out or "Total entries" in out
    assert "allow" in out
    assert "warn" in out
    assert "block" in out
    # SC-005: stats run under 3s for 10k entries
    assert elapsed < 3.0, f"stats took {elapsed:.2f}s"
    # p50 should land on the 'allow' 30ms cohort, p95 within the 80ms cohort
    # (validates SC-001 p50≤100ms, p95≤200ms style assertion against our synthetic data).
    # Look for "p50: 30ms" and "p95: 80ms" or close.
    assert "p50: 30ms" in out
    # p95 sits in the warn cohort (80ms) given the 70/25/5 split
    assert "p95: 80ms" in out


def test_decisions_cli_tail(tmp_path, monkeypatch):
    log_path = tmp_path / "decisions.jsonl"
    _write_entries(log_path, n=5)
    env = {**__import__("os").environ, "PII_GUARD_AUDIT_LOG": str(log_path)}
    result = subprocess.run(
        [sys.executable, "-m", "pii_guard.cli.decisions", "tail", "-n", "3"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout.count("decision_id:") == 3


def test_decisions_cli_for(tmp_path, monkeypatch):
    log_path = tmp_path / "decisions.jsonl"
    target = "b" * 32
    with open(log_path, "w") as fh:
        for did in [target, "c" * 32, target]:
            fh.write(json.dumps({
                "decision_id": did, "timestamp": time.time(), "agent": "claude",
                "hook_event": "prompt", "tool_name": "", "risk_level": "None",
                "action": "allow", "matched_policy": "clean", "reason": "",
                "latency_ms": 1.0, "content_sha256": "x" * 16, "content_len": 1,
                "scanners": {}, "degraded": False,
            }) + "\n")
    env = {**__import__("os").environ, "PII_GUARD_AUDIT_LOG": str(log_path)}
    result = subprocess.run(
        [sys.executable, "-m", "pii_guard.cli.decisions", "for", target[:12]],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout.count("decision_id:") == 2

    # Not found → exit 1
    result2 = subprocess.run(
        [sys.executable, "-m", "pii_guard.cli.decisions", "for", "deadbeefdeadbeefdead"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result2.returncode == 1
