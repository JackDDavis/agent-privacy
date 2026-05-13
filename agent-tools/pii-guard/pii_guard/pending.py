"""Pending prompt choices for privacy-route follow-ups.

The prompt hook cannot pass the raw blocked prompt to the frontier model, but
it can store the prompt locally and let a later numeric choice refer to it.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import time

PENDING_TTL_SECONDS = 15 * 60


def _pending_dir() -> Path:
    env = os.environ.get("PII_GUARD_PENDING_DIR")
    if env:
        return Path(env)
    return Path.home() / ".local" / "state" / "pii-guard" / "pending"


def _pending_path(agent: str, ppid: int | None = None) -> Path:
    safe_agent = "".join(ch for ch in agent if ch.isalnum() or ch in ("-", "_"))
    if ppid is None:
        return _pending_dir() / f"{safe_agent}-current.json"
    pid = os.getppid() if ppid is None else ppid
    return _pending_dir() / f"{safe_agent}-{pid}.json"


def is_handoff_selection(prompt: str) -> bool:
    """Return True when the user selected the OpenClaw route option."""
    normalized = (prompt or "").strip().lower()
    normalized = normalized.rstrip(".):")
    return normalized in {"2", "openclaw", "route to openclaw", "handoff"}


def save_pending_prompt(
    *,
    agent: str,
    decision_id: str,
    prompt: str,
    redacted: str | None = None,
    risk_level: str = "Medium",
) -> Path | None:
    """Persist a blocked prompt locally for a later route selection.

    Returns the path on success, or None when local state cannot be written.
    Prompt hooks must remain fail-open/fail-safe if the host sandbox makes the
    state directory read-only.
    """
    path = _pending_path(agent)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o700)
        payload = {
            "agent": agent,
            "decision_id": decision_id,
            "prompt": prompt,
            "redacted": redacted,
            "risk_level": risk_level,
            "created_at": time.time(),
        }
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        tmp.chmod(0o600)
        os.replace(tmp, path)
        return path
    except OSError:
        return None


def load_pending_prompt(agent: str) -> tuple[dict, Path] | None:
    """Load the current pending prompt if it exists and has not expired."""
    paths = [_pending_path(agent)]
    safe_agent = "".join(ch for ch in agent if ch.isalnum() or ch in ("-", "_"))
    try:
        paths.extend(
            sorted(
                _pending_dir().glob(f"{safe_agent}-*.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        )
    except Exception:
        pass
    seen: set[Path] = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        loaded = _load_pending_path(path)
        if loaded is not None:
            return loaded
    return None


def _load_pending_path(path: Path) -> tuple[dict, Path] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        created_at = float(raw.get("created_at", 0))
        if time.time() - created_at > PENDING_TTL_SECONDS:
            path.unlink(missing_ok=True)
            return None
        if not isinstance(raw.get("prompt"), str) or not raw["prompt"]:
            return None
        return raw, path
    except Exception:
        return None


def clear_pending_prompt(agent: str) -> None:
    """Delete the current pending prompt, if present."""
    try:
        _pending_path(agent).unlink(missing_ok=True)
    except Exception:
        pass
