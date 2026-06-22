"""Coverage parity guard (FR-4 / FR-5 / US3).

Reads the committed install-template registrations and (when present) the live
user registrations, maps each harness post-tool matcher through the canonical
coverage model, and fails fast if any exfiltration-relevant category is left
uncovered or if a template narrows coverage below its live counterpart (GAP-6).

Templates are always present in the repo, so the template assertions are
deterministic on any machine/CI. Live-registration assertions skip when the
user config is absent, so the guard never depends on one workstation's layout.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pii_guard.coverage_model import (
    CanonicalToolCategory,
    matcher_tokens,
    missing_exfiltration_categories,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_HOME = Path.home()

# Install-template registrations carried in the repo (the reinstall source).
_TEMPLATES = {
    "claude": _REPO_ROOT / "install" / "claude" / "settings.json",
    "codex": _REPO_ROOT / "install" / "codex" / "hooks.json",
    "copilot": _REPO_ROOT / "install" / "copilot" / "settings.json",
}

# Live user registrations (machine-specific; skipped when absent).
_LIVE = {
    "claude": _HOME / ".claude" / "settings.json",
    "codex": _HOME / ".codex" / "hooks.json",
    "copilot": _HOME / ".copilot" / "settings.json",
}

_ALL_HARNESSES = ("claude", "codex", "copilot")


def _event_entries(registration: dict, *names: str) -> list[dict]:
    """Return the hook entries for the first matching event key (case variants)."""
    hooks = registration.get("hooks", {})
    for name in names:
        if name in hooks:
            return hooks[name]
    return []


def _combined_matcher(registration: dict, *event_names: str) -> str:
    """Union the matcher tokens across every entry for an event into one string.

    An entry with no ``matcher`` key represents matcherless (all-tool) delivery,
    represented here with the sentinel ``"*"``.
    """
    tokens: set[str] = set()
    for entry in _event_entries(registration, *event_names):
        matcher = entry.get("matcher")
        if matcher is None:
            tokens.add("*")
        else:
            tokens |= set(matcher_tokens(matcher))
    return "|".join(sorted(tokens))


def _load(path: Path) -> dict:
    return json.loads(path.read_text())


def _post_matcher(registration: dict) -> str:
    return _combined_matcher(registration, "PostToolUse", "postToolUse")


def _pre_matcher(registration: dict) -> str:
    return _combined_matcher(registration, "PreToolUse", "preToolUse")


@pytest.mark.parametrize("harness", _ALL_HARNESSES)
def test_install_template_covers_all_exfiltration_categories(harness):
    path = _TEMPLATES[harness]
    assert path.exists(), f"install template missing for {harness}: {path}"
    matcher = _post_matcher(_load(path))
    missing = missing_exfiltration_categories(harness, matcher)
    assert missing == set(), (
        f"{harness} install template post-tool matcher '{matcher}' leaves "
        f"exfiltration-relevant categories uncovered: "
        f"{sorted(c.value for c in missing)}"
    )


@pytest.mark.parametrize("harness", _ALL_HARNESSES)
def test_install_template_covers_mcp_specifically(harness):
    # Regression anchor for the whole feature: MCP must be delivered.
    matcher = _post_matcher(_load(_TEMPLATES[harness]))
    assert CanonicalToolCategory.mcp_tool not in missing_exfiltration_categories(
        harness, matcher
    ), f"{harness} template post-tool matcher omits mcp__ delivery: '{matcher}'"


@pytest.mark.parametrize("harness", _ALL_HARNESSES)
def test_live_registration_covers_all_exfiltration_categories(harness):
    path = _LIVE[harness]
    if not path.exists():
        pytest.skip(f"no live {harness} registration at {path}")
    matcher = _post_matcher(_load(path))
    missing = missing_exfiltration_categories(harness, matcher)
    assert missing == set(), (
        f"{harness} LIVE post-tool matcher '{matcher}' leaves exfiltration "
        f"categories uncovered: {sorted(c.value for c in missing)}"
    )


@pytest.mark.parametrize("harness", _ALL_HARNESSES)
def test_template_not_narrower_than_live(harness):
    # GAP-6 non-regression: a reinstall must not reduce live coverage.
    live_path = _LIVE[harness]
    if not live_path.exists():
        pytest.skip(f"no live {harness} registration at {live_path}")
    live_matcher = _post_matcher(_load(live_path))
    template_matcher = _post_matcher(_load(_TEMPLATES[harness]))
    live_missing = missing_exfiltration_categories(harness, live_matcher)
    template_missing = missing_exfiltration_categories(harness, template_matcher)
    regressed = template_missing - live_missing
    assert not regressed, (
        f"{harness} install template is narrower than live for: "
        f"{sorted(c.value for c in regressed)} "
        f"(template '{template_matcher}' vs live '{live_matcher}')"
    )


@pytest.mark.parametrize("harness", _ALL_HARNESSES)
def test_pre_tool_shell_input_is_covered(harness):
    # Shell command *input* scanning (pre-tool) must remain for every harness.
    pre = _pre_matcher(_load(_TEMPLATES[harness]))
    delivered = "*" in matcher_tokens(pre) or not missing_exfiltration_categories(
        harness, pre
    ) or CanonicalToolCategory.shell_exec not in missing_exfiltration_categories(
        harness, pre
    )
    assert delivered, f"{harness} pre-tool matcher omits shell input scanning: '{pre}'"


def test_guard_fails_when_mcp_token_removed():
    # Negative control: stripping the mcp token must surface a missing category.
    narrowed = "Bash|Read|Edit|Write"
    assert CanonicalToolCategory.mcp_tool in missing_exfiltration_categories(
        "claude", narrowed
    )
