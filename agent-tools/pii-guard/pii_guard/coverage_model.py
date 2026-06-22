"""Canonical cross-harness hook coverage model (GAP-3 / FR-4).

One harness-agnostic definition of privacy-relevant tool categories and their
intended post-tool disposition. Dispositions are reconciled against the real
`pii_guard.classifier.classify_crud` in tests, so this module stays a single
source of truth rather than a hand-maintained copy.

MCP tools are handled generically as ``mcp__<server>__<tool>``; no specific MCP
server is assumed or required.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass


class CanonicalToolCategory(enum.Enum):
    shell_exec = "shell_exec"
    file_read = "file_read"
    file_write = "file_write"
    mcp_tool = "mcp_tool"
    web_fetch = "web_fetch"
    web_search = "web_search"
    local_search = "local_search"


@dataclass(frozen=True)
class CategorySpec:
    """Intended treatment of a canonical category on the post-tool path."""

    category: CanonicalToolCategory
    exfiltration_relevant: bool
    must_scan_when_delivered: bool


CATEGORY_SPECS: dict[CanonicalToolCategory, CategorySpec] = {
    CanonicalToolCategory.shell_exec: CategorySpec(
        category=CanonicalToolCategory.shell_exec,
        exfiltration_relevant=True,
        must_scan_when_delivered=True,
    ),
    CanonicalToolCategory.file_read: CategorySpec(
        category=CanonicalToolCategory.file_read,
        exfiltration_relevant=True,
        must_scan_when_delivered=True,
    ),
    CanonicalToolCategory.mcp_tool: CategorySpec(
        category=CanonicalToolCategory.mcp_tool,
        exfiltration_relevant=True,
        must_scan_when_delivered=True,
    ),
    CanonicalToolCategory.file_write: CategorySpec(
        category=CanonicalToolCategory.file_write,
        exfiltration_relevant=False,
        must_scan_when_delivered=False,
    ),
    CanonicalToolCategory.web_fetch: CategorySpec(
        category=CanonicalToolCategory.web_fetch,
        exfiltration_relevant=False,
        must_scan_when_delivered=False,
    ),
    CanonicalToolCategory.web_search: CategorySpec(
        category=CanonicalToolCategory.web_search,
        exfiltration_relevant=False,
        must_scan_when_delivered=False,
    ),
    CanonicalToolCategory.local_search: CategorySpec(
        category=CanonicalToolCategory.local_search,
        exfiltration_relevant=False,
        must_scan_when_delivered=False,
    ),
}


# Per-harness mapping of canonical category -> the post-tool matcher tokens that,
# if present in a harness matcher string, deliver that category. Sourced from
# data-model.md HarnessToolVocabulary. MCP is generic (`mcp__.*`); Codex has no
# dedicated read tool, so file_read is delivered through the shell token.
HARNESS_VOCAB: dict[str, dict[CanonicalToolCategory, frozenset[str]]] = {
    "claude": {
        CanonicalToolCategory.shell_exec: frozenset({"Bash"}),
        CanonicalToolCategory.file_read: frozenset({"Read"}),
        CanonicalToolCategory.file_write: frozenset({"Edit", "Write"}),
        CanonicalToolCategory.mcp_tool: frozenset({"mcp__.*"}),
    },
    "codex": {
        CanonicalToolCategory.shell_exec: frozenset({"Bash"}),
        CanonicalToolCategory.file_read: frozenset({"Bash"}),
        CanonicalToolCategory.mcp_tool: frozenset({"mcp__.*"}),
    },
    "copilot": {
        CanonicalToolCategory.shell_exec: frozenset({"bash"}),
        CanonicalToolCategory.file_read: frozenset({"view"}),
        CanonicalToolCategory.file_write: frozenset({"edit", "create"}),
        CanonicalToolCategory.mcp_tool: frozenset({"mcp__.*"}),
    },
}


def matcher_tokens(matcher: str) -> frozenset[str]:
    """Split a harness post-tool matcher string into its alternation members.

    Tolerates the differing syntaxes used across harnesses: anchors (``^``/``$``)
    and a non-capturing group wrapper ``(?:...)`` are stripped before splitting
    on ``|`` so ``^(?:Bash|mcp__.*)$`` and ``Bash|mcp__.*`` yield the same set.
    """
    s = matcher.strip()
    if s.startswith("^"):
        s = s[1:]
    if s.endswith("$"):
        s = s[:-1]
    if s.startswith("(?:") and s.endswith(")"):
        s = s[3:-1]
    return frozenset(part.strip() for part in s.split("|") if part.strip())


def category_delivered(
    harness: str, category: CanonicalToolCategory, matcher: str
) -> bool:
    """Whether ``harness``'s post-tool ``matcher`` delivers ``category``.

    Delivery means at least one of the harness's vocabulary tokens for that
    category appears as an alternation member of the matcher string (Gate 1).
    """
    vocab = HARNESS_VOCAB.get(harness, {})
    tokens = vocab.get(category)
    if not tokens:
        return False
    return bool(tokens & matcher_tokens(matcher))


def _exfiltration_categories_for(harness: str) -> list[CanonicalToolCategory]:
    """Exfiltration-relevant categories the harness has a delivery vocabulary for."""
    vocab = HARNESS_VOCAB.get(harness, {})
    return [
        category
        for category in vocab
        if CATEGORY_SPECS[category].exfiltration_relevant
    ]


def effective_coverage(
    harness: str, matcher: str
) -> dict[CanonicalToolCategory, bool]:
    """Map each exfiltration-relevant category to whether ``matcher`` delivers it.

    Out-of-scope categories (public web) and non-scanned categories (file_write)
    are intentionally excluded so the result is the exfiltration coverage set the
    parity guard must satisfy.
    """
    return {
        category: category_delivered(harness, category, matcher)
        for category in _exfiltration_categories_for(harness)
    }


def missing_exfiltration_categories(
    harness: str, matcher: str
) -> set[CanonicalToolCategory]:
    """Exfiltration-relevant categories ``matcher`` fails to deliver for ``harness``."""
    return {
        category
        for category, delivered in effective_coverage(harness, matcher).items()
        if not delivered
    }
