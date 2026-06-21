"""Behavior tests for pii_guard.coverage_model — the single canonical coverage
model (GAP-3 / FR-4).

These tests verify the model's *behavior* against the real `classify_crud`
implementation, never a hand-copied disposition table. MCP is treated
generically (`mcp__<server>__<tool>`); no specific MCP server is assumed.
"""
from pii_guard.classifier import classify_crud, CRUDClass
from pii_guard.coverage_model import (
    CanonicalToolCategory,
    CATEGORY_SPECS,
    category_delivered,
    effective_coverage,
    missing_exfiltration_categories,
)


def test_mcp_tool_is_exfiltration_relevant_and_scanned_when_delivered():
    spec = CATEGORY_SPECS[CanonicalToolCategory.mcp_tool]
    assert spec.exfiltration_relevant is True
    assert spec.must_scan_when_delivered is True
    # Reconcile with the real classifier: a generic, unknown MCP tool name
    # defaults to Read on the post-tool path, i.e. it is scanned once delivered.
    assert classify_crud("PostToolUse", "mcp__example__get_record") == CRUDClass.Read


def test_file_write_is_not_scanned_and_classifier_returns_write():
    spec = CATEGORY_SPECS[CanonicalToolCategory.file_write]
    # File modifications are outbound/write activity, not model-visible ingress.
    assert spec.must_scan_when_delivered is False
    # Reconcile with the real classifier: edit/write/create map to Write (skipped).
    for tool in ("edit", "write", "create"):
        assert classify_crud("PostToolUse", tool) == CRUDClass.Write


def test_shell_exec_and_file_read_are_scanned_when_delivered():
    for cat in (CanonicalToolCategory.shell_exec, CanonicalToolCategory.file_read):
        spec = CATEGORY_SPECS[cat]
        assert spec.exfiltration_relevant is True
        assert spec.must_scan_when_delivered is True
    # Reconcile with the real classifier.
    for tool in ("bash", "shell", "terminal"):
        assert classify_crud("PostToolUse", tool) == CRUDClass.Execute
    for tool in ("read", "view", "cat", "head", "tail", "grep"):
        assert classify_crud("PostToolUse", tool) == CRUDClass.Read


def test_public_web_is_out_of_scope_for_exfiltration():
    # Public inbound content is an injection concern, not an exfiltration gap;
    # the model must not mark it as required-to-scan.
    for cat in (CanonicalToolCategory.web_fetch, CanonicalToolCategory.web_search):
        spec = CATEGORY_SPECS[cat]
        assert spec.exfiltration_relevant is False
        assert spec.must_scan_when_delivered is False


def test_mcp_token_is_required_for_a_matcher_to_deliver_mcp_results():
    # The whole feature turns on this: a post-tool matcher only delivers MCP
    # results if it includes an mcp__ token. Without it, mcp_tool is uncovered.
    assert category_delivered("claude", CanonicalToolCategory.mcp_tool,
                              "Bash|Read|Edit|Write") is False
    assert category_delivered("claude", CanonicalToolCategory.mcp_tool,
                              "Bash|Read|Edit|Write|mcp__.*") is True
    # Shell coverage is unaffected by the MCP token either way.
    assert category_delivered("claude", CanonicalToolCategory.shell_exec,
                              "Bash|Read|Edit|Write") is True


def test_matcher_parsing_is_harness_syntax_aware():
    # Codex uses anchored non-capturing alternation; Copilot uses lowercase
    # pipe alternation. Token membership must survive both syntaxes.
    assert category_delivered("codex", CanonicalToolCategory.mcp_tool,
                              "^Bash$") is False
    assert category_delivered("codex", CanonicalToolCategory.mcp_tool,
                              "^(?:Bash|mcp__.*)$") is True
    assert category_delivered("copilot", CanonicalToolCategory.mcp_tool,
                              "bash|view|edit|create") is False
    assert category_delivered("copilot", CanonicalToolCategory.mcp_tool,
                              "bash|view|edit|create|mcp__.*") is True


def test_effective_coverage_reports_uncovered_exfiltration_categories():
    # A current Claude matcher (no mcp token) leaves mcp_tool uncovered while
    # shell/file-read are covered. Out-of-scope web categories are not tracked.
    cov = effective_coverage("claude", "Bash|Read|Edit|Write")
    assert cov[CanonicalToolCategory.shell_exec] is True
    assert cov[CanonicalToolCategory.file_read] is True
    assert cov[CanonicalToolCategory.mcp_tool] is False
    assert CanonicalToolCategory.web_fetch not in cov
    assert CanonicalToolCategory.file_write not in cov
    assert missing_exfiltration_categories("claude", "Bash|Read|Edit|Write") == {
        CanonicalToolCategory.mcp_tool
    }


def test_target_matchers_have_no_missing_exfiltration_categories():
    # The intended target matchers fully cover the exfiltration-relevant set.
    assert missing_exfiltration_categories(
        "claude", "Bash|Read|Edit|Write|mcp__.*") == set()
    assert missing_exfiltration_categories(
        "codex", "^(?:Bash|mcp__.*)$") == set()
    assert missing_exfiltration_categories(
        "copilot", "bash|view|edit|create|mcp__.*") == set()
