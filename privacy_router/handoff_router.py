from __future__ import annotations

import json
from pathlib import Path

import requests
from .hook_policy import OPENCLAW_DEFAULT, build_handoff_message, route_to_local_agent

from .hook_models import (
    DirectInferenceConfig,
    HandoffRequest,
    HandoffRoute,
    RiskLevel,
)

# Loaded by load_direct_inference_config(); patched in tests.
CONFIG_PATH = Path.home() / ".config" / "privacy-filter" / "direct_inference.json"

DIRECT_INFERENCE_SYSTEM_PROMPT = """\
You are a local, private summarization and extraction backend. The provided \
content may contain high-risk sensitive information because this backend runs \
locally. Privacy Filter handles detection and redaction before frontier-model \
handoff; your job is to understand the local content and return only the \
minimal information needed to continue the user's task.

Rules:
1. Return ONLY a structured response with these labeled sections: Summary:, \
Actionable: (if applicable), Withheld: (if applicable).
2. Do NOT mirror the source content or return sensitive fields in the same shape \
as the input record/list/key-value data.
3. Include a raw sensitive value only when it is strictly necessary to satisfy \
the user's private request; otherwise summarize the category or needed meaning.
For summarization, action extraction, risk profiling, or next-step requests, \
raw identifiers are not necessary; refer to them by category such as \
"the affected account" or "the contact".
4. Do NOT explain your reasoning process.
5. Do NOT add caveats, disclaimers, or commentary.
6. If no actionable detail exists, omit the Actionable section.
7. If sensitive details were withheld, note what category was omitted in the \
Withheld section.\
"""

# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------

def classify_handoff_task(
    source: str,
    command: str,
    matched_policy: str,
    risk_level: RiskLevel,
) -> HandoffRoute:
    """Deterministic policy lookup — pure function, no I/O."""
    if source == "bash_command":
        return HandoffRoute.OPENCLAW
    if source == "prompt":
        if matched_policy == "prompt_sensitive_content":
            return HandoffRoute.DIRECT
        if matched_policy == "prompt_redact_upgraded_to_handoff":
            return HandoffRoute.DIRECT
    if source == "file_content":
        if matched_policy == "secret_search" and risk_level == RiskLevel.HIGH:
            return HandoffRoute.OPENCLAW
        if matched_policy == "high_risk_entities" and risk_level == RiskLevel.HIGH:
            return HandoffRoute.DIRECT
        if matched_policy == "bounded_source_inspection":
            return HandoffRoute.DIRECT
    return HandoffRoute.OPENCLAW  # conservative catch-all


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def load_direct_inference_config() -> DirectInferenceConfig:
    if not CONFIG_PATH.exists():
        raise RuntimeError(
            f"Direct inference config not found: {CONFIG_PATH}. "
            "Create it with at minimum {\"base_url\": \"http://<lan-ollama-host>:11434\"}."
        )
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(f"Failed to read direct inference config {CONFIG_PATH}: {exc}") from exc

    base_url = data.get("base_url", "")
    if not base_url:
        raise RuntimeError(
            f"direct_inference.json is missing a required field: base_url. "
            "Set it to your LAN Ollama address, e.g. \"http://192.168.1.10:11434\"."
        )
    return DirectInferenceConfig(
        base_url=base_url,
        model=data.get("model", "llama3.1:8b"),
        think=data.get("think", False),
        temperature=data.get("temperature", 0.1),
        timeout=data.get("timeout", 30),
    )


# ---------------------------------------------------------------------------
# Direct inference backend
# ---------------------------------------------------------------------------

def route_to_direct_inference(
    config: DirectInferenceConfig,
    request: HandoffRequest,
) -> str:
    user_message = build_handoff_message(
        source=request.source,
        command=request.command,
        content=request.content,
        reason=request.reason,
    )
    payload = {
        "model": config.model,
        "messages": [
            {"role": "system", "content": DIRECT_INFERENCE_SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
        "stream": False,
        "think": False,
        "options": {"temperature": config.temperature},
    }
    try:
        response = requests.post(
            f"{config.base_url}/api/chat",
            json=payload,
            timeout=config.timeout,
        )
        response.raise_for_status()
        body = response.json()
    except requests.exceptions.Timeout as exc:
        raise RuntimeError("Direct inference timed out") from exc
    except requests.exceptions.HTTPError as exc:
        raise RuntimeError(f"Direct inference HTTP error: {exc}") from exc
    except (requests.exceptions.RequestException, ValueError) as exc:
        raise RuntimeError(f"Direct inference request failed: {exc}") from exc

    try:
        content = body["message"]["content"]
    except (KeyError, TypeError) as exc:
        raise RuntimeError(f"Unexpected direct inference response shape: {exc}") from exc

    if not content:
        raise RuntimeError("Direct inference returned empty content")
    return content


# ---------------------------------------------------------------------------
# Router entry point
# ---------------------------------------------------------------------------

def route_handoff(
    request: HandoffRequest,
    decision,
) -> str:
    """Classify and dispatch to the appropriate backend. Propagates RuntimeError on failure."""
    route = classify_handoff_task(
        request.source, request.command, decision.matched_policy, decision.risk_level
    )
    if route == HandoffRoute.DIRECT:
        config = load_direct_inference_config()
        return route_to_direct_inference(config, request)
    return route_to_local_agent(OPENCLAW_DEFAULT, request)
