from __future__ import annotations
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, model_validator


class HandoffRoute(str, Enum):
    DIRECT = "direct"
    OPENCLAW = "openclaw"


class HookAction(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    HANDOFF = "handoff"
    BLOCK = "block"


class RiskLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SpanLike(BaseModel):
    entity_group: str = Field(..., alias="entity_group")
    score: float
    word: str
    start: int
    end: int

    model_config = {
        "populate_by_name": True,
    }


class RangeModel(BaseModel):
    start: int
    end: int


class UrlReplacementModel(BaseModel):
    start: int
    end: int
    replacement: str


class FilterScanBase(BaseModel):
    original: str
    redacted: str
    spans: list[Any]
    changed: bool | None = None
    safe_path_ranges: list[Any] = []
    url_replacements: list[Any] = []

    @model_validator(mode="after")
    def default_changed(self) -> "FilterScanBase":
        if self.changed is None:
            self.changed = self.redacted != self.original
        return self


class FilterScanResponse(FilterScanBase):
    pass


class MinimalSafeResult(BaseModel):
    summary: str
    actionable: str | None = None
    withheld: str | None = None


class PolicyDecisionBase(BaseModel):
    action: HookAction
    matched_policy: str
    reason: str
    risk_level: RiskLevel = RiskLevel.NONE
    recommended_next_action: str = ""
    user_choices: list[str] | None = None
    redacted_output: str | None = None
    handoff_result: MinimalSafeResult | None = None
    degraded: bool = False


class PolicyDecisionResponse(PolicyDecisionBase):
    pass


class AuditEntryBase(BaseModel):
    timestamp: float
    source: str
    action: HookAction
    matched_policy: str
    reason: str
    command: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditEntry(AuditEntryBase):
    pass


class PromptHookResponseBase(BaseModel):
    decision: str
    reason: str


class PromptHookResponse(PromptHookResponseBase):
    @classmethod
    def block(cls, reason: str) -> "PromptHookResponse":
        return cls(decision="block", reason=reason)


class PostToolUseOutputBase(BaseModel):
    hook_event_name: str = Field("PostToolUse", alias="hookEventName")
    additional_context: str = Field(..., alias="additionalContext")

    model_config = {
        "populate_by_name": True,
    }


class PostToolUseOutputResponse(PostToolUseOutputBase):
    pass


class PostToolUseResponseBase(BaseModel):
    continue_: bool = Field(False, alias="continue")
    stop_reason: str = Field(..., alias="stopReason")
    hook_specific_output: PostToolUseOutputResponse = Field(..., alias="hookSpecificOutput")

    model_config = {
        "populate_by_name": True,
    }


class PostToolUseResponse(PostToolUseResponseBase):
    @classmethod
    def stop_with_context(cls, *, stop_reason: str, additional_context: str) -> "PostToolUseResponse":
        return cls(
            stop_reason=stop_reason,
            hook_specific_output=PostToolUseOutputResponse(
                additional_context=additional_context,
            ),
        )


class DirectInferenceConfig(BaseModel):
    base_url: str
    model: str = "llama3.1:8b"
    think: bool = False
    temperature: float = 0.1
    timeout: int = 30


class LocalAgentConfig(BaseModel):
    command: list[str]
    message_flag: str = "--message"
    use_json: bool = True
    timeout: int = 45


class HandoffRequest(BaseModel):
    source: str
    command: str
    content: str
    reason: str