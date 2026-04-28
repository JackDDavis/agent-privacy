from contextlib import asynccontextmanager
import re
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import torch
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from transformers import pipeline

MODEL_ID = "openai/privacy-filter"
classifier = None
PLACEHOLDER_MAP = {
    "private_person": "[PRIVATE_PERSON]",
    "private_address": "[PRIVATE_ADDRESS]",
    "private_email": "[PRIVATE_EMAIL]",
    "private_phone": "[PRIVATE_PHONE]",
    "private_url": "[PRIVATE_URL]",
    "private_date": "[PRIVATE_DATE]",
    "account_number": "[ACCOUNT_NUMBER]",
    "secret": "[SECRET]",
}
NON_SENSITIVE_ENTITY_GROUPS = {"private_date"}
UNIX_PATH_RE = re.compile(r"(?<![\w.+:/-])/(?:[^\s/]+/)*[^\s/]+")
WINDOWS_PATH_RE = re.compile(r"(?<!\w)[A-Za-z]:\\(?:[^\s\\]+\\)*[^\s\\]+")
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s]+")
SENSITIVE_URL_KEYS = {
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "client_secret",
    "code",
    "id_token",
    "jwt",
    "key",
    "password",
    "passwd",
    "refresh_token",
    "secret",
    "session",
    "session_token",
    "sig",
    "signature",
    "state",
    "token",
}


def _load_classifier(device: str):
    return pipeline(
        task="token-classification",
        model=MODEL_ID,
        aggregation_strategy="simple",
        device=device,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global classifier
    if torch.cuda.is_available() and torch.cuda.mem_get_info()[0] > 2 * 1024**3:
        try:
            classifier = _load_classifier("cuda:0")
        except Exception:
            classifier = _load_classifier("cpu")
    else:
        classifier = _load_classifier("cpu")
    yield
    classifier = None


app = FastAPI(title="Privacy Filter", lifespan=lifespan)


class FilterRequest(BaseModel):
    text: str
    mask_char: Optional[str] = "[REDACTED]"


class Span(BaseModel):
    entity_group: str
    score: float
    word: str
    start: int
    end: int


class Range(BaseModel):
    start: int
    end: int


class UrlReplacement(BaseModel):
    start: int
    end: int
    replacement: str


class FilterResponse(BaseModel):
    original: str
    redacted: str
    spans: list[Span]
    changed: bool
    safe_path_ranges: list[Range]
    url_replacements: list[UrlReplacement]


def _merge_spans(spans: list[Span]) -> list[Span]:
    if not spans:
        return []

    merged: list[Span] = []
    for span in sorted(spans, key=lambda s: (s.start, s.end)):
        if not merged or span.start > merged[-1].end:
            merged.append(span.model_copy())
            continue

        current = merged[-1]
        current.end = max(current.end, span.end)
        current.score = max(current.score, span.score)

    return merged


def _find_safe_path_ranges(text: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for pattern in (UNIX_PATH_RE, WINDOWS_PATH_RE):
        for match in pattern.finditer(text):
            ranges.append(match.span())
    return ranges


def _sanitize_url(url: str, mask: str) -> str:
    parts = urlsplit(url)
    query_items = parse_qsl(parts.query, keep_blank_values=True)
    changed = False
    sanitized_items: list[tuple[str, str]] = []

    for key, value in query_items:
        if key.lower() in SENSITIVE_URL_KEYS:
            sanitized_items.append((key, mask))
            changed = True
        else:
            sanitized_items.append((key, value))

    netloc = parts.netloc
    if "@" in netloc:
        _, host = netloc.rsplit("@", 1)
        netloc = f"{mask}@{host}"
        changed = True

    query = urlencode(sanitized_items, doseq=True)
    sanitized = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return sanitized if changed else url


def _find_url_replacements(text: str, mask: str) -> list[tuple[int, int, str]]:
    replacements: list[tuple[int, int, str]] = []
    for match in URL_RE.finditer(text):
        url = match.group(0)
        replacements.append((match.start(), match.end(), _sanitize_url(url, mask)))
    return replacements


def _span_overlaps_ranges(span: Span, ranges: list[tuple[int, int]]) -> bool:
    for start, end in ranges:
        if span.start < end and start < span.end:
            return True
    return False


def _filter_redactable_spans(
    text: str,
    spans: list[Span],
    url_replacements: list[tuple[int, int, str]],
) -> list[Span]:
    safe_path_ranges = _find_safe_path_ranges(text)
    url_ranges = [(start, end) for start, end, _ in url_replacements]
    excluded_ranges = safe_path_ranges + url_ranges
    if not excluded_ranges:
        return spans
    return [span for span in spans if not _span_overlaps_ranges(span, excluded_ranges)]


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    updated = text
    for start, end, replacement in sorted(replacements, key=lambda item: item[0], reverse=True):
        updated = updated[:start] + replacement + updated[end:]
    return updated


def _redact_text(text: str, spans: list[Span], mask: str) -> str:
    url_replacements = _find_url_replacements(text, mask)
    replacements = list(url_replacements)

    for span in sorted(
        _merge_spans(_filter_redactable_spans(text, spans, url_replacements)),
        key=lambda s: s.start,
        reverse=True,
    ):
        segment = text[span.start : span.end]
        prefix = " " if segment[:1].isspace() else ""
        suffix = " " if segment[-1:].isspace() else ""
        replacement_label = PLACEHOLDER_MAP.get(span.entity_group, mask)
        replacements.append((span.start, span.end, prefix + replacement_label + suffix))

    return _apply_replacements(text, replacements)


@app.post("/filter", response_model=FilterResponse)
def filter_text(req: FilterRequest):
    if not req.text:
        raise HTTPException(status_code=400, detail="text must not be empty")

    results = classifier(req.text)
    spans = [
        Span(
            entity_group=r["entity_group"],
            score=round(r["score"], 4),
            word=r["word"],
            start=r["start"],
            end=r["end"],
        )
        for r in results
        if r["entity_group"] not in NON_SENSITIVE_ENTITY_GROUPS
    ]

    safe_path_ranges = [Range(start=start, end=end) for start, end in _find_safe_path_ranges(req.text)]
    url_replacements = [
        UrlReplacement(start=start, end=end, replacement=replacement)
        for start, end, replacement in _find_url_replacements(req.text, req.mask_char)
    ]
    redacted = _redact_text(req.text, spans, req.mask_char)
    return FilterResponse(
        original=req.text,
        redacted=redacted,
        spans=spans,
        changed=redacted != req.text,
        safe_path_ranges=safe_path_ranges,
        url_replacements=url_replacements,
    )


@app.get("/health")
def health():
    return {
        "status": "ok",
        "model": MODEL_ID,
        "device": str(next(classifier.model.parameters()).device),
    }
