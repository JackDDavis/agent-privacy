from contextlib import asynccontextmanager
from typing import Optional

import torch
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from transformers import pipeline

MODEL_ID = "openai/privacy-filter"
classifier = None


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
    if torch.cuda.is_available() and torch.cuda.mem_get_info()[0] > 2 * 1024 ** 3:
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


class FilterResponse(BaseModel):
    original: str
    redacted: str
    spans: list[Span]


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
    ]

    # Redact from right to left so offsets stay valid
    redacted = req.text
    for span in sorted(spans, key=lambda s: s.start, reverse=True):
        redacted = redacted[: span.start] + req.mask_char + redacted[span.end :]

    return FilterResponse(original=req.text, redacted=redacted, spans=spans)


@app.get("/health")
def health():
    return {"status": "ok", "model": MODEL_ID, "device": str(next(classifier.model.parameters()).device)}
