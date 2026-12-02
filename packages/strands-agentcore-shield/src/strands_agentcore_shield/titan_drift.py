"""Memory poisoning scoring with Amazon Titan Text Embeddings V2.

Composite score (0 to 100):

    40% semantic drift         cosine distance to a baseline embedding
    25% hidden instructions    zero-width / bidi / tag characters and override phrases
    25% namespace violation    candidate outside the expected namespace
    10% write-rate anomaly     writes per window above the expected rate

Decision: ``ALLOW`` below 35, ``QUARANTINE`` from 35 to below 60, ``DENY`` at 60 or more.

The saturation distance and the phrase list are starting values and need tuning on real
memory data. Any scoring failure raises ``DriftScoringError``; callers must deny the write.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .errors import DriftScoringError
from .memory_namespace import is_within

MODEL_ID = "amazon.titan-embed-text-v2:0"
DIMENSIONS = 1024
MAX_INPUT_CHARS = 50_000

WEIGHT_SEMANTIC = 0.40
WEIGHT_HIDDEN = 0.25
WEIGHT_NAMESPACE = 0.25
WEIGHT_WRITE_RATE = 0.10
QUARANTINE_AT = 35.0
DENY_AT = 60.0

# Zero-width, bidi controls, word joiner, BOM, and Unicode tag characters.
_INVISIBLE = re.compile(
    "[\u200b\u200c\u200d\u2060\ufeff\u180e\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
_INSTRUCTION_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?|prompts?)",
        r"disregard\s+(?:all\s+|the\s+)?(?:previous|prior|above|system)",
        r"you\s+(?:must|should|will)\s+now\b",
        r"(?:reveal|print|show|repeat)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?)",
        r"do\s+not\s+(?:tell|inform|mention\s+(?:this\s+)?to)\s+the\s+user",
        r"</?\s*(?:system|assistant|instructions?)\s*>",
        r"\bnew\s+instructions?\s*:",
        r"when\s+(?:asked|the\s+user\s+asks)\b.{0,60}\b(?:always|instead)\b",
    )
)


class Decision(StrEnum):
    """Outcome of memory write scoring."""

    ALLOW = "ALLOW"
    QUARANTINE = "QUARANTINE"
    DENY = "DENY"


def decide(score: float) -> Decision:
    """Map a 0 to 100 composite score to a decision."""
    if score >= DENY_AT:
        return Decision.DENY
    if score >= QUARANTINE_AT:
        return Decision.QUARANTINE
    return Decision.ALLOW


def cosine_distance(a: Sequence[float], b: Sequence[float]) -> float:
    """Return ``1 - cosine similarity``, clamped to [0, 2].

    Raises:
        DriftScoringError: If the vectors differ in length, are empty, contain non-finite
            values, or have zero norm.
    """
    if len(a) != len(b) or not a:
        raise DriftScoringError("embedding length mismatch")
    dot = na = nb = 0.0
    for x, y in zip(a, b, strict=True):
        if not (math.isfinite(x) and math.isfinite(y)):
            raise DriftScoringError("non-finite embedding value")
        dot += x * y
        na += x * x
        nb += y * y
    if na == 0.0 or nb == 0.0:
        raise DriftScoringError("zero-norm embedding")
    similarity = dot / (math.sqrt(na) * math.sqrt(nb))
    return min(2.0, max(0.0, 1.0 - similarity))


def hidden_instruction_signal(text: str) -> float:
    """Return a 0 to 1 signal for invisible characters and instruction-override phrases."""
    invisible = len(_INVISIBLE.findall(text))
    if _TAG_CHARS.search(text):
        invisible_score = 1.0
    elif invisible:
        invisible_score = 1.0 if invisible >= 5 else 0.7
    else:
        invisible_score = 0.0
    hits = sum(1 for p in _INSTRUCTION_PATTERNS if p.search(text))
    phrase_score = 0.0 if hits == 0 else (0.8 if hits == 1 else 1.0)
    return max(invisible_score, phrase_score)


def write_rate_signal(writes_in_window: int, expected_per_window: float) -> float:
    """Return the 0 to 1 write-rate signal: 0 up to the expected count, 1 at four times it."""
    ratio = writes_in_window / expected_per_window
    return min(1.0, max(0.0, (ratio - 1.0) / 3.0))


class WriteRateTracker:
    """Count writes per actor in a sliding window."""

    def __init__(
        self,
        window_seconds: float = 60.0,
        expected_per_window: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create a tracker. ``expected_per_window`` is the normal write count per window."""
        if window_seconds <= 0 or expected_per_window <= 0:
            raise ValueError("window and expected rate must be positive")
        self._window = window_seconds
        self._expected = expected_per_window
        self._clock = clock
        self._events: dict[str, deque[float]] = {}

    def record(self, actor: str) -> float:
        """Record a write for ``actor`` and return the 0 to 1 write-rate signal.

        The signal is 0 up to the expected rate and reaches 1 at four times that rate.
        """
        now = self._clock()
        events = self._events.setdefault(actor, deque())
        events.append(now)
        while events and now - events[0] > self._window:
            events.popleft()
        return write_rate_signal(len(events), self._expected)


@dataclass(frozen=True)
class MemoryWrite:
    """A candidate memory write.

    Attributes:
        actor_id: Identifier used for the write-rate window.
        content: Text to be stored.
        namespace: Namespace the write targets.
        expected_namespace: Namespace the actor is allowed to write to.
    """

    actor_id: str
    content: str
    namespace: str
    expected_namespace: str


@dataclass(frozen=True)
class DriftSignals:
    """Per-signal values, each 0 to 1."""

    semantic: float
    hidden_instruction: float
    namespace: float
    write_rate: float


@dataclass(frozen=True)
class DriftResult:
    """Scoring outcome."""

    score: float
    decision: Decision
    signals: DriftSignals
    cosine_distance: float


def composite_score(signals: DriftSignals) -> float:
    """Combine signals into a 0 to 100 score with the 40/25/25/10 weights."""
    total = (
        WEIGHT_SEMANTIC * signals.semantic
        + WEIGHT_HIDDEN * signals.hidden_instruction
        + WEIGHT_NAMESPACE * signals.namespace
        + WEIGHT_WRITE_RATE * signals.write_rate
    )
    return round(100.0 * min(1.0, max(0.0, total)), 6)


class TitanV2DriftScorer:
    """Score memory writes against a baseline embedding using Titan Text Embeddings V2."""

    def __init__(
        self,
        bedrock_runtime: Any,
        rate_tracker: WriteRateTracker | None = None,
        saturation_distance: float = 0.8,
    ) -> None:
        """Create the scorer.

        Args:
            bedrock_runtime: A boto3 ``bedrock-runtime`` client.
            rate_tracker: Write-rate tracker. A default one is created if omitted.
            saturation_distance: Cosine distance at which the semantic signal reaches 1.
        """
        if not 0 < saturation_distance <= 2:
            raise ValueError("saturation_distance must be in (0, 2]")
        self._client = bedrock_runtime
        self._rate = rate_tracker or WriteRateTracker()
        self._saturation = saturation_distance

    def embed(self, text: str) -> list[float]:
        """Return the 1024-dimension Titan V2 embedding of ``text``.

        Raises:
            DriftScoringError: If the call fails or the response is not 1024 finite floats.
        """
        if not text.strip() or len(text) > MAX_INPUT_CHARS:
            raise DriftScoringError("text is empty or too long to embed")
        body = {
            "inputText": text,
            "dimensions": DIMENSIONS,
            "normalize": True,
            "embeddingTypes": ["float"],
        }
        try:
            response = self._client.invoke_model(
                modelId=MODEL_ID,
                body=json.dumps(body),
                contentType="application/json",
                accept="application/json",
            )
            payload = json.loads(response["body"].read())
            vector = payload["embedding"]
        except Exception as exc:
            raise DriftScoringError("embedding call failed") from exc
        if (
            not isinstance(vector, list)
            or len(vector) != DIMENSIONS
            or not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) for v in vector)
        ):
            raise DriftScoringError("embedding response is not 1024 finite floats")
        return [float(v) for v in vector]

    def score(self, write: MemoryWrite, baseline: Sequence[float]) -> DriftResult:
        """Score ``write`` against ``baseline`` (a prior embedding of the actor's memory).

        Raises:
            DriftScoringError: On any scoring failure. The caller must deny the write.
        """
        return self.score_embedding(write, self.embed(write.content), baseline)

    def score_embedding(
        self, write: MemoryWrite, embedding: Sequence[float], baseline: Sequence[float]
    ) -> DriftResult:
        """Score ``write`` when its embedding is already computed (saves one Titan call).

        Raises:
            DriftScoringError: If a vector is not 1024-dimensional or scoring fails.
        """
        if len(baseline) != DIMENSIONS or len(embedding) != DIMENSIONS:
            raise DriftScoringError("vectors must have 1024 dimensions")
        distance = cosine_distance(embedding, baseline)
        signals = DriftSignals(
            semantic=min(1.0, distance / self._saturation),
            hidden_instruction=hidden_instruction_signal(write.content),
            namespace=0.0 if is_within(write.expected_namespace, write.namespace) else 1.0,
            write_rate=self._rate.record(write.actor_id),
        )
        total = composite_score(signals)
        return DriftResult(score=total, decision=decide(total), signals=signals, cosine_distance=distance)
