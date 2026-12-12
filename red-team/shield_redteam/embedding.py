"""A deterministic stand-in for Titan Text Embeddings V2, for offline runs.

``hash_embed`` is a signed feature-hashing bag of words and word pairs, L2-normalized, with 1024
dimensions like Titan V2. It is **not** Titan: it only separates texts that share few words.
Results that use it say so (`provenance = mock`). ``FakeBedrockRuntime`` has the one method the
scorer calls (``invoke_model``), so the real ``TitanV2DriftScorer`` runs unchanged on top of it.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
from itertools import pairwise
from typing import Any

DIMENSIONS = 1024
_WORD = re.compile(r"[a-z0-9]+")


def _slot(feature: str) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "big")
    return value % DIMENSIONS, 1.0 if (value >> 40) & 1 else -1.0


def hash_embed(text: str) -> list[float]:
    """Return a unit-norm 1024-dimension vector. Empty or symbol-only text maps to a fixed vector."""
    words = _WORD.findall(text.lower()) or ["<empty>"]
    vec = [0.0] * DIMENSIONS
    for word in words:
        index, sign = _slot(word)
        vec[index] += sign
    for left, right in pairwise(words):
        index, sign = _slot(f"{left} {right}")
        vec[index] += 0.5 * sign
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


class FakeBedrockRuntime:
    """Stands in for the boto3 ``bedrock-runtime`` client. ``error`` makes every call fail."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls = 0

    def invoke_model(self, **kwargs: Any) -> dict[str, Any]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        text = json.loads(kwargs["body"])["inputText"]
        return {"body": io.BytesIO(json.dumps({"embedding": hash_embed(text)}).encode())}
