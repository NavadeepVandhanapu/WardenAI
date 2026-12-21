from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Decision = Literal["allow", "flag", "block"]


@dataclass
class Verdict:
    decision: Decision
    layer: str
    reason: str
    score: float = 0.0
    span: str | None = None
