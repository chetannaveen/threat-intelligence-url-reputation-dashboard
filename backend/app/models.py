from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class NormalizedIndicator:
    normalized_value: str
    indicator_type: str
    raw_value: str
    canonical_host: Optional[str] = None
    confidence: float = 0.5
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    network_start: Optional[int] = None
    network_end: Optional[int] = None
    external_id: Optional[str] = None


@dataclass
class FeedRunSummary:
    processed: int = 0
    inserted: int = 0
    updated: int = 0
