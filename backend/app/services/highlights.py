from __future__ import annotations

from typing import Optional

from ..schemas import HighlightItem


def build_highlight(
    *,
    field: str,
    segment: str,
    reason: str,
    severity: str,
    source_text: Optional[str] = None,
) -> HighlightItem:
    start = None
    end = None
    if source_text and segment:
        index = source_text.lower().find(segment.lower())
        if index >= 0:
            start = index
            end = index + len(segment)
    return HighlightItem(
        field=field,
        segment=segment,
        reason=reason,
        severity=severity,
        start=start,
        end=end,
    )
