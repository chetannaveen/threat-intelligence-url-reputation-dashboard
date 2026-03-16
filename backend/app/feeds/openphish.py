from __future__ import annotations

from ..models import NormalizedIndicator
from ..services.normalization import parse_input
from .base import BaseCollector


class OpenPhishCollector(BaseCollector):
    feed_key = "openphish"

    def parse(self, raw_text: str) -> list[NormalizedIndicator]:
        indicators: list[NormalizedIndicator] = []
        for line in raw_text.splitlines():
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            parsed = parse_input(value)
            indicators.append(
                NormalizedIndicator(
                    normalized_value=parsed.normalized_input,
                    indicator_type="url",
                    raw_value=value,
                    canonical_host=parsed.hostname,
                    confidence=0.95,
                    tags=["phishing", "url"],
                    metadata={"source_format": "plain_text", "hostname": parsed.hostname},
                )
            )
        return indicators
