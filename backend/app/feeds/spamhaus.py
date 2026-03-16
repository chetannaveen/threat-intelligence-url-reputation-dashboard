from __future__ import annotations

from ..models import NormalizedIndicator
from ..utils.url_tools import to_network_range
from .base import BaseCollector


class SpamhausDropCollector(BaseCollector):
    feed_key = "spamhaus_drop"

    def parse(self, raw_text: str) -> list[NormalizedIndicator]:
        indicators: list[NormalizedIndicator] = []
        for line in raw_text.splitlines():
            value = line.strip()
            if not value or value.startswith(";"):
                continue
            cidr = value.split(";")[0].strip()
            start, end = to_network_range(cidr)
            indicators.append(
                NormalizedIndicator(
                    normalized_value=cidr,
                    indicator_type="cidr",
                    raw_value=cidr,
                    confidence=0.92,
                    tags=["ip", "network", "spamhaus"],
                    metadata={"comment": value},
                    network_start=start,
                    network_end=end,
                )
            )
        return indicators
