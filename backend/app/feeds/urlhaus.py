from __future__ import annotations

import csv
from io import StringIO

from ..models import NormalizedIndicator
from ..services.normalization import parse_input
from .base import BaseCollector


class UrlHausCollector(BaseCollector):
    feed_key = "urlhaus"

    def parse(self, raw_text: str) -> list[NormalizedIndicator]:
        indicators: list[NormalizedIndicator] = []
        filtered_rows = [line for line in raw_text.splitlines() if line and not line.startswith("#")]
        reader = csv.DictReader(StringIO("\n".join(filtered_rows)))
        for row in reader:
            url = (row.get("url") or "").strip()
            if not url:
                continue
            parsed = parse_input(url)
            indicators.append(
                NormalizedIndicator(
                    normalized_value=parsed.normalized_input,
                    indicator_type="url",
                    raw_value=url,
                    canonical_host=parsed.hostname,
                    confidence=0.9,
                    first_seen=row.get("dateadded"),
                    last_seen=row.get("lastonline"),
                    tags=["malware", "urlhaus", row.get("threat", "").strip().lower() or "malware"],
                    metadata={
                        "url_status": row.get("url_status"),
                        "threat": row.get("threat"),
                        "host": row.get("host"),
                    },
                    external_id=row.get("id"),
                )
            )
        return indicators
