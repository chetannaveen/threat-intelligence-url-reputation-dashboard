from __future__ import annotations

import csv
from io import StringIO

from ..models import NormalizedIndicator
from ..utils.url_tools import ip_to_int
from .base import BaseCollector


class FeodoTrackerCollector(BaseCollector):
    feed_key = "feodo_tracker"

    def parse(self, raw_text: str) -> list[NormalizedIndicator]:
        indicators: list[NormalizedIndicator] = []
        filtered_rows = [line for line in raw_text.splitlines() if line and not line.startswith("#")]
        reader = csv.DictReader(StringIO("\n".join(filtered_rows)))
        for row in reader:
            ip_value = (row.get("dst_ip") or row.get("ip_address") or "").strip()
            if not ip_value:
                continue
            indicators.append(
                NormalizedIndicator(
                    normalized_value=ip_value,
                    indicator_type="ip",
                    raw_value=ip_value,
                    confidence=0.9,
                    first_seen=row.get("first_seen_utc") or row.get("firstseen"),
                    last_seen=row.get("last_online"),
                    tags=["ip", "c2", "feodo"],
                    metadata={
                        "malware": row.get("malware"),
                        "status": row.get("status"),
                        "port": row.get("dst_port"),
                    },
                    network_start=ip_to_int(ip_value),
                    network_end=ip_to_int(ip_value),
                )
            )
        return indicators
