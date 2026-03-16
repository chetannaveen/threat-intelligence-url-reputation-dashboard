from __future__ import annotations

from abc import ABC, abstractmethod
from urllib.request import Request, urlopen

from ..config import FEED_DEFINITIONS
from ..models import NormalizedIndicator


class BaseCollector(ABC):
    feed_key: str

    @property
    def feed_url(self) -> str:
        return FEED_DEFINITIONS[self.feed_key]["url"]

    def fetch(self) -> str:
        request = Request(self.feed_url, headers={"User-Agent": "ThreatIntelReputationDashboard/1.0"})
        with urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", errors="replace")

    @abstractmethod
    def parse(self, raw_text: str) -> list[NormalizedIndicator]:
        raise NotImplementedError
