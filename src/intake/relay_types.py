"""An event on its way to Kafka (outbox rows)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from opentelemetry.propagate import inject


@dataclass(frozen=True)
class Outgoing:
    topic: str
    key: str
    value: dict[str, Any]
    headers: dict[str, str]

    def __post_init__(self) -> None:
        # The trace the event was written in goes with it (W3C traceparent), so whoever consumes it
        # continues that trace. The outbox keeps the headers, so it survives the relay.
        carrier: dict[str, str] = {}
        inject(carrier)
        if carrier and "traceparent" not in self.headers:
            object.__setattr__(self, "headers", {**self.headers, **carrier})


@dataclass(frozen=True)
class Queued:
    id: int
    topic: str
    key: str
    value: dict[str, Any]
    headers: dict[str, str]
