"""Target-stack service adapters."""

from __future__ import annotations

from dataclasses import dataclass

from ..config import Settings
from ..execution import Actuator, build_actuator
from .graph import GraphStore
from .object_store import ObjectStore
from .opa import OpaUnavailable
from .queue import InvestigationQueue


@dataclass
class Services:
    settings: Settings
    graph: GraphStore
    queue: InvestigationQueue
    objects: ObjectStore
    execution: Actuator

    @classmethod
    def build(cls, settings: Settings) -> "Services":
        return cls(
            settings=settings,
            graph=GraphStore(settings),
            queue=InvestigationQueue(settings),
            objects=ObjectStore(settings),
            execution=build_actuator(settings),
        )

    def close(self) -> None:
        self.graph.close()
        self.queue.close()
        self.objects.close()


__all__ = [
    "GraphStore",
    "InvestigationQueue",
    "ObjectStore",
    "OpaUnavailable",
    "Services",
]
