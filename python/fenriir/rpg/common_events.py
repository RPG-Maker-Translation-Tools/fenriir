from __future__ import annotations

from fenriir import _native
from fenriir._models import (
    CommonEvent,
    CommonEvents,
    CommonEventTail,
    EventTail,
    EventTailLegacy,
    EventTailModern,
)
from fenriir._native import RPG_COMMON_EVENTS_VERSIONS_V35 as VERSIONS_V35

__all__ = [
    "MAGIC",
    "VERSIONS_V35",
    "CommonEvent",
    "CommonEventTail",
    "CommonEvents",
    "EventTail",
    "EventTailLegacy",
    "EventTailModern",
]

MAGIC = _native.rpg_common_events_magic()
