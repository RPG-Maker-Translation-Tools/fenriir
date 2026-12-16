from __future__ import annotations

from fenriir import _native
from fenriir._models import Event, Map, Page
from fenriir._native import RPG_MAP_VERSION_PACKED as VERSION_PACKED
from fenriir._native import RPG_MAP_VERSION_V35 as VERSION_V35

__all__ = ["MAGIC", "VERSION_PACKED", "VERSION_V35", "Event", "Map", "Page"]

MAGIC = _native.rpg_map_magic()
