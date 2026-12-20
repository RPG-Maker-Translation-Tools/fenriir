from __future__ import annotations

from fenriir._models import RawSave as RawSave
from fenriir._models import Save as Save
from fenriir._models import SaveGeneration as Generation
from fenriir._models import Text16 as Text16
from fenriir._models import Text32 as Text32
from fenriir._native import RPG_SAVE_HIGHEST_VERSION as HIGHEST_VERSION
from fenriir._native import RPG_SAVE_NEWER_VERSION as NEWER_VERSION

__all__ = [
    "HIGHEST_VERSION",
    "NEWER_VERSION",
    "Generation",
    "RawSave",
    "Save",
    "Text16",
    "Text32",
]
