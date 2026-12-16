from __future__ import annotations

from fenriir._models import RawSave as RawSave
from fenriir._models import Save as Save
from fenriir._models import SaveGeneration as Generation
from fenriir._native import RPG_SAVE_CRYPT_HEADER_SIZE as CRYPT_HEADER_SIZE
from fenriir._native import RPG_SAVE_HIGHEST_VERSION as HIGHEST_VERSION
from fenriir._native import RPG_SAVE_LEAD_BYTE as LEAD_BYTE
from fenriir._native import RPG_SAVE_NEWER_VERSION as NEWER_VERSION

__all__ = [
    "CRYPT_HEADER_SIZE",
    "HIGHEST_VERSION",
    "LEAD_BYTE",
    "NEWER_VERSION",
    "Generation",
    "RawSave",
    "Save",
]
