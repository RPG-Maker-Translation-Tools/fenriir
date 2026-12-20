from __future__ import annotations

from fenriir._models import KnownKey
from fenriir._native import DXA_DETECT_ARCHIVE_EXTENSIONS as ARCHIVE_EXTENSIONS
from fenriir._native import DXA_DETECT_CC2_PRO_VERSION as CC2_PRO_VERSION
from fenriir._native import DXA_DETECT_PRO_CRYPT_VERSION as PRO_CRYPT_VERSION
from fenriir._native import crypt_version, detect, key_for, known_keys

from .header import Generation

__all__ = [
    "ARCHIVE_EXTENSIONS",
    "CC2_PRO_VERSION",
    "KNOWN_KEYS",
    "PRO_CRYPT_VERSION",
    "Detected",
    "Generation",
    "KnownKey",
    "crypt_version",
    "detect",
    "key_for",
]

KNOWN_KEYS = tuple(known_keys())

Detected = KnownKey | bytes | int
