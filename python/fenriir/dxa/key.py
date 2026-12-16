from __future__ import annotations

from collections.abc import Iterable

from fenriir._native import DXA_KEY_DEFAULT_KEY_STRING as DEFAULT_KEY_STRING
from fenriir._native import DXA_KEY_KEY_BYTES_V5 as KEY_BYTES_V5
from fenriir._native import DXA_KEY_KEY_BYTES_V8 as KEY_BYTES_V8
from fenriir._native import DXA_KEY_KEY_STRING_MAX as KEY_STRING_MAX
from fenriir._native import dxa_key_apply as apply
from fenriir._native import dxa_key_crc32 as crc32
from fenriir._native import dxa_key_create_v5 as create_v5
from fenriir._native import dxa_key_create_v8 as create_v8

__all__ = [
    "DEFAULT_KEY_STRING",
    "KEY_BYTES_V5",
    "KEY_BYTES_V8",
    "KEY_STRING_MAX",
    "apply",
    "crc32",
    "crc32_of",
    "create_v5",
    "create_v8",
]


def crc32_of(values: Iterable[int]) -> int:
    return crc32(bytes(values))
