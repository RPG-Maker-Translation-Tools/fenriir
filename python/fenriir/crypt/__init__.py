from __future__ import annotations

from collections.abc import Iterable

from fenriir._native import crypt_is_v35 as is_v35

__all__ = ["KEY_CAPACITY", "KeyBuf", "is_v35"]

KEY_CAPACITY = 260


class KeyBuf(bytearray):
    """Bounded key accumulator. Pass bytes(key) to primitive operations."""

    CAPACITY = KEY_CAPACITY

    def __init__(self, source: bytes | bytearray | Iterable[int] = ()) -> None:
        super().__init__(source)
        if len(self) > self.CAPACITY:
            raise ValueError(f"key exceeds {self.CAPACITY} bytes")

    def push(self, byte: int) -> None:
        if len(self) < self.CAPACITY:
            self.append(byte)
