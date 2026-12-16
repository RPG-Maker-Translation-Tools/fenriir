from __future__ import annotations

from dataclasses import dataclass, field

from fenriir import _native

from .coder import Decoded, Step


@dataclass(slots=True)
class DataFile:
    payload: bytes
    encoding: list[Step] = field(default_factory=list)
    prefix: bytes = b""

    @classmethod
    def from_decoded(cls, decoded: Decoded) -> DataFile:
        return cls(decoded.bytes, decoded.encoding, decoded.prefix)

    def finish(self) -> bytes:
        return _native.encode(self.payload, self.prefix, self.encoding)
