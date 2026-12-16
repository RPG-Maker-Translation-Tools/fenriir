from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from fenriir._models import Text16, Text32

from ...error import WolfError
from ..coder import Cursor, Sink

__all__ = [
    "Array",
    "Block",
    "List8",
    "List16",
    "List32",
    "Scalar",
    "Text16",
    "Text32",
    "Wire",
]


class Wire(Protocol):
    def read(self, cursor: Cursor, version: int, /) -> Any: ...
    def validate(self, value: Any, version: int, /) -> None: ...
    def write(self, value: Any, sink: Sink, version: int, /) -> None: ...


def _wolf_error(message: str, kind: str = "Invalid", what: str | None = None, offset: int | None = None) -> WolfError:
    error = WolfError(message)
    error.kind = kind
    error.what = message if what is None else what
    if offset is not None:
        error.offset = offset
    return error


@dataclass(slots=True)
class Block:
    size: int

    def read(self, cursor: Cursor, version: int) -> bytes:
        return cursor.bytes(self.size)

    def validate(self, value: bytes, version: int) -> None:
        if len(value) != self.size:
            raise _wolf_error("save: a fixed-size block has the wrong length")

    def write(self, value: bytes, sink: Sink, version: int) -> None:
        self.validate(value, version)
        sink.bytes(value)


@dataclass(slots=True)
class Scalar:
    width: int
    signed: bool = False

    def read(self, cursor: Cursor, version: int) -> int:
        return int.from_bytes(cursor.bytes(self.width), "little", signed=self.signed)

    def _encode(self, value: int) -> bytes:
        try:
            return value.to_bytes(self.width, "little", signed=self.signed)
        except OverflowError as err:
            raise _wolf_error(str(err), what="integer out of range") from err

    def validate(self, value: int, version: int) -> None:
        self._encode(value)

    def write(self, value: int, sink: Sink, version: int) -> None:
        sink.bytes(self._encode(value))


U8, U16, U32, U64, I32 = Scalar(1), Scalar(2), Scalar(4), Scalar(8), Scalar(4, True)


@dataclass(slots=True)
class Array:
    item: Wire
    size: int

    def read(self, cursor: Cursor, version: int) -> list:
        return [self.item.read(cursor, version) for _ in range(self.size)]

    def validate(self, value: list, version: int) -> None:
        if len(value) != self.size:
            raise _wolf_error("save: fixed array has the wrong length")
        for element in value:
            self.item.validate(element, version)

    def write(self, value: list, sink: Sink, version: int) -> None:
        self.validate(value, version)
        for element in value:
            self.item.write(element, sink, version)


@dataclass(slots=True)
class _List:
    item: Wire
    count: Scalar

    def read(self, cursor: Cursor, version: int) -> list:
        size = self.count.read(cursor, version)
        if size < 0:
            raise _wolf_error("negative count", kind="Malformed", offset=cursor.offset)
        if size > cursor.remaining:
            raise _wolf_error("truncated list", kind="Truncated", what="list")
        return Array(self.item, size).read(cursor, version)

    def validate(self, value: list, version: int) -> None:
        self.count.validate(len(value), version)
        Array(self.item, len(value)).validate(value, version)

    def write(self, value: list, sink: Sink, version: int) -> None:
        self.validate(value, version)
        self.count.write(len(value), sink, version)
        for element in value:
            self.item.write(element, sink, version)


def List8(item: Wire) -> _List:
    return _List(item, U8)


def List16(item: Wire) -> _List:
    return _List(item, Scalar(2, True))


def List32(item: Wire) -> _List:
    return _List(item, I32)
