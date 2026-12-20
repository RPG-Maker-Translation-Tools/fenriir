"""Domain errors preserve the Rust variant in kind and its named fields as attributes."""

from pathlib import Path


class FenriirError(Exception):
    kind: str


class WolfError(FenriirError):
    """An RPG file could not be decoded, validated or encoded."""

    what: str
    offset: int
    remaining: int


class DxaError(FenriirError):
    """An archive or compressed stream is invalid."""

    what: str
    version: int


class ProError(FenriirError):
    """A Pro operation failed."""


class WolfxError(FenriirError):
    """A WOLFX operation failed."""


class GameError(FenriirError):
    """A filesystem operation failed. See path and __cause__."""

    path: Path
