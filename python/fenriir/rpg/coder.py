from __future__ import annotations

from fenriir._models import (
    FileType,
    Magic,
    Step,
    StepLz4,
    StepProjectXor,
    StepV2_0,
    StepV3_3,
    StepV3_5,
)
from fenriir._native import Cursor, Decoded, Sink

__all__ = [
    "Cursor",
    "Decoded",
    "Encoding",
    "FileType",
    "Magic",
    "Sink",
    "Step",
    "StepLz4",
    "StepProjectXor",
    "StepV2_0",
    "StepV3_3",
    "StepV3_5",
]

Encoding = list[Step]
