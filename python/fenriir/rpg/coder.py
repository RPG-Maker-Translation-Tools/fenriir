from __future__ import annotations

from fenriir._models import (
    FileKind,
    FileType,
    Magic,
    Step,
    StepLz4,
    StepProjectXor,
    StepV2_0,
    StepV3_3,
    StepV3_5,
)
from fenriir._native import Decoded

__all__ = [
    "Decoded",
    "Encoding",
    "FileKind",
    "FileType",
    "Magic",
    "Step",
    "StepLz4",
    "StepProjectXor",
    "StepV2_0",
    "StepV3_3",
    "StepV3_5",
]

Encoding = list[Step]
