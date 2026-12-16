from __future__ import annotations

from fenriir._native import rpg_lz4_compress as compress
from fenriir._native import rpg_lz4_compress_bound as compress_bound

__all__ = ["compress", "compress_bound"]
