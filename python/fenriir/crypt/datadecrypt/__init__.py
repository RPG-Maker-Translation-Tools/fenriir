from __future__ import annotations

from fenriir._native import CRYPT_DATADECRYPT_CRYPT_HEADER_SIZE as CRYPT_HEADER_SIZE
from fenriir._native import CRYPT_DATADECRYPT_DEFAULT_SEEDS as DEFAULT_SEEDS
from fenriir._native import CRYPT_DATADECRYPT_GAME_DAT_SEEDS as GAME_DAT_SEEDS

__all__ = ["CRYPT_HEADER_SIZE", "DEFAULT_SEEDS", "GAME_DAT_SEEDS", "SeedIndices"]

SeedIndices = list[int]
