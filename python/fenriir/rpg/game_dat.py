from __future__ import annotations

from fenriir import _native
from fenriir._models import GameDat
from fenriir._native import RPG_GAME_DAT_MAGIC_STRING as MAGIC_STRING

__all__ = ["MAGIC", "MAGIC_STRING", "GameDat"]

MAGIC = _native.rpg_game_dat_magic()
