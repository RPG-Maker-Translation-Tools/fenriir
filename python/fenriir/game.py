from __future__ import annotations

from fenriir._models import DecodedFile
from fenriir._native import GAME_BASIC_DATA_FOLDER as BASIC_DATA_FOLDER
from fenriir._native import GAME_DATA_FOLDER as DATA_FOLDER
from fenriir._native import GAME_GAME_EXE_NAMES as GAME_EXE_NAMES
from fenriir._native import (
    DataFiles,
    Game,
    archive_folder,
    classify,
    decode_file,
    entry_name,
    is_carrier,
    parse_common_events,
    parse_database,
    parse_game_dat,
    parse_map,
    project_index,
    project_key_for,
    project_name,
    wolfx_dictionary,
)

__all__ = [
    "BASIC_DATA_FOLDER",
    "DATA_FOLDER",
    "GAME_EXE_NAMES",
    "DataFiles",
    "DecodedFile",
    "Game",
    "archive_folder",
    "classify",
    "decode_file",
    "entry_name",
    "is_carrier",
    "parse_common_events",
    "parse_database",
    "parse_game_dat",
    "parse_map",
    "project_index",
    "project_key_for",
    "project_name",
    "wolfx_dictionary",
]
