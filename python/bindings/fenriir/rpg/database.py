from __future__ import annotations

from fenriir import _native
from fenriir._models import Database, Field, Row, Type

__all__ = ["MAGIC", "Database", "Field", "Row", "Type"]

MAGIC = _native.rpg_database_magic()
