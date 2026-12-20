from __future__ import annotations

from fenriir._models import Cracked, Dictionary
from fenriir._native import WOLFX_MAGIC as MAGIC
from fenriir._native import crack
from fenriir._native import wolfx_decrypt as decrypt

__all__ = ["MAGIC", "Cracked", "Dictionary", "crack", "decrypt"]
