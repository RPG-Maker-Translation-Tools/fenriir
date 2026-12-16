from __future__ import annotations

from fenriir._models import Cracked, Dictionary
from fenriir._native import WOLFX_DECRYPT_BLOB_SIZE as DECRYPT_BLOB_SIZE
from fenriir._native import WOLFX_MAGIC as MAGIC
from fenriir._native import WOLFX_STATIC_BLOB_SIZE as STATIC_BLOB_SIZE
from fenriir._native import crack
from fenriir._native import wolfx_data_offset as data_offset
from fenriir._native import wolfx_decrypt as decrypt
from fenriir._native import wolfx_decrypt_blob as decrypt_blob
from fenriir._native import wolfx_fnv1 as fnv1
from fenriir._native import wolfx_static_blob as static_blob
from fenriir._native import wolfx_validate_checksum as validate_checksum

__all__ = [
    "DECRYPT_BLOB_SIZE",
    "MAGIC",
    "STATIC_BLOB_SIZE",
    "Cracked",
    "Dictionary",
    "crack",
    "data_offset",
    "decrypt",
    "decrypt_blob",
    "fnv1",
    "static_blob",
    "validate_checksum",
]
