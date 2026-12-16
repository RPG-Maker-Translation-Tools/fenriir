from __future__ import annotations

from fenriir._models import FileKind
from fenriir._native import CRYPT_DATADECRYPT_V3_5_AES_DATA_OFFSET as AES_DATA_OFFSET
from fenriir._native import CRYPT_DATADECRYPT_V3_5_PRO_SPECIAL_SIZE as PRO_SPECIAL_SIZE
from fenriir._native import crypt_datadecrypt_v3_5_decrypt as decrypt
from fenriir._native import crypt_datadecrypt_v3_5_encrypt as encrypt
from fenriir._native import crypt_datadecrypt_v3_5_is_protected as is_protected
from fenriir._native import crypt_datadecrypt_v3_5_xor_pass as xor_pass

__all__ = [
    "AES_DATA_OFFSET",
    "PRO_SPECIAL_SIZE",
    "FileKind",
    "decrypt",
    "encrypt",
    "is_protected",
    "xor_pass",
]
