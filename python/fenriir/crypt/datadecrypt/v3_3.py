from __future__ import annotations

from fenriir._models import V33Crypt as Crypt
from fenriir._native import CRYPT_DATADECRYPT_V3_3_AES_DATA_OFFSET as AES_DATA_OFFSET
from fenriir._native import CRYPT_DATADECRYPT_V3_3_MAX_AES_SIZE as MAX_AES_SIZE
from fenriir._native import crypt_datadecrypt_v3_3_decrypt as decrypt
from fenriir._native import crypt_datadecrypt_v3_3_encrypt as encrypt
from fenriir._native import crypt_datadecrypt_v3_3_init as init
from fenriir._native import crypt_datadecrypt_v3_3_rng_decrypt as rng_decrypt

__all__ = [
    "AES_DATA_OFFSET",
    "MAX_AES_SIZE",
    "Crypt",
    "decrypt",
    "encrypt",
    "init",
    "rng_decrypt",
]
