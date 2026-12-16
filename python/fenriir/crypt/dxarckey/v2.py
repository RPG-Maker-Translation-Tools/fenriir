from __future__ import annotations

from fenriir._models import V2Crypt as Crypt
from fenriir._native import CRYPT_DXARCKEY_V2_AES_DATA_OFFSET as AES_DATA_OFFSET
from fenriir._native import CRYPT_DXARCKEY_V2_HEADER_SIZE as HEADER_SIZE
from fenriir._native import crypt_dxarckey_v2_calc_key as calc_key
from fenriir._native import crypt_dxarckey_v2_decrypt as decrypt
from fenriir._native import crypt_dxarckey_v2_init as init

__all__ = ["AES_DATA_OFFSET", "HEADER_SIZE", "Crypt", "calc_key", "decrypt", "init"]
