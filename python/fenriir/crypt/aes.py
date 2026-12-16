from __future__ import annotations

from fenriir._native import CRYPT_AES_IV_SIZE as IV_SIZE
from fenriir._native import CRYPT_AES_KEY_EXP_SIZE as KEY_EXP_SIZE
from fenriir._native import CRYPT_AES_KEY_SIZE as KEY_SIZE
from fenriir._native import CRYPT_AES_PW_SIZE as PW_SIZE
from fenriir._native import CRYPT_AES_ROUND_KEY_SIZE as ROUND_KEY_SIZE
from fenriir._native import crypt_aes_ctr_xcrypt as ctr_xcrypt
from fenriir._native import crypt_aes_init_aes128 as init_aes128
from fenriir._native import crypt_aes_key_expansion as key_expansion
from fenriir._native import crypt_aes_round_key as round_key

__all__ = [
    "IV_SIZE",
    "KEY_EXP_SIZE",
    "KEY_SIZE",
    "PW_SIZE",
    "ROUND_KEY_SIZE",
    "RoundKey",
    "ctr_xcrypt",
    "init_aes128",
    "key_expansion",
    "round_key",
]

RoundKey = bytes
