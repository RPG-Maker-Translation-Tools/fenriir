from __future__ import annotations

from fenriir._native import CRYPT_KEYSTREAM_KEY_SIZE as KEY_SIZE
from fenriir._native import CRYPT_KEYSTREAM_SALT_SIZE as SALT_SIZE
from fenriir._native import crypt_keystream_aes_key_gen as aes_key_gen
from fenriir._native import crypt_keystream_apply as apply
from fenriir._native import crypt_keystream_calc_salt as calc_salt
from fenriir._native import crypt_keystream_crypt_addresses as crypt_addresses
from fenriir._native import crypt_keystream_init_key as init_key
from fenriir._native import crypt_keystream_special_key as special_key

__all__ = [
    "KEY_SIZE",
    "SALT_SIZE",
    "SpecialKey",
    "aes_key_gen",
    "apply",
    "calc_salt",
    "crypt_addresses",
    "init_key",
    "special_key",
]

SpecialKey = bytes
