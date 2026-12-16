from __future__ import annotations

from fenriir._native import CRYPT_PROTKEY_ENCRYPTED_KEY_SIZE as ENCRYPTED_KEY_SIZE
from fenriir._native import CRYPT_PROTKEY_MIN_KEY_LEN as MIN_KEY_LEN
from fenriir._native import crypt_protkey_calc_key as calc_key
from fenriir._native import crypt_protkey_find_key as find_key
from fenriir._native import crypt_protkey_validate_key as validate_key

__all__ = ["ENCRYPTED_KEY_SIZE", "MIN_KEY_LEN", "calc_key", "find_key", "validate_key"]
