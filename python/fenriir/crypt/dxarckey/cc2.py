from __future__ import annotations

from fenriir._native import crypt_dxarckey_cc2_calc_dyn as calc_dyn
from fenriir._native import crypt_dxarckey_cc2_calc_key as calc_key

__all__ = ["CHACHA_KEY", "CHACHA_NONCE", "calc_dyn", "calc_key"]

CHACHA_KEY = slice(0, 32)

CHACHA_NONCE = slice(34, 46)
