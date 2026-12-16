from __future__ import annotations

from fenriir._native import CRYPT_CHACHA20_KEY_SIZE as KEY_SIZE
from fenriir._native import CRYPT_CHACHA20_NONCE_SIZE as NONCE_SIZE
from fenriir._native import Cipher

__all__ = ["KEY_SIZE", "NONCE_SIZE", "Cipher"]
