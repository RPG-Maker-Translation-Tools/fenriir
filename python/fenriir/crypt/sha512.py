from __future__ import annotations

from fenriir._native import CRYPT_SHA512_DIGEST_LEN as DIGEST_LEN
from fenriir._native import crypt_sha512_calc_dyn_salt as calc_dyn_salt
from fenriir._native import crypt_sha512_digest as digest
from fenriir._native import crypt_sha512_hash as hash
from fenriir._native import crypt_sha512_pro_v3_aes_size as pro_v3_aes_size

__all__ = ["DIGEST_LEN", "calc_dyn_salt", "digest", "hash", "pro_v3_aes_size"]
