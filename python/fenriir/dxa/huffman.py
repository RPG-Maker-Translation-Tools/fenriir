from __future__ import annotations

from fenriir._native import dxa_huffman_decode as decode
from fenriir._native import dxa_huffman_decoded_size as decoded_size
from fenriir._native import dxa_huffman_encode as encode

__all__ = ["decode", "decoded_size", "encode"]
