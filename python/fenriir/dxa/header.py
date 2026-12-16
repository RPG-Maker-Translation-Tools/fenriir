from __future__ import annotations

from dataclasses import dataclass

from fenriir._models import FileHead, Generation, Head, Name
from fenriir._native import DXA_HEADER_ATTRIBUTE_DIRECTORY as ATTRIBUTE_DIRECTORY
from fenriir._native import DXA_HEADER_FLAG_NO_HEAD_PRESS as FLAG_NO_HEAD_PRESS
from fenriir._native import DXA_HEADER_FLAG_NO_KEY as FLAG_NO_KEY
from fenriir._native import DXA_HEADER_HUFFMAN_WHOLE_FILE as HUFFMAN_WHOLE_FILE
from fenriir._native import DXA_HEADER_MAGIC as MAGIC
from fenriir._native import DXA_HEADER_VERSION_V5 as VERSION_V5
from fenriir._native import DXA_HEADER_VERSION_V6 as VERSION_V6
from fenriir._native import DXA_HEADER_VERSION_V8 as VERSION_V8
from fenriir._native import directory_parse, directory_write, write_name
from fenriir._native import dxa_header_split_path as split_path
from fenriir._native import dxa_header_uppercase_name as uppercase_name

__all__ = [
    "ATTRIBUTE_DIRECTORY",
    "FLAG_NO_HEAD_PRESS",
    "FLAG_NO_KEY",
    "HUFFMAN_WHOLE_FILE",
    "MAGIC",
    "VERSION_V5",
    "VERSION_V6",
    "VERSION_V8",
    "Directory",
    "FileHead",
    "Generation",
    "Head",
    "Name",
    "split_path",
    "uppercase_name",
    "write_name",
]


@dataclass(slots=True)
class Directory:
    generation: Generation
    directory_address: int
    parent_directory_address: int
    file_head_num: int
    file_head_address: int

    @classmethod
    def parse(cls, table: bytes, at: int, generation: Generation) -> Directory:
        return cls(generation, *directory_parse(table, at, generation))

    def _fields(self) -> tuple[int, int, int, int]:
        return (
            self.directory_address,
            self.parent_directory_address,
            self.file_head_num,
            self.file_head_address,
        )

    def write(self, generation: Generation) -> bytes:
        return directory_write(self.generation, self._fields(), generation)[1]

    def is_root(self) -> bool:
        return self.parent_directory_address == self.generation.none()
