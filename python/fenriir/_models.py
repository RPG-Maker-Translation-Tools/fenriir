"""Editable records. Binary fields preserve the original game encoding."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import TYPE_CHECKING

from . import _native

if TYPE_CHECKING:
    from .rpg.coder import Cursor, Sink


class _OpenCode(IntEnum):
    @classmethod
    def _missing_(cls, value):
        if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(value)
        member = int.__new__(cls, value)
        member._name_ = "OTHER"
        member._value_ = value
        return member


@dataclass(slots=True)
class V33Crypt:
    key_bytes: bytes
    seed_bytes: bytes
    data_size: int


class FileKind(Enum):
    GAME_DAT = "GameDat"
    COMMON_EVENT = "CommonEvent"
    DATA_BASE = "DataBase"
    TILE_SET_DATA = "TileSetData"

    def static_salt(self) -> bytes:
        return _native.file_kind_static_salt(self)

    def magic(self) -> bytes:
        return _native.file_kind_magic(self)

    def seed_indices(self) -> list[int]:
        return _native.file_kind_seed_indices(self)


@dataclass(slots=True)
class ProKey:
    key: bytes
    pro_key: bytes | None

    @staticmethod
    def split(buf: bytes) -> ProKey:
        return _native.pro_key_split(buf)


@dataclass(slots=True)
class V2Crypt:
    key_bytes: bytes
    seed_bytes: bytes
    data_size: int


@dataclass(slots=True)
class Dir:
    name: bytes
    attributes: int
    time: list[int]
    children: list[File | Dir]


@dataclass(slots=True)
class File:
    name: bytes
    attributes: int
    time: list[int]
    data: bytes


@dataclass(slots=True)
class Options:
    press: bool
    max_press: bool
    always_huffman: bool
    huffman_encode_kb: int
    no_key: bool

    @staticmethod
    def wolf() -> Options:
        return _native.options_wolf()


@dataclass(slots=True)
class KnownKey:
    name: str
    crypt_version: int
    generation: Generation
    key: bytes


@dataclass(slots=True)
class FileHead:
    name_address: int
    attributes: int
    data_address: int
    data_size: int
    time: list[int]
    press_data_size: int | None
    huff_press_data_size: int | None

    def is_directory(self) -> bool:
        return _native.file_head_is_directory(self)

    @staticmethod
    def parse(data: bytes, at: int, head: Head) -> FileHead:
        return _native.file_head_parse(data, at, head)

    def write(self, generation: Generation, version: int) -> bytes:
        return _native.file_head_write(self, generation, version)


class Generation(Enum):
    V5 = "V5"
    V6 = "V6"
    V8 = "V8"

    def head_size(self) -> int:
        return _native.generation_head_size(self)

    def key_bytes(self) -> int:
        return _native.generation_key_bytes(self)

    def is_wide(self) -> bool:
        return _native.generation_is_wide(self)

    def none(self) -> int:
        return _native.generation_none(self)

    def directory_size(self) -> int:
        return _native.generation_directory_size(self)

    def write_head_size(self, version: int) -> int:
        return _native.generation_write_head_size(self, version)

    def file_head_size(self, version: int) -> int:
        return _native.generation_file_head_size(self, version)

    @staticmethod
    def for_version(version: int) -> Generation | None:
        return _native.generation_for_version(version)


@dataclass(slots=True)
class Head:
    version: int
    generation: Generation
    head_size: int
    data_start: int
    name_table_start: int
    file_table_start: int
    dir_table_start: int
    char_code_format: int
    flags: int
    huffman_encode_kb: int
    reserve: bytes

    def crypt_version(self) -> int:
        return _native.head_crypt_version(self)

    def no_key(self) -> bool:
        return _native.head_no_key(self)

    def no_head_press(self) -> bool:
        return _native.head_no_head_press(self)

    def xors_at_file_offset(self) -> bool:
        return _native.head_xors_at_file_offset(self)

    @staticmethod
    def parse(data: bytes) -> Head:
        return _native.head_parse(data)

    def write(self) -> bytes:
        return _native.head_write(self)


@dataclass(slots=True)
class Name:
    original: bytes
    upper: bytes

    @staticmethod
    def parse(table: bytes, at: int) -> Name:
        return _native.name_parse(table, at)


@dataclass(slots=True)
class ArchiveKey:
    version: ProVersion
    crypt_version: int
    key: bytes
    pro_key: bytes | None

    def key_buffer(self) -> bytes:
        return _native.archive_key_key_buffer(self)


class ProVersion(Enum):
    V1 = "V1"
    V2 = "V2"
    CC2 = "Cc2"
    V35 = "V35"


class Kind(Enum):
    GAME_DAT = "GameDat"
    COMMON_EVENT = "CommonEvent"
    OTHER = "Other"

    def seed_indices(self) -> list[int]:
        return _native.kind_seed_indices(self)


class FileType(Enum):
    GAME_DAT = "GameDat"
    COMMON_EVENT = "CommonEvent"
    DATA_BASE = "DataBase"
    PROJECT = "Project"
    MAP = "Map"
    TILE_SET_DATA = "TileSetData"

    def crypt_header_size(self) -> int:
        return _native.file_type_crypt_header_size(self)

    def seed_indices(self) -> list[int]:
        return _native.file_type_seed_indices(self)

    def pro_v3_kind(self) -> FileKind:
        return _native.file_type_pro_v3_kind(self)


@dataclass(slots=True)
class Magic:
    bytes: bytes
    utf8_index: int

    def encoded(self, is_utf8: bool) -> bytes:
        if not is_utf8:
            return self.bytes
        data = bytearray(self.bytes)
        if not 0 <= self.utf8_index < len(data):
            raise IndexError("utf8_index out of range")
        data[self.utf8_index] = 0x55
        return bytes(data)

    def check(self, data: bytes) -> bool | None:
        if data.startswith(self.bytes):
            return False
        return True if data.startswith(self.encoded(True)) else None


class Step:
    __slots__ = ()


@dataclass(slots=True)
class StepProjectXor(Step):
    key: int


@dataclass(slots=True)
class StepV2_0(Step):
    header: bytes
    seed_indices: list[int]


@dataclass(slots=True)
class StepV3_3(Step):
    seed_indices: list[int]


@dataclass(slots=True)
class StepV3_5(Step):
    header: bytes
    kind: FileKind


@dataclass(slots=True)
class StepLz4(Step):
    header_len: int


@dataclass(slots=True)
class Command:
    kind: CommandKind
    args: list[int]
    string_args: list[bytes]
    indent: int
    move_route: MoveRoute | None
    terminator: int
    v35_unknown: bytes

    def set_string_id(self) -> int | None:
        return _native.command_set_string_id(self)

    def set_string_value(self) -> bytes | None:
        return _native.command_set_string_value(self)

    def set_variable_id(self) -> int | None:
        return _native.command_set_variable_id(self)

    def set_variable_value(self) -> int | None:
        return _native.command_set_variable_value(self)

    def wolfx_key(self) -> tuple[bytes, bytes] | None:
        return _native.command_wolfx_key(self)

    def picture_kind(self) -> PictureKind | None:
        return _native.command_picture_kind(self)

    def pro_feature_kind(self) -> ProFeatureKind | None:
        return _native.command_pro_feature_kind(self)

    def displayed_text(self) -> list[bytes]:
        return _native.command_displayed_text(self)

    def set_displayed_text(self, texts: list[bytes]) -> None:
        return _native.command_set_displayed_text(self, texts)

    def validate(self, v35: bool) -> None:
        return _native.command_validate(self, v35)

    @staticmethod
    def parse(cursor: Cursor, v35: bool) -> Command:
        return _native.command_parse(cursor, v35)

    def dump(self, sink: Sink, v35: bool) -> None:
        return _native.command_dump(self, sink, v35)


class CommandKind(_OpenCode):
    MESSAGE = 101
    CHOICES = 102
    SET_STRING = 122
    SET_VARIABLE = 121
    STRING_CONDITION = 112
    PICTURE = 150
    MOVE = 201
    DATABASE = 250
    COMMON_EVENT_BY_NAME = 300
    PRO_FEATURE = 1000

    def label(self) -> str:
        return _native.command_kind_label(self)


@dataclass(slots=True)
class MoveRoute:
    unknown: bytes
    flags: int
    route: list[RouteCommand]


class PictureKind(_OpenCode):
    FILE = 0
    FILE_STRING = 1
    TEXT = 2
    WINDOW_FILE = 3
    WINDOW_STRING = 4


class ProFeatureKind(_OpenCode):
    SCREENSHOT_JPG = 0
    CREATE_FOLDER = 1
    FILE_COPY = 2
    FILE_DELETE = 3
    SCREENSHOT_PNG = 4
    STOP_PROCESSING = 5
    GAME_RESTART = 6
    SET_WOLFX_KEY = 7
    UNSET_WOLFX_KEY = 8
    VIBRATE_GAMEPAD = 9


@dataclass(slots=True)
class RouteCommand:
    id: int
    args: list[int]

    @staticmethod
    def parse(cursor: Cursor) -> RouteCommand:
        return _native.route_command_parse(cursor)

    def dump(self, sink: Sink) -> None:
        return _native.route_command_dump(self, sink)


@dataclass(slots=True)
class CommonEvent:
    id: int
    unknown1: int
    unknown2: bytes
    name: bytes
    commands: list[Command]
    unknown11: bytes
    description: bytes
    unknown3: list[bytes]
    unknown4: bytes
    unknown5: list[list[bytes]]
    unknown6: list[list[int]]
    tail: EventTail

    def fix_pro35_description(self) -> None:
        return _native.common_event_fix_pro35_description(self)

    @staticmethod
    def parse(cursor: Cursor, v35: bool, legacy: bool) -> CommonEvent:
        return _native.common_event_parse(cursor, v35, legacy)

    def dump(self, sink: Sink, v35: bool) -> None:
        return _native.common_event_dump(self, sink, v35)


@dataclass(slots=True)
class CommonEventTail:
    unknown10: bytes
    unknown12: int


@dataclass(slots=True)
class CommonEvents:
    is_utf8: bool
    legacy: bool
    version: int
    events: list[CommonEvent]
    terminator: int

    def validate(self) -> None:
        return _native.common_events_validate(self)

    def dump(self) -> bytes:
        return _native.common_events_dump(self)

    def fix_pro35_descriptions(self) -> None:
        for item in self.events:
            item.fix_pro35_description()

    @staticmethod
    def parse(cursor: Cursor) -> CommonEvents:
        return _native.common_events_parse(cursor)

    def write(self, sink: Sink) -> None:
        return _native.common_events_write(self, sink)


class EventTail:
    __slots__ = ()


@dataclass(slots=True)
class EventTailModern(EventTail):
    unknown7: bytes
    unknown8: list[bytes]
    unknown9: bytes
    extra: CommonEventTail | None


@dataclass(slots=True)
class EventTailLegacy(EventTail):
    unknown7: list[int]


@dataclass(slots=True)
class Database:
    is_utf8: bool
    version: int
    types: list[Type]

    def validate(self) -> None:
        return _native.database_validate(self)

    def dump_dat(self, was_encrypted: bool) -> bytes:
        return _native.database_dump_dat(self, was_encrypted)

    def dump_project(self) -> bytes:
        return _native.database_dump_project(self)

    def fix_pro35_descriptions(self) -> None:
        for item in self.types:
            item.fix_pro35_description()

    @staticmethod
    def parse(cursor: Cursor, project: Cursor, was_encrypted: bool) -> Database:
        return _native.database_parse(cursor, project, was_encrypted)


@dataclass(slots=True)
class Field:
    name: bytes
    kind: int
    unknown1: bytes
    string_args: list[bytes]
    args: list[int]
    default_value: int
    index_info: int

    def slot(self) -> tuple[str, int] | None:
        return _native.field_slot(self)

    def is_string(self) -> bool:
        return _native.field_is_string(self)


@dataclass(slots=True)
class Row:
    name: bytes
    int_values: list[int]
    string_values: list[bytes]

    def get(self, field: Field) -> bytes | int | None:
        return _native.row_get(self, field)


@dataclass(slots=True)
class Type:
    name: bytes
    description: bytes
    fields: list[Field]
    rows: list[Row]
    trailing_row_names: list[bytes]
    field_type_list_size: int
    unknown1: int
    unknown2: bytes | None
    fields_size: int
    extra_index_info: list[int]

    def fix_pro35_description(self) -> None:
        return _native.type_fix_pro35_description(self)


@dataclass(slots=True)
class GameDat:
    is_utf8: bool
    unknown1: bytes
    string_count: int
    title: bytes
    magic_string: bytes
    decrypt_key: bytes
    font: bytes
    sub_fonts: list[bytes]
    default_pc_graphic: bytes
    title_plus: bytes | None
    road_img: bytes | None
    gauge_img: bytes | None
    start_up_msg: bytes | None
    title_msg: bytes | None
    unknown_string14: bytes | None
    file_size: int
    unknown_size: int
    unknown_word_data: bytes
    int_offset1: int
    int_offset2: int
    unknown2: bytes
    parsed_len: int

    def validate(self) -> None:
        return _native.game_dat_validate(self)

    def dump(self, was_encrypted: bool) -> bytes:
        return _native.game_dat_dump(self, was_encrypted)

    def fix_up(self, was_encrypted: bool) -> None:
        return _native.game_dat_fix_up(self, was_encrypted)

    @staticmethod
    def parse(cursor: Cursor, was_encrypted: bool) -> GameDat:
        return _native.game_dat_parse(cursor, was_encrypted)


@dataclass(slots=True)
class Event:
    id: int
    name: bytes
    x: int
    y: int
    pages: list[Page]

    @staticmethod
    def parse(cursor: Cursor, v35: bool) -> Event:
        return _native.event_parse(cursor, v35)

    def dump(self, sink: Sink, v35: bool) -> None:
        return _native.event_dump(self, sink, v35)


@dataclass(slots=True)
class Map:
    is_utf8: bool
    legacy: bool
    version: int
    unknown2: int
    unknown3: bytes
    tileset_id: int
    width: int
    height: int
    unknown4: int | None
    layers: int
    tiles: bytes
    events: list[Event]

    def validate(self) -> None:
        return _native.map_validate(self)

    def dump(self) -> bytes:
        return _native.map_dump(self)

    @staticmethod
    def parse(cursor: Cursor) -> Map:
        return _native.map_parse(cursor)

    def write(self, sink: Sink) -> None:
        return _native.map_write(self, sink)


@dataclass(slots=True)
class Page:
    unknown1: int
    graphic_name: bytes
    graphic_direction: int
    graphic_frame: int
    graphic_opacity: int
    graphic_render_mode: int
    conditions: bytes
    movement: bytes
    flags: int
    route_flags: int
    route: list[RouteCommand]
    commands: list[Command]
    features: int
    shadow_graphic_num: int
    collision_width: int
    collision_height: int
    page_transfer: int | None

    @staticmethod
    def parse(cursor: Cursor, v35: bool) -> Page:
        return _native.page_parse(cursor, v35)

    def dump(self, sink: Sink, v35: bool) -> None:
        return _native.page_dump(self, sink, v35)


class SaveGeneration(Enum):
    SEEDED = "Seeded"
    COMPRESSED = "Compressed"


@dataclass(slots=True)
class RawSave:
    header: bytes
    payload: bytes
    generation: SaveGeneration

    def is_utf8(self) -> bool:
        return _native.raw_save_is_utf8(self)

    @staticmethod
    def parse(data: bytes) -> RawSave:
        return _native.raw_save_parse(data)

    def dump(self) -> bytes:
        return _native.raw_save_dump(self)


@dataclass(slots=True)
class Save:
    header: bytes
    generation: SaveGeneration
    name: Text16
    version: int
    part1: Part1
    part2: Part2
    part3: Part3
    part4: Part4
    part5: Part5
    variables: VariableDatabase
    part7: Part7

    def is_utf8(self) -> bool:
        return _native.save_is_utf8(self)

    def validate(self) -> None:
        return _native.save_validate(self)

    def dump(self) -> bytes:
        return _native.save_dump(self)

    @staticmethod
    def parse(data: bytes) -> Save:
        return _native.save_parse(data)

    def to_raw(self) -> RawSave:
        return _native.save_to_raw(self)

    @staticmethod
    def from_raw(raw: RawSave) -> Save:
        return _native.save_from_raw(raw)


@dataclass(slots=True)
class Grid:
    rows: int
    cols: int
    cells: list[int] | None

    @staticmethod
    def read(cursor: Cursor, version: int) -> Grid:
        return _native.grid_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.grid_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.grid_write(self, sink, version)


@dataclass(slots=True)
class Part1:
    v1: int
    v2: int
    v3: int
    grid: Grid
    name: Text32
    texts: VersionedTexts
    values: list[int]
    values_old: bytes
    entries: list[Part1Entry]
    v9_19: list[int]
    values2: list[int]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part1:
        return _native.part1_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part1_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part1_write(self, sink, version)


@dataclass(slots=True)
class Part1Block:
    v1_6: bytes
    runs: list[Part1Run]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part1Block:
        return _native.part1_block_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part1_block_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part1_block_write(self, sink, version)


@dataclass(slots=True)
class Part1Entry:
    v1_4: list[int]
    v5: int
    v6: int
    name: Text16
    v7_10: list[int]
    v11: int
    v12: int
    block1: Part1Block
    block2: Part1Block
    v13_18: list[int]
    v19_21: bytes
    values: list[int]
    v23_24: bytes
    v25_28: list[int]
    v29: int
    v30_32: list[int]
    texts: list[Text16]
    v34: int
    v35: int
    v36: int
    v37: int
    v38: int
    v39: int

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part1Entry:
        return _native.part1_entry_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part1_entry_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part1_entry_write(self, sink, version)


@dataclass(slots=True)
class Part1Run:
    v1: int
    values: list[int]
    flags: bytes

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part1Run:
        return _native.part1_run_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part1_run_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part1_run_write(self, sink, version)


@dataclass(slots=True)
class Part2:
    v1: int
    v2: int
    v3_21: list[int]
    v22_24: list[int]
    v25: int
    v26_28: list[int]
    v29_37: list[int]
    v38: int
    v39: int
    v40_41: list[int]
    v42_45: list[int]
    v46_48: list[int]
    v49: int
    v50: int
    v51: int
    v52_53: list[int]
    v54_55: list[int]
    v56: int
    texts1: list[Text32]
    values1: list[int]
    v59_63: list[int]
    v64_69: list[int]
    v70: int
    text1: Text16
    text2: Text16
    v71: int
    v72_74: list[int]
    text3: Text16
    v75_77: list[int]
    text4: Text16
    v78_80: list[int]
    text5: Text16
    text6: Text16
    v81: int
    v82: int
    text7: Text16
    text8: Text16
    text9: Text16
    v83: int
    v84: int
    v85: int
    v86: int
    v87: int
    v88_89: list[int]
    v90: int
    v91: int
    v92_95: list[int]
    v96: int
    v97: int
    v98_101: list[int]
    values2: list[int]
    v102_105: list[int]
    text10: Text32
    texts2: list[Text32]
    v107_120: bytes
    table: bytes
    v121_122: bytes
    v123: int
    v124_127: bytes

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part2:
        return _native.part2_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part2_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part2_write(self, sink, version)


@dataclass(slots=True)
class Part3:
    v1: int
    groups: list[list[list[int]]]
    lists: list[list[int]]
    texts_old: list[Text16]
    texts: list[Text32]
    rows: list[list[int]]
    names_old: list[list[Text16]]
    names: list[list[Text32]]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part3:
        return _native.part3_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part3_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part3_write(self, sink, version)


@dataclass(slots=True)
class Part4:
    first: Part1Entry
    entries: list[Part1Entry]
    v2: int
    v3: int
    values: list[int]
    wide: list[int]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part4:
        return _native.part4_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part4_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part4_write(self, sink, version)


@dataclass(slots=True)
class Part5:
    flags: int
    items: list[Part5Item]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part5:
        return _native.part5_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part5_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part5_write(self, sink, version)


@dataclass(slots=True)
class Part5Item:
    v1: int
    v2: int
    v3: int
    v4: int
    v5: int
    v6: int
    name: Text16
    v7_18: list[int]
    pairs: list[int]
    v19_36: list[int]
    v37: int
    v38_39: bytes
    quad1: list[int]
    quad2: list[int]
    v40_43: list[int]
    v44_48: list[int]
    v49_54: list[int]
    v55_60: list[int]
    v61_63: list[int]
    v64_69: list[int]
    v70_84: list[int]
    v85_89: list[int]
    lists: list[list[int]]
    v91_97: list[int]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part5Item:
        return _native.part5_item_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part5_item_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part5_item_write(self, sink, version)


@dataclass(slots=True)
class Part7:
    flag: int
    items: list[Part7Item]

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part7:
        return _native.part7_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part7_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part7_write(self, sink, version)


class Part7Item:
    __slots__ = ()

    @staticmethod
    def read(cursor: Cursor, version: int) -> Part7Item:
        return _native.part7_item_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.part7_item_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.part7_item_write(self, sink, version)


@dataclass(slots=True)
class Part7ItemSmall(Part7Item):
    tag: int
    value: int


@dataclass(slots=True)
class Part7ItemLarge(Part7Item):
    tag: int
    value: int


@dataclass(slots=True)
class VersionedTexts:
    raw: list[Text32]

    @staticmethod
    def read(cursor: Cursor, version: int) -> VersionedTexts:
        return _native.versioned_texts_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.versioned_texts_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.versioned_texts_write(self, sink, version)


@dataclass(slots=True)
class VariableRow:
    numbers: list[int]
    strings: list[Text32]


@dataclass(slots=True)
class VariableDatabase:
    v1: int
    types: list[VariableType]

    @staticmethod
    def read(cursor: Cursor, version: int) -> VariableDatabase:
        return _native.variable_database_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.variable_database_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.variable_database_write(self, sink, version)


@dataclass(slots=True)
class VariableType:
    marker: int
    data_id: int
    kinds: list[int]
    rows: list[VariableRow]

    def values(self, row: int) -> list[tuple[int, int | Text32]]:
        return _native.variable_type_values(self, row)

    @staticmethod
    def read(cursor: Cursor, version: int) -> VariableType:
        return _native.variable_type_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.variable_type_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.variable_type_write(self, sink, version)


@dataclass(slots=True)
class Text16:
    raw: bytes = b""

    @staticmethod
    def read(cursor: Cursor, version: int) -> Text16:
        return _native.text16_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.text16_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.text16_write(self, sink, version)

    @property
    def text(self) -> bytes:
        return self.raw.removesuffix(b"\x00")

    @text.setter
    def text(self, value: bytes) -> None:
        self.raw = value + b"\x00"


@dataclass(slots=True)
class Text32:
    raw: bytes = b""

    @staticmethod
    def read(cursor: Cursor, version: int) -> Text32:
        return _native.text32_read(cursor, version)

    def validate(self, version: int) -> None:
        return _native.text32_validate(self, version)

    def write(self, sink: Sink, version: int) -> None:
        return _native.text32_write(self, sink, version)

    @property
    def text(self) -> bytes:
        return self.raw.removesuffix(b"\x00")

    @text.setter
    def text(self, value: bytes) -> None:
        self.raw = value + b"\x00"


@dataclass(slots=True)
class Cracked:
    data: bytes
    data_offset: int
    key: bytes
    magic_str: bytes
    magic_int: int

    def payload(self) -> bytes:
        return _native.cracked_payload(self)


@dataclass(slots=True)
class Dictionary:
    keys: set[bytes] = field(default_factory=lambda: {b""})
    string_values: dict[int, set[bytes]] = field(default_factory=dict)
    int_values: dict[int, set[int]] = field(default_factory=dict)

    def harvest(self, commands: list[Command]) -> None:
        return _native.dictionary_harvest(self, commands)


@dataclass(slots=True)
class DecodedFile:
    name: str
    file_type: FileType
    decoded: _native.Decoded
    raw: bytes
