import gc
import importlib
import json
import pkgutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import fenriir
from fenriir import (
    Archive,
    Builder,
    DataFiles,
    Decoded,
    FileType,
    Game,
    Generation,
    game,
    pro,
    rng,
    wolfx,
)
from fenriir.crypt import KeyBuf, aes, customrng, dxarckey, sha512
from fenriir.crypt.chacha20 import Cipher
from fenriir.crypt.datadecrypt import DEFAULT_SEEDS, GAME_DAT_SEEDS, v2_0, v3_3, v3_5
from fenriir.dxa import builder as dxa_builder, detect, header, huffman, key, lzss
from fenriir.error import DxaError, GameError, ProError, WolfError, WolfxError
from fenriir.pro import unprotect
from fenriir.rpg import Cursor, DataFile, Sink, from_json, to_json
from fenriir.rpg.command import (
    Command,
    CommandKind,
    PictureKind,
    ProFeatureKind,
    command_info,
)
from fenriir.rpg.save import RawSave, Save
from fenriir.rpg.save.wire import List16, Text16

SEEDS = Path(__file__).resolve().parents[2] / "fuzz" / "seeds"


def seed(name):
    return (SEEDS / name).read_bytes()


class TestBindings(unittest.TestCase):
    def test_imports(self):
        for module in pkgutil.walk_packages(fenriir.__path__, "fenriir."):
            importlib.import_module(module.name)
        self.assertTrue(Path(fenriir.__file__).with_name("py.typed").exists())

    def test_archive(self):
        for generation in Generation:
            builder = Builder(generation)
            builder.insert(b"dir/file", b"hello")
            builder.set_meta(b"dir/file", 32, [0, 1, 2**63 + 1])
            raw = builder.finish()
            with self.assertRaises(RuntimeError):
                builder.finish()
            archive = Archive.open(raw, b"")
            (entry,) = archive.entries
            self.assertEqual(archive.generation, generation)
            self.assertEqual(archive.read(entry), b"hello")
            self.assertEqual(entry.head.time[2], 2**63 + 1)
            other = Archive.open(raw, b"")
            with self.assertRaises(ValueError):
                other.read(entry)
            builder = archive.rebuild()
            tree = builder.root
            tree.children[0].children[0].name = b"renamed"
            builder.root = tree
            self.assertTrue(builder.replace(b"dir/renamed", b"edited"))
            updated = Archive.open(builder.finish(), b"")
            self.assertEqual(updated.read(updated.entries[0]), b"edited")
            del archive
            gc.collect()
            self.assertEqual(entry.size, 5)

    def test_header(self):
        data = header.write_name(b"abc", b"ABC")
        self.assertEqual(header.Name.parse(data, 0).original, b"abc")
        for gen in Generation:
            directory = header.Directory(gen, 0, gen.none(), 2, 4)
            self.assertTrue(directory.is_root())
            self.assertEqual(
                header.Directory.parse(directory.write(gen), 0, gen), directory
            )
            self.assertFalse(header.Directory(gen, 0, 0, 2, 4).is_root())

    def test_game(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Game.exe").touch()
            builder = Builder(Generation.V8)
            builder.key(detect.KNOWN_KEYS[-1].key)
            builder.insert(b"BasicData/Game.dat", seed("Game.dat"))
            (root / "Data.wolf").write_bytes(builder.finish())
            opened = Game.open(root)
            self.assertTrue(opened.has_executable)
            self.assertEqual(opened.root, root)
            files = DataFiles.load(opened)
            (item,) = files.decode_all()
            self.assertEqual(item.raw, seed("Game.dat"))
            self.assertEqual(game.decode_file(files.raw, 0).bytes, item.decoded.bytes)
            self.assertEqual(
                game.parse_game_dat(item.name, item.decoded), item.decoded.parse()
            )
            self.assertEqual(game.wolfx_dictionary([item]).keys, {b""})
            opened.extract_all(root / "out")
            self.assertEqual(
                next((root / "out").rglob("Game.dat")).read_bytes(), item.raw
            )

    def test_examples(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Game.exe").touch()
            builder = Builder(Generation.V8)
            builder.key(detect.KNOWN_KEYS[-1].key)
            builder.insert(b"MapData/Map001.mps", seed("map.mps"))
            builder.insert(b"BasicData/Game.dat", seed("Game.dat"))
            # Match the event variables and key used by the x.wolfx fixture.
            decoded = Decoded.load(seed("CommonEvent.dat"), FileType.COMMON_EVENT)
            common = decoded.parse()
            common.events[0].commands.extend([
                Command(CommandKind.SET_STRING, [5], [b"magic_word"], 0, None, 0, b""),
                Command(CommandKind.SET_VARIABLE, [7, 4242], [], 0, None, 0, b""),
                Command(CommandKind.PRO_FEATURE, [7], [b"Picture", b"my_wolfx_key"], 0, None, 0, b""),
            ])
            builder.insert(b"BasicData/CommonEvent.dat", decoded.encode(common.dump()))
            source = root / "Data.wolf"
            source.write_bytes(builder.finish())

            def run(name, *args):
                subprocess.run([sys.executable, examples / f"{name}.py", *args], check=True)

            run("primitives")
            run("fixture_check", root)
            run("inspect_game", root)
            run("dump_text", root)
            run("wolfx", root, SEEDS / "x.wolfx", root / "asset")
            self.assertEqual((root / "asset").read_bytes(), bytes((i * 17 + 3) % 256 for i in range(64)))
            run("save", SEEDS / "SaveData01.sav", "--payload", root / "payload")
            run("unpack", root, root / "files")
            run("to_json", source, root / "manifest.json")
            self.assertEqual(json.loads((root / "manifest.json").read_bytes())["entryCount"], 3)
            run("edit_title", SEEDS / "Game.dat", root / "edited.dat", "Test")
            run("repack", source, root / "repacked.wolf", "BasicData/Game.dat", root / "edited.dat")
            run("basic", source, root / "edited.wolf")
            archive = Archive.open((root / "edited.wolf").read_bytes())
            entry = next(item for item in archive.entries if item.path.endswith(b".mps"))
            world = Decoded.load(archive.read(entry), FileType.MAP).parse()
            self.assertEqual(world.events[0].name, b"Opening")

            # A v1 carrier with a deterministic body, as in tests/pro.rs.
            carrier = bytearray(range(256)) * 96
            carrier[0], carrier[19] = 0xA0, 17
            (root / "Game.wolf").write_bytes(carrier)
            _, key = pro.dxarc_key(bytes(carrier))
            builder = Builder(Generation.V8)
            builder.key(key.key_buffer())
            builder.insert(b"note", b"test")
            (root / "BasicData.wolf").write_bytes(builder.finish())
            run("pro", root / "Game.wolf", root / "BasicData.wolf")

    def test_models(self):
        for filename, kind in (
            ("map.mps", FileType.MAP),
            ("CommonEvent.dat", FileType.COMMON_EVENT),
            ("Game.dat", FileType.GAME_DAT),
        ):
            original = seed(filename)
            decoded = Decoded.load(original, kind)
            model = decoded.parse()
            self.assertEqual(from_json(type(model), to_json(model)), model)
            self.assertEqual(DataFile.from_decoded(decoded).finish(), original)
            if kind is FileType.GAME_DAT:
                self.assertEqual(
                    decoded.encode(model.dump(decoded.was_encrypted)), original
                )
                model.title = b"a longer title"
                model.fix_up(decoded.was_encrypted)
                changed = model.dump(decoded.was_encrypted)
            else:
                self.assertEqual(decoded.encode(model.dump()), original)
                model.events[0].name = b"\xff\x81"
                changed = model.dump()
            self.assertEqual(Decoded.load(decoded.encode(changed), kind).parse(), model)

    def test_database(self):
        pair = seed("database.pair")
        size = int.from_bytes(pair[-2:], "little")
        data = Decoded.load(pair[:size], FileType.DATA_BASE)
        project = Decoded.load(pair[size:-2], FileType.PROJECT, data.proj_key)
        model = data.parse(project)
        self.assertEqual(model.dump_dat(data.was_encrypted), data.bytes)
        self.assertEqual(model.dump_project(), project.bytes)
        self.assertEqual(
            type(model).parse(data.cursor(), project.cursor(), data.was_encrypted),
            model,
        )
        for db_type in model.types:
            for field in db_type.fields:
                for row in db_type.rows:
                    row.get(field)

    def test_save(self):
        original = seed("SaveData01.sav")
        raw = RawSave.parse(original)
        save = Save.from_raw(raw)
        if save.variables.types:
            save.variables.types[0].values(0)
        self.assertEqual(save.dump(), original)
        self.assertEqual(save.to_raw(), raw)
        self.assertEqual(from_json(Save, to_json(save)), save)
        self.assertEqual(from_json(RawSave, to_json(raw)), raw)
        from fenriir.rpg.common_events import EventTailLegacy, EventTailModern
        from fenriir.rpg.save.parts import Part7ItemLarge, Part7ItemSmall

        for item in (
            EventTailModern(bytes(29), [b"a"] * 100, b"\x02", None),
            EventTailLegacy([1, 2]),
            Part7ItemSmall(3, 4),
            Part7ItemLarge(5, 6),
        ):
            self.assertEqual(from_json(type(item), to_json(item)), item)
        with self.assertRaises(ValueError):
            from_json(EventTailModern, to_json(EventTailLegacy([1])))
        with self.assertRaises(ValueError):
            from_json(Part7ItemSmall, to_json(Part7ItemLarge(1, 2)))
        raw_ba = RawSave(bytearray(raw.header), bytearray(raw.payload), raw.generation)
        self.assertEqual(raw_ba.dump(), original)
        save.name.text = b"\xffABC"
        self.assertEqual(Save.parse(save.dump()).name.raw, b"\xffABC\0")
        save.header = b"x"
        with self.assertRaises(ValueError):
            save.dump()

    def test_wire(self):
        from fenriir.rpg.map import MAGIC

        sink = Sink(True)
        sink.write_magic(MAGIC)
        sink.u64(2**64 - 1)
        items = [Text16(b"abc\0"), Text16(b"\xff")]
        List16(Text16).write(items, sink, 0)
        cur = Cursor(bytes(sink), False)
        self.assertTrue(cur.has_magic(MAGIC))
        cur.verify_magic(MAGIC)
        self.assertTrue(cur.is_utf8)
        self.assertEqual(cur.u64(), 2**64 - 1)
        self.assertEqual(List16(Text16).read(cur, 0), items)
        self.assertTrue(cur.is_empty())
        with self.assertRaises(WolfError) as error:
            cur.u8()
        self.assertEqual(error.exception.kind, "Truncated")
        from fenriir.rpg.save.wire import Array, Block, Scalar

        for bad in (
            lambda: Block(4).validate(b"x", 0),
            lambda: Array(Scalar(1), 2).validate([1], 0),
            lambda: Scalar(1).validate(256, 0),
            lambda: Scalar(1).write(256, Sink(False), 0),
        ):
            with self.assertRaises(WolfError) as err:
                bad()
            self.assertEqual(err.exception.kind, "Invalid")
        with self.assertRaises(IndexError):
            type(MAGIC)(b"abc", -1).encoded(True)

    def test_command(self):
        cmd = Command(CommandKind.MESSAGE, [], [b"hello"], 0, None, 0, b"")
        self.assertEqual(cmd.displayed_text(), [b"hello"])
        cmd.set_displayed_text([b"edited"])
        self.assertEqual(cmd.string_args, [b"edited"])
        self.assertIsNone(cmd.picture_kind())
        self.assertIsNone(cmd.pro_feature_kind())
        pic = Command(CommandKind.PICTURE, [2 << 4], [b"label"], 0, None, 0, b"")
        self.assertEqual(pic.picture_kind(), PictureKind.TEXT)
        pro_cmd = Command(
            CommandKind.PRO_FEATURE, [7], [b"folder", b"secret"], 0, None, 0, b""
        )
        self.assertEqual(pro_cmd.pro_feature_kind(), ProFeatureKind.SET_WOLFX_KEY)
        self.assertEqual(len(json.loads(command_info([cmd], 3))), 1)
        self.assertEqual(int(CommandKind(456789)), 456789)
        dictionary = wolfx.Dictionary()
        dictionary.harvest([cmd])
        self.assertIn(b"", dictionary.keys)
        dictionary.harvest([pro_cmd])
        self.assertIn(b"secret", dictionary.keys)
        cmd.validate(False)
        bad_cmd = Command(CommandKind.MESSAGE, [1] * 256, [], 0, None, 0, b"")
        sink = Sink(False)
        with self.assertRaises(WolfError) as err:
            bad_cmd.dump(sink, False)
        self.assertEqual(err.exception.kind, "Invalid")
        self.assertEqual(bytes(sink), b"")
        from fenriir.rpg.common_events import CommonEvents
        from fenriir.rpg.map import Map

        with self.assertRaises(WolfError):
            CommonEvents(True, True, 0, [], 0).write(sink)
        with self.assertRaises(WolfError):
            Map(False, False, 0, 0, b"", 0, 1, 1, None, 1, b"", []).write(sink)

    def test_primitives(self):
        data = b"\x00\xffhello" * 100
        packed_lzss = lzss.encode(data, False)
        self.assertEqual(lzss.decoded_size(packed_lzss), len(data))
        self.assertEqual(lzss.decode(packed_lzss), data)
        packed_huff = huffman.encode(data)
        self.assertEqual(huffman.decoded_size(packed_huff), len(data))
        self.assertEqual(huffman.decode(packed_huff), data)
        self.assertTrue(pro.validate_protection_key(b"abc123"))
        self.assertFalse(pro.validate_protection_key(b""))
        self.assertNotEqual(wolfx.fnv1(data), 0)
        self.assertEqual(key.crc32_of(iter(data)), key.crc32(data))
        self.assertEqual(rng.Mt19937(5489).next(), 3499211612)
        self.assertEqual(len(sha512.digest(sha512.hash(data))), 128)
        self.assertEqual(v2_0.decrypt(v2_0.encrypt(data, b"123"), b"123"), data)
        cipher = Cipher(bytes(32), bytes(12))
        self.assertEqual(
            Cipher(bytes(32), bytes(12)).apply_at(31, cipher.apply_at(31, data)), data
        )
        state = customrng.RngData()
        self.assertEqual(len(state.data), state.OUTER_LEN)
        with self.assertRaises(ValueError):
            v3_3.init(data, [1, 2, 10000])
        with self.assertRaises(ValueError):
            aes.key_expansion(aes.round_key(), b"bad")

        # KeyBuf / bytearray accepted by ProKey.split and models.
        kb = KeyBuf(b"abc\x001234")
        split = dxarckey.ProKey.split(kb)
        self.assertEqual(bytes(split.key), b"abc")
        self.assertEqual(split.pro_key, b"1234")
        with self.assertRaises(ValueError):
            KeyBuf(b"x" * 261)
        rng_xor = rng.MsvcRand(7)
        self.assertEqual(rng.MsvcRand(7).xor(rng_xor.xor(data)), data)
        dictionary = wolfx.Dictionary()
        dictionary.harvest([
            Command(CommandKind.SET_STRING, [5], [b"magic_word"], 0, None, 0, b""),
            Command(CommandKind.SET_VARIABLE, [7, 4242], [], 0, None, 0, b""),
            Command(CommandKind.PRO_FEATURE, [7], [b"Picture", b"my_wolfx_key"], 0, None, 0, b""),
        ])
        cracked = wolfx.crack(seed("x.wolfx"), dictionary)
        self.assertEqual(cracked.payload(), cracked.data[cracked.data_offset :])
        self.assertEqual(wolfx.crack(seed("x.wolfx"), dictionary, cracked), cracked)

        # v3_3 / v3_5 datadecrypt roundtrips.
        buf33 = bytearray(b"\x00\x50\x00\x00\x00\x55" + bytes(40))
        rd = customrng.RngData()
        enc33, _ = v3_3.encrypt(bytes(buf33), rd, DEFAULT_SEEDS)
        dec33, _ = v3_3.decrypt(enc33, rd, DEFAULT_SEEDS)
        self.assertEqual(dec33, bytes(buf33))

        buf35 = bytearray(160)
        buf35[1] = 0x50
        buf35[5] = 0x57
        enc35, _ = v3_5.encrypt(bytes(buf35), v3_5.FileKind.GAME_DAT)
        self.assertEqual(v3_5.decrypt(enc35, v3_5.FileKind.GAME_DAT)[0], bytes(buf35))

    def test_builder_cycle_legacy_and_unprotect(self):
        # Builder.root rejects cyclic directory trees and invalidates dir_index.
        builder = Builder(Generation.V8)
        d = dxa_builder.Dir(b"loop", 0x10, [0, 0, 0], [])
        d.children.append(d)
        root = dxa_builder.Dir(b"", 0x10, [0, 0, 0], [d])
        with self.assertRaises(ValueError):
            builder.root = root

        rebuilder = Builder(Generation.V8)
        rebuilder.key(b"k")
        rebuilder.insert(b"dir/b.txt", b"1")
        rebuilder.root = dxa_builder.Dir(
            b"",
            0x10,
            [0, 0, 0],
            [
                dxa_builder.Dir(
                    b"dir",
                    0x10,
                    [0, 0, 0],
                    [dxa_builder.File(b"a.txt", 0, [0, 0, 0], b"2")],
                )
            ],
        )
        rebuilder.insert(b"dir/a.txt", b"3")
        repacked = Archive.open(rebuilder.finish(), b"k")
        entries = repacked.entries
        self.assertEqual([e.path for e in entries], [b"dir/a.txt"])
        self.assertEqual(repacked.read(entries[0]), b"3")

        # Decoded.load_legacy treats Pro-marked 2.x tileset as legacy 2.x.
        plain_ts = b"\x00\x01\x02\x03" * 8
        enc_ts = bytearray(b"\x01\x50\x02\x03\x04\x56\x06\x07\x08\x09")
        enc_ts.extend(v2_0.encrypt(plain_ts, bytes([enc_ts[0], enc_ts[3], enc_ts[9]])))
        dec_ts = Decoded.load_legacy(bytes(enc_ts), FileType.TILE_SET_DATA)
        self.assertEqual(dec_ts.bytes, plain_ts)

        # pro.unprotect v1_dat, v1_project, v35_dat, v35_project, game_dat_update_size.
        v1_body = b"body" * 16
        plain_v1 = bytearray(0x13 + 4 + len(v1_body))
        plain_v1[0x0F:0x13] = (4).to_bytes(4, "little")
        plain_v1[0x13:0x17] = b"key!"
        plain_v1[0x17:] = v1_body
        seeds = bytes(plain_v1[i] for i in DEFAULT_SEEDS)
        enc_v1 = bytearray(plain_v1)
        enc_v1[:] = v2_0.encrypt(bytes(enc_v1), seeds)
        for i, s in zip(DEFAULT_SEEDS, seeds):
            enc_v1[i] = s
        _, unp_v1, proj_seed = unprotect.v1_dat(bytes(enc_v1), unprotect.Kind.COMMON_EVENT)
        self.assertEqual(unp_v1[8], 0x43)
        self.assertTrue(unp_v1.endswith(v1_body))
        proj_enc = unprotect.v1_project(b"proj", proj_seed)
        self.assertEqual(unprotect.v1_project(proj_enc, proj_seed), b"proj")

        v35_plain = bytearray(160)
        v35_plain[1] = 0x50
        v35_plain[5] = 0x57
        v35_plain[143:] = b"payload" * 2 + b"abc"
        v35_enc, _ = v3_5.encrypt(bytes(v35_plain), v3_5.FileKind.DATA_BASE)
        _, unp_v35 = unprotect.v35_dat(v35_enc, v3_5.FileKind.DATA_BASE)
        self.assertTrue(unp_v35.endswith(v35_plain[143:]))
        self.assertEqual(unprotect.v35_project(unprotect.v35_project(b"abc")), b"abc")

        synthetic_gd = bytearray(38)
        synthetic_gd[34:38] = (99).to_bytes(4, "little")
        updated_gd = unprotect.game_dat_update_size(bytes(synthetic_gd), 100)
        self.assertEqual(int.from_bytes(updated_gd[34:38], "little"), 37)

    def test_invalid(self):
        with self.assertRaises(DxaError):
            Archive.open(b"")
        with self.assertRaises(GameError):
            Game.open(SEEDS / "no-such-game")
        with self.assertRaises(ProError):
            pro.dxarc_key(b"")
        with self.assertRaises(WolfxError):
            wolfx.crack(b"", wolfx.Dictionary())
        with self.assertRaises(IndexError):
            game.decode_file([], 0)
        subprocess.run(
            [
                sys.executable,
                "-c",
                "from fenriir.rpg.save import Save\nfrom fenriir.error import WolfError\ntry: Save.parse(b'')\nexcept WolfError: pass\nelse: raise AssertionError",
            ],
            check=True,
        )
