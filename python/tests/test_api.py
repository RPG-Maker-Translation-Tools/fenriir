"""Ensure that reviewed names resolve on the installed wheel."""

import json
import re
import unittest
from importlib import import_module
from pathlib import Path

# Rust ownership, constructors, enum constructors and built-in Python operations.
EQUIVALENTS = {
    "crypt.KeyBuf": {"len", "is_empty", "as_slice"},
    "dxa.Archive": {"open_owned"},
    "dxa.detect": {"open", "open_owned"},
    "dxa.builder.Builder": {"node_mut", "encode_options"},
    "rpg.coder.Decoded": {"into_owned"},
    "rpg.coder.Sink": {"as_slice", "is_empty", "len", "into_vec", "with_capacity"},
    "rpg.command.Command": {"displayed_text_mut"},
    "rpg.command.CommandKind": {"name", "code", "from_code", "Other"},
    "rpg.command.PictureKind": {"from_bits", "Other"},
    "rpg.command.ProFeatureKind": {"from_id", "Other"},
    "rpg.encoder.DataFile": {"payload_mut", "set_payload", "with_prefix"},
    "rpg.save.wire.Text16": {"set_text"},
    "rpg.save.wire.Text32": {"set_text"},
}


class TestAPI(unittest.TestCase):
    def test_reviewed_members(self):
        inventory = json.loads(Path(__file__).with_name("api.json").read_bytes())
        for path, record in inventory.items():
            if (
                path != record["python"]
                or path.startswith("error.")
                or path in {"dxa.builder.Node", "dxa.detect.Detected"}
            ):
                continue
            parent, _, leaf = path.rpartition(".")
            if leaf[0].isupper():
                module = import_module("fenriir." + parent)
                target = getattr(module, leaf)
            else:
                target = module = import_module("fenriir." + path)
            for member in record["members"]:
                if member == "new" or member in EQUIVALENTS.get(path, set()):
                    continue
                child = inventory.get(f"{path}.{member}")
                if child and child["python"] != f"{path}.{member}":
                    continue
                variant = re.sub("(?<=[a-z0-9])(?=[A-Z])", "_", member).upper()
                with self.subTest(path=path, member=member):
                    self.assertTrue(
                        hasattr(target, member)
                        or hasattr(target, variant)
                        or hasattr(module, leaf + member)
                        or member in getattr(target, "__annotations__", {})
                    )
