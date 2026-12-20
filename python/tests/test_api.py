"""Ensure that reviewed names resolve on the installed wheel."""

import ast
import json
import re
import unittest
from importlib import import_module
from pathlib import Path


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
                if member == "new" or member in record.get("skip", ()):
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

    def test_record_fields_keep_the_order_rust_passes_them_in(self):
        # `record!(Type, Name, a, b)` builds the dataclass positionally, so a reordered field swaps values silently.
        root = Path(__file__).parent.parent
        source = "\n".join(path.read_text(encoding="utf-8") for path in (root / "src").glob("*.rs"))
        tree = ast.parse((root / "bindings" / "fenriir" / "_models.py").read_text(encoding="utf-8"))
        classes = {
            node.name: [item.target.id for item in node.body if isinstance(item, ast.AnnAssign)]
            for node in tree.body
            if isinstance(node, ast.ClassDef)
        }
        records = re.findall(r"^record!\(\s*[^,]+,\s*(\w+),\s*([^)]*)\)", source, re.M | re.S)
        self.assertTrue(records)
        for name, fields in records:
            with self.subTest(record=name):
                self.assertEqual(classes.get(name), [field.strip() for field in fields.split(",") if field.strip()])
