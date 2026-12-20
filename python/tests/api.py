"""Check the reviewed Python coverage table against all-feature rustdoc JSON."""

import json
import sys
from pathlib import Path


def inventory(document):
    index = document["index"]
    paths = document["paths"]
    result = {}

    def item(key):
        return index[str(key)]

    def public(ids):
        return [item(i) for i in ids if item(i)["visibility"] == "public"]

    for key, obj in index.items():
        if obj["crate_id"] or obj["visibility"] != "public" or key not in paths:
            continue
        kind, desc = next(iter(obj["inner"].items()))
        path = ".".join(paths[key]["path"][1:])
        if kind == "module" and path:
            names = [
                x["name"]
                for x in public(desc["items"])
                if "module" not in x["inner"] and x["name"]
            ]
        elif kind in ("struct", "enum", "trait"):
            names = []
            if kind == "struct":
                layout = desc["kind"]
                if "plain" in layout:
                    names.extend(x["name"] for x in public(layout["plain"]["fields"]))
            if kind == "enum":
                names.extend(item(i)["name"] for i in desc["variants"])
            if kind == "trait":
                names.extend(item(i)["name"] for i in desc["items"])
            for impl_id in desc.get("impls", []):
                impl = item(impl_id)["inner"]["impl"]
                if impl["trait"] is None:
                    names.extend(x["name"] for x in public(impl["items"]))
        else:
            continue
        result[path] = sorted(names)
    return result


if __name__ == "__main__":
    current = inventory(json.loads(Path(sys.argv[1]).read_bytes()))
    reviewed = json.loads(Path(__file__).with_name("api.json").read_bytes())
    for name in sorted(current.keys() | reviewed.keys()):
        if current.get(name) != reviewed.get(name, {}).get("members"):
            sys.exit(f"Review Python coverage for {name} {current.get(name)}")
