"""List an archive and replace one entry while retaining its metadata."""

from argparse import ArgumentParser
from pathlib import Path

from fenriir import Archive
from fenriir.game import entry_name

parser = ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("destination", type=Path)
parser.add_argument("name")
parser.add_argument("replacement", type=Path)
args = parser.parse_args()

archive = Archive.open(args.source.read_bytes())
target = None
for entry in archive.entries:
    name = entry_name(entry.path, archive.char_code_format)
    print(entry.size, name)
    if name == args.name:
        target = entry.path

if target is None:
    parser.error("entry not found")
builder = archive.rebuild()
if not builder.replace(target, args.replacement.read_bytes()):
    parser.error("replacement failed")
output = builder.finish()
with args.destination.open("xb") as file:
    file.write(output)
